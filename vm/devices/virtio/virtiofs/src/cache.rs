// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest-side FUSE caching policy and per-share mount option parsing.

use fuse::protocol::FOPEN_CACHE_DIR;
use fuse::protocol::FOPEN_DIRECT_IO;
use fuse::protocol::FOPEN_KEEP_CACHE;
use lxutil::LxVolumeOptions;
use std::str::FromStr;
use std::time::Duration;

const NEVER_ATTR_TIMEOUT: Duration = Duration::from_millis(1);
const AUTO_TIMEOUT: Duration = Duration::from_secs(1);
const ALWAYS_TIMEOUT: Duration = Duration::from_secs(86_400);

/// Guest-side FUSE data and metadata caching policy for a virtio-fs share.
///
/// Mirrors the `never | auto | always` policies used by `crosvm` and
/// `virtiofsd`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum CachePolicy {
    /// Never cache file data (`FOPEN_DIRECT_IO`) or directory entries in the
    /// guest. Safe when the host may modify files concurrently.
    #[default]
    Never,
    /// Close-to-open consistency: allow guest page caching and kernel
    /// read-ahead while a file is open, dropping cached pages on reopen and
    /// invalidating on `mtime`/`size` change via `FUSE_AUTO_INVAL_DATA`, with
    /// 1-second entry and attribute TTLs (entries stay uncached on volumes
    /// without stable file IDs).
    Auto,
    /// Cache file data (`FOPEN_KEEP_CACHE`), directory listings
    /// (`FOPEN_CACHE_DIR`), and metadata aggressively across opens. Safe only
    /// when the guest has exclusive access or the share is immutable.
    Always,
}

impl CachePolicy {
    /// Returns the FUSE `open_flags` for regular files under this policy.
    pub(crate) const fn file_open_flags(self) -> u32 {
        match self {
            Self::Never => FOPEN_DIRECT_IO,
            Self::Auto => 0,
            Self::Always => FOPEN_KEEP_CACHE,
        }
    }

    /// Returns the FUSE `open_flags` for directories under this policy.
    pub(crate) const fn dir_open_flags(self) -> u32 {
        match self {
            Self::Never | Self::Auto => 0,
            Self::Always => FOPEN_KEEP_CACHE | FOPEN_CACHE_DIR,
        }
    }

    /// Returns the FUSE dentry `entry_valid` timeout for a volume.
    ///
    /// Volumes without stable file IDs (e.g., FAT/exFAT) always return zero so
    /// the guest re-looks up renamed files instead of keeping stale paths.
    pub(crate) const fn entry_timeout(self, stable_file_ids: bool) -> Duration {
        if !stable_file_ids {
            return Duration::ZERO;
        }
        match self {
            Self::Never => Duration::ZERO,
            Self::Auto => AUTO_TIMEOUT,
            Self::Always => ALWAYS_TIMEOUT,
        }
    }

    /// Returns the FUSE `attr_valid` timeout under this policy.
    pub(crate) const fn attr_timeout(self) -> Duration {
        match self {
            Self::Never => NEVER_ATTR_TIMEOUT,
            Self::Auto => AUTO_TIMEOUT,
            Self::Always => ALWAYS_TIMEOUT,
        }
    }

    /// Returns whether positive dentries may be cached by the guest on a volume
    /// with the given file-ID stability.
    pub(crate) const fn caches_entries(self, stable_file_ids: bool) -> bool {
        stable_file_ids && !matches!(self, Self::Never)
    }
}

/// Error returned when parsing a [`CachePolicy`] string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid cache policy '{value}' (expected 'never', 'auto', or 'always')")]
pub struct ParseCachePolicyError {
    /// The unrecognized policy string.
    pub value: String,
}

impl FromStr for CachePolicy {
    type Err = ParseCachePolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "never" => Ok(Self::Never),
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            _ => Err(ParseCachePolicyError {
                value: s.to_owned(),
            }),
        }
    }
}

/// Per-share configuration combining host filesystem options ([`LxVolumeOptions`])
/// and guest-side FUSE caching policy ([`CachePolicy`]).
#[derive(Default, Clone)]
pub struct MountOptions {
    /// Host filesystem translation options (permissions, metadata, read-only, etc.).
    pub volume: LxVolumeOptions,
    /// Guest-side FUSE caching policy.
    pub cache_policy: CachePolicy,
}

impl MountOptions {
    /// Parses a semicolon-separated mount option string (e.g. `"ro;cache=auto;uid=1000"`).
    ///
    /// Extracts `cache=<never|auto|always>` with strict validation and forwards
    /// remaining options to [`LxVolumeOptions::from_option_string`].
    pub fn from_option_string(option_string: &str) -> Result<Self, MountOptionsError> {
        option_string.parse()
    }
}

impl From<LxVolumeOptions> for MountOptions {
    fn from(volume: LxVolumeOptions) -> Self {
        Self {
            volume,
            cache_policy: CachePolicy::default(),
        }
    }
}

/// Error returned when parsing virtio-fs [`MountOptions`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MountOptionsError {
    /// The `cache` option appeared more than once.
    #[error("'cache' option specified more than once")]
    DuplicateCachePolicy,
    /// The `cache` option was specified without a value.
    #[error("'cache' option requires a value ('never', 'auto', or 'always')")]
    MissingCachePolicyValue,
    /// The `cache` option value was not recognized.
    #[error(transparent)]
    InvalidCachePolicy(#[from] ParseCachePolicyError),
}

impl FromStr for MountOptions {
    type Err = MountOptionsError;

    fn from_str(option_string: &str) -> Result<Self, Self::Err> {
        let mut cache_policy = None;
        let mut volume_tokens = Vec::new();

        for token in option_string.split(';') {
            if token.is_empty() {
                continue;
            }
            match token.split_once('=') {
                Some(("cache", value)) => {
                    if cache_policy.is_some() {
                        return Err(MountOptionsError::DuplicateCachePolicy);
                    }
                    cache_policy = Some(value.parse::<CachePolicy>()?);
                }
                None if token == "cache" => {
                    return Err(MountOptionsError::MissingCachePolicyValue);
                }
                _ => volume_tokens.push(token),
            }
        }

        let volume = LxVolumeOptions::from_option_string(&volume_tokens.join(";"));
        Ok(Self {
            volume,
            cache_policy: cache_policy.unwrap_or_default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn parse_cache_policy_variants_and_errors() {
        assert_eq!("never".parse::<CachePolicy>(), Ok(CachePolicy::Never));
        assert_eq!("auto".parse::<CachePolicy>(), Ok(CachePolicy::Auto));
        assert_eq!("always".parse::<CachePolicy>(), Ok(CachePolicy::Always));
        assert!(matches!(
            "invalid".parse::<CachePolicy>(),
            Err(ParseCachePolicyError { value }) if value == "invalid"
        ));
    }

    #[test]
    fn parse_mount_options_extracts_cache_policy_and_forwards_volume_options() {
        let opts = MountOptions::from_option_string("ro;cache=auto;uid=1000").unwrap();
        assert_eq!(opts.cache_policy, CachePolicy::Auto);
        assert!(opts.volume.is_readonly());

        let defaults = MountOptions::from_option_string("").unwrap();
        assert_eq!(defaults.cache_policy, CachePolicy::Never);
        assert!(!defaults.volume.is_readonly());

        assert_eq!(
            MountOptions::from_option_string("cache").err(),
            Some(MountOptionsError::MissingCachePolicyValue)
        );
        assert_eq!(
            MountOptions::from_option_string("cache=auto;cache=always").err(),
            Some(MountOptionsError::DuplicateCachePolicy)
        );
        assert!(matches!(
            MountOptions::from_option_string("cache=bogus"),
            Err(MountOptionsError::InvalidCachePolicy(_))
        ));
    }

    #[test]
    fn entry_timeout_is_zero_without_stable_file_ids() {
        for policy in [CachePolicy::Never, CachePolicy::Auto, CachePolicy::Always] {
            assert_eq!(policy.entry_timeout(false), Duration::ZERO);
            assert!(!policy.caches_entries(false));
        }
        assert_eq!(CachePolicy::Never.entry_timeout(true), Duration::ZERO);
        assert_eq!(
            CachePolicy::Auto.entry_timeout(true),
            Duration::from_secs(1)
        );
        assert_eq!(
            CachePolicy::Always.entry_timeout(true),
            Duration::from_secs(86_400)
        );
    }
}
