use crate::{Platform, ProcessIdentity};
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StableProcessTarget {
    pid: u32,
    start_time: u64,
    platform: Platform,
}

impl StableProcessTarget {
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    #[must_use]
    pub const fn start_time(&self) -> u64 {
        self.start_time
    }

    #[must_use]
    pub const fn platform(&self) -> Platform {
        self.platform
    }
}

impl TryFrom<&ProcessIdentity> for StableProcessTarget {
    type Error = StableProcessTargetError;

    fn try_from(identity: &ProcessIdentity) -> Result<Self, Self::Error> {
        let start_time = identity
            .start_time
            .filter(|marker| *marker > 0)
            .ok_or(StableProcessTargetError::MissingStartTime)?;
        if identity.platform == Platform::Unknown {
            return Err(StableProcessTargetError::UnsupportedPlatform);
        }

        Ok(Self {
            pid: identity.pid,
            start_time,
            platform: identity.platform,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum StableProcessTargetError {
    #[error("a validated process start time is required")]
    MissingStartTime,
    #[error("an actionable platform identity is required")]
    UnsupportedPlatform,
}

#[cfg(test)]
mod tests {
    use super::{StableProcessTarget, StableProcessTargetError};
    use crate::{Platform, ProcessIdentity};

    #[test]
    fn requires_a_nonzero_start_marker_and_supported_platform() {
        let stable = ProcessIdentity::new(7, Some(55), Platform::Windows);
        let target = StableProcessTarget::try_from(&stable).expect("stable identity");
        assert_eq!(target.pid(), 7);
        assert_eq!(target.start_time(), 55);

        assert_eq!(
            StableProcessTarget::try_from(&ProcessIdentity::new(7, None, Platform::Windows)),
            Err(StableProcessTargetError::MissingStartTime)
        );
        assert_eq!(
            StableProcessTarget::try_from(&ProcessIdentity::new(7, Some(55), Platform::Unknown)),
            Err(StableProcessTargetError::UnsupportedPlatform)
        );
    }
}
