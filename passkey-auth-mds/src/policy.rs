//! Acceptance policy for an entry.

use crate::metadata::{CertLevel, Entry, Status};

/// What an RP accepts. `Policy::default()` refuses `REVOKED` and every
/// compromise status and asks for no certification level.
#[derive(Clone, Debug)]
pub struct Policy {
    /// An entry with a report of any of these statuses is refused, whatever
    /// the report's date (a later, fixed firmware is a separate report that
    /// does not undo the earlier one here).
    pub reject: Vec<Status>,
    /// The highest certification level among the reports must be at least
    /// this one.
    pub min_certification: Option<CertLevel>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            reject: vec![
                Status::Revoked,
                Status::AttestationKeyCompromise,
                Status::UserKeyRemoteCompromise,
                Status::UserKeyPhysicalCompromise,
                Status::UserVerificationBypass,
            ],
            min_certification: None,
        }
    }
}

impl Policy {
    /// The default policy plus a minimum certification level.
    #[must_use]
    pub fn with_min_certification(level: CertLevel) -> Self {
        Self {
            min_certification: Some(level),
            ..Self::default()
        }
    }
}

/// Why an entry failed a [`Policy`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Rejection {
    /// A report has a refused status.
    #[error("authenticator has status {0:?}")]
    Status(Status),
    /// The certification level is below the minimum.
    #[error("certification {found:?} is below the required {required}")]
    Certification {
        /// The minimum the policy asks for.
        required: CertLevel,
        /// The best level the entry has, if any.
        found: Option<CertLevel>,
    },
}

/// Applies `policy` to `entry`.
pub fn is_acceptable(entry: &Entry, policy: &Policy) -> Result<(), Rejection> {
    if let Some(r) = entry
        .status_reports
        .iter()
        .find(|r| policy.reject.contains(&r.status))
    {
        return Err(Rejection::Status(r.status.clone()));
    }
    if let Some(required) = policy.min_certification {
        let found = entry.highest_certification();
        if found.is_none_or(|f| f < required) {
            return Err(Rejection::Certification { required, found });
        }
    }
    Ok(())
}
