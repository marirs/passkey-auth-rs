//! Typed MDS3 entries.

use core::fmt;
use std::collections::HashMap;

use serde::Deserialize;
use serde::de::{Deserializer, Error as _};

use crate::types::{Aaguid, Date};

/// Authenticator status from `statusReports` (MDS3 `AuthenticatorStatus`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Status {
    /// `NOT_FIDO_CERTIFIED`
    NotFidoCertified,
    /// `SELF_ASSERTION_SUBMITTED`
    SelfAssertionSubmitted,
    /// `FIDO_CERTIFIED` (equivalent to level 1)
    FidoCertified,
    /// `FIDO_CERTIFIED_L1`
    FidoCertifiedL1,
    /// `FIDO_CERTIFIED_L1plus`
    FidoCertifiedL1Plus,
    /// `FIDO_CERTIFIED_L2`
    FidoCertifiedL2,
    /// `FIDO_CERTIFIED_L2plus`
    FidoCertifiedL2Plus,
    /// `FIDO_CERTIFIED_L3`
    FidoCertifiedL3,
    /// `FIDO_CERTIFIED_L3plus`
    FidoCertifiedL3Plus,
    /// `USER_VERIFICATION_BYPASS`
    UserVerificationBypass,
    /// `ATTESTATION_KEY_COMPROMISE`
    AttestationKeyCompromise,
    /// `USER_KEY_REMOTE_COMPROMISE`
    UserKeyRemoteCompromise,
    /// `USER_KEY_PHYSICAL_COMPROMISE`
    UserKeyPhysicalCompromise,
    /// `UPDATE_AVAILABLE`
    UpdateAvailable,
    /// `REVOKED`
    Revoked,
    /// A status this version does not know, kept verbatim.
    Unknown(String),
}

impl Status {
    /// Parses the MDS3 spelling.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "NOT_FIDO_CERTIFIED" => Self::NotFidoCertified,
            "SELF_ASSERTION_SUBMITTED" => Self::SelfAssertionSubmitted,
            "FIDO_CERTIFIED" => Self::FidoCertified,
            "FIDO_CERTIFIED_L1" => Self::FidoCertifiedL1,
            "FIDO_CERTIFIED_L1plus" => Self::FidoCertifiedL1Plus,
            "FIDO_CERTIFIED_L2" => Self::FidoCertifiedL2,
            "FIDO_CERTIFIED_L2plus" => Self::FidoCertifiedL2Plus,
            "FIDO_CERTIFIED_L3" => Self::FidoCertifiedL3,
            "FIDO_CERTIFIED_L3plus" => Self::FidoCertifiedL3Plus,
            "USER_VERIFICATION_BYPASS" => Self::UserVerificationBypass,
            "ATTESTATION_KEY_COMPROMISE" => Self::AttestationKeyCompromise,
            "USER_KEY_REMOTE_COMPROMISE" => Self::UserKeyRemoteCompromise,
            "USER_KEY_PHYSICAL_COMPROMISE" => Self::UserKeyPhysicalCompromise,
            "UPDATE_AVAILABLE" => Self::UpdateAvailable,
            "REVOKED" => Self::Revoked,
            other => Self::Unknown(other.to_owned()),
        }
    }

    /// The certification level this status states, if it is a certified one.
    #[must_use]
    pub fn certification_level(&self) -> Option<CertLevel> {
        Some(match self {
            Self::FidoCertified | Self::FidoCertifiedL1 => CertLevel::L1,
            Self::FidoCertifiedL1Plus => CertLevel::L1Plus,
            Self::FidoCertifiedL2 => CertLevel::L2,
            Self::FidoCertifiedL2Plus => CertLevel::L2Plus,
            Self::FidoCertifiedL3 => CertLevel::L3,
            Self::FidoCertifiedL3Plus => CertLevel::L3Plus,
            _ => return None,
        })
    }

    /// True for the statuses that say a key or the user verification is broken:
    /// `ATTESTATION_KEY_COMPROMISE`, `USER_KEY_REMOTE_COMPROMISE`,
    /// `USER_KEY_PHYSICAL_COMPROMISE` and `USER_VERIFICATION_BYPASS`.
    #[must_use]
    pub fn is_compromise(&self) -> bool {
        matches!(
            self,
            Self::AttestationKeyCompromise
                | Self::UserKeyRemoteCompromise
                | Self::UserKeyPhysicalCompromise
                | Self::UserVerificationBypass
        )
    }
}

impl<'de> Deserialize<'de> for Status {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        if s.len() > 64 {
            return Err(D::Error::custom("status too long"));
        }
        Ok(Self::parse(&s))
    }
}

/// FIDO certification level, ordered from lowest to highest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CertLevel {
    /// Level 1
    L1,
    /// Level 1+
    L1Plus,
    /// Level 2
    L2,
    /// Level 2+
    L2Plus,
    /// Level 3
    L3,
    /// Level 3+
    L3Plus,
}

impl fmt::Display for CertLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::L1 => "L1",
            Self::L1Plus => "L1+",
            Self::L2 => "L2",
            Self::L2Plus => "L2+",
            Self::L3 => "L3",
            Self::L3Plus => "L3+",
        })
    }
}

/// One `statusReports` element.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusReport {
    /// The status.
    pub status: Status,
    /// When the status took effect.
    #[serde(default)]
    pub effective_date: Option<Date>,
    /// The authenticator version the status refers to.
    #[serde(default)]
    pub authenticator_version: Option<u64>,
    /// Certificate number of the certification, if any.
    #[serde(default)]
    pub certificate_number: Option<String>,
    /// Certification policy version.
    #[serde(default)]
    pub certification_policy_version: Option<String>,
    /// Certification requirements version.
    #[serde(default)]
    pub certification_requirements_version: Option<String>,
    /// Link to more information.
    #[serde(default)]
    pub url: Option<String>,
}

/// One user verification method descriptor.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationMethod {
    /// For example `passcode_internal` or `fingerprint_internal`.
    #[serde(default)]
    pub user_verification_method: Option<String>,
}

/// The `metadataStatement` of an entry (the parts this crate types).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetadataStatement {
    /// Human readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Firmware version of the authenticator the statement describes.
    #[serde(default)]
    pub authenticator_version: Option<u64>,
    /// `fido2`, `u2f` or `uaf`.
    #[serde(default)]
    pub protocol_family: Option<String>,
    /// Statement schema version.
    #[serde(default)]
    pub schema: Option<u32>,
    /// Base64 (standard) DER attestation root certificates.
    #[serde(default)]
    pub attestation_root_certificates: Vec<String>,
    /// For example `basic_full`, `basic_surrogate`, `attca`.
    #[serde(default)]
    pub attestation_types: Vec<String>,
    /// For example `hardware`, `secure_element`, `tee`, `software`.
    #[serde(default)]
    pub key_protection: Vec<String>,
    /// For example `on_chip`, `tee`, `software`.
    #[serde(default)]
    pub matcher_protection: Vec<String>,
    /// Alternatives (outer) of required methods (inner).
    #[serde(default)]
    pub user_verification_details: Vec<Vec<VerificationMethod>>,
    /// A `data:` URI with the authenticator icon.
    #[serde(default)]
    pub icon: Option<String>,
}

/// One BLOB entry: an authenticator model and its history of statuses.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    /// FIDO2 / U2F-with-AAGUID model identifier.
    #[serde(default)]
    pub aaguid: Option<Aaguid>,
    /// UAF model identifier (`XXXX#XXXX`).
    #[serde(default)]
    pub aaid: Option<String>,
    /// Lower-case hex SHA-1 identifiers of attestation certificate keys (U2F).
    #[serde(default)]
    pub attestation_certificate_key_identifiers: Vec<String>,
    /// The statement, absent for entries that only carry a status.
    #[serde(default)]
    pub metadata_statement: Option<MetadataStatement>,
    /// Status history, oldest first by convention.
    #[serde(default)]
    pub status_reports: Vec<StatusReport>,
    /// When the status last changed.
    #[serde(default)]
    pub time_of_last_status_change: Option<Date>,
}

impl Entry {
    /// The status report with the latest `effectiveDate`. A report without a
    /// date ranks below any dated one; among equals the later in the list wins.
    #[must_use]
    pub fn latest_status(&self) -> Option<&StatusReport> {
        self.status_reports
            .iter()
            .enumerate()
            .max_by_key(|(i, r)| (r.effective_date, *i))
            .map(|(_, r)| r)
    }

    /// The highest certification level any status report states.
    #[must_use]
    pub fn highest_certification(&self) -> Option<CertLevel> {
        self.status_reports
            .iter()
            .filter_map(|r| r.status.certification_level())
            .max()
    }

    /// True when any report has status `status`.
    #[must_use]
    pub fn has_status(&self, status: &Status) -> bool {
        self.status_reports.iter().any(|r| &r.status == status)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Payload {
    #[serde(default)]
    pub legal_header: Option<String>,
    pub no: u64,
    pub next_update: Date,
    pub entries: Vec<Entry>,
}

/// A verified BLOB.
#[derive(Debug)]
pub struct Metadata {
    legal_header: Option<String>,
    no: u64,
    next_update: Date,
    entries: Vec<Entry>,
    by_aaguid: HashMap<Aaguid, usize>,
    by_key_id: HashMap<String, usize>,
}

impl Metadata {
    pub(crate) fn from_payload(p: Payload) -> Self {
        let mut by_aaguid = HashMap::new();
        let mut by_key_id = HashMap::new();
        for (i, e) in p.entries.iter().enumerate() {
            if let Some(a) = e.aaguid {
                by_aaguid.entry(a).or_insert(i);
            }
            for k in &e.attestation_certificate_key_identifiers {
                by_key_id.entry(k.to_ascii_lowercase()).or_insert(i);
            }
        }
        Self {
            legal_header: p.legal_header,
            no: p.no,
            next_update: p.next_update,
            entries: p.entries,
            by_aaguid,
            by_key_id,
        }
    }

    /// The entry for `aaguid`. With duplicates in the BLOB the first wins.
    #[must_use]
    pub fn get(&self, aaguid: &Aaguid) -> Option<&Entry> {
        self.by_aaguid.get(aaguid).map(|&i| &self.entries[i])
    }

    /// The entry listing an attestation certificate key identifier
    /// (hex SHA-1, case-insensitive), for U2F authenticators without an AAGUID.
    #[must_use]
    pub fn get_by_key_identifier(&self, hex: &str) -> Option<&Entry> {
        self.by_key_id
            .get(&hex.to_ascii_lowercase())
            .map(|&i| &self.entries[i])
    }

    /// All entries in BLOB order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The BLOB serial number (`no`).
    #[must_use]
    pub fn no(&self) -> u64 {
        self.no
    }

    /// The date by which the next BLOB is due.
    #[must_use]
    pub fn next_update(&self) -> Date {
        self.next_update
    }

    /// The `legalHeader` text.
    #[must_use]
    pub fn legal_header(&self) -> Option<&str> {
        self.legal_header.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rep(status: &str, date: Option<&str>) -> StatusReport {
        StatusReport {
            status: Status::parse(status),
            effective_date: date.map(|d| d.parse().unwrap()),
            authenticator_version: None,
            certificate_number: None,
            certification_policy_version: None,
            certification_requirements_version: None,
            url: None,
        }
    }

    fn entry(reports: Vec<StatusReport>) -> Entry {
        Entry {
            aaguid: None,
            aaid: None,
            attestation_certificate_key_identifiers: vec![],
            metadata_statement: None,
            status_reports: reports,
            time_of_last_status_change: None,
        }
    }

    #[test]
    fn latest_status_by_date_then_position() {
        let e = entry(vec![
            rep("FIDO_CERTIFIED_L1", Some("2022-01-01")),
            rep("REVOKED", Some("2024-05-05")),
            rep("FIDO_CERTIFIED_L2", Some("2023-01-01")),
        ]);
        assert_eq!(e.latest_status().unwrap().status, Status::Revoked);
        assert_eq!(e.highest_certification(), Some(CertLevel::L2));
        assert!(entry(vec![]).latest_status().is_none());
        let tie = entry(vec![
            rep("FIDO_CERTIFIED_L1", None),
            rep("UPDATE_AVAILABLE", None),
        ]);
        assert_eq!(tie.latest_status().unwrap().status, Status::UpdateAvailable);
    }

    #[test]
    fn status_mapping() {
        assert_eq!(
            Status::parse("FIDO_CERTIFIED").certification_level(),
            Some(CertLevel::L1)
        );
        assert_eq!(
            Status::parse("FIDO_CERTIFIED_L3plus").certification_level(),
            Some(CertLevel::L3Plus)
        );
        assert!(Status::parse("ATTESTATION_KEY_COMPROMISE").is_compromise());
        assert!(!Status::parse("REVOKED").is_compromise());
        assert_eq!(
            Status::parse("NEW_THING"),
            Status::Unknown("NEW_THING".into())
        );
        assert!(CertLevel::L1Plus > CertLevel::L1 && CertLevel::L3 > CertLevel::L2Plus);
    }
}
