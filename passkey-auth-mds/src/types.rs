//! Small value types: AAGUID, calendar date, certification level.

use core::fmt;
use core::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

use crate::error::{Error, Result};

/// A 128-bit authenticator model identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Aaguid(pub [u8; 16]);

impl From<[u8; 16]> for Aaguid {
    fn from(b: [u8; 16]) -> Self {
        Self(b)
    }
}

impl fmt::Display for Aaguid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Aaguid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Aaguid({self})")
    }
}

/// Error from parsing an [`Aaguid`] or [`Date`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid {0}")]
pub struct ParseError(&'static str);

impl FromStr for Aaguid {
    type Err = ParseError;
    /// Accepts the hyphenated form `00000000-0000-0000-0000-000000000000`
    /// in either case.
    fn from_str(s: &str) -> core::result::Result<Self, ParseError> {
        let b = s.as_bytes();
        if b.len() != 36 {
            return Err(ParseError("AAGUID"));
        }
        let mut out = [0u8; 16];
        let mut n = 0usize; // nibble index
        for (i, &c) in b.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != b'-' {
                    return Err(ParseError("AAGUID"));
                }
                continue;
            }
            let v = (c as char).to_digit(16).ok_or(ParseError("AAGUID"))? as u8;
            out[n / 2] |= v << (4 * (1 - (n & 1)));
            n += 1;
        }
        Ok(Self(out))
    }
}

impl<'de> Deserialize<'de> for Aaguid {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Aaguid;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a hyphenated AAGUID")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> core::result::Result<Aaguid, E> {
                v.parse().map_err(E::custom)
            }
        }
        d.deserialize_str(V)
    }
}

impl Serialize for Aaguid {
    fn serialize<S: Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// A calendar date, `YYYY-MM-DD`, as the MDS3 schema writes dates.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Date {
    /// Year, 0000 to 9999.
    pub year: u16,
    /// Month, 1 to 12.
    pub month: u8,
    /// Day of month, 1 to 31.
    pub day: u8,
}

impl Date {
    /// The UTC date of `t`.
    pub fn from_system_time(t: SystemTime) -> Result<Self> {
        let secs = t
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Time)?
            .as_secs();
        // Howard Hinnant's civil_from_days.
        let z = (secs / 86_400) as i64 + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
        let year = yoe + era * 400 + i64::from(month <= 2);
        Ok(Self {
            year: u16::try_from(year).map_err(|_| Error::Time)?,
            month,
            day,
        })
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl FromStr for Date {
    type Err = ParseError;
    fn from_str(s: &str) -> core::result::Result<Self, ParseError> {
        let b = s.as_bytes();
        let e = ParseError("date");
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return Err(e);
        }
        let num = |r: core::ops::Range<usize>| -> core::result::Result<u16, ParseError> {
            let part = &s[r];
            if !part.bytes().all(|c| c.is_ascii_digit()) {
                return Err(e);
            }
            part.parse().map_err(|_| e)
        };
        let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return Err(e);
        }
        Ok(Self {
            year,
            month: month as u8,
            day: day as u8,
        })
    }
}

impl<'de> Deserialize<'de> for Date {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Date;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a YYYY-MM-DD date")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> core::result::Result<Date, E> {
                v.parse().map_err(E::custom)
            }
        }
        d.deserialize_str(V)
    }
}

/// Seconds since the Unix epoch.
pub(crate) fn unix_secs(t: SystemTime) -> Result<u64> {
    Ok(t.duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Time)?
        .as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn aaguid_roundtrip() {
        let s = "0b4f3699-4016-4fa5-8e32-9948e0dce59c";
        let a: Aaguid = s.parse().unwrap();
        assert_eq!(a.to_string(), s);
        assert_eq!(s.to_uppercase().parse::<Aaguid>().unwrap(), a);
        for bad in [
            "",
            "0b4f3699401604fa58e329948e0dce59c",
            "zb4f3699-4016-4fa5-8e32-9948e0dce59c",
            "0b4f3699-4016-4fa5-8e32-9948e0dce59",
        ] {
            assert!(bad.parse::<Aaguid>().is_err(), "{bad}");
        }
    }

    #[test]
    fn date_parse_and_order() {
        let d: Date = "2026-11-30".parse().unwrap();
        assert_eq!((d.year, d.month, d.day), (2026, 11, 30));
        assert!(d < "2026-12-01".parse().unwrap());
        for bad in [
            "2026-13-01",
            "2026-1-01",
            "2026/11/30",
            "+026-11-30",
            "2026-11-3x",
            "2026-00-10",
        ] {
            assert!(bad.parse::<Date>().is_err(), "{bad}");
        }
    }

    #[test]
    fn date_from_time() {
        let t = UNIX_EPOCH + Duration::from_secs(1_785_000_000); // 2026-07-25
        assert_eq!(Date::from_system_time(t).unwrap().to_string(), "2026-07-25");
        assert_eq!(
            Date::from_system_time(UNIX_EPOCH).unwrap().to_string(),
            "1970-01-01"
        );
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400); // 2000-02-29
        assert_eq!(
            Date::from_system_time(leap).unwrap().to_string(),
            "2000-02-29"
        );
    }
}
