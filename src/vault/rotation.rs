//! The rotation reminder fields of a vault item (docs/managed-credentials.md,
//! "Rotation reminders"): which item carries which due date, and why.
//!
//! Two reserved custom fields say when an item has to be rotated, for any item
//! Ferrowarden can read (a CA certificate, a licence or a person's API key as
//! well as an agent's credential):
//!
//! - `ferrowarden_rotate_days = 90`: due that many days after the item's last
//!   password change;
//! - `ferrowarden_rotate_date = 2026-12-31`: due on that day, until someone
//!   edits the field.
//!
//! When both are set the earlier date wins. An invalid value, a repeated field
//! or a field of another type is reported (the sync event's
//! `rotation_field_invalid`) and the item is not tracked by that field; the
//! other one still applies. Every date is a UTC calendar day.

use chrono::{DateTime, NaiveDate, Utc};

/// Name of the reserved field with the rotation interval in days.
pub const ROTATE_DAYS_FIELD: &str = "ferrowarden_rotate_days";
/// Name of the reserved field with a fixed rotation date.
pub const ROTATE_DATE_FIELD: &str = "ferrowarden_rotate_date";

/// The shortest and the longest `ferrowarden_rotate_days`.
pub const MIN_ROTATE_DAYS: u32 = 1;
pub const MAX_ROTATE_DAYS: u32 = 3650;

/// Is a custom field named `name` the interval field? Trimmed and in any
/// letter case, like the other reserved fields.
pub fn is_rotate_days_field_name(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(ROTATE_DAYS_FIELD)
}

/// Is a custom field named `name` the fixed-date field?
pub fn is_rotate_date_field_name(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(ROTATE_DATE_FIELD)
}

/// Is `name` one of the two rotation reminder fields (never a `field:`
/// placeholder, never listed)?
pub fn is_rotation_reminder_field_name(name: &str) -> bool {
    is_rotate_days_field_name(name) || is_rotate_date_field_name(name)
}

/// Which field produced a due date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationRule {
    /// `ferrowarden_rotate_days`: the last change plus N days.
    Days,
    /// `ferrowarden_rotate_date`: a fixed date.
    Date,
}

impl RotationRule {
    /// The word events and the listing use.
    pub fn as_str(self) -> &'static str {
        match self {
            RotationRule::Days => "days",
            RotationRule::Date => "date",
        }
    }
}

/// When an item has to be rotated, and which rule says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationDue {
    pub date: NaiveDate,
    pub rule: RotationRule,
}

impl RotationDue {
    /// Whole days from `today` to the due date: 0 on the day, negative after.
    pub fn days_left(&self, today: NaiveDate) -> i64 {
        (self.date - today).num_days()
    }
}

/// A `ferrowarden_rotate_days` value: ASCII digits only (surrounding space
/// aside), from 1 to 3650. `30d`, `+30`, `-1`, `0`, `3651` and an empty value
/// are not.
pub fn parse_rotate_days(value: &str) -> Option<u32> {
    let v = value.trim();
    if v.is_empty() || v.len() > 5 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let days: u32 = v.parse().ok()?;
    (MIN_ROTATE_DAYS..=MAX_ROTATE_DAYS)
        .contains(&days)
        .then_some(days)
}

/// A `ferrowarden_rotate_date` value: `YYYY-MM-DD` and nothing else (a
/// four-digit year, a two-digit month and day, a real calendar date).
/// `11/12/2026` could mean either month, so it is not read at all.
pub fn parse_rotate_date(value: &str) -> Option<NaiveDate> {
    let v = value.trim().as_bytes();
    if v.len() != 10 || v[4] != b'-' || v[7] != b'-' {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<u32> {
        let part = &v[range];
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0u32, |n, b| n * 10 + u32::from(b - b'0')))
    };
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    NaiveDate::from_ymd_opt(i32::try_from(year).ok()?, month, day)
}

/// What one reserved field held, as the sync read it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FieldValue {
    /// The item has no such field.
    #[default]
    Absent,
    /// A field that cannot be used: a value that does not parse, a field
    /// that is there twice, or one of another type (boolean, linked).
    Invalid,
    /// The (decrypted, still untrimmed) text of the one field.
    Text(String),
}

/// What the two fields of one item say, and whether either was unusable.
/// `last_change` is the item's last password change (see
/// [`last_change_date`]); without it a `ferrowarden_rotate_days` cannot be
/// counted from.
pub fn resolve(
    days: &FieldValue,
    date: &FieldValue,
    last_change: Option<NaiveDate>,
) -> (Option<RotationDue>, bool) {
    let mut invalid = false;
    let by_days = match days {
        FieldValue::Absent => None,
        FieldValue::Invalid => {
            invalid = true;
            None
        }
        FieldValue::Text(text) => match parse_rotate_days(text) {
            None => {
                invalid = true;
                None
            }
            // No date to count from: nothing to track, and nothing the
            // operator can fix by editing the field.
            Some(n) => last_change
                .and_then(|d| d.checked_add_days(chrono::Days::new(u64::from(n))))
                .map(|date| RotationDue {
                    date,
                    rule: RotationRule::Days,
                }),
        },
    };
    let by_date = match date {
        FieldValue::Absent => None,
        FieldValue::Invalid => {
            invalid = true;
            None
        }
        FieldValue::Text(text) => match parse_rotate_date(text) {
            None => {
                invalid = true;
                None
            }
            Some(date) => Some(RotationDue {
                date,
                rule: RotationRule::Date,
            }),
        },
    };
    let due = match (by_days, by_date) {
        (Some(a), Some(b)) => Some(if b.date < a.date { b } else { a }),
        (a, b) => a.or(b),
    };
    (due, invalid)
}

/// The UTC calendar day of an RFC 3339 timestamp (the way Vaultwarden writes
/// `creationDate`, `revisionDate` and `passwordRevisionDate`), or `None` when
/// it is missing or not one.
pub fn utc_day(timestamp: Option<&str>) -> Option<NaiveDate> {
    parse_timestamp(timestamp).map(|t| t.date_naive())
}

/// An RFC 3339 timestamp as a UTC time.
pub fn parse_timestamp(timestamp: Option<&str>) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(timestamp?)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// The day an item's password last changed, for `ferrowarden_rotate_days`.
/// A login with a password: `passwordRevisionDate`, and when that is null
/// (Vaultwarden leaves it null until the password is first changed) the
/// `creationDate`. Any other item (a card, a note) has no password to change:
/// its last edit, `revisionDate`, stands in.
pub fn last_change_date(
    has_password: bool,
    password_revision: Option<&str>,
    creation: Option<&str>,
    revision: Option<&str>,
) -> Option<NaiveDate> {
    if has_password {
        utc_day(password_revision).or_else(|| utc_day(creation))
    } else {
        utc_day(revision)
    }
}

#[cfg(test)]
mod tests;
