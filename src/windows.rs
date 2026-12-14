//! Time conditions on approvals (docs/approvals.md, "Time conditions").
//!
//! Two things, both read in **one configured time zone**
//! (`approval.time_zone`, an IANA name, default `UTC`):
//!
//! * **windows**: a vault item, an SSH rule or an SSH profile names the times
//!   it may run in. A request runs only when every set of windows that applies
//!   to it allows the current time. Outside a window the request is refused
//!   before anybody is asked ([`crate::error::FerroError::OutsideWindow`]), with
//!   the next time it may run;
//! * **not before**: the approver may approve for a later time, at most
//!   [`MAX_NOT_BEFORE_AHEAD`] ahead ([`check_not_before`]).
//!
//! Everything here is pure: the clock is a parameter (`now`), so the tests fix
//! it. Nothing sleeps and nothing is scheduled: the agent retries.
//!
//! # The window syntax
//!
//! One entry is `HH:MM-HH:MM`, or weekdays and then times, as in
//! `Mon-Fri 02:00-05:00`, `Sat,Sun 00:00-06:00` or `Mon 01:00-02:00`:
//!
//! * a 24-hour clock; the start is inclusive and the end exclusive;
//! * a range whose end is at or before its start crosses midnight, and the
//!   weekday names the day the range **starts**: `Fri 22:00-06:00` runs from
//!   Friday 22:00 to Saturday 06:00;
//! * `00:00-00:00` (or any range with equal ends) is the whole day;
//! * weekdays are `Mon Tue Wed Thu Fri Sat Sun` exactly as written (an initial
//!   capital); a list is comma-separated and each member is a day or a range
//!   `Fri-Mon` (which may wrap the week); none given means every day;
//! * at most [`MAX_WINDOWS`] entries in one set, and the parser is strict:
//!   anything else is refused with a message (never the text of a secret: a
//!   window holds none).
//!
//! In a vault item's `ferrowarden_windows` field (or the KV metadata key of the
//! same name) the entries are separated by a **newline or a semicolon** (a comma
//! already separates weekdays): `Mon-Fri 02:00-05:00; Sat,Sun 00:00-06:00`. In
//! the target's JSON or TOML an entry is one string of the `windows` list.
//!
//! # Daylight-saving time
//!
//! A window is a range of local wall-clock times, turned into instants. A local
//! time that does not exist (the clocks go forward) means the first valid
//! instant after it; one that happens twice (the clocks go back) means its
//! first occurrence. So `02:00-05:00` on the night the clocks go forward in
//! `America/Chicago` runs from 03:00 (CDT) to 05:00, and `01:00-01:30` on the
//! night they go back covers only the first 01:00 to 01:30.

use chrono::{
    DateTime, Datelike, Duration, FixedOffset, NaiveDate, NaiveDateTime, TimeZone, Timelike, Utc,
};
use chrono_tz::Tz;

/// The most windows one set may hold.
pub const MAX_WINDOWS: usize = 16;

/// How far ahead the next time a request may run is looked for. A set that
/// does not open within it gives no time.
pub const LOOKAHEAD: Duration = Duration::days(8);

/// The longest "not before" an approver may choose: 24 hours ahead.
pub const MAX_NOT_BEFORE_AHEAD: Duration = Duration::hours(24);

/// An approval may not be dated further in the past than this (a clock a
/// little behind, or a form filled in a moment ago, is fine).
pub const MAX_NOT_BEFORE_PAST: Duration = Duration::minutes(1);

const DAY_NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// The name of the reserved custom field (a `custom_metadata` key on KV) that
/// lists the windows a credential may be used in.
pub const WINDOWS_FIELD: &str = "ferrowarden_windows";

/// Is a custom field named `name` the windows field? Trimmed and in any letter
/// case, like the approval fields.
pub fn is_windows_field_name(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(WINDOWS_FIELD)
}

/// One window: some weekdays and a range of minutes of the day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// Bit 0 is Monday, bit 6 is Sunday: the days the range **starts** on.
    days: u8,
    /// Minutes after midnight, 0 to 1439.
    start: u16,
    end: u16,
}

impl Window {
    const EMPTY: Window = Window {
        days: 0,
        start: 0,
        end: 0,
    };

    /// Read one entry. The error is a sentence that names what is wrong.
    pub fn parse(text: &str) -> Result<Window, String> {
        if text != text.trim() || text.is_empty() {
            return Err(format!(
                "window {text:?}: no leading or trailing space, and not empty"
            ));
        }
        let (days, times) = match text.split_once(' ') {
            Some((days, times)) => (Some(days), times),
            None => (None, text),
        };
        let days = match days {
            Some(days) => parse_days(days).map_err(|e| format!("window {text:?}: {e}"))?,
            None => 0b111_1111,
        };
        let (start, end) = parse_times(times).map_err(|e| format!("window {text:?}: {e}"))?;
        Ok(Window { days, start, end })
    }

    fn runs_on(&self, day: NaiveDate) -> bool {
        self.days & (1 << day.weekday().num_days_from_monday()) != 0
    }

    /// The range that starts on local date `day`, as instants: `None` when it
    /// is empty (a gap in the local time can make a short range vanish).
    fn occurrence(&self, tz: Tz, day: NaiveDate) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        let start = at_minute(day, self.start)?;
        // The end is on the same day unless it is at or before the start.
        let end_day = if self.end > self.start {
            day
        } else {
            day.succ_opt()?
        };
        let end = at_minute(end_day, self.end)?;
        let (start, end) = (local_to_utc(tz, start), local_to_utc(tz, end));
        (end > start).then_some((start, end))
    }
}

fn at_minute(day: NaiveDate, minute: u16) -> Option<NaiveDateTime> {
    day.and_hms_opt(u32::from(minute / 60), u32::from(minute % 60), 0)
}

fn parse_days(text: &str) -> Result<u8, String> {
    let mut days = 0u8;
    for part in text.split(',') {
        let day_of = |name: &str| {
            DAY_NAMES
                .iter()
                .position(|d| *d == name)
                .ok_or_else(|| format!("{name:?} is not a weekday (Mon Tue Wed Thu Fri Sat Sun)"))
        };
        match part.split_once('-') {
            Some((from, to)) => {
                let (from, to) = (day_of(from)?, day_of(to)?);
                // A range may wrap the week (`Fri-Mon`).
                let mut day = from;
                loop {
                    days |= 1 << day;
                    if day == to {
                        break;
                    }
                    day = (day + 1) % 7;
                }
            }
            None => days |= 1 << day_of(part)?,
        }
    }
    Ok(days)
}

fn parse_times(text: &str) -> Result<(u16, u16), String> {
    let clock = |t: &str| -> Result<u16, String> {
        let bytes = t.as_bytes();
        let ok = bytes.len() == 5
            && bytes[2] == b':'
            && [0, 1, 3, 4].iter().all(|i| bytes[*i].is_ascii_digit());
        if !ok {
            return Err(format!("{t:?} is not a time as HH:MM"));
        }
        let digit = |i: usize| u16::from(bytes[i] - b'0');
        let (hour, minute) = (digit(0) * 10 + digit(1), digit(3) * 10 + digit(4));
        if hour > 23 || minute > 59 {
            return Err(format!("{t:?} is not a time of day (00:00 to 23:59)"));
        }
        Ok(hour * 60 + minute)
    };
    let Some((start, end)) = text.split_once('-') else {
        return Err(format!("{text:?} is not a range as HH:MM-HH:MM"));
    };
    Ok((clock(start)?, clock(end)?))
}

/// A set of windows: a time is allowed when **any** of them holds it. An empty
/// set puts no limit. `Copy`, so that it can travel with a vault item's access
/// without allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowSet {
    len: u8,
    items: [Window; MAX_WINDOWS],
}

impl Default for WindowSet {
    fn default() -> Self {
        Self {
            len: 0,
            items: [Window::EMPTY; MAX_WINDOWS],
        }
    }
}

impl WindowSet {
    /// Read a list of entries (a `windows` array). At most [`MAX_WINDOWS`].
    pub fn parse_entries<S: AsRef<str>>(entries: &[S]) -> Result<WindowSet, String> {
        if entries.len() > MAX_WINDOWS {
            return Err(format!("more than {MAX_WINDOWS} windows"));
        }
        let mut set = WindowSet::default();
        for entry in entries {
            set.items[usize::from(set.len)] = Window::parse(entry.as_ref())?;
            set.len += 1;
        }
        Ok(set)
    }

    /// Read the value of a `ferrowarden_windows` field: entries separated by
    /// newlines or semicolons. Blank (nothing, or an empty entry) is an error:
    /// a field that says nothing must not read as "no limit".
    pub fn parse_field(text: &str) -> Result<WindowSet, String> {
        let entries: Vec<&str> = text
            .trim()
            .split(['\n', ';'])
            .map(|e| e.trim_matches([' ', '\t', '\r']))
            .collect();
        if entries.iter().any(|e| e.is_empty()) {
            return Err("the list is empty or has an empty entry".to_string());
        }
        Self::parse_entries(&entries)
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn windows(&self) -> &[Window] {
        &self.items[..usize::from(self.len)]
    }

    /// Does the set allow `now`? An empty set always does.
    pub fn contains(&self, tz: Tz, now: DateTime<Utc>) -> bool {
        if self.is_empty() {
            return true;
        }
        let today = now.with_timezone(&tz).date_naive();
        // A range that crosses midnight started yesterday.
        [today.pred_opt(), Some(today)]
            .into_iter()
            .flatten()
            .any(|day| {
                self.windows().iter().any(|w| {
                    w.runs_on(day)
                        && w.occurrence(tz, day)
                            .is_some_and(|(start, end)| start <= now && now < end)
                })
            })
    }

    /// The earliest instant at or after `now` that the set allows, looking at
    /// most [`LOOKAHEAD`] ahead: `now` itself when it is allowed. `None` when
    /// no window opens within that.
    pub fn next_open(&self, tz: Tz, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        if self.contains(tz, now) {
            return Some(now);
        }
        let today = now.with_timezone(&tz).date_naive();
        let horizon = now + LOOKAHEAD;
        let mut best: Option<DateTime<Utc>> = None;
        // Up to the local date of the horizon: an occurrence on a later date
        // (the zone's clocks moved, so a day is short) can still be before it.
        let last_day = horizon.with_timezone(&tz).date_naive();
        let mut day = today;
        while day <= last_day {
            for w in self.windows().iter().filter(|w| w.runs_on(day)) {
                if let Some((start, _)) = w.occurrence(tz, day) {
                    if start > now && start <= horizon && best.is_none_or(|b| start < b) {
                        best = Some(start);
                    }
                }
            }
            day = day.succ_opt()?;
        }
        best
    }
}

/// What an item's `ferrowarden_windows` field says. Fail closed: a field that
/// is there but cannot be read, or is there twice, makes the item unusable
/// (`FerroError::CredentialWindowsInvalid`), never unrestricted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ItemWindows {
    /// No such field: the item has no windows.
    #[default]
    Absent,
    /// The windows it may be used in.
    Set(WindowSet),
    /// There, but it does not parse (or is given twice).
    Invalid,
}

impl ItemWindows {
    /// Read a field's value.
    pub fn parse(value: &str) -> Self {
        WindowSet::parse_field(value).map_or(ItemWindows::Invalid, ItemWindows::Set)
    }

    /// A second field of the same name: ambiguous, so unusable.
    pub fn again(self, value: &str) -> Self {
        match self {
            ItemWindows::Absent => Self::parse(value),
            _ => ItemWindows::Invalid,
        }
    }

    /// The field is there but unusable.
    pub fn is_invalid(self) -> bool {
        self == ItemWindows::Invalid
    }
}

/// The earliest instant at or after `now` at which **every** set allows the
/// time (they all apply to one request). `Some(now)` when they all allow it
/// now; `None` when there is none within [`LOOKAHEAD`] of `now`.
pub fn next_common_open(sets: &[WindowSet], tz: Tz, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let horizon = now + LOOKAHEAD;
    let mut at = now;
    // Each round moves `at` to the latest of the sets' next openings; it
    // settles when they all agree. Every round that does not settle moves
    // strictly forward (by at least a minute once `at` is on a window's
    // start), and the search ends at the horizon, so the loop terminates.
    loop {
        let mut next = at;
        for set in sets {
            next = next.max(set.next_open(tz, at)?);
        }
        if next == at {
            return Some(at);
        }
        if next > horizon {
            return None;
        }
        at = next;
    }
}

/// Something a request uses that carries windows, as an error names it.
#[derive(Debug, Clone)]
pub struct Restriction {
    /// What it is, for the message: "credential NAME", "rule 2 of SSH target
    /// NAME". Names only, never a value.
    pub by: String,
    pub windows: WindowSet,
}

/// The restriction an item's windows make, if any. An unreadable field fails
/// closed: the item cannot be used.
pub fn item_restriction(
    by: &str,
    windows: ItemWindows,
) -> Result<Option<Restriction>, crate::error::FerroError> {
    match windows {
        ItemWindows::Absent => Ok(None),
        ItemWindows::Set(windows) => Ok(Some(Restriction {
            by: by.to_string(),
            windows,
        })),
        ItemWindows::Invalid => Err(crate::error::FerroError::CredentialWindowsInvalid(
            by.to_string(),
        )),
    }
}

/// May a request that is under all of `restrictions` run at `now`? When not,
/// the error names those that are closed now and the next time every one of
/// them is open (within [`LOOKAHEAD`]), in `tz`.
pub fn check(
    restrictions: &[Restriction],
    tz: Tz,
    now: DateTime<Utc>,
) -> Result<(), crate::error::FerroError> {
    let closed: Vec<&str> = restrictions
        .iter()
        .filter(|r| !r.windows.contains(tz, now))
        .map(|r| r.by.as_str())
        .collect();
    if closed.is_empty() {
        return Ok(());
    }
    let sets: Vec<WindowSet> = restrictions.iter().map(|r| r.windows).collect();
    Err(crate::error::FerroError::OutsideWindow {
        by: closed.join(", "),
        runs_after: next_common_open(&sets, tz, now).map(|t| in_zone(tz, t)),
    })
}

/// The instant of a local wall-clock time. A time that does not exist (the
/// clocks went forward over it) is the first valid instant after it; one that
/// happens twice is its first occurrence.
pub fn local_to_utc(tz: Tz, local: NaiveDateTime) -> DateTime<Utc> {
    use chrono::LocalResult;
    let mut probe = local;
    // A gap is at most a day or two (the largest ever skipped a whole day).
    for _ in 0..(3 * 24 * 60) {
        match tz.from_local_datetime(&probe) {
            LocalResult::Single(t) => return t.with_timezone(&Utc),
            LocalResult::Ambiguous(first, _second) => return first.with_timezone(&Utc),
            LocalResult::None => {
                // Walk on from the start of the minute, so that the end of
                // the gap is found exactly (its boundary is on a whole minute).
                let whole = probe
                    .with_second(0)
                    .and_then(|t| t.with_nanosecond(0))
                    .unwrap_or(probe);
                probe = whole + Duration::minutes(1);
            }
        }
    }
    // Unreachable for any real zone; the local time as UTC is a safe guess.
    Utc.from_utc_datetime(&local)
}

/// `t` in the zone `tz`, with its offset, for the text an agent reads
/// (`2026-12-14T02:00:00-06:00`).
pub fn in_zone(tz: Tz, t: DateTime<Utc>) -> DateTime<FixedOffset> {
    t.with_timezone(&tz).fixed_offset()
}

/// Is `not_before` a time an approver may choose at `now`: not more than
/// [`MAX_NOT_BEFORE_AHEAD`] ahead, and not more than [`MAX_NOT_BEFORE_PAST`]
/// ago? Returns what to store: `None` when it is no later than `now` (there is
/// nothing to wait for), otherwise the time **cut to whole seconds**, so that
/// every place that shows it (which writes whole seconds) shows what is kept.
pub fn check_not_before(
    not_before: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, String> {
    // The bounds are checked on the time as given, then it is cut.
    if not_before > now + MAX_NOT_BEFORE_AHEAD {
        return Err(
            "not_before is more than 24 hours ahead: choose a time within the next 24 hours"
                .to_string(),
        );
    }
    if not_before < now - MAX_NOT_BEFORE_PAST {
        return Err("not_before is in the past: choose a time that has not passed".to_string());
    }
    let not_before = DateTime::from_timestamp(not_before.timestamp(), 0).unwrap_or(not_before);
    Ok((not_before > now).then_some(not_before))
}

#[cfg(test)]
mod tests;
