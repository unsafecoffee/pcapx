//! Parse the log clock once. All filtering uses integer Unix nanoseconds.
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use jiff::{
    Timestamp,
    civil::DateTime,
    tz::{Offset, TimeZone},
};

const SECOND: i64 = 1_000_000_000;

pub fn zone(s: &str) -> Result<TimeZone> {
    match s {
        "local" => TimeZone::try_system()
            .context("cannot determine local time zone; specify --tz UTC or an offset"),
        "UTC" | "Z" => Ok(TimeZone::UTC),
        _ if s.starts_with(['+', '-']) => {
            let b = s.as_bytes();
            ensure!(
                b.len() == 6
                    && b[3] == b':'
                    && b[1..3].iter().chain(&b[4..]).all(u8::is_ascii_digit),
                "use a time zone like +08:00"
            );
            let h: i32 = s[1..3].parse()?;
            let m: i32 = s[4..].parse()?;
            ensure!(h < 24 && m < 60, "invalid time zone offset");
            let sign = if b[0] == b'-' { -1 } else { 1 };
            Ok(TimeZone::fixed(Offset::from_seconds(
                sign * (h * 3600 + m * 60),
            )?))
        }
        _ => Ok(TimeZone::get(s)?),
    }
}

pub fn display(tz: &TimeZone, ns: i64) -> String {
    // All signed nanosecond values fall within Jiff's timestamp range.
    let stamp = Timestamp::from_nanosecond(i128::from(ns)).expect("i64 nanoseconds");
    let offset = tz.to_offset(stamp);
    let mut text = format!("{:.9}{offset}", offset.to_datetime(stamp)).replace('T', " ");
    if offset.seconds() % 3600 == 0 {
        text.push_str(":00");
    }
    text
}

fn scaled(s: &str, unit: i64) -> Result<i128> {
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    ensure!(
        !whole.is_empty()
            && !s.ends_with('.')
            && frac.len() <= 9
            && whole
                .bytes()
                .chain(frac.bytes())
                .all(|b| b.is_ascii_digit()),
        "expected a non-negative decimal number, up to 9 fractional digits"
    );
    let div = 10_i128.pow(frac.len() as u32);
    let part = if frac.is_empty() {
        0
    } else {
        frac.parse::<i128>()? * i128::from(unit)
    };
    ensure!(part % div == 0, "sub-nanosecond precision is not supported");
    Ok(whole.parse::<u64>()? as i128 * i128::from(unit) + part / div)
}

pub fn duration(s: &str) -> Result<i64> {
    let (n, u) = s.split_at(s.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(s.len()));
    let unit = match u {
        "ns" => 1,
        "us" => 1_000,
        "ms" => 1_000_000,
        "" | "s" => SECOND,
        "m" => 60 * SECOND,
        "h" => 3600 * SECOND,
        "d" => 86400 * SECOND,
        _ => bail!("use ns, us, ms, s, m, h or d"),
    };
    Ok(scaled(n, unit)?.try_into()?)
}

pub fn parse(tz: &TimeZone, input: &str) -> Result<i64> {
    let s = input.trim();
    let digits = s.strip_prefix('-').unwrap_or(s);
    if !digits.contains(['-', ':']) {
        let sign: i128 = if s.starts_with('-') { -1 } else { 1 };
        let (n, unit) = if let Some(v) = digits.strip_suffix("ns") {
            (v, 1)
        } else if let Some(v) = digits.strip_suffix("us") {
            (v, 1_000)
        } else if let Some(v) = digits.strip_suffix("ms") {
            (v, 1_000_000)
        } else if let Some(v) = digits.strip_suffix('s') {
            (v, SECOND)
        } else {
            let unit = match digits.len() {
                _ if digits.contains('.') => SECOND,
                1..=10 => SECOND,
                13 => 1_000_000,
                16 => 1_000,
                19 => 1,
                _ => bail!("ambiguous Unix timestamp; add s, ms, us or ns"),
            };
            (digits, unit)
        };
        return Ok((sign * scaled(n, unit)?).try_into()?);
    }
    let tail = s
        .get(19..)
        .context("expected YYYY-MM-DD HH:MM:SS[.fraction][offset]")?;
    ensure!(
        s.as_bytes()[10].is_ascii_whitespace() || matches!(s.as_bytes()[10], b'T' | b't'),
        "expected a date and time"
    );
    ensure!(
        !s.as_bytes()[17..19].eq(b"60"),
        "leap seconds cannot be represented by Unix time"
    );
    ensure!(!tail.contains('['), "use --tz for a named time zone");
    let stamp = if let Some(i) = tail.find(['Z', 'z', '+', '-']) {
        let (local, offset) = s.split_at(19 + i);
        if offset.starts_with(['+', '-']) {
            let hours = offset
                .get(1..3)
                .context("expected a two-digit UTC offset hour")?
                .parse::<u8>()?;
            ensure!(hours < 24, "invalid UTC offset hour");
        }
        format!("{}{offset}", local.trim_end()).parse::<Timestamp>()?
    } else {
        tz.to_ambiguous_timestamp(s.parse::<DateTime>()?)
            .unambiguous()
            .context("ambiguous or nonexistent local time; provide a UTC offset")?
    };
    Ok(stamp.as_nanosecond().try_into()?)
}

#[derive(Args, Default)]
pub struct Query {
    /// Log time or Unix timestamp (seconds, ms, us or ns)
    #[arg(long, conflicts_with_all=["from", "to"], allow_negative_numbers=true)]
    at: Option<String>,
    /// Include timestamps starting here (inclusive)
    #[arg(long, requires = "to", conflicts_with_all=["before","after"], allow_negative_numbers=true)]
    from: Option<String>,
    /// Exclude timestamps starting here (exclusive)
    #[arg(long, requires = "from", allow_negative_numbers = true)]
    to: Option<String>,
    /// Lead time before --at, e.g. 250ms (default 30s)
    #[arg(long, requires="at", value_parser=duration)]
    before: Option<i64>,
    /// Time after --at, e.g. 1.5s (default 30s)
    #[arg(long, requires="at", value_parser=duration)]
    after: Option<i64>,
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct Window {
    pub from_ns: i64,
    pub to_ns: i64,
}
impl Window {
    pub fn between(from_ns: i64, to_ns: i64) -> Result<Self> {
        ensure!(
            from_ns < to_ns,
            "expected a non-empty time window [from,to)"
        );
        Ok(Self { from_ns, to_ns })
    }
    pub fn around(at: i64, before: i64, after: i64) -> Result<Self> {
        Self::between(
            at.checked_sub(before).context("window underflow")?,
            at.checked_add(after).context("window overflow")?,
        )
    }
    pub fn contains(self, t: i64) -> bool {
        self.from_ns <= t && t < self.to_ns
    }
}

impl Query {
    pub fn at_present(&self) -> bool {
        self.at.is_some() || self.from.is_some()
    }

    pub fn optional(&self, tz: &TimeZone) -> Result<Option<Window>> {
        self.at_present().then(|| self.window(tz)).transpose()
    }

    pub fn window(&self, tz: &TimeZone) -> Result<Window> {
        let time = |v: &str| parse(tz, v).with_context(|| format!("invalid time {v:?}"));
        if let Some(s) = &self.at {
            Window::around(
                time(s)?,
                self.before.unwrap_or(30 * SECOND),
                self.after.unwrap_or(30 * SECOND),
            )
        } else {
            Window::between(
                time(
                    self.from
                        .as_deref()
                        .context("provide --at or --from and --to")?,
                )?,
                time(self.to.as_deref().context("missing --to")?)?,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn integer_precision_and_offsets() {
        let tz = zone("+08:00").unwrap();
        for s in [
            "1700000000.123456789",
            "1700000000123456789",
            "2023-11-15 06:13:20.123456789",
            "2023-11-14T22:13:20.123456789Z",
            "2023-11-14 17:13:20.123456789-05:00",
            "2023-11-15 06:13:20.123456789 +08:00",
        ] {
            assert_eq!(parse(&tz, s).unwrap(), 1_700_000_000_123_456_789);
        }
        for t in [i64::MIN, -1, 0, 12345, i64::MAX] {
            assert_eq!(parse(&tz, &display(&tz, t)).unwrap(), t);
        }
        assert_eq!(
            parse(&tz, "1700000000123").unwrap(),
            1_700_000_000_123_000_000
        );
        assert_eq!(
            parse(&tz, "1700000000123456").unwrap(),
            1_700_000_000_123_456_000
        );
        assert_eq!(duration("0.000001ms").unwrap(), 1);
        for s in [
            "0.5ns",
            "0.0012us",
            "-1s",
            "0.2.5",
            "1x",
            "12.",
            "999999999999999h",
        ] {
            assert!(duration(s).is_err());
        }
        assert!(zone("+08:61").is_err());
    }
}
