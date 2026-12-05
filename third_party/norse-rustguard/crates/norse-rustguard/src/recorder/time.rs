//! UTC timestamps without a date library: RFC 3339 out, RFC 3339 or `YYYY-MM-DD HH:MM:SS` in.

/// Days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `2026-11-01T12:03:04.512Z`
pub(crate) fn format_ms(unix_ms: i64) -> String {
    let secs = unix_ms.div_euclid(1000);
    let ms = unix_ms.rem_euclid(1000);
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    let sod = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    )
}

fn num(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

/// Parses an RFC 3339 timestamp (`Z` or `+hh:mm`, optional fraction) or `YYYY-MM-DD HH:MM:SS` (UTC)
/// into Unix milliseconds.
pub(crate) fn parse(s: &str) -> Option<i64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y = i64::from(num(&s[0..4])?);
    let mo = num(&s[5..7])?;
    let d = num(&s[8..10])?;
    let h = num(&s[11..13])?;
    let mi = num(&s[14..16])?;
    let se = num(&s[17..19])?;
    if !(1..=12).contains(&mo) || d == 0 || d > days_in_month(y, mo) || h > 23 || mi > 59 || se > 60
    {
        return None;
    }
    let mut rest = &s[19..];
    let mut ms = 0i64;
    let offset_min: i64 = match b[10] {
        b' ' => {
            if !rest.is_empty() {
                return None;
            }
            0
        }
        b'T' | b't' => {
            if let Some(frac) = rest.strip_prefix('.') {
                let n = frac.bytes().take_while(u8::is_ascii_digit).count();
                if n == 0 {
                    return None;
                }
                let digits = &frac[..n];
                let mut v = 0i64;
                for (i, c) in digits.bytes().take(3).enumerate() {
                    v += i64::from(c - b'0') * [100, 10, 1][i];
                }
                ms = v;
                rest = &frac[n..];
            }
            match rest {
                "Z" | "z" => 0,
                r if r.len() == 6
                    && (r.starts_with('+') || r.starts_with('-'))
                    && &r[3..4] == ":" =>
                {
                    let oh = i64::from(num(&r[1..3])?);
                    let om = i64::from(num(&r[4..6])?);
                    if oh > 23 || om > 59 {
                        return None;
                    }
                    let v = oh * 60 + om;
                    if r.starts_with('-') { -v } else { v }
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    let secs = days_from_civil(y, mo, d) * 86_400
        + i64::from(h) * 3600
        + i64::from(mi) * 60
        + i64::from(se)
        - offset_min * 60;
    Some(secs * 1000 + ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_formats() {
        let t = parse("2026-11-01T12:03:04.512Z").unwrap();
        assert_eq!(format_ms(t), "2026-11-01T12:03:04.512Z");
        assert_eq!(parse("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse("2026-11-01 12:00:21"), parse("2026-11-01T12:00:21Z"));
        assert_eq!(
            parse("2026-11-01T14:00:00+02:00"),
            parse("2026-11-01T12:00:00Z")
        );
        assert_eq!(
            parse("2024-02-29T00:00:00Z").map(format_ms).as_deref(),
            Some("2024-02-29T00:00:00.000Z")
        );
        assert_eq!(format_ms(-1), "1969-12-31T23:59:59.999Z");
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            "not a time",
            "2026-13-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-11-01T12:00:00",
            "2026-11-01 12:00:21Z",
            "",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
