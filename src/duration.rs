//! Duration parsing shared by the CLI and the config file.
//!
//! Accepted forms: `1500ms`, `1s`, `1.5s`, `30m`, `1h`, `7d`, and a bare
//! millisecond count (`250`). A day is 86400 seconds, not a calendar day.

use std::time::Duration;

pub fn parse(input: &str) -> Result<Duration, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("duration is empty; use 1s, 30m, 1h, or 7d".to_string());
    }
    if let Some(millis) = input.strip_suffix("ms") {
        return positive_millis(parse_u64(millis, input)?, input);
    }
    if let Some(days) = input.strip_suffix('d') {
        return scaled(days, input, 86_400.0);
    }
    if let Some(hours) = input.strip_suffix('h') {
        return scaled(hours, input, 3_600.0);
    }
    if let Some(minutes) = input.strip_suffix('m') {
        return scaled(minutes, input, 60.0);
    }
    if let Some(seconds) = input.strip_suffix('s') {
        return scaled(seconds, input, 1.0);
    }
    positive_millis(parse_u64(input, input)?, input)
}

fn scaled(value: &str, original: &str, seconds_per_unit: f64) -> Result<Duration, String> {
    let value: f64 = value
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration {original}; use 1s, 30m, 1h, or 7d"))?;
    if !value.is_finite() || value <= 0.0 {
        return Err(format!("duration must be positive, got {original}"));
    }
    Ok(Duration::from_secs_f64(value * seconds_per_unit))
}

fn parse_u64(value: &str, original: &str) -> Result<u64, String> {
    value
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration {original}; use 1s, 30m, 1h, or 7d"))
}

fn positive_millis(millis: u64, original: &str) -> Result<Duration, String> {
    if millis == 0 {
        return Err(format!("duration must be positive, got {original}"));
    }
    Ok(Duration::from_millis(millis))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_units_and_bare_milliseconds() {
        assert_eq!(parse("1s").unwrap(), Duration::from_secs(1));
        assert_eq!(parse("1.5s").unwrap(), Duration::from_millis(1500));
        assert_eq!(parse("1500ms").unwrap(), Duration::from_millis(1500));
        assert_eq!(parse("250").unwrap(), Duration::from_millis(250));
        assert_eq!(parse("30m").unwrap(), Duration::from_secs(30 * 60));
        assert_eq!(parse("1h").unwrap(), Duration::from_secs(3600));
        assert_eq!(parse("7d").unwrap(), Duration::from_secs(7 * 86_400));
        assert!(parse("0s").is_err());
        assert!(parse("0ms").is_err());
        assert!(parse("nope").is_err());
        assert!(parse("").is_err());
    }
}
