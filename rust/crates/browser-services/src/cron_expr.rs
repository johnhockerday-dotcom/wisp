use chrono::{DateTime, Datelike, Duration, TimeZone, Timelike, Utc};

#[derive(Debug, Clone)]
struct CronField {
    allowed: Vec<bool>,
    min: u32,
    is_wildcard: bool,
}

impl CronField {
    fn parse(raw: &str, min: u32, max: u32, map_seven_to_zero: bool) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Empty cron field".to_string());
        }
        let len = (max - min + 1) as usize;
        let mut allowed = vec![false; len];
        let is_wildcard = trimmed == "*";

        for part in trimmed.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(format!("Invalid empty item in cron field \"{}\"", raw));
            }
            let (range_str, step) = if let Some((lhs, rhs)) = part.split_once('/') {
                let s: u32 = rhs
                    .trim()
                    .parse()
                    .map_err(|_| format!("Invalid cron step \"{}\"", rhs))?;
                if s == 0 {
                    return Err("Cron step must be >= 1".to_string());
                }
                (lhs.trim(), s)
            } else {
                (part, 1)
            };

            let (start, end) = if range_str == "*" {
                (min, max)
            } else if let Some((a_str, b_str)) = range_str.split_once('-') {
                let a = parse_val(a_str, min, max, map_seven_to_zero)?;
                let b = parse_val(b_str, min, max, map_seven_to_zero)?;
                if a > b {
                    return Err(format!("Cron range {}-{} is inverted", a, b));
                }
                (a, b)
            } else {
                let v = parse_val(range_str, min, max, map_seven_to_zero)?;
                if part.contains('/') {
                    (v, max)
                } else {
                    (v, v)
                }
            };

            let mut cur = start;
            while cur <= end {
                let normalized = if map_seven_to_zero && cur == 7 { 0 } else { cur };
                allowed[(normalized - min) as usize] = true;
                cur = cur.saturating_add(step);
            }
        }

        if !allowed.iter().any(|&b| b) {
            return Err(format!("Cron field \"{}\" matched no values", raw));
        }

        Ok(Self {
            allowed,
            min,
            is_wildcard,
        })
    }

    fn matches(&self, value: u32) -> bool {
        if value < self.min {
            return false;
        }
        self.allowed
            .get((value - self.min) as usize)
            .copied()
            .unwrap_or(false)
    }
}

fn parse_val(s: &str, min: u32, max: u32, map_seven_to_zero: bool) -> Result<u32, String> {
    let v: u32 = s
        .trim()
        .parse()
        .map_err(|_| format!("Invalid cron number \"{}\"", s))?;
    let max_allowed = if map_seven_to_zero { 7 } else { max };
    if v < min || v > max_allowed {
        return Err(format!(
            "Cron value {} out of range {}..={}",
            v, min, max_allowed
        ));
    }
    Ok(if map_seven_to_zero && v == 7 { 0 } else { v })
}

#[derive(Debug, Clone)]
pub struct ParsedCron {
    minute: CronField,
    hour: CronField,
    dom: CronField,
    month: CronField,
    dow: CronField,
}

impl ParsedCron {
    pub fn parse(expr: &str) -> Result<Self, String> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(format!(
                "Expected 5-field cron expression (min hour dom month dow), got {} fields in \"{}\"",
                parts.len(),
                expr
            ));
        }
        Ok(Self {
            minute: CronField::parse(parts[0], 0, 59, false)?,
            hour: CronField::parse(parts[1], 0, 23, false)?,
            dom: CronField::parse(parts[2], 1, 31, false)?,
            month: CronField::parse(parts[3], 1, 12, false)?,
            dow: CronField::parse(parts[4], 0, 6, true)?,
        })
    }

    pub fn matches(&self, dt: &DateTime<Utc>) -> bool {
        if !self.month.matches(dt.month()) {
            return false;
        }
        if !self.hour.matches(dt.hour()) || !self.minute.matches(dt.minute()) {
            return false;
        }
        let dom_match = self.dom.matches(dt.day());
        let dow_val = dt.weekday().num_days_from_sunday();
        let dow_match = self.dow.matches(dow_val);

        if self.dom.is_wildcard && self.dow.is_wildcard {
            true
        } else if self.dom.is_wildcard {
            dow_match
        } else if self.dow.is_wildcard {
            dom_match
        } else {
            dom_match || dow_match
        }
    }
}

pub fn validate_cron(expr: &str) -> Result<(), String> {
    ParsedCron::parse(expr).map(|_| ())
}

pub fn next_fire_after(expr: &str, from: DateTime<Utc>) -> Result<DateTime<Utc>, String> {
    let parsed = ParsedCron::parse(expr)?;

    let truncated = Utc
        .with_ymd_and_hms(
            from.year(),
            from.month(),
            from.day(),
            from.hour(),
            from.minute(),
            0,
        )
        .single()
        .ok_or_else(|| "Invalid UTC timestamp".to_string())?;

    let mut cur = truncated + Duration::minutes(1);
    let limit = truncated + Duration::days(366 * 4);

    while cur <= limit {
        if !parsed.month.matches(cur.month()) {
            let next_month = if cur.month() == 12 {
                Utc.with_ymd_and_hms(cur.year() + 1, 1, 1, 0, 0, 0)
                    .single()
            } else {
                Utc.with_ymd_and_hms(cur.year(), cur.month() + 1, 1, 0, 0, 0)
                    .single()
            };
            if let Some(nm) = next_month {
                cur = nm;
                continue;
            }
        }

        let dom_match = parsed.dom.matches(cur.day());
        let dow_match = parsed.dow.matches(cur.weekday().num_days_from_sunday());
        let day_ok = if parsed.dom.is_wildcard && parsed.dow.is_wildcard {
            true
        } else if parsed.dom.is_wildcard {
            dow_match
        } else if parsed.dow.is_wildcard {
            dom_match
        } else {
            dom_match || dow_match
        };

        if !day_ok {
            if let Some(next_day) = Utc
                .with_ymd_and_hms(cur.year(), cur.month(), cur.day(), 0, 0, 0)
                .single()
                .map(|d| d + Duration::days(1))
            {
                cur = next_day;
                continue;
            }
        }

        if !parsed.hour.matches(cur.hour()) {
            cur = cur
                .with_minute(0)
                .and_then(|d| d.with_second(0))
                .map(|d| d + Duration::hours(1))
                .unwrap_or_else(|| cur + Duration::hours(1));
            continue;
        }

        if parsed.matches(&cur) {
            return Ok(cur);
        }

        cur += Duration::minutes(1);
    }

    Err(format!(
        "Cron expression \"{}\" has no matching time within 4 years",
        expr
    ))
}
