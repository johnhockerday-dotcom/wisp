use crate::protocol::LogsQuery;
use crate::types::{ActionCategory, AuditActorType, AuditEntry, AuditStatus, ErrorCode, RiskLevel};
use chrono::Utc;
use rand::RngCore;
use regex::{Captures, Regex};
use serde_json::{Map, Value};
use std::collections::{HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use thiserror::Error;

const MAX_IN_MEMORY_ENTRIES: usize = 2000;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct AuditLogInput {
    pub actor_type: AuditActorType,
    pub actor_id: String,
    pub profile_id: Option<String>,
    pub tab_id: Option<String>,
    pub action: String,
    pub action_category: Option<ActionCategory>,
    pub risk_level: Option<RiskLevel>,
    pub status: AuditStatus,
    pub error_code: Option<ErrorCode>,
    pub details: Option<Map<String, Value>>,
}

static SENSITIVE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:.*(?:password|passwd|secret|api[_-]?key|authorization|cvv|ssn).*|token|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer|card|card[_-]?number|credit[_-]?card)$",
    )
    .unwrap()
});

static NON_SECRET_METADATA_KEYS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "haspassword",
        "hasapikey",
        "issecret",
        "prompttokens",
        "completiontokens",
        "totaltokens",
        "maxtokens",
        "tokencount",
    ])
});

static SECRET_TARGET_HINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|card|cvv|ssn)\b").unwrap()
});

static BEARER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*").unwrap());
static AGTOK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bagtok_[A-Za-z0-9_-]{6,}\b").unwrap());
static QUERY_PARAM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)([?&](?:token|secret|password|key|api_key|apikey|access_token)=)([^&\s#]+)")
        .unwrap()
});
static CARD_SEQ_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\d[ -]?){12,18}\d").unwrap());

fn redact_card_sequences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_end = 0usize;
    for m in CARD_SEQ_RE.find_iter(input) {
        let prev_is_digit = input[..m.start()]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_digit());
        let next_is_digit = input[m.end()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit());
        if prev_is_digit || next_is_digit {
            continue;
        }
        let digit_count = m.as_str().bytes().filter(|b| b.is_ascii_digit()).count();
        if (13..=19).contains(&digit_count) {
            out.push_str(&input[last_end..m.start()]);
            out.push_str("[REDACTED_CARD]");
            last_end = m.end();
        }
    }
    if last_end == 0 {
        input.to_string()
    } else {
        out.push_str(&input[last_end..]);
        out
    }
}

pub fn redact_string(value: &str) -> String {
    let out = BEARER_RE.replace_all(value, "Bearer [REDACTED]");
    let out = AGTOK_RE.replace_all(&out, "[REDACTED]");
    let out = QUERY_PARAM_RE.replace_all(&out, |caps: &Captures<'_>| {
        format!("{}[REDACTED]", &caps[1])
    });
    redact_card_sequences(&out)
}

fn is_sensitive_key(key: &str) -> bool {
    let normalized = key.to_lowercase();
    if NON_SECRET_METADATA_KEYS.contains(normalized.as_str()) {
        return false;
    }
    SENSITIVE_KEY_RE.is_match(key)
}

fn sanitize_value(value: &Value, depth: usize) -> Value {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        Value::String(s) => Value::String(redact_string(s)),
        Value::Array(arr) => {
            if depth >= 12 {
                Value::String("[TRUNCATED]".to_string())
            } else {
                Value::Array(arr.iter().map(|v| sanitize_value(v, depth + 1)).collect())
            }
        }
        Value::Object(map) => {
            if depth >= 12 {
                return Value::String("[TRUNCATED]".to_string());
            }
            let has_secret_context = map.get("isSecret").and_then(Value::as_bool) == Some(true)
                || map
                    .get("label")
                    .and_then(Value::as_str)
                    .is_some_and(|s| SECRET_TARGET_HINT_RE.is_match(s))
                || map
                    .get("selector")
                    .and_then(Value::as_str)
                    .is_some_and(|s| SECRET_TARGET_HINT_RE.is_match(s))
                || map
                    .get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|s| SECRET_TARGET_HINT_RE.is_match(s));

            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(k) {
                    let redacted = match v {
                        Value::Null => Value::Null,
                        Value::String(s) if s.is_empty() => Value::String(String::new()),
                        _ => Value::String("[REDACTED]".to_string()),
                    };
                    out.insert(k.clone(), redacted);
                    continue;
                }
                if has_secret_context && k.eq_ignore_ascii_case("text") {
                    if let Value::String(s) = v {
                        let redacted = if s.is_empty() {
                            Value::String(String::new())
                        } else {
                            Value::String("[REDACTED]".to_string())
                        };
                        out.insert(k.clone(), redacted);
                        continue;
                    }
                }
                out.insert(k.clone(), sanitize_value(v, depth + 1));
            }
            Value::Object(out)
        }
    }
}

pub fn redact_sensitive_value(value: &Value) -> Value {
    sanitize_value(value, 0)
}

pub fn redact_sensitive_map(map: &Map<String, Value>) -> Map<String, Value> {
    match sanitize_value(&Value::Object(map.clone()), 0) {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

pub struct AuditLogger {
    log_file_path: PathBuf,
    entries: VecDeque<AuditEntry>,
}

impl AuditLogger {
    pub fn new(logs_dir: impl AsRef<Path>) -> Result<Self, AuditError> {
        let dir = logs_dir.as_ref();
        fs::create_dir_all(dir)?;
        let log_file_path = dir.join("audit.log.jsonl");
        let mut logger = Self {
            log_file_path,
            entries: VecDeque::new(),
        };
        logger.load_existing();
        Ok(logger)
    }

    fn load_existing(&mut self) {
        if !self.log_file_path.exists() {
            return;
        }
        let Ok(content) = fs::read_to_string(&self.log_file_path) else {
            return;
        };
        let lines: Vec<&str> = content
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let start = lines.len().saturating_sub(MAX_IN_MEMORY_ENTRIES);
        for line in &lines[start..] {
            if let Ok(parsed) = serde_json::from_str::<AuditEntry>(line) {
                if !parsed.id.is_empty() && !parsed.timestamp.is_empty() {
                    self.entries.push_back(parsed);
                }
            }
        }
    }

    pub fn log(&mut self, entry: AuditLogInput) -> Result<AuditEntry, AuditError> {
        let mut id_bytes = [0u8; 6];
        rand::thread_rng().fill_bytes(&mut id_bytes);

        let full_entry = AuditEntry {
            id: format!("aud_{}", hex::encode(id_bytes)),
            timestamp: Utc::now().to_rfc3339(),
            actor_type: entry.actor_type,
            actor_id: entry.actor_id,
            profile_id: entry.profile_id,
            tab_id: entry.tab_id,
            action: redact_string(&entry.action),
            action_category: entry.action_category,
            risk_level: entry.risk_level,
            status: entry.status,
            error_code: entry.error_code,
            details: entry.details.as_ref().map(redact_sensitive_map),
        };

        self.entries.push_back(full_entry.clone());
        while self.entries.len() > MAX_IN_MEMORY_ENTRIES {
            self.entries.pop_front();
        }

        let serialized = serde_json::to_string(&full_entry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_file_path)?;
        writeln!(file, "{}", serialized)?;

        Ok(full_entry)
    }

    pub fn query(&self, q: &LogsQuery) -> Vec<AuditEntry> {
        let iter = self
            .entries
            .iter()
            .rev()
            .filter(|entry| {
                q.profile_id
                    .as_deref()
                    .is_none_or(|pid| entry.profile_id.as_deref() == Some(pid))
            })
            .filter(|entry| {
                q.agent_id
                    .as_deref()
                    .is_none_or(|aid| entry.actor_id == aid)
            });

        match q.limit {
            Some(limit) if limit > 0 => iter.take(limit).cloned().collect(),
            _ => iter.cloned().collect(),
        }
    }
}
