use crate::types::{ActionCategory, RiskLevel};
use regex::Regex;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskActionKind {
    Click,
    Type,
    Navigate,
}

#[derive(Debug, Clone, Default)]
pub struct RiskClassificationInput<'a> {
    pub action: Option<RiskActionKind>,
    pub url: Option<&'a str>,
    pub role: Option<&'a str>,
    pub name: Option<&'a str>,
    pub label: Option<&'a str>,
    pub text: Option<&'a str>,
    pub selector: Option<&'a str>,
    pub submit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskClassificationResult {
    pub category: ActionCategory,
    pub risk_level: RiskLevel,
    pub reason: String,
    pub requires_approval_by_default: bool,
}

static DELETE_TARGET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:delete\s+(?:my\s+)?(?:account(?:\s+data)?|all\s+data|user\s+data|profile)|erase\s+(?:my\s+)?(?:account|data)|remove\s+(?:my\s+)?account|wipe\s+(?:my\s+)?(?:account|data)|deactivate\s+(?:my\s+)?account|purge\s+(?:account|data)|close\s+(?:my\s+)?account)\b",
    )
    .unwrap()
});

static PAYMENT_TARGET_MAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:submit\s+payment|make\s+payment|authorize\s+payment|confirm\s+(?:payment|order|purchase)|complete\s+(?:payment|order|purchase)|place\s+order|buy\s+now|checkout|purchase|pay\s+now|charge\b|wire\s+transfer|bank\s+transfer|send\s+money|transfer\s+(?:funds|money))\b",
    )
    .unwrap()
});

static PAY_WORD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bpay\b").unwrap());
static PAY_EXCLUSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*(?:wall|check|roll|ment\s+history)\b").unwrap());

static SEND_MESSAGE_MAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:send\s+(?:a\s+)?(?:message|email|mail|dm|direct\s+message|reply|comment|chat)|submit\s+(?:a\s+)?(?:message|comment|reply|post|form)|publish\s+(?:post|comment|reply)|post\s+(?:message|comment|reply|tweet|update)|send\b|reply\b|comment\b|dm\b)",
    )
    .unwrap()
});

static POST_WORD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bpost\b").unwrap());
static POST_EXCLUSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*(?:code|al|age|ing\s+date)\b").unwrap());

static SUBMIT_DELETE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:delete|erase|wipe|deactivate|purge|remove[-_\s]*account)\b").unwrap()
});
static SUBMIT_PAYMENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:card|cvv|cvc|payment|checkout|pay|billing|order|transfer|amount)\b")
        .unwrap()
});
static SUBMIT_MESSAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:message|msg|email|mail|comment|reply|post|tweet|dm|chat|compose|body)\b")
        .unwrap()
});

static NAV_DELETE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[/?#&_-])(?:delete[-_]?account|erase[-_]?data|wipe[-_]?data|deactivate[-_]?account)(?:$|[/?#&_-])",
    )
    .unwrap()
});
static NAV_PAYMENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[/?#&_-])(?:submit[-_]?payment|pay[-_]?now|place[-_]?order|confirm[-_]?purchase)(?:$|[/?#&_-])",
    )
    .unwrap()
});
static NAV_MESSAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[/?#&_-])(?:send[-_]?message|send[-_]?email|submit[-_]?comment)(?:$|[/?#&_-])",
    )
    .unwrap()
});

static MULTI_SPACE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());

fn normalize_spaces(parts: &[Option<&str>]) -> String {
    let joined: String = parts
        .iter()
        .filter_map(|p| *p)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .replace(['_', '-'], " ");
    MULTI_SPACE_RE.replace_all(&joined, " ").into_owned()
}

fn matches_payment_target(surface: &str) -> bool {
    if PAYMENT_TARGET_MAIN_RE.is_match(surface) {
        return true;
    }
    for m in PAY_WORD_RE.find_iter(surface) {
        let rest = &surface[m.end()..];
        if !PAY_EXCLUSION_RE.is_match(rest) {
            return true;
        }
    }
    false
}

fn matches_send_message_target(surface: &str) -> bool {
    if SEND_MESSAGE_MAIN_RE.is_match(surface) {
        return true;
    }
    for m in POST_WORD_RE.find_iter(surface) {
        let rest = &surface[m.end()..];
        if !POST_EXCLUSION_RE.is_match(rest) {
            return true;
        }
    }
    false
}

fn match_target_rules(surface: &str) -> Option<RiskClassificationResult> {
    if DELETE_TARGET_RE.is_match(surface) {
        return Some(RiskClassificationResult {
            category: ActionCategory::DeleteAccountData,
            risk_level: RiskLevel::Critical,
            reason: "Destructive account or data deletion action detected".to_string(),
            requires_approval_by_default: true,
        });
    }
    if matches_payment_target(surface) {
        return Some(RiskClassificationResult {
            category: ActionCategory::SubmitPayment,
            risk_level: RiskLevel::Critical,
            reason: "Financial payment, checkout, or transfer action detected".to_string(),
            requires_approval_by_default: true,
        });
    }
    if matches_send_message_target(surface) {
        return Some(RiskClassificationResult {
            category: ActionCategory::SendMessage,
            risk_level: RiskLevel::High,
            reason: "Outbound communication or message submission action detected".to_string(),
            requires_approval_by_default: true,
        });
    }
    None
}

pub fn classify_action_risk(input: &RiskClassificationInput<'_>) -> RiskClassificationResult {
    match input.action.unwrap_or(RiskActionKind::Click) {
        RiskActionKind::Navigate => {
            let url_str = input.url.unwrap_or("");
            if NAV_DELETE_RE.is_match(url_str) {
                return RiskClassificationResult {
                    category: ActionCategory::DeleteAccountData,
                    risk_level: RiskLevel::Critical,
                    reason: "Navigation to destructive account/data deletion endpoint".to_string(),
                    requires_approval_by_default: true,
                };
            }
            if NAV_PAYMENT_RE.is_match(url_str) {
                return RiskClassificationResult {
                    category: ActionCategory::SubmitPayment,
                    risk_level: RiskLevel::Critical,
                    reason: "Navigation to payment submission endpoint".to_string(),
                    requires_approval_by_default: true,
                };
            }
            if NAV_MESSAGE_RE.is_match(url_str) {
                return RiskClassificationResult {
                    category: ActionCategory::SendMessage,
                    risk_level: RiskLevel::High,
                    reason: "Navigation to message sending endpoint".to_string(),
                    requires_approval_by_default: true,
                };
            }
            RiskClassificationResult {
                category: ActionCategory::LowRisk,
                risk_level: RiskLevel::Low,
                reason: "Standard page navigation".to_string(),
                requires_approval_by_default: false,
            }
        }
        RiskActionKind::Type => {
            // Only inspect target element metadata (never typed user text) to avoid false positives.
            let target_surface = normalize_spaces(&[
                input.label,
                input.name,
                input.selector,
                input.role,
            ]);
            if let Some(hit) = match_target_rules(&target_surface) {
                return hit;
            }
            if input.submit {
                if SUBMIT_DELETE_RE.is_match(&target_surface) {
                    return RiskClassificationResult {
                        category: ActionCategory::DeleteAccountData,
                        risk_level: RiskLevel::Critical,
                        reason: "Form submission on account/data deletion field".to_string(),
                        requires_approval_by_default: true,
                    };
                }
                if SUBMIT_PAYMENT_RE.is_match(&target_surface) {
                    return RiskClassificationResult {
                        category: ActionCategory::SubmitPayment,
                        risk_level: RiskLevel::Critical,
                        reason: "Form submission on payment or billing field".to_string(),
                        requires_approval_by_default: true,
                    };
                }
                if SUBMIT_MESSAGE_RE.is_match(&target_surface) {
                    return RiskClassificationResult {
                        category: ActionCategory::SendMessage,
                        risk_level: RiskLevel::High,
                        reason: "Form submission on messaging or communication field".to_string(),
                        requires_approval_by_default: true,
                    };
                }
            }
            RiskClassificationResult {
                category: ActionCategory::LowRisk,
                risk_level: RiskLevel::Low,
                reason: "Standard text input".to_string(),
                requires_approval_by_default: false,
            }
        }
        RiskActionKind::Click => {
            let click_surface = normalize_spaces(&[
                input.name,
                input.text,
                input.label,
                input.selector,
                input.role,
            ]);
            if let Some(hit) = match_target_rules(&click_surface) {
                return hit;
            }
            RiskClassificationResult {
                category: ActionCategory::LowRisk,
                risk_level: RiskLevel::Low,
                reason: "Benign click interaction".to_string(),
                requires_approval_by_default: false,
            }
        }
    }
}
