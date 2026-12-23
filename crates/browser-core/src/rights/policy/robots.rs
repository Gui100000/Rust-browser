use serde::{Deserialize, Serialize};

use super::super::evaluator::normalize_request_path;
use super::matching::{extract_product_token, wildcard_path_matches};

/// Kind of rule inside an RFC 9309 `robots.txt` group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RobotsRuleKind {
    /// `Allow: <pattern>` rule.
    Allow,
    /// `Disallow: <pattern>` rule.
    Disallow,
}

/// Single `Allow` or `Disallow` path rule parsed from `robots.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RobotsRule {
    /// Whether this rule permits or forbids matching paths.
    pub kind: RobotsRuleKind,
    /// Path pattern supporting `*` and trailing `$` wildcards per RFC 9309.
    pub pattern: String,
}

/// Logical `User-agent` group parsed from `robots.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RobotsGroup {
    /// One or more `User-agent` product tokens associated with this group.
    pub user_agents: Vec<String>,
    /// `Allow` and `Disallow` rules declared in this group.
    pub rules: Vec<RobotsRule>,
}

/// Parsed RFC 9309 `robots.txt` document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RobotsTxt {
    /// Parsed `User-agent` rule groups in declaration order.
    pub groups: Vec<RobotsGroup>,
}

impl RobotsTxt {
    /// Parses a raw RFC 9309 `robots.txt` text payload.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        let mut groups: Vec<RobotsGroup> = Vec::new();
        let mut current_agents: Vec<String> = Vec::new();
        let mut current_rules: Vec<RobotsRule> = Vec::new();
        let mut seen_rule_in_group = false;

        for raw_line in stripped.lines() {
            let without_comment = raw_line
                .split_once('#')
                .map_or(raw_line, |(before, _)| before);
            let line = without_comment.trim();
            if line.is_empty() {
                continue;
            }
            let Some((field_raw, value_raw)) = line.split_once(':') else {
                continue;
            };
            let field = field_raw.trim().to_ascii_lowercase();
            let value = value_raw.trim();

            match field.as_str() {
                "user-agent" => {
                    if value.is_empty() {
                        continue;
                    }
                    if seen_rule_in_group && !current_agents.is_empty() {
                        groups.push(RobotsGroup {
                            user_agents: std::mem::take(&mut current_agents),
                            rules: std::mem::take(&mut current_rules),
                        });
                        seen_rule_in_group = false;
                    }
                    current_agents.push(value.to_owned());
                }
                "allow" => {
                    if current_agents.is_empty() {
                        continue;
                    }
                    seen_rule_in_group = true;
                    if !value.is_empty() {
                        current_rules.push(RobotsRule {
                            kind: RobotsRuleKind::Allow,
                            pattern: value.to_owned(),
                        });
                    }
                }
                "disallow" => {
                    if current_agents.is_empty() {
                        continue;
                    }
                    seen_rule_in_group = true;
                    // Per RFC 9309, an empty `Disallow:` directive has no disallow effect.
                    if !value.is_empty() {
                        current_rules.push(RobotsRule {
                            kind: RobotsRuleKind::Disallow,
                            pattern: value.to_owned(),
                        });
                    }
                }
                _ => {
                    // Ignore unknown extensions such as Sitemap or Crawl-delay.
                }
            }
        }

        if !current_agents.is_empty() {
            groups.push(RobotsGroup {
                user_agents: current_agents,
                rules: current_rules,
            });
        }

        Self { groups }
    }

    /// Evaluates whether `user_agent` is allowed to access `path` (path + optional `?query`)
    /// according to RFC 9309 specificity and longest-match rules.
    #[must_use]
    pub fn is_allowed(&self, user_agent: &str, path: &str) -> bool {
        let normalized_path = normalize_request_path(path);
        let product_token = extract_product_token(user_agent).to_ascii_lowercase();

        // RFC 9309 §2.2.1: select the most specific matching user-agent token (longest match),
        // falling back to `*` if no specific product token matches.
        let mut best_specific_len = 0usize;
        for group in &self.groups {
            for agent in &group.user_agents {
                let candidate = agent.trim().to_ascii_lowercase();
                if candidate == "*" || candidate.is_empty() {
                    continue;
                }
                if product_token == candidate || product_token.starts_with(&candidate) {
                    best_specific_len = best_specific_len.max(candidate.len());
                }
            }
        }

        let mut applicable_rules: Vec<&RobotsRule> = Vec::new();
        for group in &self.groups {
            let group_matches = if best_specific_len > 0 {
                group.user_agents.iter().any(|agent| {
                    let candidate = agent.trim().to_ascii_lowercase();
                    candidate != "*"
                        && candidate.len() == best_specific_len
                        && (product_token == candidate || product_token.starts_with(&candidate))
                })
            } else {
                group.user_agents.iter().any(|agent| agent.trim() == "*")
            };
            if group_matches {
                applicable_rules.extend(group.rules.iter());
            }
        }

        // RFC 9309 §2.2.2: longest matching pattern wins; on equal length, Allow wins over Disallow.
        let mut winning: Option<(usize, RobotsRuleKind)> = None;
        for rule in applicable_rules {
            if wildcard_path_matches(&rule.pattern, &normalized_path) {
                let match_len = rule.pattern.len();
                let should_replace = match winning {
                    None => true,
                    Some((best_len, best_kind)) => {
                        match_len > best_len
                            || (match_len == best_len
                                && best_kind == RobotsRuleKind::Disallow
                                && rule.kind == RobotsRuleKind::Allow)
                    }
                };
                if should_replace {
                    winning = Some((match_len, rule.kind));
                }
            }
        }

        !matches!(winning, Some((_, RobotsRuleKind::Disallow)))
    }
}
