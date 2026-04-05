use codex_execpolicy::Decision;
use codex_execpolicy::RuleMatch;
use shlex::split;
use std::fmt;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ToolPermissionRules {
    shell_rules: Vec<ShellPermissionRule>,
}

impl ToolPermissionRules {
    pub(crate) fn new(shell_rules: Vec<ShellPermissionRule>) -> Self {
        Self { shell_rules }
    }

    pub(crate) fn shell_matches(&self, commands: &[Vec<String>]) -> Vec<RuleMatch> {
        commands
            .iter()
            .flat_map(|command| {
                self.shell_rules
                    .iter()
                    .filter_map(|rule| rule.matches(command))
                    .collect::<Vec<_>>()
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShellPermissionRule {
    decision: Decision,
    pattern: ShellPermissionPattern,
}

impl ShellPermissionRule {
    pub(crate) fn whole_tool(decision: Decision) -> Self {
        Self {
            decision,
            pattern: ShellPermissionPattern::WholeTool,
        }
    }

    pub(crate) fn exact(decision: Decision, command: Vec<String>) -> Self {
        Self {
            decision,
            pattern: ShellPermissionPattern::Exact(command),
        }
    }

    pub(crate) fn prefix(decision: Decision, prefix: Vec<String>) -> Self {
        Self {
            decision,
            pattern: ShellPermissionPattern::Prefix(prefix),
        }
    }

    fn matches(&self, command: &[String]) -> Option<RuleMatch> {
        let matched_prefix = match &self.pattern {
            ShellPermissionPattern::WholeTool => (!command.is_empty()).then(|| command.to_vec()),
            ShellPermissionPattern::Exact(expected) => {
                (command == expected).then(|| command.to_vec())
            }
            ShellPermissionPattern::Prefix(prefix) => command
                .starts_with(prefix.as_slice())
                .then(|| prefix.clone()),
        }?;

        Some(RuleMatch::PrefixRuleMatch {
            matched_prefix,
            decision: self.decision,
            resolved_program: None,
            justification: None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShellPermissionPattern {
    WholeTool,
    Exact(Vec<String>),
    Prefix(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParsedPermissionBehavior {
    Allow,
    Deny,
    Ask,
}

impl ParsedPermissionBehavior {
    pub(crate) fn to_exec_decision(self) -> Decision {
        match self {
            Self::Allow => Decision::Allow,
            Self::Deny => Decision::Forbidden,
            Self::Ask => Decision::Prompt,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedPermissionRule {
    Shell(ShellPermissionRule),
    ReadPath(ParsedPathPermissionRule),
    EditPath(ParsedPathPermissionRule),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedPathPermissionRule {
    ExactOrDescendant(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PermissionRuleParseError {
    EmptyRule,
    EmptyToolName,
    EmptyRuleContent,
    MissingClosingParen,
    NestedParenRequiresEscape,
    UnsupportedTool(String),
    UnsupportedShellWildcard(String),
    InvalidShellCommand(String),
}

impl fmt::Display for PermissionRuleParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyRule => f.write_str("permission rule cannot be empty"),
            Self::EmptyToolName => f.write_str("permission rule must include a tool name"),
            Self::EmptyRuleContent => f.write_str("permission rule content cannot be empty"),
            Self::MissingClosingParen => f.write_str("permission rule is missing a closing `)`"),
            Self::NestedParenRequiresEscape => {
                f.write_str("permission rule content must escape literal parentheses")
            }
            Self::UnsupportedTool(tool) => {
                write!(f, "unsupported permission rule tool `{tool}`")
            }
            Self::UnsupportedShellWildcard(content) => write!(
                f,
                "shell permission rule `{content}` only supports exact commands or prefixes ending in `:*`"
            ),
            Self::InvalidShellCommand(content) => write!(
                f,
                "shell permission rule `{content}` is not valid shell token syntax"
            ),
        }
    }
}

impl std::error::Error for PermissionRuleParseError {}

pub(crate) fn parse_permission_rule(
    raw_rule: &str,
    behavior: ParsedPermissionBehavior,
) -> Result<ParsedPermissionRule, PermissionRuleParseError> {
    let raw_rule = raw_rule.trim();
    if raw_rule.is_empty() {
        return Err(PermissionRuleParseError::EmptyRule);
    }

    let (tool_name, rule_content) = split_rule(raw_rule)?;
    match (tool_name, rule_content) {
        ("Bash", None) => Ok(ParsedPermissionRule::Shell(
            ShellPermissionRule::whole_tool(behavior.to_exec_decision()),
        )),
        ("Bash", Some(content)) => parse_shell_permission_rule(content, behavior),
        ("Read", Some(content)) => Ok(ParsedPermissionRule::ReadPath(
            ParsedPathPermissionRule::ExactOrDescendant(content.to_string()),
        )),
        ("Edit", Some(content)) => Ok(ParsedPermissionRule::EditPath(
            ParsedPathPermissionRule::ExactOrDescendant(content.to_string()),
        )),
        ("Read" | "Edit", None) => Err(PermissionRuleParseError::UnsupportedTool(
            raw_rule.to_string(),
        )),
        (tool_name, _) => Err(PermissionRuleParseError::UnsupportedTool(
            tool_name.to_string(),
        )),
    }
}

fn parse_shell_permission_rule(
    content: &str,
    behavior: ParsedPermissionBehavior,
) -> Result<ParsedPermissionRule, PermissionRuleParseError> {
    if content == "*" {
        return Ok(ParsedPermissionRule::Shell(
            ShellPermissionRule::whole_tool(behavior.to_exec_decision()),
        ));
    }

    if content.contains('*') {
        let Some(prefix) = content.strip_suffix(":*") else {
            return Err(PermissionRuleParseError::UnsupportedShellWildcard(
                content.to_string(),
            ));
        };
        let prefix = parse_shell_command_tokens(prefix)?;
        return Ok(ParsedPermissionRule::Shell(ShellPermissionRule::prefix(
            behavior.to_exec_decision(),
            prefix,
        )));
    }

    let command = parse_shell_command_tokens(content)?;
    Ok(ParsedPermissionRule::Shell(ShellPermissionRule::exact(
        behavior.to_exec_decision(),
        command,
    )))
}

fn parse_shell_command_tokens(content: &str) -> Result<Vec<String>, PermissionRuleParseError> {
    let tokens = split(content)
        .ok_or_else(|| PermissionRuleParseError::InvalidShellCommand(content.to_string()))?;
    if tokens.is_empty() {
        return Err(PermissionRuleParseError::EmptyRuleContent);
    }
    Ok(tokens)
}

fn split_rule(raw_rule: &str) -> Result<(&str, Option<&str>), PermissionRuleParseError> {
    let mut escape = false;
    let mut open_index = None;

    for (idx, ch) in raw_rule.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        match ch {
            '\\' => escape = true,
            '(' => {
                open_index = Some(idx);
                break;
            }
            ')' => return Err(PermissionRuleParseError::MissingClosingParen),
            _ => {}
        }
    }

    let Some(open_index) = open_index else {
        let tool_name = raw_rule.trim();
        if tool_name.is_empty() {
            return Err(PermissionRuleParseError::EmptyToolName);
        }
        return Ok((tool_name, None));
    };

    let tool_name = raw_rule[..open_index].trim();
    if tool_name.is_empty() {
        return Err(PermissionRuleParseError::EmptyToolName);
    }

    let mut escape = false;
    let mut closing_index = None;
    for (idx, ch) in raw_rule
        .char_indices()
        .skip_while(|(idx, _)| *idx <= open_index)
    {
        if escape {
            escape = false;
            continue;
        }
        match ch {
            '\\' => escape = true,
            '(' => return Err(PermissionRuleParseError::NestedParenRequiresEscape),
            ')' => {
                closing_index = Some(idx);
                break;
            }
            _ => {}
        }
    }

    let Some(closing_index) = closing_index else {
        return Err(PermissionRuleParseError::MissingClosingParen);
    };

    if closing_index != raw_rule.len() - 1 {
        return Err(PermissionRuleParseError::MissingClosingParen);
    }

    let content = &raw_rule[open_index + 1..closing_index];
    if content.is_empty() {
        return Err(PermissionRuleParseError::EmptyRuleContent);
    }

    Ok((tool_name, Some(content)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn parses_shell_exact_rule() {
        let actual = parse_permission_rule("Bash(git status)", ParsedPermissionBehavior::Allow)
            .expect("parse exact rule");

        assert_eq!(
            actual,
            ParsedPermissionRule::Shell(ShellPermissionRule::exact(
                Decision::Allow,
                vec!["git".to_string(), "status".to_string()],
            )),
        );
    }

    #[test]
    fn parses_shell_prefix_rule() {
        let actual = parse_permission_rule("Bash(npm:*)", ParsedPermissionBehavior::Deny)
            .expect("parse prefix rule");

        assert_eq!(
            actual,
            ParsedPermissionRule::Shell(ShellPermissionRule::prefix(
                Decision::Forbidden,
                vec!["npm".to_string()],
            )),
        );
    }

    #[test]
    fn normalizes_shell_star_to_whole_tool_rule() {
        let actual = parse_permission_rule("Bash(*)", ParsedPermissionBehavior::Ask)
            .expect("parse whole-tool rule");

        assert_eq!(
            actual,
            ParsedPermissionRule::Shell(ShellPermissionRule::whole_tool(Decision::Prompt)),
        );
    }

    #[test]
    fn preserves_escaped_parentheses_inside_rule_content() {
        let actual = parse_permission_rule(r#"Bash(printf '\(')"#, ParsedPermissionBehavior::Allow)
            .expect("parse escaped parens");

        assert_eq!(
            actual,
            ParsedPermissionRule::Shell(ShellPermissionRule::exact(
                Decision::Allow,
                vec!["printf".to_string(), r"\(".to_string()],
            )),
        );
    }

    #[test]
    fn rejects_empty_rule_content() {
        let err = parse_permission_rule("Bash()", ParsedPermissionBehavior::Allow)
            .expect_err("empty content should fail");

        assert_eq!(err, PermissionRuleParseError::EmptyRuleContent);
    }

    #[test]
    fn rejects_unsupported_shell_wildcards() {
        let err = parse_permission_rule("Bash(*install*)", ParsedPermissionBehavior::Allow)
            .expect_err("wildcards should fail");

        assert_eq!(
            err,
            PermissionRuleParseError::UnsupportedShellWildcard("*install*".to_string()),
        );
    }

    #[test]
    fn shell_rule_matching_respects_exact_and_prefix_rules() {
        let rules = ToolPermissionRules::new(vec![
            ShellPermissionRule::exact(
                Decision::Prompt,
                vec!["git".to_string(), "status".to_string()],
            ),
            ShellPermissionRule::prefix(Decision::Forbidden, vec!["npm".to_string()]),
        ]);

        let matches = rules.shell_matches(&[
            vec!["git".to_string(), "status".to_string()],
            vec!["npm".to_string(), "install".to_string()],
            vec![
                "git".to_string(),
                "status".to_string(),
                "--short".to_string(),
            ],
        ]);

        assert_eq!(
            matches,
            vec![
                RuleMatch::PrefixRuleMatch {
                    matched_prefix: vec!["git".to_string(), "status".to_string()],
                    decision: Decision::Prompt,
                    resolved_program: None,
                    justification: None,
                },
                RuleMatch::PrefixRuleMatch {
                    matched_prefix: vec!["npm".to_string()],
                    decision: Decision::Forbidden,
                    resolved_program: None,
                    justification: None,
                },
            ],
        );
    }
}
