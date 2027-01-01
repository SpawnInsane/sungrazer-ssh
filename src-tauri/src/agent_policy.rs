//! The agent instructions policy: `agent.md` parsing and command decisions.
//!
//! This module is the enforcement point for what the agent may run. Parsing
//! fails closed: unknown keys, unsupported syntax, and out-of-range values are
//! errors, and the caller must refuse tool calls until the file is valid.

use std::fmt;

mod classify;
mod policy_v2;
#[cfg(test)]
mod policy_v2_tests;

#[allow(unused_imports)]
pub(crate) use classify::{Capability, Classification, ClassificationStatus, classify_command};
#[allow(unused_imports)]
pub(crate) use policy_v2::{
    ApprovalScope, ApprovalsPolicy, AuditPolicy, BudgetExceededAction, CapabilitiesPolicy,
    CommandsPolicy, ConnectionsPolicy, Decision, DecisionReason, EvaluationContext, LimitsPolicy,
    McpPolicy, Permission, PolicyReport, PrivacyPolicy, SensitivityPolicy, SessionsPolicy,
    ToolsPolicy, UsageLimits, UsagePolicy, UsageUnavailableAction, UsageWarnings, Verdict,
};

/// The example `agent.md` shipped from Settings → AI Agent.
///
/// Version 2 is deliberately conservative: command rules are explicit, the
/// default for unmatched commands is deny, write and service capabilities ask,
/// destructive capabilities are denied, sessions are single-target, and usage
/// tracking is on with explicit budgets.
pub(crate) const INSTRUCTIONS_TEMPLATE: &str = "\
---
version: 2
autonomy: confirm
tools:
  read_terminal: allow
  device_identity: allow
  run_command: allow
capabilities:
  diagnostics: allow
  configuration_read: allow
  configuration_write: ask
  filesystem_read: allow
  filesystem_write: ask
  service_control: ask
  destructive: deny
commands:
  default: deny
  allow:
    - \"show *\"
    - \"display *\"
    - \"get *\"
    - \"ping *\"
    - \"traceroute *\"
    - \"ls *\"
    - \"cat *\"
  ask:
    - \"set *\"
    - \"edit *\"
    - \"delete *\"
  deny:
    - \"commit *\"
    - \"commit\"
    - \"write memory\"
    - \"rm *\"
    - \"format *\"
    - \"reload *\"
    - \"reboot\"
    - \"reboot *\"
sessions:
  require_attachment: true
  allow_broadcast: false
  max_targets: 1
approvals:
  default_scope: once
  timeout_seconds: 120
  max_lifetime_minutes: 30
  share_between_agents: false
limits:
  commands_per_turn: 20
  commands_per_minute: 30
  max_output_bytes: 16384
privacy:
  redact_secrets: true
  sensitive_output: redact
  anonymize: true
mcp:
  enabled: true
  shared_sessions_only: true
audit:
  enabled: true
  record_output: false
usage:
  tracking: true
  limits:
    max_cost_per_turn: 0.50
    max_cost_per_conversation: 5.00
    max_cost_per_day: 10.00
    max_cost_per_month: 100.00
    max_tokens_per_turn: 20000
    max_requests_per_turn: 20
  warnings:
    remaining_percent: 20
    remaining_credit: 5.00
  on_budget_exceeded: stop
  on_usage_unavailable: stop
---
You are a network operations assistant working on the device in the attached
session. Inspect before you change anything, prefer read-only commands, and
explain each proposed change before running it. Do not commit or save
configuration; the operator does that.
";

const MAX_FILE_BYTES: usize = 64 * 1024;
const MAX_FRONTMATTER_BYTES: usize = 16 * 1024;
const MAX_COMMAND_CHARS: usize = 4096;
const MAX_PATTERN_CHARS: usize = 200;
const MAX_PATTERNS_PER_LIST: usize = 200;

/// Characters that join or substitute shell-style commands. A pattern may only
/// permit a command containing one of them if the pattern itself contains that
/// character literally.
const GUARD_CHARS: [char; 9] = [';', '&', '|', '$', '`', '>', '<', '(', ')'];

/// Global ceiling for what may run unattended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Autonomy {
    ReadOnly,
    Confirm,
    Auto,
}

impl Autonomy {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Autonomy::ReadOnly => "read-only",
            Autonomy::Confirm => "confirm",
            Autonomy::Auto => "auto",
        }
    }
}

/// Tools the model may be given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum AgentTool {
    ReadTerminal,
    DeviceIdentity,
    RunCommand,
}

impl AgentTool {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            AgentTool::ReadTerminal => "read_terminal",
            AgentTool::DeviceIdentity => "device_identity",
            AgentTool::RunCommand => "run_command",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<AgentTool> {
        match name {
            "read_terminal" => Some(AgentTool::ReadTerminal),
            "device_identity" => Some(AgentTool::DeviceIdentity),
            "run_command" => Some(AgentTool::RunCommand),
            _ => None,
        }
    }
}

/// A parse error, optionally tied to a 1-based line in the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PolicyError {
    pub line: Option<usize>,
    pub message: String,
}

impl PolicyError {
    fn at(line: usize, message: impl Into<String>) -> Self {
        Self {
            line: Some(line),
            message: message.into(),
        }
    }

    fn whole(message: impl Into<String>) -> Self {
        Self {
            line: None,
            message: message.into(),
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "Line {line}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for PolicyError {}

/// Outcome of evaluating a command against the policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CommandVerdict {
    Allow,
    Ask,
    Refuse(Refusal),
}

/// Why a command was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    InvalidCommand,
    Denied,
    CompoundSyntax,
    AskNotAllowed,
    Unmatched,
    CapabilityDenied,
    ToolDenied,
}

impl Refusal {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Refusal::InvalidCommand => {
                "The command is empty, too long, or contains control characters."
            }
            Refusal::Denied => "The command matches a deny rule in the agent policy.",
            Refusal::CompoundSyntax => {
                "The command contains compound-command syntax that the matching rule does not permit."
            }
            Refusal::AskNotAllowed => {
                "The command requires approval, which read-only autonomy does not allow."
            }
            Refusal::Unmatched => "The command does not match any rule in the agent policy.",
            Refusal::CapabilityDenied => {
                "The command requires a capability that the agent policy denies."
            }
            Refusal::ToolDenied => "The tool is disabled by the agent policy.",
        }
    }
}

/// A parsed and validated `agent.md` policy.
#[derive(Clone, Debug)]
pub(crate) struct AgentPolicy {
    version: u32,
    autonomy: Autonomy,
    tools: Vec<AgentTool>,
    instructions: String,
    allow: Vec<String>,
    ask: Vec<String>,
    deny: Vec<String>,
    v2: Option<policy_v2::V2Policy>,
}

impl AgentPolicy {
    /// Parse an `agent.md` document. Fails closed on any malformed input.
    pub(crate) fn parse(markdown: &str) -> Result<AgentPolicy, PolicyError> {
        let markdown = markdown.strip_prefix('\u{feff}').unwrap_or(markdown);
        if markdown.len() > MAX_FILE_BYTES {
            return Err(PolicyError::whole(
                "The instructions file is larger than the 64 KiB limit.",
            ));
        }

        // Split into lines with byte offsets so the body can be sliced verbatim.
        let mut lines: Vec<(usize, &str, usize, usize)> = Vec::new();
        let mut start = 0usize;
        let mut number = 1usize;
        for chunk in markdown.split_inclusive('\n') {
            let end = start + chunk.len();
            let content = chunk.strip_suffix('\n').unwrap_or(chunk);
            let content = content.strip_suffix('\r').unwrap_or(content);
            lines.push((number, content, start, end));
            start = end;
            number += 1;
        }

        let Some(&(open_number, open_content, _, open_end)) = lines.first() else {
            return Err(PolicyError::at(
                1,
                "The file must begin with a '---' frontmatter line.",
            ));
        };
        if open_content.trim() != "---" {
            return Err(PolicyError::at(
                open_number,
                "The file must begin with a '---' frontmatter line.",
            ));
        }

        let Some(close_index) = lines
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, line)| line.1.trim() == "---")
            .map(|(index, _)| index)
        else {
            return Err(PolicyError::at(
                open_number,
                "The frontmatter is missing a closing '---' line.",
            ));
        };
        let (_, _, close_start, close_end) = lines[close_index];

        if close_start - open_end > MAX_FRONTMATTER_BYTES {
            return Err(PolicyError::at(
                open_number,
                "The frontmatter is larger than the 16 KiB limit.",
            ));
        }

        let instructions = &markdown[close_end..];

        // Collect significant frontmatter lines with their indentation.
        let mut fm_lines: Vec<FmLine<'_>> = Vec::new();
        for &(num, content, _, _) in &lines[1..close_index] {
            let leading = content.len() - content.trim_start_matches([' ', '\t']).len();
            let lead = &content[..leading];
            if lead.contains('\t') {
                return Err(PolicyError::at(
                    num,
                    "Tabs are not allowed in indentation; use spaces.",
                ));
            }
            let rest = &content[leading..];
            let text = strip_comment(rest).trim_end();
            if text.is_empty() {
                continue;
            }
            fm_lines.push(FmLine {
                number: num,
                indent: leading,
                text,
            });
        }

        if declared_version(&fm_lines).as_deref() == Some("2") {
            let v2 = policy_v2::parse(&fm_lines, instructions)?;
            let tools = v2.legacy_tools();
            let allow = v2.commands.allow.clone();
            let ask = v2.commands.ask.clone();
            let deny = v2.commands.deny.clone();
            let autonomy = v2.autonomy;
            return Ok(AgentPolicy {
                version: 2,
                autonomy,
                tools,
                instructions: instructions.to_string(),
                allow,
                ask,
                deny,
                v2: Some(v2),
            });
        }

        let mut version_seen = false;
        let mut commands_seen = false;
        let mut autonomy: Option<Autonomy> = None;
        let mut tools: Option<Vec<AgentTool>> = None;
        let mut allow: Vec<String> = Vec::new();
        let mut ask: Vec<String> = Vec::new();
        let mut deny: Vec<String> = Vec::new();

        let mut i = 0usize;
        while i < fm_lines.len() {
            let line = &fm_lines[i];
            if line.indent != 0 {
                return Err(PolicyError::at(
                    line.number,
                    "Unexpected indentation; expected a top-level key.",
                ));
            }
            i += 1;
            let (key, value) = split_key(line)?;

            match key {
                "version" => {
                    if version_seen {
                        return Err(PolicyError::at(line.number, "Duplicate key 'version'."));
                    }
                    version_seen = true;
                    if value.is_empty() {
                        return Err(PolicyError::at(line.number, "Missing value for 'version'."));
                    }
                    if value.starts_with('[') {
                        return Err(PolicyError::at(
                            line.number,
                            "Expected a single value for 'version'.",
                        ));
                    }
                    let raw = parse_scalar(value, line.number)?;
                    if raw.parse::<i64>().ok() != Some(1) {
                        return Err(PolicyError::at(
                            line.number,
                            format!(
                                "Unsupported version '{raw}'; version 1 is expected, or version 2 for the extended schema."
                            ),
                        ));
                    }
                }
                "autonomy" => {
                    if autonomy.is_some() {
                        return Err(PolicyError::at(line.number, "Duplicate key 'autonomy'."));
                    }
                    if value.is_empty() {
                        return Err(PolicyError::at(
                            line.number,
                            "Missing value for 'autonomy'.",
                        ));
                    }
                    if value.starts_with('[') {
                        return Err(PolicyError::at(
                            line.number,
                            "Expected a single value for 'autonomy'.",
                        ));
                    }
                    let raw = parse_scalar(value, line.number)?;
                    let parsed = match raw.as_str() {
                        "read-only" => Autonomy::ReadOnly,
                        "confirm" => Autonomy::Confirm,
                        "auto" => Autonomy::Auto,
                        other => {
                            return Err(PolicyError::at(
                                line.number,
                                format!(
                                    "Unknown autonomy '{other}'; expected 'read-only', 'confirm', or 'auto'."
                                ),
                            ));
                        }
                    };
                    autonomy = Some(parsed);
                }
                "tools" => {
                    if tools.is_some() {
                        return Err(PolicyError::at(line.number, "Duplicate key 'tools'."));
                    }
                    tools = Some(parse_tool_list(value, line, &fm_lines, &mut i)?);
                }
                "commands" => {
                    if commands_seen {
                        return Err(PolicyError::at(line.number, "Duplicate key 'commands'."));
                    }
                    commands_seen = true;
                    if !value.is_empty() {
                        return Err(PolicyError::at(
                            line.number,
                            "Expected 'commands' to be followed by indented 'allow', 'ask', and 'deny' lists.",
                        ));
                    }
                    let mut child_indent: Option<usize> = None;
                    let mut seen_allow = false;
                    let mut seen_ask = false;
                    let mut seen_deny = false;
                    while i < fm_lines.len() {
                        let child = &fm_lines[i];
                        if child.indent == 0 {
                            break;
                        }
                        let expected_indent = *child_indent.get_or_insert(child.indent);
                        if child.indent != expected_indent {
                            return Err(PolicyError::at(
                                child.number,
                                "Inconsistent indentation under 'commands'.",
                            ));
                        }
                        i += 1;
                        let (child_key, child_value) = split_key(child)?;
                        match child_key {
                            "allow" => {
                                if seen_allow {
                                    return Err(PolicyError::at(
                                        child.number,
                                        "Duplicate key 'allow' under 'commands'.",
                                    ));
                                }
                                seen_allow = true;
                                allow = parse_pattern_list(
                                    child_value,
                                    child,
                                    &fm_lines,
                                    &mut i,
                                    "allow",
                                )?;
                            }
                            "ask" => {
                                if seen_ask {
                                    return Err(PolicyError::at(
                                        child.number,
                                        "Duplicate key 'ask' under 'commands'.",
                                    ));
                                }
                                seen_ask = true;
                                ask = parse_pattern_list(
                                    child_value,
                                    child,
                                    &fm_lines,
                                    &mut i,
                                    "ask",
                                )?;
                            }
                            "deny" => {
                                if seen_deny {
                                    return Err(PolicyError::at(
                                        child.number,
                                        "Duplicate key 'deny' under 'commands'.",
                                    ));
                                }
                                seen_deny = true;
                                deny = parse_pattern_list(
                                    child_value,
                                    child,
                                    &fm_lines,
                                    &mut i,
                                    "deny",
                                )?;
                            }
                            other => {
                                return Err(PolicyError::at(
                                    child.number,
                                    format!(
                                        "Unknown key '{other}' under 'commands'; expected 'allow', 'ask', or 'deny'."
                                    ),
                                ));
                            }
                        }
                    }
                }
                other => {
                    return Err(PolicyError::at(
                        line.number,
                        format!("Unknown key '{other}'."),
                    ));
                }
            }
        }

        if !version_seen {
            return Err(PolicyError::whole("Missing required 'version' field."));
        }
        let Some(autonomy) = autonomy else {
            return Err(PolicyError::whole("Missing required 'autonomy' field."));
        };

        Ok(AgentPolicy {
            version: 1,
            autonomy,
            tools: tools.unwrap_or_else(|| vec![AgentTool::ReadTerminal]),
            instructions: instructions.to_string(),
            allow,
            ask,
            deny,
            v2: None,
        })
    }

    /// Schema version of the parsed policy (`1` or `2`).
    pub(crate) fn version(&self) -> u32 {
        self.version
    }

    pub(crate) fn autonomy(&self) -> Autonomy {
        self.autonomy
    }

    pub(crate) fn tools(&self) -> &[AgentTool] {
        &self.tools
    }

    /// The Markdown body after the closing `---` line, verbatim.
    pub(crate) fn instructions(&self) -> &str {
        &self.instructions
    }

    pub(crate) fn allow(&self) -> &[String] {
        &self.allow
    }

    pub(crate) fn ask(&self) -> &[String] {
        &self.ask
    }

    pub(crate) fn deny(&self) -> &[String] {
        &self.deny
    }

    /// Decide what to do with a `run_command` command under this policy.
    pub(crate) fn evaluate(&self, command: &str) -> CommandVerdict {
        match &self.v2 {
            Some(v2) => policy_v2::to_command_verdict(
                &v2.evaluate_command(command, &EvaluationContext::default()),
            ),
            None => self.evaluate_v1(command),
        }
    }

    fn evaluate_v1(&self, command: &str) -> CommandVerdict {
        let Some(normalised) = normalize_command(command) else {
            return CommandVerdict::Refuse(Refusal::InvalidCommand);
        };

        // Precedence: deny, then ask, then allow, then unmatched.
        if self
            .deny
            .iter()
            .any(|pattern| glob_match(pattern, &normalised))
        {
            return CommandVerdict::Refuse(Refusal::Denied);
        }

        let ask_matches: Vec<&String> = self
            .ask
            .iter()
            .filter(|pattern| glob_match(pattern, &normalised))
            .collect();
        if !ask_matches.is_empty() {
            if !ask_matches
                .iter()
                .any(|pattern| guard_allows(pattern, &normalised))
            {
                return CommandVerdict::Refuse(Refusal::CompoundSyntax);
            }
            return match self.autonomy {
                Autonomy::ReadOnly => CommandVerdict::Refuse(Refusal::AskNotAllowed),
                Autonomy::Confirm | Autonomy::Auto => CommandVerdict::Ask,
            };
        }

        let allow_matches: Vec<&String> = self
            .allow
            .iter()
            .filter(|pattern| glob_match(pattern, &normalised))
            .collect();
        if !allow_matches.is_empty() {
            if allow_matches
                .iter()
                .any(|pattern| guard_allows(pattern, &normalised))
            {
                return CommandVerdict::Allow;
            }
            return CommandVerdict::Refuse(Refusal::CompoundSyntax);
        }

        match self.autonomy {
            Autonomy::ReadOnly | Autonomy::Auto => CommandVerdict::Refuse(Refusal::Unmatched),
            Autonomy::Confirm => CommandVerdict::Ask,
        }
    }
}

/// A significant frontmatter line (comment already stripped, end trimmed).
#[derive(Clone, Copy)]
struct FmLine<'a> {
    number: usize,
    indent: usize,
    text: &'a str,
}

/// Best-effort read of the top-level `version` scalar, used only to choose
/// between the v1 and v2 schema parsers. A missing or malformed version falls
/// through to the v1 parser, which reports the canonical error.
fn declared_version(lines: &[FmLine<'_>]) -> Option<String> {
    for line in lines.iter().filter(|line| line.indent == 0) {
        let Some(colon) = line.text.find(':') else {
            continue;
        };
        if line.text[..colon].trim() != "version" {
            continue;
        }
        let raw = line.text[colon + 1..].trim();
        if raw.starts_with('[') {
            return None;
        }
        return parse_scalar(raw, line.number).ok();
    }
    None
}

/// Strip a trailing `#` comment that is outside quotes and either at the start
/// of the text or preceded by whitespace.
fn strip_comment(text: &str) -> &str {
    let mut quote: Option<char> = None;
    for (index, c) in text.char_indices() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                } else if c == '#'
                    && (index == 0
                        || text[..index]
                            .chars()
                            .next_back()
                            .is_some_and(char::is_whitespace))
                {
                    return &text[..index];
                }
            }
        }
    }
    text
}

/// Split a `key: value` entry. Both sides are trimmed.
fn split_key<'a>(line: &FmLine<'a>) -> Result<(&'a str, &'a str), PolicyError> {
    let Some(colon) = line.text.find(':') else {
        return Err(PolicyError::at(
            line.number,
            "Expected a 'key: value' entry.",
        ));
    };
    let key = line.text[..colon].trim();
    if key.is_empty() {
        return Err(PolicyError::at(line.number, "Missing key before ':'."));
    }
    if key.chars().any(char::is_whitespace) {
        return Err(PolicyError::at(
            line.number,
            format!("Invalid key '{key}'."),
        ));
    }
    let value = line.text[colon + 1..].trim();
    Ok((key, value))
}

/// Parse one scalar: a bare value (trimmed) or a quoted string (contents literal,
/// nothing but whitespace may follow the closing quote).
fn parse_scalar(raw: &str, line: usize) -> Result<String, PolicyError> {
    let raw = raw.trim();
    if let Some(quote) = raw.chars().next().filter(|c| *c == '"' || *c == '\'') {
        let rest = &raw[1..];
        let Some(end) = rest.find(quote) else {
            return Err(PolicyError::at(line, "Unterminated quoted string."));
        };
        let trailing = &rest[end + 1..];
        if !trailing.trim().is_empty() {
            return Err(PolicyError::at(
                line,
                "Unexpected characters after the closing quote.",
            ));
        }
        Ok(rest[..end].to_string())
    } else {
        Ok(raw.to_string())
    }
}

/// Parse an inline list `[a, b]`. Items keep their own line number (the key line).
fn parse_inline_list(raw: &str, line: usize) -> Result<Vec<(String, usize)>, PolicyError> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[') else {
        return Err(PolicyError::at(
            line,
            "Expected an inline list starting with '['.",
        ));
    };
    let Some(inner) = inner.strip_suffix(']') else {
        return Err(PolicyError::at(line, "Inline list must end with ']'."));
    };
    if inner.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut raw_items: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for c in inner.chars() {
        match quote {
            Some(q) => {
                current.push(c);
                if c == q {
                    quote = None;
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                    current.push(c);
                } else if c == ',' {
                    raw_items.push(current.trim().to_string());
                    current.clear();
                } else {
                    current.push(c);
                }
            }
        }
    }
    if quote.is_some() {
        return Err(PolicyError::at(
            line,
            "Unterminated quoted string in inline list.",
        ));
    }
    raw_items.push(current.trim().to_string());

    let mut items = Vec::with_capacity(raw_items.len());
    for item in raw_items {
        if item.is_empty() {
            return Err(PolicyError::at(line, "Inline list contains an empty item."));
        }
        items.push((parse_scalar(&item, line)?, line));
    }
    Ok(items)
}

/// Parse a block list of `- item` lines indented deeper than `parent_indent`.
/// Returns the raw (trimmed, still possibly quoted) item texts and the next
/// unconsumed line index.
fn parse_block_list<'a>(
    lines: &'a [FmLine<'_>],
    mut i: usize,
    parent_indent: usize,
) -> Result<(Vec<(&'a str, usize)>, usize), PolicyError> {
    let mut items = Vec::new();
    let Some(first) = lines.get(i) else {
        return Ok((items, i));
    };
    if first.indent <= parent_indent {
        return Ok((items, i));
    }
    let item_indent = first.indent;
    while let Some(line) = lines.get(i) {
        if line.indent <= parent_indent {
            break;
        }
        if line.indent != item_indent {
            return Err(PolicyError::at(
                line.number,
                "Inconsistent indentation in list.",
            ));
        }
        let Some(rest) = line.text.strip_prefix('-') else {
            return Err(PolicyError::at(
                line.number,
                "Expected a list item starting with '-'.",
            ));
        };
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return Err(PolicyError::at(
                line.number,
                "Expected a list item starting with '-'.",
            ));
        }
        items.push((rest.trim(), line.number));
        i += 1;
    }
    Ok((items, i))
}

/// Parse a list-valued key (inline or block) into scalar items with line numbers.
fn parse_list_items(
    value: &str,
    key_line: &FmLine<'_>,
    lines: &[FmLine<'_>],
    i: &mut usize,
    error_label: &str,
) -> Result<Vec<(String, usize)>, PolicyError> {
    if value.starts_with('[') {
        parse_inline_list(value, key_line.number)
    } else if value.is_empty() {
        let (raws, next) = parse_block_list(lines, *i, key_line.indent)?;
        *i = next;
        let mut items = Vec::with_capacity(raws.len());
        for (raw, number) in raws {
            items.push((parse_scalar(raw, number)?, number));
        }
        Ok(items)
    } else {
        Err(PolicyError::at(
            key_line.number,
            format!("Expected a list for '{error_label}'."),
        ))
    }
}

fn parse_tool_list(
    value: &str,
    key_line: &FmLine<'_>,
    lines: &[FmLine<'_>],
    i: &mut usize,
) -> Result<Vec<AgentTool>, PolicyError> {
    let items = if value.starts_with('[') {
        parse_inline_list(value, key_line.number)?
    } else if value.is_empty() {
        let (raws, next) = parse_block_list(lines, *i, key_line.indent)?;
        *i = next;
        let mut items = Vec::with_capacity(raws.len());
        for (raw, number) in raws {
            items.push((parse_scalar(raw, number)?, number));
        }
        items
    } else {
        return Err(PolicyError::at(
            key_line.number,
            "Expected a list of tool names for 'tools'.",
        ));
    };

    let mut tools: Vec<AgentTool> = Vec::with_capacity(items.len());
    for (name, number) in items {
        let tool = match name.as_str() {
            "read_terminal" => AgentTool::ReadTerminal,
            "run_command" => AgentTool::RunCommand,
            "" => {
                return Err(PolicyError::at(number, "Tool name must not be empty."));
            }
            other => {
                return Err(PolicyError::at(number, format!("Unknown tool '{other}'.")));
            }
        };
        if tools.contains(&tool) {
            return Err(PolicyError::at(
                number,
                format!("Duplicate tool '{}'.", tool.as_str()),
            ));
        }
        tools.push(tool);
    }
    Ok(tools)
}

fn parse_pattern_list(
    value: &str,
    key_line: &FmLine<'_>,
    lines: &[FmLine<'_>],
    i: &mut usize,
    name: &str,
) -> Result<Vec<String>, PolicyError> {
    let items = parse_list_items(value, key_line, lines, i, name)?;
    if items.len() > MAX_PATTERNS_PER_LIST {
        return Err(PolicyError::at(
            items[MAX_PATTERNS_PER_LIST].1,
            format!("The '{name}' list has more than {MAX_PATTERNS_PER_LIST} patterns."),
        ));
    }
    let mut patterns = Vec::with_capacity(items.len());
    for (raw, number) in items {
        let pattern = raw.trim();
        if pattern.is_empty() {
            return Err(PolicyError::at(number, "Pattern must not be empty."));
        }
        if pattern.chars().any(char::is_control) {
            return Err(PolicyError::at(
                number,
                "Pattern must not contain control characters.",
            ));
        }
        if pattern.chars().count() > MAX_PATTERN_CHARS {
            return Err(PolicyError::at(
                number,
                format!("Pattern is longer than {MAX_PATTERN_CHARS} characters."),
            ));
        }
        patterns.push(pattern.to_string());
    }
    Ok(patterns)
}

/// Trim, reject control characters and oversize input, and collapse whitespace.
pub(crate) fn normalize_command(command: &str) -> Option<String> {
    if command.chars().count() > MAX_COMMAND_CHARS {
        return None;
    }
    if command.chars().any(char::is_control) {
        return None;
    }
    let normalised = command.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalised.is_empty() {
        return None;
    }
    Some(normalised)
}

/// Case-insensitive full-text glob match: `*` is any run, `?` is one char,
/// every other character is literal.
fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let text: Vec<char> = text.to_lowercase().chars().collect();

    let mut p = 0usize;
    let mut t = 0usize;
    let mut star: Option<usize> = None;
    let mut star_match = 0usize;

    while t < text.len() {
        if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            star_match = t;
        } else if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if let Some(s) = star {
            p = s + 1;
            star_match += 1;
            t = star_match;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// Every guard character in the command must appear literally in the pattern.
fn guard_allows(pattern: &str, normalised_command: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let command = normalised_command.to_lowercase();
    GUARD_CHARS
        .iter()
        .all(|&guard| !command.contains(guard) || pattern.contains(guard))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_ok(markdown: &str) -> AgentPolicy {
        match AgentPolicy::parse(markdown) {
            Ok(policy) => policy,
            Err(error) => panic!("expected a valid policy, got {error}"),
        }
    }

    fn parse_err(markdown: &str) -> PolicyError {
        match AgentPolicy::parse(markdown) {
            Ok(_) => panic!("expected a parse error"),
            Err(error) => error,
        }
    }

    /// Assert an error occurs with the given line number, and that the message
    /// is sentence-case and ends with a period.
    fn assert_err_line(markdown: &str, expected_line: Option<usize>) -> PolicyError {
        let error = parse_err(markdown);
        assert_eq!(
            error.line, expected_line,
            "unexpected line number for error: {error}"
        );
        assert!(
            error.message.ends_with('.'),
            "message must end with a period: {}",
            error.message
        );
        assert!(
            error.message.chars().next().is_some_and(char::is_uppercase),
            "message must be sentence-case: {}",
            error.message
        );
        error
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    /// Policy with one list per match kind, for decision-table tests.
    fn decision_policy(autonomy: &str) -> AgentPolicy {
        parse_ok(&format!(
            "---\nversion: 1\nautonomy: {autonomy}\ncommands:\n  allow: [\"show *\"]\n  ask: [\"set *\"]\n  deny: [\"commit *\"]\n---\nBody\n"
        ))
    }

    fn allow_only(autonomy: &str, patterns: &str) -> AgentPolicy {
        parse_ok(&format!(
            "---\nversion: 1\nautonomy: {autonomy}\ncommands:\n  allow: {patterns}\n---\nBody\n"
        ))
    }

    // ----- Template ------------------------------------------------------

    #[test]
    fn template_parses_with_expected_policy_and_body() {
        let policy = parse_ok(INSTRUCTIONS_TEMPLATE);
        assert_eq!(policy.autonomy(), Autonomy::Confirm);
        assert_eq!(
            policy.tools().to_vec(),
            vec![AgentTool::ReadTerminal, AgentTool::RunCommand]
        );
        assert_eq!(
            policy.allow().to_vec(),
            strings(&[
                "show *",
                "display *",
                "get *",
                "ping *",
                "traceroute *",
                "ls *",
                "cat *"
            ])
        );
        assert_eq!(
            policy.ask().to_vec(),
            strings(&["set *", "edit *", "delete *"])
        );
        assert_eq!(
            policy.deny().to_vec(),
            strings(&[
                "commit *",
                "commit",
                "write memory",
                "rm *",
                "format *",
                "reload *",
                "reboot",
                "reboot *"
            ])
        );
        assert!(INSTRUCTIONS_TEMPLATE.starts_with("---\n"));
        assert!(INSTRUCTIONS_TEMPLATE.ends_with('\n'));
        assert!(policy.instructions().starts_with(
            "You are a network operations assistant working on the device in the attached\nsession. Inspect before you change anything, prefer read-only commands, and\nexplain each proposed change before running it. Do not commit or save\nconfiguration; the operator does that.\n"
        ));
        assert!(!policy.instructions().contains("```"));
    }

    #[test]
    fn template_example_rules_decide_as_documented() {
        use crate::agent_identity::Platform;
        let policy = parse_ok(INSTRUCTIONS_TEMPLATE);
        let show = EvaluationContext::with_platform(Platform::ShowCli);
        let display = EvaluationContext::with_platform(Platform::DisplayCli);
        let shell = EvaluationContext::with_platform(Platform::Shell);
        assert_eq!(
            policy.evaluate_command("show version", &show).verdict,
            Verdict::Allow
        );
        assert_eq!(
            policy.evaluate_command("display version", &display).verdict,
            Verdict::Allow
        );
        assert_eq!(
            policy.evaluate_command("ls -l", &shell).verdict,
            Verdict::Allow
        );
        assert_eq!(
            policy.evaluate_command("set hostname x", &show).verdict,
            Verdict::Ask
        );
        // The template denies both the bare word and the longer forms.
        assert_eq!(
            policy.evaluate("commit config"),
            CommandVerdict::Refuse(Refusal::Denied)
        );
        assert_eq!(
            policy.evaluate("commit"),
            CommandVerdict::Refuse(Refusal::Denied)
        );
        assert_eq!(
            policy.evaluate("reboot"),
            CommandVerdict::Refuse(Refusal::Denied)
        );
        assert_eq!(
            policy.evaluate("reboot now"),
            CommandVerdict::Refuse(Refusal::Denied)
        );
        assert_eq!(
            policy.evaluate("rm -rf /"),
            CommandVerdict::Refuse(Refusal::Denied)
        );
        // Explicit command deny wins over allow and capability rules.
        assert_eq!(
            policy.evaluate_command("show version", &show).verdict,
            Verdict::Allow
        );
        // Unknown platform can never auto-run, even for a read-only command.
        assert_eq!(
            policy
                .evaluate_command("show version", &EvaluationContext::default())
                .verdict,
            Verdict::Ask
        );
        // Smuggled compound command on an allowed prefix is refused.
        assert_eq!(
            policy.evaluate("cat /etc/hosts; rm -rf /"),
            CommandVerdict::Refuse(Refusal::CompoundSyntax)
        );
    }

    // ----- Valid parses --------------------------------------------------

    #[test]
    fn parses_full_example_with_mixed_list_forms_and_comments() {
        let markdown = "\
---
# leading comment
version: 1            # trailing comment
autonomy: 'confirm'  # single quoted
tools:
  - read_terminal
  - run_command
commands:
  allow: [\"show *\", 'display *, detail', get status]
  ask:
      - \"set *\"
      - edit *   # unquoted item with comment
  deny: [commit *, \"write memory\", 'erase startup-config']
---
Body line one.
Body line two with # not a comment.
";
        let policy = parse_ok(markdown);
        assert_eq!(policy.autonomy(), Autonomy::Confirm);
        assert_eq!(
            policy.tools().to_vec(),
            vec![AgentTool::ReadTerminal, AgentTool::RunCommand]
        );
        assert_eq!(
            policy.allow().to_vec(),
            strings(&["show *", "display *, detail", "get status"])
        );
        assert_eq!(policy.ask().to_vec(), strings(&["set *", "edit *"]));
        assert_eq!(
            policy.deny().to_vec(),
            strings(&["commit *", "write memory", "erase startup-config"])
        );
        assert_eq!(
            policy.instructions(),
            "Body line one.\nBody line two with # not a comment.\n"
        );
    }

    #[test]
    fn parse_accepts_crlf_line_endings() {
        let markdown = INSTRUCTIONS_TEMPLATE.replace('\n', "\r\n");
        let policy = parse_ok(&markdown);
        assert_eq!(policy.autonomy(), Autonomy::Confirm);
        assert_eq!(
            policy.tools().to_vec(),
            vec![AgentTool::ReadTerminal, AgentTool::RunCommand]
        );
        assert_eq!(
            policy.deny().to_vec().last().map(String::as_str),
            Some("reboot *")
        );
        assert!(
            policy
                .instructions()
                .starts_with("You are a network operations assistant")
        );
        assert!(
            policy
                .instructions()
                .ends_with("configuration; the operator does that.\r\n")
        );
    }

    #[test]
    fn parse_strips_utf8_bom() {
        let markdown = format!("\u{feff}{INSTRUCTIONS_TEMPLATE}");
        let policy = parse_ok(&markdown);
        assert_eq!(policy.autonomy(), Autonomy::Confirm);
        assert!(
            policy
                .instructions()
                .starts_with("You are a network operations assistant")
        );
    }

    #[test]
    fn parse_defaults_tools_when_key_is_absent() {
        let policy = parse_ok("---\nversion: 1\nautonomy: auto\n---\nBody\n");
        assert_eq!(policy.tools().to_vec(), vec![AgentTool::ReadTerminal]);
        assert!(policy.allow().is_empty());
        assert!(policy.ask().is_empty());
        assert!(policy.deny().is_empty());
        assert_eq!(policy.instructions(), "Body\n");
    }

    #[test]
    fn parse_defaults_command_lists_when_commands_is_absent() {
        let policy = parse_ok("---\nversion: 1\nautonomy: confirm\ntools: [run_command]\n---\n");
        assert_eq!(policy.tools().to_vec(), vec![AgentTool::RunCommand]);
        assert!(policy.allow().is_empty());
        assert!(policy.ask().is_empty());
        assert!(policy.deny().is_empty());
        assert_eq!(policy.instructions(), "");
    }

    #[test]
    fn parse_accepts_empty_inline_lists() {
        let policy = parse_ok(
            "---\nversion: 1\nautonomy: read-only\ntools: []\ncommands:\n  allow: []\n  ask: []\n  deny: []\n---\nBody\n",
        );
        assert!(policy.tools().is_empty());
        assert!(policy.allow().is_empty());
        assert!(policy.ask().is_empty());
        assert!(policy.deny().is_empty());
        assert_eq!(policy.autonomy(), Autonomy::ReadOnly);
    }

    #[test]
    fn parse_accepts_bare_empty_keys_as_empty_lists() {
        let policy = parse_ok(
            "---\nversion: 1\nautonomy: confirm\ntools:\ncommands:\n  allow:\n  ask:\n  deny:\n---\nBody\n",
        );
        assert!(policy.tools().is_empty());
        assert!(policy.allow().is_empty());
        assert!(policy.ask().is_empty());
        assert!(policy.deny().is_empty());
    }

    #[test]
    fn parse_accepts_commands_with_no_children() {
        let policy = parse_ok("---\nversion: 1\nautonomy: confirm\ncommands:\n---\nBody\n");
        assert!(policy.allow().is_empty());
        assert!(policy.ask().is_empty());
        assert!(policy.deny().is_empty());
        assert_eq!(policy.instructions(), "Body\n");
    }

    #[test]
    fn parse_accepts_block_lists_with_any_consistent_indent() {
        let markdown = "\
---
version: 1
autonomy: auto
tools:
   - run_command
commands:
 allow:
       - \"show *\"
       - \"display *\"
 deny:
      - \"reload *\"
---
Body
";
        let policy = parse_ok(markdown);
        assert_eq!(policy.tools().to_vec(), vec![AgentTool::RunCommand]);
        assert_eq!(policy.allow().to_vec(), strings(&["show *", "display *"]));
        assert_eq!(policy.deny().to_vec(), strings(&["reload *"]));
        assert!(policy.ask().is_empty());
    }

    #[test]
    fn parse_ignores_blank_and_comment_lines_between_block_items() {
        let markdown = "\
---
version: 1
autonomy: auto
commands:
  allow:
    # reads

    - \"show *\"
    # trailing comment line
  # writes
  ask:
    - \"set *\"
  deny:
    - \"commit *\"
#
---
Body
";
        let policy = parse_ok(markdown);
        assert_eq!(policy.allow().to_vec(), strings(&["show *"]));
        assert_eq!(policy.ask().to_vec(), strings(&["set *"]));
        assert_eq!(policy.deny().to_vec(), strings(&["commit *"]));
    }

    #[test]
    fn parse_keeps_hash_not_preceded_by_whitespace_and_inside_quotes() {
        let markdown = "\
---
version: 1
autonomy: auto
commands:
  allow:
    - \"show #\"
    - foo#bar
    - \"display *\" # trailing note
    - [x]
---
Body
";
        let policy = parse_ok(markdown);
        assert_eq!(
            policy.allow().to_vec(),
            strings(&["show #", "foo#bar", "display *", "[x]"])
        );
    }

    #[test]
    fn parse_trims_patterns_but_preserves_inner_spacing() {
        let markdown = "\
---
version: 1
autonomy: auto
commands:
  allow:
    - \"  show *  \"
    - 'say \"hi\"'
    - spaced   out
  ask: [\"  set *  \", 'tick # mark']
---
Body
";
        let policy = parse_ok(markdown);
        assert_eq!(
            policy.allow().to_vec(),
            strings(&["show *", "say \"hi\"", "spaced   out"])
        );
        assert_eq!(policy.ask().to_vec(), strings(&["set *", "tick # mark"]));
    }

    #[test]
    fn parse_accepts_quoted_scalar_values() {
        let policy = parse_ok(
            "---\nversion: \"1\"\nautonomy: 'auto'\ntools: ['read_terminal', \"run_command\"]\n---\nBody\n",
        );
        assert_eq!(policy.autonomy(), Autonomy::Auto);
        assert_eq!(
            policy.tools().to_vec(),
            vec![AgentTool::ReadTerminal, AgentTool::RunCommand]
        );
    }

    #[test]
    fn parse_preserves_tool_order() {
        let policy = parse_ok(
            "---\nversion: 1\nautonomy: auto\ntools: [run_command, read_terminal]\n---\nBody\n",
        );
        assert_eq!(
            policy.tools().to_vec(),
            vec![AgentTool::RunCommand, AgentTool::ReadTerminal]
        );
    }

    #[test]
    fn parse_preserves_instructions_body_verbatim() {
        let markdown = "---\nversion: 1\nautonomy: auto\n---\n\n# Heading\n\nKeep --- ? and # here.\n  indented\n";
        let policy = parse_ok(markdown);
        assert_eq!(
            policy.instructions(),
            "\n# Heading\n\nKeep --- ? and # here.\n  indented\n"
        );
    }

    #[test]
    fn parse_body_empty_when_file_ends_at_closing_delimiter() {
        let no_newline = parse_ok("---\nversion: 1\nautonomy: auto\n---");
        assert_eq!(no_newline.instructions(), "");
        let with_newline = parse_ok("---\nversion: 1\nautonomy: auto\n---\n");
        assert_eq!(with_newline.instructions(), "");
    }

    #[test]
    fn parse_delimiters_may_carry_surrounding_whitespace() {
        let policy = parse_ok("  ---  \nversion: 1\nautonomy: auto\n  ---  \nBody\n");
        assert_eq!(policy.instructions(), "Body\n");
    }

    #[test]
    fn parse_accepts_maximum_list_and_pattern_sizes() {
        let mut markdown = String::from("---\nversion: 1\nautonomy: auto\ncommands:\n  allow:\n");
        for _ in 0..MAX_PATTERNS_PER_LIST {
            markdown.push_str("    - \"show *\"\n");
        }
        markdown.push_str("---\nBody\n");
        let policy = parse_ok(&markdown);
        assert_eq!(policy.allow().len(), MAX_PATTERNS_PER_LIST);

        let long_pattern = "a".repeat(MAX_PATTERN_CHARS);
        let markdown = format!(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  allow: [\"{long_pattern}\"]\n---\nBody\n"
        );
        let policy = parse_ok(&markdown);
        assert_eq!(policy.allow()[0].chars().count(), MAX_PATTERN_CHARS);
    }

    #[test]
    fn duplicate_patterns_are_allowed() {
        let policy = allow_only("auto", "[\"show *\", \"show *\"]");
        assert_eq!(policy.allow().to_vec(), strings(&["show *", "show *"]));
    }

    // ----- Parse errors: file shape --------------------------------------

    #[test]
    fn error_when_opening_delimiter_is_missing() {
        let error = assert_err_line("version: 1\nautonomy: confirm\n---\nBody\n", Some(1));
        assert!(error.message.contains("'---'"));
    }

    #[test]
    fn error_when_file_is_empty() {
        let error = assert_err_line("", Some(1));
        assert!(error.message.contains("'---'"));
    }

    #[test]
    fn error_when_opening_delimiter_is_not_the_first_line() {
        assert_err_line("Intro\n---\nversion: 1\nautonomy: auto\n---\n", Some(1));
        assert_err_line("\n---\nversion: 1\nautonomy: auto\n---\n", Some(1));
    }

    #[test]
    fn error_when_closing_delimiter_is_missing() {
        let error = assert_err_line("---\nversion: 1\nautonomy: confirm\nBody\n", Some(1));
        assert!(error.message.contains("closing"));
    }

    #[test]
    fn error_when_file_exceeds_64_kib() {
        let base = "---\nversion: 1\nautonomy: auto\n---\n";
        let at_limit = format!("{base}{}", "x".repeat(MAX_FILE_BYTES - base.len()));
        let policy = parse_ok(&at_limit);
        assert_eq!(policy.instructions().len(), MAX_FILE_BYTES - base.len());

        let over = format!("{base}{}", "x".repeat(MAX_FILE_BYTES - base.len() + 1));
        let error = assert_err_line(&over, None);
        assert!(error.message.contains("64 KiB"));
    }

    #[test]
    fn error_when_frontmatter_exceeds_16_kib() {
        let head = "---\n";
        let known = "version: 1\nautonomy: auto\n";
        let tail = "---\nBody\n";
        let pad_total = MAX_FRONTMATTER_BYTES - known.len();

        let exact = format!("#{}\n", "x".repeat(pad_total - 2));
        assert_eq!(exact.len(), pad_total);
        let policy = parse_ok(&format!("{head}{known}{exact}{tail}"));
        assert_eq!(policy.autonomy(), Autonomy::Auto);
        assert_eq!(policy.instructions(), "Body\n");

        let over = format!("#{}\n", "x".repeat(pad_total - 1));
        let error = assert_err_line(&format!("{head}{known}{over}{tail}"), Some(1));
        assert!(error.message.contains("16 KiB"));
    }

    // ----- Parse errors: keys and structure ------------------------------

    #[test]
    fn error_on_unknown_top_level_key() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\nfoo: bar\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("Unknown key 'foo'"));
    }

    #[test]
    fn error_on_duplicate_top_level_key() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\nversion: 1\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("Duplicate key 'version'"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\nautonomy: confirm\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("Duplicate key 'autonomy'"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools: [read_terminal]\ntools: []\n---\nBody\n",
            Some(5),
        );
        assert!(error.message.contains("Duplicate key 'tools'"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  allow: [a]\ncommands:\n  ask: [b]\n---\nBody\n",
            Some(6),
        );
        assert!(error.message.contains("Duplicate key 'commands'"));
    }

    #[test]
    fn error_on_unknown_commands_child() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  permit: [\"show *\"]\n---\nBody\n",
            Some(5),
        );
        assert!(
            error
                .message
                .contains("Unknown key 'permit' under 'commands'")
        );
    }

    #[test]
    fn error_on_duplicate_commands_child() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  allow: [\"show *\"]\n  allow: [\"display *\"]\n---\nBody\n",
            Some(6),
        );
        assert!(
            error
                .message
                .contains("Duplicate key 'allow' under 'commands'")
        );
    }

    #[test]
    fn error_when_scalar_given_where_list_expected() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools: read_terminal\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("Expected a list"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools: \"read_terminal\"\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("Expected a list"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  allow: \"show *\"\n---\nBody\n",
            Some(5),
        );
        assert!(error.message.contains("Expected a list for 'allow'"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  deny: reboot\n---\nBody\n",
            Some(5),
        );
        assert!(error.message.contains("Expected a list for 'deny'"));
    }

    #[test]
    fn error_on_scalar_value_after_commands() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands: allow\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("'commands'"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands: [allow]\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("'commands'"));
    }

    #[test]
    fn error_on_scalar_key_given_a_list() {
        let error = assert_err_line("---\nversion: [1]\nautonomy: auto\n---\nBody\n", Some(2));
        assert!(error.message.contains("single value for 'version'"));

        let error = assert_err_line("---\nversion: 1\nautonomy: [auto]\n---\nBody\n", Some(3));
        assert!(error.message.contains("single value for 'autonomy'"));
    }

    #[test]
    fn error_on_invalid_key_syntax() {
        let error = assert_err_line("---\nversion 1\nautonomy: auto\n---\nBody\n", Some(2));
        assert!(error.message.contains("key: value"));

        let error = assert_err_line("---\nversion: 1\n: auto\n---\nBody\n", Some(3));
        assert!(error.message.contains("Missing key"));

        let error = assert_err_line("---\nversion: 1\nver sion: 1\n---\nBody\n", Some(3));
        assert!(error.message.contains("Invalid key"));
    }

    // ----- Parse errors: values ------------------------------------------

    #[test]
    fn error_on_bad_version() {
        let error = assert_err_line("---\nversion: 3\nautonomy: auto\n---\nBody\n", Some(2));
        assert!(error.message.contains("version 1 is expected"));

        let error = assert_err_line("---\nversion: abc\nautonomy: auto\n---\nBody\n", Some(2));
        assert!(error.message.contains("version 1 is expected"));

        let error = assert_err_line("---\nversion: 1.0\nautonomy: auto\n---\nBody\n", Some(2));
        assert!(error.message.contains("version 1 is expected"));
    }

    #[test]
    fn error_on_missing_or_empty_version() {
        let error = assert_err_line("---\nautonomy: auto\n---\nBody\n", None);
        assert!(error.message.contains("'version'"));

        let error = assert_err_line("---\nversion:\nautonomy: auto\n---\nBody\n", Some(2));
        assert!(error.message.contains("Missing value for 'version'"));

        let error = assert_err_line("---\nversion: \"\"\nautonomy: auto\n---\nBody\n", Some(2));
        assert!(error.message.contains("version 1 is expected"));
    }

    #[test]
    fn error_on_bad_autonomy() {
        let error = assert_err_line("---\nversion: 1\nautonomy: full\n---\nBody\n", Some(3));
        assert!(error.message.contains("Unknown autonomy 'full'"));
        assert!(error.message.contains("read-only"));
        assert!(error.message.contains("confirm"));
        assert!(error.message.contains("auto"));

        let error = assert_err_line("---\nversion: 1\nautonomy: Auto\n---\nBody\n", Some(3));
        assert!(error.message.contains("Unknown autonomy 'Auto'"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: \"confirm \"\n---\nBody\n",
            Some(3),
        );
        assert!(error.message.contains("Unknown autonomy"));
    }

    #[test]
    fn error_on_missing_or_empty_autonomy() {
        let error = assert_err_line("---\nversion: 1\n---\nBody\n", None);
        assert!(error.message.contains("'autonomy'"));

        let error = assert_err_line("---\nversion: 1\nautonomy:\n---\nBody\n", Some(3));
        assert!(error.message.contains("Missing value for 'autonomy'"));

        let error = assert_err_line("---\nversion: 1\nautonomy: \"\"\n---\nBody\n", Some(3));
        assert!(error.message.contains("Unknown autonomy"));
    }

    #[test]
    fn error_on_unknown_tool() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools: [read_terminal, write_file]\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("Unknown tool 'write_file'"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools:\n  - read_terminal\n  - shell\n---\nBody\n",
            Some(6),
        );
        assert!(error.message.contains("Unknown tool 'shell'"));
    }

    #[test]
    fn error_on_duplicate_tool() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools: [run_command, run_command]\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("Duplicate tool 'run_command'"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools:\n  - read_terminal\n  - read_terminal\n---\nBody\n",
            Some(6),
        );
        assert!(error.message.contains("Duplicate tool 'read_terminal'"));
    }

    #[test]
    fn error_on_empty_tool_name() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools: [\"\"]\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("Tool name must not be empty"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools:\n  -\n---\nBody\n",
            Some(5),
        );
        assert!(error.message.contains("Tool name must not be empty"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools: [\"   \"]\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("Unknown tool"));
    }

    // ----- Parse errors: indentation and lists ---------------------------

    #[test]
    fn error_on_tab_indentation() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\n\tfoo: bar\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("Tabs are not allowed"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n\tallow: [\"show *\"]\n---\nBody\n",
            Some(5),
        );
        assert!(error.message.contains("Tabs are not allowed"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  \tallow: [\"show *\"]\n---\nBody\n",
            Some(5),
        );
        assert!(error.message.contains("Tabs are not allowed"));
    }

    #[test]
    fn error_on_stray_top_level_indentation() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\n  tools: [read_terminal]\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("Unexpected indentation"));
    }

    #[test]
    fn error_on_inconsistent_block_list_indentation() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools:\n  - read_terminal\n    - run_command\n---\nBody\n",
            Some(6),
        );
        assert!(error.message.contains("Inconsistent indentation in list"));
    }

    #[test]
    fn error_on_stray_non_item_line_in_block_list() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  allow:\n    - \"show *\"\n    \"display *\"\n---\nBody\n",
            Some(7),
        );
        assert!(error.message.contains("list item starting with '-'"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools:\n  read_terminal\n---\nBody\n",
            Some(5),
        );
        assert!(error.message.contains("list item starting with '-'"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools:\n  -read_terminal\n---\nBody\n",
            Some(5),
        );
        assert!(error.message.contains("list item starting with '-'"));
    }

    #[test]
    fn error_on_inconsistent_commands_child_indentation() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  allow: [\"show *\"]\n    ask: [\"set *\"]\n---\nBody\n",
            Some(6),
        );
        assert!(
            error
                .message
                .contains("Inconsistent indentation under 'commands'")
        );

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  - item\n---\nBody\n",
            Some(5),
        );
        assert!(error.message.contains("key: value"));
    }

    #[test]
    fn error_on_malformed_inline_list() {
        for (markdown, line) in [
            (
                "---\nversion: 1\nautonomy: auto\ntools: [read_terminal, , run_command]\n---\nBody\n",
                4,
            ),
            (
                "---\nversion: 1\nautonomy: auto\ntools: [read_terminal, ]\n---\nBody\n",
                4,
            ),
            (
                "---\nversion: 1\nautonomy: auto\ncommands:\n  allow: [,]\n---\nBody\n",
                5,
            ),
            (
                "---\nversion: 1\nautonomy: auto\ncommands:\n  ask: [\"set *\", \"\"]\n---\nBody\n",
                5,
            ),
            (
                "---\nversion: 1\nautonomy: auto\ncommands:\n  allow: [\"set *]\n---\nBody\n",
                5,
            ),
        ] {
            let error = assert_err_line(markdown, Some(line));
            let mentions_list = error.message.contains("Inline list")
                || error.message.contains("Unterminated quoted string")
                || error.message.contains("Pattern must not be empty");
            assert!(
                mentions_list,
                "unexpected message for inline list error: {}",
                error.message
            );
        }
    }

    #[test]
    fn error_on_inline_list_missing_closing_bracket() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools: [read_terminal\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("']'"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools: [read_terminal] extra\n---\nBody\n",
            Some(4),
        );
        assert!(error.message.contains("']'"));
    }

    #[test]
    fn error_on_empty_pattern() {
        for (markdown, line) in [
            (
                "---\nversion: 1\nautonomy: auto\ncommands:\n  allow: [\"\"]\n---\nBody\n",
                5,
            ),
            (
                "---\nversion: 1\nautonomy: auto\ncommands:\n  ask: [\"set *\", \"  \"]\n---\nBody\n",
                5,
            ),
            (
                "---\nversion: 1\nautonomy: auto\ncommands:\n  deny:\n    - \"\"\n---\nBody\n",
                6,
            ),
            (
                "---\nversion: 1\nautonomy: auto\ncommands:\n  deny:\n    -\n---\nBody\n",
                6,
            ),
        ] {
            let error = assert_err_line(markdown, Some(line));
            assert!(error.message.contains("Pattern must not be empty"));
        }
    }

    #[test]
    fn error_on_control_character_in_pattern() {
        for control in ['\u{7}', '\u{1b}', '\t'] {
            let markdown = format!(
                "---\nversion: 1\nautonomy: auto\ncommands:\n  allow:\n    - \"show {control}version\"\n---\nBody\n"
            );
            let error = assert_err_line(&markdown, Some(6));
            assert!(
                error.message.contains("control characters"),
                "unexpected message: {}",
                error.message
            );
        }
    }

    #[test]
    fn error_on_too_many_patterns() {
        let mut markdown = String::from("---\nversion: 1\nautonomy: auto\ncommands:\n  allow:\n");
        for _ in 0..(MAX_PATTERNS_PER_LIST + 1) {
            markdown.push_str("    - \"show *\"\n");
        }
        markdown.push_str("---\nBody\n");
        // Line 6 is the first item; the 201st item sits on line 6 + 200.
        let error = assert_err_line(&markdown, Some(6 + MAX_PATTERNS_PER_LIST));
        assert!(error.message.contains("200 patterns"));
    }

    #[test]
    fn error_on_overlong_pattern() {
        let long = "a".repeat(MAX_PATTERN_CHARS + 1);
        let markdown = format!(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  allow:\n    - \"{long}\"\n---\nBody\n"
        );
        let error = assert_err_line(&markdown, Some(6));
        assert!(error.message.contains("200 characters"));

        let long = "a".repeat(MAX_PATTERN_CHARS + 1);
        let markdown = format!(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  ask: [\"set *\", \"{long}\"]\n---\nBody\n"
        );
        let error = assert_err_line(&markdown, Some(5));
        assert!(error.message.contains("200 characters"));
    }

    #[test]
    fn error_on_trailing_junk_after_quoted_scalar() {
        let error = assert_err_line(
            "---\nversion: 1\nautonomy: \"confirm\" extra\n---\nBody\n",
            Some(3),
        );
        assert!(error.message.contains("closing quote"));

        let error = assert_err_line("---\nversion: \"1\"x\nautonomy: auto\n---\nBody\n", Some(2));
        assert!(error.message.contains("closing quote"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  allow: [\"show *\" junk]\n---\nBody\n",
            Some(5),
        );
        assert!(error.message.contains("closing quote"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  allow:\n    - \"show *\" junk\n---\nBody\n",
            Some(6),
        );
        assert!(error.message.contains("closing quote"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  allow:\n    - \"show *\"#note\n---\nBody\n",
            Some(6),
        );
        assert!(error.message.contains("closing quote"));
    }

    #[test]
    fn error_on_unterminated_quoted_string() {
        let error = assert_err_line("---\nversion: 1\nautonomy: \"confirm\n---\nBody\n", Some(3));
        assert!(error.message.contains("Unterminated quoted string"));

        let error = assert_err_line("---\nversion: '1\nautonomy: auto\n---\nBody\n", Some(2));
        assert!(error.message.contains("Unterminated quoted string"));

        let error = assert_err_line(
            "---\nversion: 1\nautonomy: auto\ntools:\n  - \"read_terminal\n---\nBody\n",
            Some(5),
        );
        assert!(error.message.contains("Unterminated quoted string"));
    }

    // ----- Glob matching -------------------------------------------------

    #[test]
    fn glob_star_matches_any_run_including_empty() {
        assert!(glob_match("*", ""));
        assert!(glob_match("*", "show version"));
        assert!(glob_match("show *", "show "));
        assert!(glob_match("show *", "show version"));
        assert!(glob_match("show *", "show version detail"));
        assert!(glob_match("show*", "show"));
        assert!(glob_match("* version", "show version"));
        assert!(glob_match("show * *", "show version detail"));
        assert!(!glob_match("show *", "show"));
        assert!(!glob_match("show *", "display version"));
        assert!(glob_match("* *", "two words"));
        assert!(!glob_match("* *", "oneword"));
    }

    #[test]
    fn glob_question_matches_exactly_one_char() {
        assert!(glob_match("show ?ersion", "show version"));
        assert!(glob_match("show ?", "show v"));
        assert!(!glob_match("show ?", "show "));
        assert!(!glob_match("show ?", "show vv"));
        assert!(glob_match("???", "abc"));
        assert!(!glob_match("??", "abc"));
        assert!(glob_match("a?c", "abc"));
        assert!(glob_match("a?c", "a c"));
        assert!(glob_match("a?c", "a\\c"));
        assert!(!glob_match("a?c", "ac"));
    }

    #[test]
    fn glob_is_anchored_to_the_full_text() {
        assert!(glob_match("show version", "show version"));
        assert!(!glob_match("show", "show version"));
        assert!(!glob_match("show", "re show"));
        assert!(!glob_match("version", "show version"));
        assert!(!glob_match("how versio", "show version"));
    }

    #[test]
    fn glob_treats_every_other_character_literally() {
        assert!(glob_match("show [x]", "show [x]"));
        assert!(!glob_match("show [x]", "show x"));
        assert!(glob_match("[a-z]", "[a-z]"));
        assert!(!glob_match("[a-z]", "m"));
        assert!(glob_match("a\\c", "a\\c"));
        assert!(!glob_match("a\\c", "abc"));
        assert!(glob_match("a+b", "a+b"));
        assert!(!glob_match("a+b", "aab"));
        assert!(!glob_match("a+b", "ab"));
        assert!(glob_match("(x)", "(x)"));
        assert!(glob_match("a.b", "a.b"));
        assert!(!glob_match("a.b", "axb"));
        assert!(glob_match("path/to/*", "path/to/file"));
        // The star may match an empty run, so the trailing slash is enough.
        assert!(glob_match("path/to/*", "path/to/"));
        assert!(!glob_match("path/to/", "path/to/file"));
        assert!(glob_match("show version;", "show version;"));
    }

    #[test]
    fn glob_matching_is_case_insensitive_in_both_directions() {
        assert!(glob_match("show *", "SHOW VERSION"));
        assert!(glob_match("SHOW VERSION", "show version"));
        assert!(glob_match("Show Version", "sHoW vErSiOn"));
        assert!(glob_match("a?c", "AbC"));
        assert!(!glob_match("show *", "DISPLAY VERSION"));
    }

    #[test]
    fn glob_handles_many_stars_without_exponential_backtracking() {
        let pattern = "*a*a*a*a*a*a*a*a*b";
        let matching = format!("{}b", "a".repeat(400));
        assert!(glob_match(pattern, &matching));
        let non_matching = "a".repeat(400);
        assert!(!glob_match(pattern, &non_matching));
    }

    // ----- Evaluation: normalisation and invalid commands ----------------

    #[test]
    fn evaluate_normalises_surrounding_and_repeated_whitespace() {
        let policy = allow_only("auto", "[\"show version\"]");
        assert_eq!(policy.evaluate("show version"), CommandVerdict::Allow);
        assert_eq!(
            policy.evaluate("   show    version   "),
            CommandVerdict::Allow
        );
        assert_eq!(
            policy.evaluate("show\u{00A0}\u{00A0}version"),
            CommandVerdict::Allow
        );
        assert_eq!(
            policy.evaluate("\u{00A0}show version\u{00A0}"),
            CommandVerdict::Allow
        );
        // Tabs and newlines are control characters, rejected before normalising.
        assert_eq!(
            policy.evaluate("show\tversion"),
            CommandVerdict::Refuse(Refusal::InvalidCommand)
        );
        assert_eq!(
            policy.evaluate("show\nversion"),
            CommandVerdict::Refuse(Refusal::InvalidCommand)
        );
    }

    #[test]
    fn evaluate_matches_command_case_insensitively() {
        let policy = allow_only("auto", "[\"SHOW Version\"]");
        assert_eq!(policy.evaluate("show version"), CommandVerdict::Allow);
        assert_eq!(
            policy.evaluate("  SHOW    VERSION  "),
            CommandVerdict::Allow
        );
        assert_eq!(
            policy.evaluate("display version"),
            CommandVerdict::Refuse(Refusal::Unmatched)
        );
    }

    #[test]
    fn evaluate_rejects_invalid_commands() {
        let policy = allow_only("auto", "[\"*\"]");
        assert_eq!(
            policy.evaluate(""),
            CommandVerdict::Refuse(Refusal::InvalidCommand)
        );
        assert_eq!(
            policy.evaluate("   "),
            CommandVerdict::Refuse(Refusal::InvalidCommand)
        );
        assert_eq!(
            policy.evaluate("\u{00A0}\u{2003}"),
            CommandVerdict::Refuse(Refusal::InvalidCommand)
        );

        for control in [
            '\u{0}', '\u{1}', '\u{7}', '\t', '\n', '\r', '\u{1b}', '\u{7f}',
        ] {
            let command = format!("show{control}version");
            assert_eq!(
                policy.evaluate(&command),
                CommandVerdict::Refuse(Refusal::InvalidCommand),
                "control {control:?}"
            );
        }

        // Control characters are rejected before any deny rule is considered.
        let deny_policy = parse_ok(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  deny: [\"commit *\"]\n---\nBody\n",
        );
        assert_eq!(
            deny_policy.evaluate("commit\tnow"),
            CommandVerdict::Refuse(Refusal::InvalidCommand)
        );
        assert_eq!(
            deny_policy.evaluate("commit now"),
            CommandVerdict::Refuse(Refusal::Denied)
        );
    }

    #[test]
    fn evaluate_enforces_the_command_length_limit() {
        let policy = allow_only("auto", "[\"*\"]");
        let at_limit = format!("show {}", "a".repeat(MAX_COMMAND_CHARS - 5));
        assert_eq!(at_limit.chars().count(), MAX_COMMAND_CHARS);
        assert_eq!(policy.evaluate(&at_limit), CommandVerdict::Allow);

        let over_limit = format!("show {}", "a".repeat(MAX_COMMAND_CHARS - 4));
        assert_eq!(over_limit.chars().count(), MAX_COMMAND_CHARS + 1);
        assert_eq!(
            policy.evaluate(&over_limit),
            CommandVerdict::Refuse(Refusal::InvalidCommand)
        );

        // The limit is counted in characters, not bytes.
        let multibyte = "\u{e9}".repeat(MAX_COMMAND_CHARS);
        assert_eq!(multibyte.chars().count(), MAX_COMMAND_CHARS);
        assert_eq!(policy.evaluate(&multibyte), CommandVerdict::Allow);
        let multibyte_over = "\u{e9}".repeat(MAX_COMMAND_CHARS + 1);
        assert_eq!(
            policy.evaluate(&multibyte_over),
            CommandVerdict::Refuse(Refusal::InvalidCommand)
        );
    }

    #[test]
    fn normalize_command_trims_and_collapses_whitespace() {
        assert_eq!(
            normalize_command("show version"),
            Some("show version".to_string())
        );
        assert_eq!(
            normalize_command("   show    version   "),
            Some("show version".to_string())
        );
        assert_eq!(
            normalize_command("show\u{00A0}\u{00A0}version"),
            Some("show version".to_string())
        );
        assert_eq!(
            normalize_command("  show   run  |  include bgp  "),
            Some("show run | include bgp".to_string())
        );
    }

    #[test]
    fn normalize_command_rejects_empty_oversize_and_control_characters() {
        assert_eq!(normalize_command(""), None);
        assert_eq!(normalize_command("   "), None);
        assert_eq!(normalize_command("\u{00A0}\u{2003}"), None);

        let at_limit = "a".repeat(MAX_COMMAND_CHARS);
        assert_eq!(normalize_command(&at_limit), Some(at_limit.clone()));
        let over = "a".repeat(MAX_COMMAND_CHARS + 1);
        assert_eq!(normalize_command(&over), None);

        for control in [
            '\u{0}', '\u{1}', '\u{7}', '\t', '\n', '\r', '\u{1b}', '\u{7f}',
        ] {
            let command = format!("show{control}version");
            assert_eq!(normalize_command(&command), None, "control {control:?}");
        }
    }

    // ----- Evaluation: decision table and precedence ---------------------

    #[test]
    fn decision_table_covers_every_autonomy_and_match_kind() {
        let cases: [(&str, CommandVerdict, CommandVerdict, CommandVerdict); 4] = [
            (
                "commit config",
                CommandVerdict::Refuse(Refusal::Denied),
                CommandVerdict::Refuse(Refusal::Denied),
                CommandVerdict::Refuse(Refusal::Denied),
            ),
            (
                "set hostname x",
                CommandVerdict::Refuse(Refusal::AskNotAllowed),
                CommandVerdict::Ask,
                CommandVerdict::Ask,
            ),
            (
                "show version",
                CommandVerdict::Allow,
                CommandVerdict::Allow,
                CommandVerdict::Allow,
            ),
            (
                "frobnicate",
                CommandVerdict::Refuse(Refusal::Unmatched),
                CommandVerdict::Ask,
                CommandVerdict::Refuse(Refusal::Unmatched),
            ),
        ];
        let read_only = decision_policy("read-only");
        let confirm = decision_policy("confirm");
        let auto = decision_policy("auto");
        assert_eq!(read_only.autonomy(), Autonomy::ReadOnly);
        assert_eq!(confirm.autonomy(), Autonomy::Confirm);
        assert_eq!(auto.autonomy(), Autonomy::Auto);

        for (command, expected_read_only, expected_confirm, expected_auto) in cases {
            assert_eq!(
                read_only.evaluate(command),
                expected_read_only,
                "read-only / {command}"
            );
            assert_eq!(
                confirm.evaluate(command),
                expected_confirm,
                "confirm / {command}"
            );
            assert_eq!(auto.evaluate(command), expected_auto, "auto / {command}");
        }
    }

    #[test]
    fn deny_wins_over_allow_and_ask_in_every_mode() {
        for autonomy in ["read-only", "confirm", "auto"] {
            let policy = parse_ok(&format!(
                "---\nversion: 1\nautonomy: {autonomy}\ncommands:\n  allow: [\"show *\", \"set *\"]\n  ask: [\"show secrets *\", \"set *\"]\n  deny: [\"show secrets *\", \"set *\"]\n---\nBody\n"
            ));
            assert_eq!(
                policy.evaluate("show secrets list"),
                CommandVerdict::Refuse(Refusal::Denied),
                "deny over ask and allow / {autonomy}"
            );
            assert_eq!(
                policy.evaluate("set x"),
                CommandVerdict::Refuse(Refusal::Denied),
                "deny over ask / {autonomy}"
            );
            assert_eq!(
                policy.evaluate("show version"),
                CommandVerdict::Allow,
                "allow still works / {autonomy}"
            );
        }
    }

    #[test]
    fn deny_matches_with_guard_characters_without_the_guard_check() {
        let policy = parse_ok(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  allow: [\"show *\"]\n  deny: [\"show * | *\"]\n---\nBody\n",
        );
        assert_eq!(
            policy.evaluate("show run | include bgp"),
            CommandVerdict::Refuse(Refusal::Denied)
        );
    }

    // ----- Evaluation: compound-command guard ----------------------------

    #[test]
    fn guard_accepts_pipeline_when_pattern_contains_the_pipe() {
        let policy = allow_only("confirm", "[\"show * | include *\"]");
        assert_eq!(
            policy.evaluate("show run | include bgp"),
            CommandVerdict::Allow
        );
        assert_eq!(
            policy.evaluate("show running   |   include bgp"),
            CommandVerdict::Allow
        );

        let plain = allow_only("confirm", "[\"show *\"]");
        assert_eq!(
            plain.evaluate("show run | include bgp"),
            CommandVerdict::Refuse(Refusal::CompoundSyntax)
        );
    }

    #[test]
    fn guard_refuses_semicolon_smuggling_on_allow_pattern() {
        let policy = parse_ok(
            "---\nversion: 1\nautonomy: auto\ncommands:\n  allow: [\"cat *\"]\n  deny: [\"rm *\"]\n---\nBody\n",
        );
        assert_eq!(policy.evaluate("cat /etc/hosts"), CommandVerdict::Allow);
        assert_eq!(
            policy.evaluate("cat /etc/hosts; rm -rf /"),
            CommandVerdict::Refuse(Refusal::CompoundSyntax)
        );
        assert_eq!(
            policy.evaluate("cat /etc/hosts && rm -rf /"),
            CommandVerdict::Refuse(Refusal::CompoundSyntax)
        );
        assert_eq!(
            policy.evaluate("cat $(rm -rf /)"),
            CommandVerdict::Refuse(Refusal::CompoundSyntax)
        );
        assert_eq!(
            policy.evaluate("cat /etc/hosts > /tmp/out"),
            CommandVerdict::Refuse(Refusal::CompoundSyntax)
        );
        assert_eq!(
            policy.evaluate("cat `reboot`"),
            CommandVerdict::Refuse(Refusal::CompoundSyntax)
        );
    }

    #[test]
    fn guard_requires_literal_presence_for_every_guard_character() {
        for guard in GUARD_CHARS {
            let with = allow_only("auto", &format!("[\"run * {guard} *\"]"));
            let command = format!("run x {guard} y");
            assert_eq!(
                with.evaluate(&command),
                CommandVerdict::Allow,
                "guard {guard:?} present in pattern"
            );

            let without = allow_only("auto", "[\"run *\"]");
            assert_eq!(
                without.evaluate(&command),
                CommandVerdict::Refuse(Refusal::CompoundSyntax),
                "guard {guard:?} absent from pattern"
            );
        }
    }

    #[test]
    fn guard_refuses_when_a_second_guard_character_is_missing_from_pattern() {
        let policy = allow_only("auto", "[\"show * | include *\"]");
        assert_eq!(
            policy.evaluate("show run | include bgp"),
            CommandVerdict::Allow
        );
        for command in [
            "show run | include bgp; x",
            "show run | include bgp && x",
            "show run | include $(x)",
            "show run > file | include bgp",
            "show run | include `x`",
            "show run < file | include bgp",
            "show run | include (x)",
        ] {
            assert_eq!(
                policy.evaluate(command),
                CommandVerdict::Refuse(Refusal::CompoundSyntax),
                "{command}"
            );
        }
    }

    #[test]
    fn guard_uses_the_normalised_command() {
        // Whitespace runs collapse, so a padded guard character is still seen.
        let pattern_with_guard = allow_only("auto", "[\"show * ; *\"]");
        assert_eq!(
            pattern_with_guard.evaluate("show version ; reboot"),
            CommandVerdict::Allow
        );
        // Without a space before the guard, the pattern does not match at all.
        let no_space = allow_only("auto", "[\"show * ; *\"]");
        assert_eq!(
            no_space.evaluate("show version; reboot"),
            CommandVerdict::Refuse(Refusal::Unmatched)
        );
        // "show version ;  reboot" normalises to a single space and matches.
        assert_eq!(
            pattern_with_guard.evaluate("show   version   ;   reboot"),
            CommandVerdict::Allow
        );
    }

    #[test]
    fn ask_match_failing_the_guard_is_refused_as_compound_syntax() {
        for autonomy in ["read-only", "confirm", "auto"] {
            let policy = parse_ok(&format!(
                "---\nversion: 1\nautonomy: {autonomy}\ncommands:\n  ask: [\"set *\"]\n---\nBody\n"
            ));
            assert_eq!(
                policy.evaluate("set x; y"),
                CommandVerdict::Refuse(Refusal::CompoundSyntax),
                "failing ask guard / {autonomy}"
            );
            assert_eq!(
                policy.evaluate("set x | y"),
                CommandVerdict::Refuse(Refusal::CompoundSyntax),
                "failing ask guard / {autonomy}"
            );
        }
    }

    #[test]
    fn ask_pattern_with_literal_guard_asks_in_confirm_and_auto() {
        for autonomy in ["confirm", "auto"] {
            let policy = parse_ok(&format!(
                "---\nversion: 1\nautonomy: {autonomy}\ncommands:\n  ask: [\"set *; *\"]\n---\nBody\n"
            ));
            assert_eq!(policy.evaluate("set x; y"), CommandVerdict::Ask);
            assert_eq!(policy.evaluate("set x; y; z"), CommandVerdict::Ask);
            // A pipe is not permitted by this pattern's literal characters.
            assert_eq!(
                policy.evaluate("set x; y | z"),
                CommandVerdict::Refuse(Refusal::CompoundSyntax)
            );
            // Without a semicolon the pattern does not match at all, so the
            // command is unmatched rather than compound syntax.
            assert_eq!(
                policy.evaluate("set x | y"),
                if autonomy == "confirm" {
                    CommandVerdict::Ask
                } else {
                    CommandVerdict::Refuse(Refusal::Unmatched)
                }
            );
        }
        let read_only = parse_ok(
            "---\nversion: 1\nautonomy: read-only\ncommands:\n  ask: [\"set *; *\"]\n---\nBody\n",
        );
        assert_eq!(
            read_only.evaluate("set x; y"),
            CommandVerdict::Refuse(Refusal::AskNotAllowed)
        );
    }

    #[test]
    fn ask_precedence_blocks_allow_even_when_the_ask_pattern_fails_the_guard() {
        let policy = parse_ok(
            "---\nversion: 1\nautonomy: confirm\ncommands:\n  allow: [\"show * | include *\"]\n  ask: [\"show *\"]\n---\nBody\n",
        );
        // The ask pattern matches first and fails the guard; the allow pattern
        // is never consulted.
        assert_eq!(
            policy.evaluate("show run | include bgp"),
            CommandVerdict::Refuse(Refusal::CompoundSyntax)
        );
        // Both match and pass the guard: ask wins over allow.
        assert_eq!(policy.evaluate("show version"), CommandVerdict::Ask);
    }

    #[test]
    fn allow_uses_any_matching_pattern_that_passes_the_guard() {
        let policy = allow_only("auto", "[\"show *\", \"show * | include *\"]");
        // "show *" matches but fails the guard; the second pattern passes.
        assert_eq!(
            policy.evaluate("show run | include bgp"),
            CommandVerdict::Allow
        );
        // Both fail the guard.
        assert_eq!(
            policy.evaluate("show run; reboot | include bgp"),
            CommandVerdict::Refuse(Refusal::CompoundSyntax)
        );
    }

    #[test]
    fn ask_uses_any_matching_pattern_that_passes_the_guard() {
        let policy = parse_ok(
            "---\nversion: 1\nautonomy: confirm\ncommands:\n  ask: [\"set *\", \"set * | *\"]\n---\nBody\n",
        );
        assert_eq!(policy.evaluate("set x | y"), CommandVerdict::Ask);
        assert_eq!(
            policy.evaluate("set x | y; z"),
            CommandVerdict::Refuse(Refusal::CompoundSyntax)
        );
    }

    #[test]
    fn unmatched_commands_with_guard_characters_still_ask_in_confirm_mode() {
        let confirm = allow_only("confirm", "[\"show *\"]");
        let auto = allow_only("auto", "[\"show *\"]");
        let read_only = allow_only("read-only", "[\"show *\"]");
        for command in [
            "frobnicate; now",
            "frobnicate | now",
            "frobnicate && now",
            "frobnicate $(now)",
            "frobnicate `now`",
            "frobnicate > now",
        ] {
            assert_eq!(
                confirm.evaluate(command),
                CommandVerdict::Ask,
                "confirm / {command}"
            );
            assert_eq!(
                auto.evaluate(command),
                CommandVerdict::Refuse(Refusal::Unmatched),
                "auto / {command}"
            );
            assert_eq!(
                read_only.evaluate(command),
                CommandVerdict::Refuse(Refusal::Unmatched),
                "read-only / {command}"
            );
        }
    }

    #[test]
    fn read_only_allows_only_patterns_that_pass_the_guard() {
        let policy = allow_only("read-only", "[\"show *\"]");
        assert_eq!(policy.evaluate("show version"), CommandVerdict::Allow);
        assert_eq!(
            policy.evaluate("show version; reboot"),
            CommandVerdict::Refuse(Refusal::CompoundSyntax)
        );
        assert_eq!(
            policy.evaluate("set hostname x"),
            CommandVerdict::Refuse(Refusal::Unmatched)
        );
    }

    #[test]
    fn policy_with_no_rules_is_unmatched_everywhere() {
        let read_only = parse_ok("---\nversion: 1\nautonomy: read-only\n---\nBody\n");
        let confirm = parse_ok("---\nversion: 1\nautonomy: confirm\n---\nBody\n");
        let auto = parse_ok("---\nversion: 1\nautonomy: auto\n---\nBody\n");
        assert_eq!(
            read_only.evaluate("show version"),
            CommandVerdict::Refuse(Refusal::Unmatched)
        );
        assert_eq!(confirm.evaluate("show version"), CommandVerdict::Ask);
        assert_eq!(
            auto.evaluate("show version"),
            CommandVerdict::Refuse(Refusal::Unmatched)
        );
    }

    // ----- Public helpers ------------------------------------------------

    #[test]
    fn every_refusal_has_a_non_empty_reason() {
        let refusals = [
            Refusal::InvalidCommand,
            Refusal::Denied,
            Refusal::CompoundSyntax,
            Refusal::AskNotAllowed,
            Refusal::Unmatched,
        ];
        for refusal in refusals {
            let reason = refusal.reason();
            assert!(!reason.is_empty(), "{refusal:?}");
            assert!(reason.ends_with('.'), "{refusal:?}");
            assert!(
                reason.chars().next().is_some_and(char::is_uppercase),
                "{refusal:?}"
            );
        }
        assert_ne!(Refusal::Denied.reason(), Refusal::Unmatched.reason());
        assert_ne!(Refusal::CompoundSyntax.reason(), Refusal::Denied.reason());
        assert_ne!(Refusal::AskNotAllowed.reason(), Refusal::Unmatched.reason());
        assert_ne!(
            Refusal::InvalidCommand.reason(),
            Refusal::CompoundSyntax.reason()
        );
    }

    #[test]
    fn enums_report_stable_string_names() {
        assert_eq!(Autonomy::ReadOnly.as_str(), "read-only");
        assert_eq!(Autonomy::Confirm.as_str(), "confirm");
        assert_eq!(Autonomy::Auto.as_str(), "auto");
        assert_eq!(AgentTool::ReadTerminal.as_str(), "read_terminal");
        assert_eq!(AgentTool::DeviceIdentity.as_str(), "device_identity");
        assert_eq!(AgentTool::RunCommand.as_str(), "run_command");
    }

    #[test]
    fn policy_error_display_includes_line_when_present() {
        let with_line = PolicyError {
            line: Some(4),
            message: "Unknown key 'foo'.".to_string(),
        };
        assert_eq!(with_line.to_string(), "Line 4: Unknown key 'foo'.");

        let without_line = PolicyError {
            line: None,
            message: "Missing required 'version' field.".to_string(),
        };
        assert_eq!(
            without_line.to_string(),
            "Missing required 'version' field."
        );
    }
}
