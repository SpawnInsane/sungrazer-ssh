//! Local AI agent usage accounting and key-budget snapshots.
//!
//! Response usage, costs and rate-limit headers are metered per profile into
//! turn, conversation, app-session, UTC day and UTC month totals. Day and
//! month totals are persisted in a small, bounded, non-secret JSON file
//! (`agent-usage.json`) with atomic replacement. Turn, conversation and
//! session totals live in memory for the lifetime of the app.
//!
//! Key-budget refreshes are limited to exact supported preset endpoints,
//! cached with a TTL, bypassed only by an explicit manual refresh, and sent
//! without redirects.

use crate::agent::{AgentState, ProviderProfile};
use crate::agent_provider::{self, CompletionUsage, KeyBudget, RateLimits, UsageWindow};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;
use uuid::Uuid;

const USAGE_FILE_NAME: &str = "agent-usage.json";
const DOCUMENT_VERSION: u32 = 1;
const MAX_STORED_PROFILES: usize = 128;
const MAX_USAGE_FILE_BYTES: u64 = 256 * 1024;
/// How long a key-budget snapshot is reused before another automatic fetch.
pub(crate) const KEY_BUDGET_TTL_MS: i64 = 5 * 60 * 1000;
const LOG_TARGET: &str = "agent";

/// One set of metered totals. Missing token or cost data stays `None` rather
/// than being estimated locally.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UsageTotals {
    pub(crate) requests: u64,
    pub(crate) tools: u64,
    pub(crate) input_tokens: Option<u64>,
    pub(crate) output_tokens: Option<u64>,
    pub(crate) cached_tokens: Option<u64>,
    pub(crate) cost_usd: Option<f64>,
    pub(crate) estimated: bool,
}

/// The IPC view returned by `agent_usage`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AgentUsageView {
    pub(crate) profile_id: String,
    pub(crate) provider: String,
    pub(crate) model: String,
    pub(crate) updated_at_ms: Option<i64>,
    pub(crate) remaining_usd: Option<f64>,
    pub(crate) limit_usd: Option<f64>,
    pub(crate) requests_remaining: Option<u64>,
    pub(crate) requests_limit: Option<u64>,
    pub(crate) tokens_remaining: Option<u64>,
    pub(crate) tokens_limit: Option<u64>,
    pub(crate) requests_reset_ms: Option<i64>,
    pub(crate) tokens_reset_ms: Option<i64>,
    pub(crate) turn: UsageTotals,
    pub(crate) conversation: UsageTotals,
    pub(crate) session: UsageTotals,
    pub(crate) day: UsageTotals,
    pub(crate) month: UsageTotals,
    pub(crate) windows: Vec<UsageWindow>,
}

/// Scope selectors exposed for a later spending gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum UsageScope {
    Turn,
    Conversation,
    Session,
    Day,
    Month,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredProfileUsage {
    #[serde(default)]
    day: String,
    #[serde(default)]
    day_totals: UsageTotals,
    #[serde(default)]
    month: String,
    #[serde(default)]
    month_totals: UsageTotals,
    #[serde(default)]
    updated_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UsageDocument {
    version: u32,
    #[serde(default)]
    profiles: BTreeMap<String, StoredProfileUsage>,
}

impl Default for UsageDocument {
    fn default() -> Self {
        Self {
            version: DOCUMENT_VERSION,
            profiles: BTreeMap::new(),
        }
    }
}

#[derive(Default)]
struct BudgetCache {
    fetched_at_ms: Option<i64>,
    last_attempt_ms: Option<i64>,
    remaining_usd: Option<f64>,
    limit_usd: Option<f64>,
    windows: Vec<UsageWindow>,
}

struct UsageState {
    document: UsageDocument,
    sessions: HashMap<Uuid, UsageTotals>,
    conversations: HashMap<(Uuid, Uuid), UsageTotals>,
    turns: HashMap<(Uuid, Uuid), UsageTotals>,
    rate_limits: HashMap<Uuid, RateLimits>,
    budgets: HashMap<Uuid, BudgetCache>,
}

/// Thread-safe usage tracker owned by [`AgentState`].
pub(crate) struct UsageTracker {
    directory: PathBuf,
    path: PathBuf,
    state: Mutex<UsageState>,
}

impl UsageTracker {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self::new_at(directory, now_epoch_ms())
    }

    fn new_at(directory: PathBuf, now_ms: i64) -> Self {
        let path = directory.join(USAGE_FILE_NAME);
        let mut document = load_document(&path);
        normalize_document(&mut document, now_ms);
        prune_document(&mut document);
        Self {
            directory,
            path,
            state: Mutex::new(UsageState {
                document,
                sessions: HashMap::new(),
                conversations: HashMap::new(),
                turns: HashMap::new(),
                rate_limits: HashMap::new(),
                budgets: HashMap::new(),
            }),
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, UsageState>, String> {
        self.state
            .lock()
            .map_err(|_| "Could not access the AI agent usage accounting.".to_string())
    }

    /// Reset the turn totals for a new turn in this profile/conversation.
    pub(crate) fn begin_turn(&self, profile: Uuid, thread_id: Uuid) -> Result<(), String> {
        let mut state = self.lock()?;
        state.turns.remove(&(profile, thread_id));
        Ok(())
    }

    /// Drop a conversation's in-memory conversation and turn totals.
    pub(crate) fn conversation_reset(&self, thread_id: Uuid) -> Result<(), String> {
        let mut state = self.lock()?;
        state
            .conversations
            .retain(|(_, thread), _| *thread != thread_id);
        state.turns.retain(|(_, thread), _| *thread != thread_id);
        Ok(())
    }

    /// Record one provider request, including failed or malformed replies.
    pub(crate) fn record_model(
        &self,
        profile: &ProviderProfile,
        thread_id: Uuid,
        usage: &CompletionUsage,
        rate_limits: &RateLimits,
        now_ms: i64,
    ) -> Result<(), String> {
        let mut state = self.lock()?;
        normalize_document(&mut state.document, now_ms);
        let profile_id = profile.id;
        if rate_limits != &RateLimits::default() {
            state
                .rate_limits
                .entry(profile_id)
                .or_default()
                .merge_from(rate_limits);
        }
        add_usage(
            state.turns.entry((profile_id, thread_id)).or_default(),
            usage,
        );
        add_usage(
            state
                .conversations
                .entry((profile_id, thread_id))
                .or_default(),
            usage,
        );
        add_usage(state.sessions.entry(profile_id).or_default(), usage);
        let stored = ensure_profile(&mut state.document, profile_id, now_ms);
        add_usage(&mut stored.day_totals, usage);
        add_usage(&mut stored.month_totals, usage);
        touch(stored, now_ms);
        self.persist_locked(&mut state)
    }

    /// Record one tool call, including refused, failed or unknown tool calls.
    pub(crate) fn record_tool(
        &self,
        profile: Uuid,
        thread_id: Uuid,
        now_ms: i64,
    ) -> Result<(), String> {
        let mut state = self.lock()?;
        normalize_document(&mut state.document, now_ms);
        add_tool(state.turns.entry((profile, thread_id)).or_default());
        add_tool(state.conversations.entry((profile, thread_id)).or_default());
        add_tool(state.sessions.entry(profile).or_default());
        let stored = ensure_profile(&mut state.document, profile, now_ms);
        add_tool(&mut stored.day_totals);
        add_tool(&mut stored.month_totals);
        touch(stored, now_ms);
        self.persist_locked(&mut state)
    }

    /// Store a successful key-budget response and its fetch time.
    pub(crate) fn record_budget(
        &self,
        profile: Uuid,
        budget: KeyBudget,
        now_ms: i64,
    ) -> Result<(), String> {
        let mut state = self.lock()?;
        let entry = state.budgets.entry(profile).or_default();
        entry.fetched_at_ms = Some(now_ms);
        entry.last_attempt_ms = Some(now_ms);
        entry.remaining_usd = budget.remaining_usd;
        entry.limit_usd = budget.limit_usd;
        entry.windows = budget.windows;
        Ok(())
    }

    /// Remember a failed budget attempt without discarding the last snapshot.
    pub(crate) fn note_budget_attempt(&self, profile: Uuid, now_ms: i64) -> Result<(), String> {
        let mut state = self.lock()?;
        let entry = state.budgets.entry(profile).or_default();
        entry.last_attempt_ms = Some(now_ms);
        Ok(())
    }

    /// Whether the active profile's budget endpoint should be fetched. A
    /// manual refresh always bypasses the TTL; unsupported profiles never
    /// fetch.
    pub(crate) fn needs_budget_refresh(
        &self,
        profile: &ProviderProfile,
        refresh: bool,
        now_ms: i64,
    ) -> bool {
        if agent_provider::key_budget_url(profile).is_none() {
            return false;
        }
        if refresh {
            return true;
        }
        let Ok(state) = self.lock() else {
            return false;
        };
        match state.budgets.get(&profile.id) {
            Some(cache) => {
                let last = cache
                    .last_attempt_ms
                    .or(cache.fetched_at_ms)
                    .unwrap_or(i64::MIN);
                now_ms.saturating_sub(last) >= KEY_BUDGET_TTL_MS
            }
            None => true,
        }
    }

    /// Build the active profile's view. `thread_id` selects the conversation
    /// and turn totals; without one both totals are zero.
    pub(crate) fn view(
        &self,
        profile: &ProviderProfile,
        thread_id: Option<Uuid>,
        now_ms: i64,
    ) -> Result<AgentUsageView, String> {
        let mut state = self.lock()?;
        normalize_document(&mut state.document, now_ms);
        let stored = state
            .document
            .profiles
            .get(&profile.id.to_string())
            .cloned()
            .unwrap_or_default();
        let session = state.sessions.get(&profile.id).cloned().unwrap_or_default();
        let conversation = thread_id
            .and_then(|thread| state.conversations.get(&(profile.id, thread)).cloned())
            .unwrap_or_default();
        let turn = thread_id
            .and_then(|thread| state.turns.get(&(profile.id, thread)).cloned())
            .unwrap_or_default();
        let rate = state
            .rate_limits
            .get(&profile.id)
            .cloned()
            .unwrap_or_default();
        let budget = state.budgets.get(&profile.id);
        let budget_updated = budget.and_then(|cache| cache.fetched_at_ms);
        let updated_at_ms = match (stored.updated_at_ms, budget_updated) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let (remaining_usd, limit_usd, windows) = match budget {
            Some(cache) => (cache.remaining_usd, cache.limit_usd, cache.windows.clone()),
            None => (None, None, Vec::new()),
        };
        Ok(AgentUsageView {
            profile_id: profile.id.to_string(),
            provider: agent_provider::provider_name(profile).to_owned(),
            model: profile.model.clone(),
            updated_at_ms,
            remaining_usd,
            limit_usd,
            requests_remaining: rate.requests_remaining,
            requests_limit: rate.requests_limit,
            tokens_remaining: rate.tokens_remaining,
            tokens_limit: rate.tokens_limit,
            requests_reset_ms: rate.requests_reset_ms,
            tokens_reset_ms: rate.tokens_reset_ms,
            turn,
            conversation,
            session,
            day: stored.day_totals,
            month: stored.month_totals,
            windows,
        })
    }

    /// Totals for one scope, for a later spending gate. Day/month totals are
    /// brought forward to the UTC window containing `now_ms`.
    #[allow(dead_code)]
    pub(crate) fn totals(
        &self,
        profile: Uuid,
        scope: UsageScope,
        thread_id: Option<Uuid>,
        now_ms: i64,
    ) -> UsageTotals {
        let Ok(mut state) = self.lock() else {
            return UsageTotals::default();
        };
        normalize_document(&mut state.document, now_ms);
        match scope {
            UsageScope::Turn => thread_id
                .and_then(|thread| state.turns.get(&(profile, thread)).cloned())
                .unwrap_or_default(),
            UsageScope::Conversation => thread_id
                .and_then(|thread| state.conversations.get(&(profile, thread)).cloned())
                .unwrap_or_default(),
            UsageScope::Session => state.sessions.get(&profile).cloned().unwrap_or_default(),
            UsageScope::Day => state
                .document
                .profiles
                .get(&profile.to_string())
                .map(|stored| stored.day_totals.clone())
                .unwrap_or_default(),
            UsageScope::Month => state
                .document
                .profiles
                .get(&profile.to_string())
                .map(|stored| stored.month_totals.clone())
                .unwrap_or_default(),
        }
    }

    /// Last cached key budget for a profile, even if stale, for a later
    /// spending gate.
    #[allow(dead_code)]
    pub(crate) fn cached_budget(&self, profile: Uuid) -> Option<KeyBudget> {
        let state = self.lock().ok()?;
        let cache = state.budgets.get(&profile)?;
        Some(KeyBudget {
            remaining_usd: cache.remaining_usd,
            limit_usd: cache.limit_usd,
            windows: cache.windows.clone(),
        })
    }

    #[allow(dead_code)]
    pub(crate) fn rate_limits(&self, profile: Uuid) -> RateLimits {
        self.lock()
            .ok()
            .and_then(|state| state.rate_limits.get(&profile).cloned())
            .unwrap_or_default()
    }

    fn persist_locked(&self, state: &mut UsageState) -> Result<(), String> {
        prune_document(&mut state.document);
        let mut bytes = serde_json::to_vec_pretty(&state.document).map_err(|error| {
            let message = format!("Could not save the AI agent usage totals: {error}");
            crate::diagnostics::error(LOG_TARGET, &message);
            message
        })?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_USAGE_FILE_BYTES {
            return Err("The AI agent usage history is larger than the 256 KiB limit.".into());
        }
        write_atomic(&self.directory, &self.path, &bytes).map_err(|error| {
            let message = format!("Could not save the AI agent usage totals: {error}");
            crate::diagnostics::error(LOG_TARGET, &message);
            message
        })
    }
}

/// Metering hook used by the agent loop without coupling it to storage.
pub(crate) trait UsageMeter: Send + Sync {
    fn record_completion(
        &self,
        usage: &CompletionUsage,
        rate_limits: &RateLimits,
        received_at_ms: i64,
    );
    fn record_tool(&self, now_ms: i64);
}

/// Meter bound to one profile and conversation.
pub(crate) struct ProfileUsageMeter<'a> {
    tracker: &'a UsageTracker,
    profile: &'a ProviderProfile,
    thread_id: Uuid,
}

impl<'a> ProfileUsageMeter<'a> {
    pub(crate) fn new(
        tracker: &'a UsageTracker,
        profile: &'a ProviderProfile,
        thread_id: Uuid,
    ) -> Self {
        Self {
            tracker,
            profile,
            thread_id,
        }
    }
}

impl UsageMeter for ProfileUsageMeter<'_> {
    fn record_completion(
        &self,
        usage: &CompletionUsage,
        rate_limits: &RateLimits,
        received_at_ms: i64,
    ) {
        if let Err(message) = self.tracker.record_model(
            self.profile,
            self.thread_id,
            usage,
            rate_limits,
            received_at_ms,
        ) {
            crate::diagnostics::warn(LOG_TARGET, &message);
        }
    }

    fn record_tool(&self, now_ms: i64) {
        if let Err(message) = self
            .tracker
            .record_tool(self.profile.id, self.thread_id, now_ms)
        {
            crate::diagnostics::warn(LOG_TARGET, &message);
        }
    }
}

pub(crate) fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn add_optional(total: Option<u64>, value: Option<u64>) -> Option<u64> {
    match (total, value) {
        (Some(total), Some(value)) => Some(total.saturating_add(value)),
        (Some(total), None) => Some(total),
        (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

fn add_optional_f64(total: Option<f64>, value: Option<f64>) -> Option<f64> {
    match (total, value) {
        (Some(total), Some(value)) if value.is_finite() => {
            let sum = total + value;
            sum.is_finite().then_some(sum).or(Some(total))
        }
        (Some(total), _) => Some(total),
        (None, Some(value)) if value.is_finite() => Some(value),
        _ => None,
    }
}

fn add_usage(total: &mut UsageTotals, usage: &CompletionUsage) {
    total.requests = total.requests.saturating_add(1);
    total.input_tokens = add_optional(total.input_tokens, usage.input_tokens);
    total.output_tokens = add_optional(total.output_tokens, usage.output_tokens);
    total.cached_tokens = add_optional(total.cached_tokens, usage.cached_tokens);
    total.cost_usd = add_optional_f64(total.cost_usd, usage.cost_usd);
    total.estimated |= usage.estimated;
}

fn add_tool(total: &mut UsageTotals) {
    total.tools = total.tools.saturating_add(1);
}

fn touch(stored: &mut StoredProfileUsage, now_ms: i64) {
    stored.updated_at_ms = Some(stored.updated_at_ms.map_or(now_ms, |old| old.max(now_ms)));
}

fn utc_day_month(now_ms: i64) -> (String, String) {
    let timestamp =
        jiff::Timestamp::from_millisecond(now_ms).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    let zoned = timestamp.to_zoned_datetime(jiff::tz::TimeZone::UTC);
    let year = zoned.year();
    let month = zoned.month();
    let day = zoned.day();
    (
        format!("{year:04}-{month:02}-{day:02}"),
        format!("{year:04}-{month:02}"),
    )
}

fn normalize_document(document: &mut UsageDocument, now_ms: i64) {
    let (day, month) = utc_day_month(now_ms);
    for stored in document.profiles.values_mut() {
        if stored.day != day {
            stored.day = day.clone();
            stored.day_totals = UsageTotals::default();
        }
        if stored.month != month {
            stored.month = month.clone();
            stored.month_totals = UsageTotals::default();
        }
    }
}

fn ensure_profile(
    document: &mut UsageDocument,
    profile: Uuid,
    now_ms: i64,
) -> &mut StoredProfileUsage {
    let (day, month) = utc_day_month(now_ms);
    let key = profile.to_string();
    if !document.profiles.contains_key(&key) {
        document.profiles.insert(
            key.clone(),
            StoredProfileUsage {
                day,
                month,
                updated_at_ms: Some(now_ms),
                ..StoredProfileUsage::default()
            },
        );
    }
    prune_document_keeping(document, Some(&key));
    document
        .profiles
        .get_mut(&key)
        .expect("profile inserted above")
}

fn prune_document(document: &mut UsageDocument) {
    prune_document_keeping(document, None);
}

fn prune_document_keeping(document: &mut UsageDocument, keep: Option<&str>) {
    if document.profiles.len() <= MAX_STORED_PROFILES {
        return;
    }
    let mut entries: Vec<(String, Option<i64>)> = document
        .profiles
        .iter()
        .filter(|(key, _)| keep != Some(key.as_str()))
        .map(|(key, stored)| (key.clone(), stored.updated_at_ms))
        .collect();
    entries.sort_by_key(|(_, updated)| *updated);
    let remove = document.profiles.len() - MAX_STORED_PROFILES;
    for (key, _) in entries.into_iter().take(remove) {
        document.profiles.remove(&key);
    }
}

fn load_document(path: &Path) -> UsageDocument {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return UsageDocument::default(),
        Err(error) => {
            crate::diagnostics::warn(
                LOG_TARGET,
                &format!("Could not read the AI agent usage totals: {error}"),
            );
            return UsageDocument::default();
        }
    };
    if metadata.len() > MAX_USAGE_FILE_BYTES {
        crate::diagnostics::warn(
            LOG_TARGET,
            "The AI agent usage file is larger than the 256 KiB limit.",
        );
        return UsageDocument::default();
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            crate::diagnostics::warn(
                LOG_TARGET,
                &format!("Could not read the AI agent usage totals: {error}"),
            );
            return UsageDocument::default();
        }
    };
    let document: UsageDocument = match serde_json::from_slice(&bytes) {
        Ok(document) => document,
        Err(error) => {
            crate::diagnostics::warn(
                LOG_TARGET,
                &format!("Could not read the AI agent usage totals: {error}"),
            );
            return UsageDocument::default();
        }
    };
    if document.version != DOCUMENT_VERSION {
        crate::diagnostics::warn(
            LOG_TARGET,
            "The AI agent usage file uses an unsupported version.",
        );
        return UsageDocument::default();
    }
    document
}

fn write_atomic(directory: &Path, path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    let mut temporary = NamedTempFile::new_in(directory).map_err(|error| error.to_string())?;
    temporary
        .write_all(bytes)
        .map_err(|error| error.to_string())?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|error| error.to_string())?;
    temporary.persist(path).map_err(|error| error.to_string())?;
    Ok(())
}

/// IPC: usage for the active profile, optionally refreshing its key budget.
#[tauri::command]
pub(crate) async fn agent_usage(
    state: tauri::State<'_, AgentState>,
    session_id: Option<Uuid>,
    refresh: bool,
) -> Result<Option<AgentUsageView>, String> {
    let Some(profile) = state.store().active()? else {
        return Ok(None);
    };
    let tracker = state.usage();
    let now_ms = now_epoch_ms();
    if tracker.needs_budget_refresh(&profile, refresh, now_ms)
        && agent_provider::key_budget_url(&profile).is_some()
    {
        match state.store().api_key(profile.id) {
            Ok(Some(key)) => {
                match agent_provider::fetch_key_budget(&profile, Some(key.as_str())).await {
                    Ok(budget) => {
                        if let Err(message) =
                            tracker.record_budget(profile.id, budget, now_epoch_ms())
                        {
                            crate::diagnostics::warn(LOG_TARGET, &message);
                        }
                    }
                    Err(message) => {
                        let _ = tracker.note_budget_attempt(profile.id, now_epoch_ms());
                        crate::diagnostics::warn(LOG_TARGET, &message);
                    }
                }
            }
            Ok(None) => {
                let _ = tracker.note_budget_attempt(profile.id, now_epoch_ms());
            }
            Err(message) => {
                let _ = tracker.note_budget_attempt(profile.id, now_epoch_ms());
                crate::diagnostics::warn(LOG_TARGET, &message);
            }
        }
    }
    let thread_id = session_id.and_then(|session| state.thread_id_for_usage(session));
    let view = tracker.view(&profile, thread_id, now_epoch_ms())?;
    Ok(Some(view))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::ProviderProtocol;
    use crate::agent_provider::{CompletionUsage, RateLimits, UsageWindow};
    use serde_json::json;

    fn profile(id: Uuid) -> ProviderProfile {
        ProviderProfile {
            id,
            label: "Gateway".into(),
            protocol: ProviderProtocol::ChatCompletions,
            base_url: "https://gateway.example/v1".into(),
            model: "model-a".into(),
            session_header: None,
        }
    }

    fn provider_profile(id: Uuid, protocol: ProviderProtocol, base_url: &str) -> ProviderProfile {
        ProviderProfile {
            id,
            label: "Provider".into(),
            protocol,
            base_url: base_url.into(),
            model: "model-a".into(),
            session_header: None,
        }
    }

    fn sample_usage() -> CompletionUsage {
        CompletionUsage {
            input_tokens: Some(100),
            output_tokens: Some(25),
            cached_tokens: Some(40),
            cost_usd: Some(0.0125),
            estimated: false,
        }
    }

    fn tracker(directory: &Path, now: i64) -> UsageTracker {
        UsageTracker::new_at(directory.to_owned(), now)
    }

    fn day1() -> i64 {
        // 2026-12-15T12:00:00Z
        1_797_336_000_000
    }

    #[test]
    fn totals_serialize_with_the_contract_camel_case_shape() {
        let totals = UsageTotals {
            requests: 2,
            tools: 3,
            input_tokens: Some(10),
            output_tokens: Some(20),
            cached_tokens: Some(5),
            cost_usd: Some(0.25),
            estimated: true,
        };
        assert_eq!(
            serde_json::to_value(&totals).unwrap(),
            json!({
                "requests": 2,
                "tools": 3,
                "inputTokens": 10,
                "outputTokens": 20,
                "cachedTokens": 5,
                "costUsd": 0.25,
                "estimated": true
            })
        );
        assert_eq!(
            serde_json::to_value(UsageTotals::default()).unwrap(),
            json!({
                "requests": 0,
                "tools": 0,
                "inputTokens": null,
                "outputTokens": null,
                "cachedTokens": null,
                "costUsd": null,
                "estimated": false
            })
        );
    }

    #[test]
    fn metering_accumulates_every_scope_and_isolates_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker(dir.path(), day1());
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let pa = profile(a);
        let pb = profile(b);

        tracker.begin_turn(a, thread).unwrap();
        tracker
            .record_model(&pa, thread, &sample_usage(), &RateLimits::default(), day1())
            .unwrap();
        tracker.record_tool(a, thread, day1() + 1000).unwrap();
        tracker
            .record_model(
                &pa,
                thread,
                &CompletionUsage {
                    estimated: true,
                    cost_usd: Some(0.5),
                    ..CompletionUsage::default()
                },
                &RateLimits::default(),
                day1() + 2000,
            )
            .unwrap();
        tracker.record_tool(a, thread, day1() + 3000).unwrap();
        tracker
            .record_model(&pb, thread, &sample_usage(), &RateLimits::default(), day1())
            .unwrap();

        let view_a = tracker.view(&pa, Some(thread), day1() + 4000).unwrap();
        assert_eq!(view_a.turn.requests, 2);
        assert_eq!(view_a.turn.tools, 2);
        assert_eq!(view_a.turn.input_tokens, Some(100));
        assert_eq!(view_a.turn.output_tokens, Some(25));
        assert_eq!(view_a.turn.cached_tokens, Some(40));
        assert!((view_a.turn.cost_usd.unwrap() - 0.5125).abs() < 1e-12);
        assert!(view_a.turn.estimated);
        assert_eq!(view_a.conversation, view_a.turn);
        assert_eq!(view_a.session, view_a.turn);
        assert_eq!(view_a.day, view_a.turn);
        assert_eq!(view_a.month, view_a.turn);
        assert_eq!(view_a.updated_at_ms, Some(day1() + 3000));

        let view_b = tracker.view(&pb, Some(thread), day1() + 4000).unwrap();
        assert_eq!(view_b.turn.requests, 1);
        assert_eq!(view_b.turn.tools, 0);
        assert!(!view_b.turn.estimated);
        assert_eq!(view_b.session.requests, 1);
        assert_eq!(view_b.day.requests, 1);

        // Without a conversation id only profile-wide totals are returned.
        let no_thread = tracker.view(&pa, None, day1() + 4000).unwrap();
        assert_eq!(no_thread.turn, UsageTotals::default());
        assert_eq!(no_thread.conversation, UsageTotals::default());
        assert_eq!(no_thread.session, view_a.session);
    }

    #[test]
    fn error_paths_count_requests_without_inventing_tokens_or_cost() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        tracker.begin_turn(id, thread).unwrap();
        tracker
            .record_model(
                &p,
                thread,
                &CompletionUsage::default(),
                &RateLimits::default(),
                day1(),
            )
            .unwrap();
        let view = tracker.view(&p, Some(thread), day1()).unwrap();
        assert_eq!(view.turn.requests, 1);
        assert_eq!(view.turn.input_tokens, None);
        assert_eq!(view.turn.output_tokens, None);
        assert_eq!(view.turn.cached_tokens, None);
        assert_eq!(view.turn.cost_usd, None);
        assert!(!view.turn.estimated);
        assert_eq!(view.day.requests, 1);
        assert_eq!(view.month.requests, 1);
    }

    #[test]
    fn new_turn_resets_turn_only_and_conversation_reset_clears_conversation() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let other = Uuid::new_v4();
        let p = profile(id);
        tracker
            .record_model(&p, thread, &sample_usage(), &RateLimits::default(), day1())
            .unwrap();
        tracker.record_tool(id, thread, day1()).unwrap();
        tracker
            .record_model(&p, other, &sample_usage(), &RateLimits::default(), day1())
            .unwrap();

        tracker.begin_turn(id, thread).unwrap();
        let view = tracker.view(&p, Some(thread), day1()).unwrap();
        assert_eq!(view.turn, UsageTotals::default());
        assert_eq!(view.conversation.requests, 1);
        assert_eq!(view.conversation.tools, 1);
        assert_eq!(view.session.requests, 2);
        assert_eq!(view.day.requests, 2);
        assert_eq!(view.month.requests, 2);

        tracker.conversation_reset(thread).unwrap();
        let view = tracker.view(&p, Some(thread), day1()).unwrap();
        assert_eq!(view.turn, UsageTotals::default());
        assert_eq!(view.conversation, UsageTotals::default());
        assert_eq!(view.session.requests, 2);
        assert_eq!(view.day.requests, 2);
        assert_eq!(view.month.requests, 2);
        let other_view = tracker.view(&p, Some(other), day1()).unwrap();
        assert_eq!(other_view.conversation.requests, 1);
    }

    #[test]
    fn day_and_month_roll_over_in_utc_and_persist_across_trackers() {
        let dir = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        let first = day1();
        {
            let tracker = tracker(dir.path(), first);
            tracker
                .record_model(&p, thread, &sample_usage(), &RateLimits::default(), first)
                .unwrap();
            tracker.record_tool(id, thread, first).unwrap();
        }
        // Same day: totals come back from disk, session totals are app-lifetime only.
        {
            let tracker = tracker(dir.path(), first + 1000);
            let view = tracker.view(&p, Some(thread), first + 1000).unwrap();
            assert_eq!(view.day.requests, 1);
            assert_eq!(view.day.tools, 1);
            assert_eq!(view.month.requests, 1);
            assert_eq!(view.session.requests, 0);
            assert_eq!(view.conversation.requests, 0);
            assert_eq!(view.turn.requests, 0);
            assert_eq!(view.updated_at_ms, Some(first));
        }
        // Next UTC day, same month: day resets, month persists.
        let next_day = first + 86_400_000;
        {
            let tracker = tracker(dir.path(), next_day);
            let view = tracker.view(&p, Some(thread), next_day).unwrap();
            assert_eq!(view.day, UsageTotals::default());
            assert_eq!(view.month.requests, 1);
            assert_eq!(view.month.tools, 1);
            tracker
                .record_model(
                    &p,
                    thread,
                    &sample_usage(),
                    &RateLimits::default(),
                    next_day,
                )
                .unwrap();
        }
        {
            let tracker = tracker(dir.path(), next_day + 1000);
            let view = tracker.view(&p, Some(thread), next_day + 1000).unwrap();
            assert_eq!(view.day.requests, 1);
            assert_eq!(view.month.requests, 2);
        }
        // Next UTC month: both reset.
        let next_month = next_day + 31 * 86_400_000;
        {
            let tracker = tracker(dir.path(), next_month);
            let view = tracker.view(&p, Some(thread), next_month).unwrap();
            assert_eq!(view.day, UsageTotals::default());
            assert_eq!(view.month, UsageTotals::default());
            assert_eq!(view.updated_at_ms, Some(next_day));
        }
    }

    #[test]
    fn spending_gate_accessors_expose_scoped_totals_and_cached_budget() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        tracker
            .record_model(&p, thread, &sample_usage(), &RateLimits::default(), day1())
            .unwrap();
        tracker.record_tool(id, thread, day1()).unwrap();
        assert_eq!(
            tracker
                .totals(id, UsageScope::Turn, Some(thread), day1())
                .requests,
            1
        );
        assert_eq!(tracker.totals(id, UsageScope::Day, None, day1()).tools, 1);
        assert_eq!(
            tracker.totals(id, UsageScope::Month, None, day1()).requests,
            1
        );
        assert_eq!(
            tracker
                .totals(id, UsageScope::Session, None, day1())
                .cached_tokens,
            Some(40)
        );
        assert!(tracker.cached_budget(id).is_none());
        tracker
            .record_budget(
                id,
                KeyBudget {
                    remaining_usd: Some(8.0),
                    limit_usd: Some(10.0),
                    windows: Vec::new(),
                },
                day1(),
            )
            .unwrap();
        let budget = tracker.cached_budget(id).unwrap();
        assert_eq!(budget.remaining_usd, Some(8.0));
        assert_eq!(budget.limit_usd, Some(10.0));
    }

    #[test]
    fn budget_ttl_manual_refresh_and_failure_attempts_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker(dir.path(), day1());
        let id = Uuid::new_v4();
        let openrouter = provider_profile(
            id,
            ProviderProtocol::ChatCompletions,
            agent_provider::OPENROUTER_DEFAULT_BASE_URL,
        );
        let openai = provider_profile(
            id,
            ProviderProtocol::ChatCompletions,
            agent_provider::CHAT_COMPLETIONS_DEFAULT_BASE_URL,
        );

        assert!(tracker.needs_budget_refresh(&openrouter, false, day1()));
        assert!(tracker.needs_budget_refresh(&openrouter, true, day1()));
        assert!(!tracker.needs_budget_refresh(&openai, true, day1()));

        tracker
            .record_budget(
                id,
                KeyBudget {
                    remaining_usd: Some(5.5),
                    limit_usd: Some(20.0),
                    windows: Vec::new(),
                },
                day1(),
            )
            .unwrap();
        assert!(!tracker.needs_budget_refresh(&openrouter, false, day1() + KEY_BUDGET_TTL_MS - 1));
        assert!(tracker.needs_budget_refresh(&openrouter, true, day1() + 1));
        assert!(tracker.needs_budget_refresh(&openrouter, false, day1() + KEY_BUDGET_TTL_MS));

        // A failed attempt waits out the TTL for automatic refresh but the
        // manual flag still bypasses it, and the previous snapshot survives.
        let attempt = day1() + KEY_BUDGET_TTL_MS;
        tracker.note_budget_attempt(id, attempt).unwrap();
        assert!(!tracker.needs_budget_refresh(&openrouter, false, attempt + 10));
        assert!(tracker.needs_budget_refresh(&openrouter, true, attempt + 10));
        assert!(tracker.needs_budget_refresh(&openrouter, false, attempt + KEY_BUDGET_TTL_MS));
        let view = tracker.view(&openrouter, None, attempt + 10).unwrap();
        assert_eq!(view.remaining_usd, Some(5.5));
        assert_eq!(view.limit_usd, Some(20.0));
        assert_eq!(view.updated_at_ms, Some(day1()));
    }

    #[test]
    fn view_exposes_remote_budget_rate_limits_and_windows() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker(dir.path(), day1());
        let id = Uuid::new_v4();
        let p = provider_profile(
            id,
            ProviderProtocol::ChatCompletions,
            agent_provider::OPENCODE_GO_DEFAULT_BASE_URL,
        );
        tracker
            .record_budget(
                id,
                KeyBudget {
                    remaining_usd: None,
                    limit_usd: None,
                    windows: vec![UsageWindow {
                        label: "5-hour".into(),
                        remaining_percent: 70,
                        reset_ms: Some(day1() + 3_600_000),
                    }],
                },
                day1(),
            )
            .unwrap();
        tracker
            .record_model(
                &p,
                Uuid::new_v4(),
                &sample_usage(),
                &RateLimits {
                    requests_limit: Some(100),
                    requests_remaining: Some(91),
                    requests_reset_ms: Some(day1() + 1000),
                    tokens_limit: Some(50_000),
                    tokens_remaining: Some(12_000),
                    tokens_reset_ms: Some(day1() + 2000),
                },
                day1() + 5,
            )
            .unwrap();
        let view = tracker.view(&p, None, day1() + 10).unwrap();
        assert_eq!(view.provider, "opencode-go");
        assert_eq!(view.model, "model-a");
        assert_eq!(view.updated_at_ms, Some(day1() + 5));
        assert_eq!(view.requests_remaining, Some(91));
        assert_eq!(view.requests_limit, Some(100));
        assert_eq!(view.tokens_remaining, Some(12_000));
        assert_eq!(view.tokens_limit, Some(50_000));
        assert_eq!(view.requests_reset_ms, Some(day1() + 1000));
        assert_eq!(view.tokens_reset_ms, Some(day1() + 2000));
        assert_eq!(
            view.windows,
            vec![UsageWindow {
                label: "5-hour".into(),
                remaining_percent: 70,
                reset_ms: Some(day1() + 3_600_000),
            }]
        );

        // A later response without headers keeps the last captured headers.
        tracker
            .record_model(
                &p,
                Uuid::new_v4(),
                &sample_usage(),
                &RateLimits::default(),
                day1() + 20,
            )
            .unwrap();
        let view = tracker.view(&p, None, day1() + 30).unwrap();
        assert_eq!(view.requests_remaining, Some(91));
        assert_eq!(view.requests_reset_ms, Some(day1() + 1000));
    }

    #[test]
    fn persisted_file_is_nonsecret_bounded_and_replaced_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let p = profile(id);
        let tracker = tracker(dir.path(), day1());
        tracker
            .record_model(
                &p,
                Uuid::new_v4(),
                &sample_usage(),
                &RateLimits::default(),
                day1(),
            )
            .unwrap();
        let path = dir.path().join(USAGE_FILE_NAME);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains(&id.to_string()));
        assert!(text.contains("dayTotals"));
        assert!(text.contains("monthTotals"));
        for forbidden in [
            "apiKey",
            "api_key",
            "authorization",
            "prompt",
            "secret",
            "Bearer",
            "sk-",
        ] {
            assert!(
                !text.contains(forbidden),
                "unexpected {forbidden} in usage file"
            );
        }
        // Only the final file remains; no temporary sibling is left behind.
        let names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![USAGE_FILE_NAME.to_owned()]);
    }

    #[test]
    fn corrupted_oversized_and_unknown_version_files_are_ignored_safely() {
        for content in [
            b"not json".to_vec(),
            b"{\"version\":99,\"profiles\":{}}".to_vec(),
            vec![b' '; (MAX_USAGE_FILE_BYTES as usize) + 1],
        ] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join(USAGE_FILE_NAME), content).unwrap();
            let tracker = tracker(dir.path(), day1());
            let id = Uuid::new_v4();
            let view = tracker.view(&profile(id), None, day1()).unwrap();
            assert_eq!(view.day, UsageTotals::default());
            assert_eq!(view.month, UsageTotals::default());
            // A later record replaces the bad file with valid bounded JSON.
            tracker
                .record_model(
                    &profile(id),
                    Uuid::new_v4(),
                    &sample_usage(),
                    &RateLimits::default(),
                    day1(),
                )
                .unwrap();
            let text = fs::read_to_string(dir.path().join(USAGE_FILE_NAME)).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(parsed["version"], 1);
        }
    }

    #[test]
    fn stored_profiles_are_pruned_to_a_fixed_bound() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker(dir.path(), day1());
        for index in 0..(MAX_STORED_PROFILES + 5) {
            let id = Uuid::from_u128(index as u128 + 1);
            tracker
                .record_model(
                    &profile(id),
                    Uuid::new_v4(),
                    &sample_usage(),
                    &RateLimits::default(),
                    day1() + index as i64,
                )
                .unwrap();
        }
        let text = fs::read_to_string(dir.path().join(USAGE_FILE_NAME)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            parsed["profiles"].as_object().unwrap().len(),
            MAX_STORED_PROFILES
        );
        assert!(text.len() <= MAX_USAGE_FILE_BYTES as usize);
    }
}
