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
use crate::agent_policy::{UsagePolicy, UsageUnavailableAction};
use crate::agent_provider::{self, CompletionUsage, KeyBudget, RateLimits, UsageWindow};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;
use uuid::Uuid;

const USAGE_FILE_NAME: &str = "agent-usage.json";
const SPEND_FILE_NAME: &str = "agent-spend.json";
const DOCUMENT_VERSION: u32 = 1;
const SPEND_DOCUMENT_VERSION: u32 = 1;
const MAX_STORED_PROFILES: usize = 128;
const MAX_USAGE_FILE_BYTES: u64 = 256 * 1024;
const MAX_SPEND_FILE_BYTES: u64 = 64 * 1024;
const MAX_INCREASES: usize = 128;
const MAX_COST_INCREASE_USD: f64 = 1_000_000.0;
const PENDING_RESERVATION_TTL_MS: i64 = 10 * 60 * 1000;
const COST_EPSILON: f64 = 1e-9;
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
    /// Fingerprint of the provider account that produced the stored totals.
    /// It is a one-way digest, never the API key, and changing it resets the
    /// cached totals instead of mixing two accounts.
    #[serde(default)]
    account_tag: Option<String>,
    /// Largest reported cost of a single request for reservation estimates.
    #[serde(default)]
    max_request_cost_usd: Option<f64>,
}

/// One spending counter that a policy or an explicit increase can extend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SpendScopeKind {
    RequestsPerTurn,
    TokensPerTurn,
    CostPerTurn,
    CostPerConversation,
    CostPerDay,
    CostPerMonth,
}

impl SpendScopeKind {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "requests_per_turn" => Some(Self::RequestsPerTurn),
            "tokens_per_turn" => Some(Self::TokensPerTurn),
            "cost_per_turn" => Some(Self::CostPerTurn),
            "cost_per_conversation" => Some(Self::CostPerConversation),
            "cost_per_day" => Some(Self::CostPerDay),
            "cost_per_month" => Some(Self::CostPerMonth),
            _ => None,
        }
    }

    fn is_cost(self) -> bool {
        matches!(
            self,
            Self::CostPerTurn | Self::CostPerConversation | Self::CostPerDay | Self::CostPerMonth
        )
    }

    fn scope_name(self) -> &'static str {
        match self {
            Self::RequestsPerTurn | Self::TokensPerTurn | Self::CostPerTurn => "turn",
            Self::CostPerConversation => "conversation",
            Self::CostPerDay => "day",
            Self::CostPerMonth => "month",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::RequestsPerTurn => "requests per turn",
            Self::TokensPerTurn => "tokens per turn",
            Self::CostPerTurn => "cost per turn",
            Self::CostPerConversation => "cost per conversation",
            Self::CostPerDay => "cost per day",
            Self::CostPerMonth => "cost per month",
        }
    }
}

/// An operator-confirmed increase for one spending counter, bound to the
/// policy window that was current when it was granted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredIncrease {
    id: Uuid,
    profile_id: Uuid,
    kind: SpendScopeKind,
    window: String,
    amount: f64,
    created_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpendDocument {
    version: u32,
    #[serde(default)]
    paused: bool,
    #[serde(default)]
    critical_confirm: bool,
    #[serde(default)]
    increases: Vec<StoredIncrease>,
}

impl Default for SpendDocument {
    fn default() -> Self {
        Self {
            version: SPEND_DOCUMENT_VERSION,
            paused: false,
            critical_confirm: false,
            increases: Vec::new(),
        }
    }
}

/// A request that has been admitted by the spending gate but has not yet
/// reported its usage. Pending reservations count against every shared limit
/// so two concurrent threads cannot both spend the same remaining budget.
#[derive(Clone, Debug)]
struct PendingReservation {
    profile: Uuid,
    thread: Uuid,
    reserved_tokens: u64,
    reserved_cost_usd: f64,
    created_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SpendWarningView {
    pub(crate) code: String,
    pub(crate) scope: String,
    pub(crate) message: String,
    pub(crate) remaining_percent: Option<f64>,
    pub(crate) remaining_usd: Option<f64>,
    pub(crate) threshold_percent: Option<u32>,
    pub(crate) threshold_usd: Option<f64>,
    pub(crate) estimated: bool,
    pub(crate) critical: bool,
    pub(crate) exhausted: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SpendLimitsView {
    pub(crate) requests_per_turn: Option<u64>,
    pub(crate) tokens_per_turn: Option<u64>,
    pub(crate) cost_per_turn: Option<f64>,
    pub(crate) cost_per_conversation: Option<f64>,
    pub(crate) cost_per_day: Option<f64>,
    pub(crate) cost_per_month: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SpendIncreaseView {
    pub(crate) id: String,
    pub(crate) scope: SpendScopeKind,
    pub(crate) amount: f64,
    pub(crate) window: String,
    pub(crate) created_at_ms: i64,
}

/// IPC view of the spending gate for the active provider and optional thread.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AgentSpendView {
    pub(crate) profile_id: String,
    pub(crate) paused: bool,
    pub(crate) critical_confirm: bool,
    pub(crate) blocked: bool,
    pub(crate) block_code: Option<String>,
    pub(crate) block_message: Option<String>,
    pub(crate) needs_confirmation: bool,
    pub(crate) confirmation_message: Option<String>,
    pub(crate) limits: SpendLimitsView,
    pub(crate) turn: UsageTotals,
    pub(crate) conversation: UsageTotals,
    pub(crate) day: UsageTotals,
    pub(crate) month: UsageTotals,
    pub(crate) warnings: Vec<SpendWarningView>,
    pub(crate) pending_requests: u32,
    pub(crate) increases: Vec<SpendIncreaseView>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SpendSettingsView {
    pub(crate) paused: bool,
    pub(crate) critical_confirm: bool,
}

/// Operator confirmation of a spending-gate prompt. Unknown-usage approval is
/// consumed by one request; warning confirmations are remembered for the turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpendConfirmation {
    pub(crate) warning_keys: Vec<String>,
    pub(crate) unknown_keys: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SpendAuthorization {
    pub(crate) reservation: Uuid,
    pub(crate) max_tokens: u32,
    pub(crate) warnings: Vec<SpendWarningView>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum SpendGateOutcome {
    Allow(SpendAuthorization),
    Confirm {
        prompt: String,
        confirmation: SpendConfirmation,
    },
    Stop {
        code: &'static str,
        message: String,
    },
}

/// Provider-request spending gate used by the agent loop.
pub(crate) trait SpendGate: Send + Sync {
    fn authorize(
        &self,
        now_ms: i64,
        max_tokens: u32,
        confirmation: Option<&SpendConfirmation>,
    ) -> SpendGateOutcome;
    fn complete(
        &self,
        reservation: Uuid,
        usage: &CompletionUsage,
        rate_limits: &RateLimits,
        received_at_ms: i64,
    );
    fn cancel(&self, reservation: Uuid);
}

#[derive(Clone, Debug, Default)]
struct AccountChange {
    usage_changed: bool,
    spend_changed: bool,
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

impl BudgetCache {
    /// Whether the cached snapshot describes a subscription-only allowance:
    /// reported usage windows with no dollar balance or limit. A missing or
    /// empty snapshot is unknown and is never classified as subscription.
    fn is_subscription_only(&self) -> bool {
        self.remaining_usd.is_none() && self.limit_usd.is_none() && !self.windows.is_empty()
    }
}

struct UsageState {
    document: UsageDocument,
    sessions: HashMap<Uuid, UsageTotals>,
    conversations: HashMap<(Uuid, Uuid), UsageTotals>,
    turns: HashMap<(Uuid, Uuid), UsageTotals>,
    rate_limits: HashMap<Uuid, RateLimits>,
    budgets: HashMap<Uuid, BudgetCache>,
    pending: HashMap<Uuid, PendingReservation>,
    turn_generations: HashMap<(Uuid, Uuid), u64>,
    confirmed_warnings: HashMap<(Uuid, Uuid), HashSet<String>>,
    max_request_cost: HashMap<Uuid, f64>,
    account_tags: HashMap<Uuid, String>,
    spend: SpendDocument,
}

/// Thread-safe usage tracker owned by [`AgentState`].
pub(crate) struct UsageTracker {
    directory: PathBuf,
    path: PathBuf,
    spend_path: PathBuf,
    state: Mutex<UsageState>,
}

impl UsageTracker {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self::new_at(directory, now_epoch_ms())
    }

    fn new_at(directory: PathBuf, now_ms: i64) -> Self {
        let path = directory.join(USAGE_FILE_NAME);
        let spend_path = directory.join(SPEND_FILE_NAME);
        let mut document = load_document(&path);
        normalize_document(&mut document, now_ms);
        prune_document(&mut document);
        let mut spend = load_spend_document(&spend_path);
        prune_spend_increases(&mut spend, now_ms);
        let mut account_tags = HashMap::new();
        let mut max_request_cost = HashMap::new();
        for (key, stored) in &document.profiles {
            if let (Ok(id), Some(tag)) = (Uuid::parse_str(key), stored.account_tag.clone()) {
                account_tags.insert(id, tag);
            }
            if let (Ok(id), Some(cost)) = (Uuid::parse_str(key), stored.max_request_cost_usd)
                && cost.is_finite()
                && cost >= 0.0
            {
                max_request_cost.insert(id, cost);
            }
        }
        Self {
            directory,
            path,
            spend_path,
            state: Mutex::new(UsageState {
                document,
                sessions: HashMap::new(),
                conversations: HashMap::new(),
                turns: HashMap::new(),
                rate_limits: HashMap::new(),
                budgets: HashMap::new(),
                pending: HashMap::new(),
                turn_generations: HashMap::new(),
                confirmed_warnings: HashMap::new(),
                max_request_cost,
                account_tags,
                spend,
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
        state.confirmed_warnings.remove(&(profile, thread_id));
        let generation = state
            .turn_generations
            .entry((profile, thread_id))
            .or_insert(0);
        *generation = generation.saturating_add(1);
        Ok(())
    }

    /// Drop a conversation's in-memory conversation and turn totals.
    pub(crate) fn conversation_reset(&self, thread_id: Uuid) -> Result<(), String> {
        let mut state = self.lock()?;
        state
            .conversations
            .retain(|(_, thread), _| *thread != thread_id);
        state.turns.retain(|(_, thread), _| *thread != thread_id);
        state
            .confirmed_warnings
            .retain(|(_, thread), _| *thread != thread_id);
        state
            .pending
            .retain(|_, reservation| reservation.thread != thread_id);
        let before = state.spend.increases.len();
        let conversation_prefix = format!("conv:{thread_id}");
        state
            .spend
            .increases
            .retain(|increase| increase.window != conversation_prefix);
        if state.spend.increases.len() != before {
            self.persist_spend_locked(&state)?;
        }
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
        record_model_locked(
            &mut state,
            profile,
            thread_id,
            usage,
            rate_limits,
            now_ms,
            None,
        );
        self.persist_locked(&mut state)
    }

    /// Record one provider request for a specific observed account.
    pub(crate) fn record_model_with_account(
        &self,
        profile: &ProviderProfile,
        thread_id: Uuid,
        account_tag: &str,
        usage: &CompletionUsage,
        rate_limits: &RateLimits,
        now_ms: i64,
    ) -> Result<(), String> {
        let mut state = self.lock()?;
        let change = ensure_account_locked(&mut state, profile.id, account_tag);
        if change.spend_changed {
            let _ = self.persist_spend_locked(&state);
        }
        record_model_locked(
            &mut state,
            profile,
            thread_id,
            usage,
            rate_limits,
            now_ms,
            Some(account_tag),
        );
        self.persist_locked(&mut state)
    }

    /// Store an observed account fingerprint for a profile. A different
    /// fingerprint from the stored one resets that profile's cached totals and
    /// budget snapshots so two accounts can never share cached usage.
    pub(crate) fn observe_account(
        &self,
        profile: Uuid,
        account_tag: &str,
        now_ms: i64,
    ) -> Result<(), String> {
        let mut state = self.lock()?;
        let change = ensure_account_locked(&mut state, profile, account_tag);
        if change.spend_changed {
            self.persist_spend_locked(&state)?;
        }
        if change.usage_changed {
            normalize_document(&mut state.document, now_ms);
            self.persist_locked(&mut state)
        } else {
            Ok(())
        }
    }

    /// Complete a reserved provider request: record its usage and release the
    /// reservation in one critical section.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn complete_reserved(
        &self,
        reservation: Uuid,
        profile: &ProviderProfile,
        thread_id: Uuid,
        account_tag: &str,
        usage: &CompletionUsage,
        rate_limits: &RateLimits,
        received_at_ms: i64,
    ) -> Result<(), String> {
        let mut state = self.lock()?;
        state.pending.remove(&reservation);
        let change = ensure_account_locked(&mut state, profile.id, account_tag);
        if change.spend_changed {
            let _ = self.persist_spend_locked(&state);
        }
        record_model_locked(
            &mut state,
            profile,
            thread_id,
            usage,
            rate_limits,
            received_at_ms,
            Some(account_tag),
        );
        self.persist_locked(&mut state)
    }

    /// Release a reservation when no request was sent.
    pub(crate) fn cancel_reserved(&self, reservation: Uuid) -> Result<(), String> {
        let mut state = self.lock()?;
        state.pending.remove(&reservation);
        Ok(())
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

    // ---------------------------------------------------------------------
    // Spending gate
    // ---------------------------------------------------------------------

    /// Pause or resume all agent provider requests.
    pub(crate) fn set_paused(&self, paused: bool) -> Result<SpendSettingsView, String> {
        let mut state = self.lock()?;
        state.spend.paused = paused;
        self.persist_spend_locked(&state)?;
        Ok(SpendSettingsView {
            paused: state.spend.paused,
            critical_confirm: state.spend.critical_confirm,
        })
    }

    /// Toggle the optional confirmation prompt when a policy warning threshold
    /// is reached.
    pub(crate) fn set_critical_confirm(&self, enabled: bool) -> Result<SpendSettingsView, String> {
        let mut state = self.lock()?;
        state.spend.critical_confirm = enabled;
        self.persist_spend_locked(&state)?;
        Ok(SpendSettingsView {
            paused: state.spend.paused,
            critical_confirm: state.spend.critical_confirm,
        })
    }

    /// Add an explicitly confirmed increase for one spending counter. The
    /// increase is bound to the current policy window, so a new turn, a new
    /// UTC day or month naturally expires it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_increase(
        &self,
        profile: Uuid,
        thread: Option<Uuid>,
        kind: SpendScopeKind,
        amount: f64,
        confirm: bool,
        now_ms: i64,
    ) -> Result<(), String> {
        if !confirm {
            return Err(
                "Confirm the AI agent budget increase explicitly before it can be applied.".into(),
            );
        }
        if !amount.is_finite() || amount <= 0.0 {
            return Err("Enter a budget increase greater than zero.".into());
        }
        if kind.is_cost() {
            if amount > MAX_COST_INCREASE_USD {
                return Err(format!(
                    "A single cost increase cannot exceed ${MAX_COST_INCREASE_USD:.0}."
                ));
            }
        } else {
            if amount.fract() != 0.0 {
                return Err("Request and token increases must be whole numbers.".into());
            }
            if amount > f64::from(u32::MAX) {
                return Err("The requested increase is too large.".into());
            }
        }
        if matches!(
            kind,
            SpendScopeKind::RequestsPerTurn
                | SpendScopeKind::TokensPerTurn
                | SpendScopeKind::CostPerTurn
                | SpendScopeKind::CostPerConversation
        ) && thread.is_none()
        {
            return Err(
                "Open a conversation in the agent dock before increasing a turn or conversation budget."
                    .into(),
            );
        }
        let mut state = self.lock()?;
        prune_spend_increases_for_state(&mut state, now_ms);
        let generation = thread
            .map(|t| {
                state
                    .turn_generations
                    .get(&(profile, t))
                    .copied()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        let window = scope_window(kind, thread, generation, now_ms).ok_or_else(|| {
            "Open a conversation in the agent dock before increasing this budget.".to_string()
        })?;
        state.spend.increases.retain(|increase| {
            increase.window != window || increase.profile_id != profile || increase.kind != kind
        });
        if state.spend.increases.len() >= MAX_INCREASES {
            return Err(
                "Too many active AI agent budget increases. Wait for a window to reset.".into(),
            );
        }
        state.spend.increases.push(StoredIncrease {
            id: Uuid::new_v4(),
            profile_id: profile,
            kind,
            window,
            amount,
            created_at_ms: now_ms,
        });
        self.persist_spend_locked(&state)
    }

    fn persist_spend_locked(&self, state: &UsageState) -> Result<(), String> {
        let mut bytes = serde_json::to_vec_pretty(&state.spend).map_err(|error| {
            let message = format!("Could not save the AI agent budget settings: {error}");
            crate::diagnostics::error(LOG_TARGET, &message);
            message
        })?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_SPEND_FILE_BYTES {
            return Err("The AI agent budget settings file is larger than 64 KiB.".into());
        }
        write_atomic(&self.directory, &self.spend_path, &bytes).map_err(|error| {
            let message = format!("Could not save the AI agent budget settings: {error}");
            crate::diagnostics::error(LOG_TARGET, &message);
            message
        })
    }

    /// Admit or refuse one provider request against the usage policy.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authorize_request(
        &self,
        profile: Uuid,
        thread: Uuid,
        policy: &UsagePolicy,
        account_tag: &str,
        now_ms: i64,
        max_tokens: u32,
        confirmation: Option<&SpendConfirmation>,
    ) -> SpendGateOutcome {
        let mut state = match self.lock() {
            Ok(state) => state,
            Err(message) => {
                return SpendGateOutcome::Stop {
                    code: "usage_unavailable",
                    message: message.clone(),
                };
            }
        };
        normalize_document(&mut state.document, now_ms);
        let account = ensure_account_locked(&mut state, profile, account_tag);
        if account.spend_changed {
            let _ = self.persist_spend_locked(&state);
        }
        if account.usage_changed {
            let _ = self.persist_locked(&mut state);
        }
        if prune_stale_pending(&mut state, now_ms) {
            crate::diagnostics::warn(
                LOG_TARGET,
                "Released a stale AI agent spending reservation.",
            );
        }
        if prune_spend_increases_for_state(&mut state, now_ms) {
            let _ = self.persist_spend_locked(&state);
        }
        if state.spend.paused {
            return SpendGateOutcome::Stop {
                code: "paused",
                message: "The AI agent is paused. Resume it in Settings → AI agent before sending another request.".into(),
            };
        }
        let evaluation = evaluate_spend(
            &state,
            profile,
            Some(thread),
            policy,
            now_ms,
            max_tokens,
            confirmation,
        );
        if let Some((code, message)) = evaluation.hard_stop {
            return SpendGateOutcome::Stop { code, message };
        }
        if let Some((prompt, confirmation)) = evaluation.confirm {
            return SpendGateOutcome::Confirm {
                prompt,
                confirmation,
            };
        }
        if let Some(confirmation) = confirmation
            && !confirmation.warning_keys.is_empty()
        {
            let confirmed = state
                .confirmed_warnings
                .entry((profile, thread))
                .or_default();
            for key in &confirmation.warning_keys {
                confirmed.insert(key.clone());
            }
        }
        let reservation = Uuid::new_v4();
        let reserved_cost_usd = if evaluation.has_cost_limit {
            state.max_request_cost.get(&profile).copied().unwrap_or(0.0)
        } else {
            0.0
        };
        state.pending.insert(
            reservation,
            PendingReservation {
                profile,
                thread,
                reserved_tokens: u64::from(evaluation.effective_max_tokens),
                reserved_cost_usd,
                created_at_ms: now_ms,
            },
        );
        SpendGateOutcome::Allow(SpendAuthorization {
            reservation,
            max_tokens: evaluation.effective_max_tokens,
            warnings: evaluation.warnings,
        })
    }

    /// Spending status for the active provider and optional conversation.
    /// `account_tag` identifies the credential whose account owns the totals;
    /// `None` skips account observation so an unreadable key never looks like a
    /// different account and resets the persisted totals.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spend_view(
        &self,
        profile: &ProviderProfile,
        thread: Option<Uuid>,
        policy: &UsagePolicy,
        account_tag: Option<&str>,
        now_ms: i64,
        max_tokens: u32,
    ) -> Result<AgentSpendView, String> {
        let mut state = self.lock()?;
        normalize_document(&mut state.document, now_ms);
        if let Some(account_tag) = account_tag {
            let account = ensure_account_locked(&mut state, profile.id, account_tag);
            if account.spend_changed {
                let _ = self.persist_spend_locked(&state);
            }
            if account.usage_changed {
                let _ = self.persist_locked(&mut state);
            }
        }
        prune_stale_pending(&mut state, now_ms);
        if prune_spend_increases_for_state(&mut state, now_ms) {
            let _ = self.persist_spend_locked(&state);
        }
        let evaluation =
            evaluate_spend(&state, profile.id, thread, policy, now_ms, max_tokens, None);
        let (blocked, block_code, block_message) = if state.spend.paused {
            (
                true,
                Some("paused".to_string()),
                Some("The AI agent is paused. Resume it in Settings → AI agent before sending another request.".to_string()),
            )
        } else if let Some((code, message)) = evaluation.hard_stop {
            (true, Some(code.to_string()), Some(message))
        } else {
            (false, None, None)
        };
        let (needs_confirmation, confirmation_message) = match evaluation.confirm {
            Some((prompt, _)) => (true, Some(prompt)),
            None => (false, None),
        };
        let pending_requests = state
            .pending
            .values()
            .filter(|reservation| reservation.profile == profile.id)
            .count() as u32;
        let increases = state
            .spend
            .increases
            .iter()
            .filter(|increase| increase.profile_id == profile.id)
            .map(|increase| SpendIncreaseView {
                id: increase.id.to_string(),
                scope: increase.kind,
                amount: increase.amount,
                window: increase.window.clone(),
                created_at_ms: increase.created_at_ms,
            })
            .collect();
        Ok(AgentSpendView {
            profile_id: profile.id.to_string(),
            paused: state.spend.paused,
            critical_confirm: state.spend.critical_confirm,
            blocked,
            block_code,
            block_message,
            needs_confirmation,
            confirmation_message,
            limits: evaluation.limits,
            turn: evaluation.turn,
            conversation: evaluation.conversation,
            day: evaluation.day,
            month: evaluation.month,
            warnings: evaluation.warnings,
            pending_requests,
            increases,
        })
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
    account_tag: Option<String>,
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
            account_tag: None,
        }
    }

    /// Meter bound to an observed provider account fingerprint so a changed
    /// account resets cached totals instead of mixing them.
    pub(crate) fn new_for_account(
        tracker: &'a UsageTracker,
        profile: &'a ProviderProfile,
        thread_id: Uuid,
        account_tag: String,
    ) -> Self {
        Self {
            tracker,
            profile,
            thread_id,
            account_tag: Some(account_tag),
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
        let result = match self.account_tag.as_deref() {
            Some(tag) => self.tracker.record_model_with_account(
                self.profile,
                self.thread_id,
                tag,
                usage,
                rate_limits,
                received_at_ms,
            ),
            None => self.tracker.record_model(
                self.profile,
                self.thread_id,
                usage,
                rate_limits,
                received_at_ms,
            ),
        };
        if let Err(message) = result {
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

/// Spending gate bound to one profile, conversation, policy and account.
pub(crate) struct ProfileSpendGate<'a> {
    tracker: &'a UsageTracker,
    profile: &'a ProviderProfile,
    thread_id: Uuid,
    policy: UsagePolicy,
    account_tag: String,
}

impl<'a> ProfileSpendGate<'a> {
    pub(crate) fn new(
        tracker: &'a UsageTracker,
        profile: &'a ProviderProfile,
        thread_id: Uuid,
        policy: UsagePolicy,
        account_tag: String,
    ) -> Self {
        Self {
            tracker,
            profile,
            thread_id,
            policy,
            account_tag,
        }
    }
}

impl SpendGate for ProfileSpendGate<'_> {
    fn authorize(
        &self,
        now_ms: i64,
        max_tokens: u32,
        confirmation: Option<&SpendConfirmation>,
    ) -> SpendGateOutcome {
        self.tracker.authorize_request(
            self.profile.id,
            self.thread_id,
            &self.policy,
            &self.account_tag,
            now_ms,
            max_tokens,
            confirmation,
        )
    }

    fn complete(
        &self,
        reservation: Uuid,
        usage: &CompletionUsage,
        rate_limits: &RateLimits,
        received_at_ms: i64,
    ) {
        if let Err(message) = self.tracker.complete_reserved(
            reservation,
            self.profile,
            self.thread_id,
            &self.account_tag,
            usage,
            rate_limits,
            received_at_ms,
        ) {
            crate::diagnostics::warn(LOG_TARGET, &message);
        }
    }

    fn cancel(&self, reservation: Uuid) {
        if let Err(message) = self.tracker.cancel_reserved(reservation) {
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

pub(crate) fn account_tag(profile: &ProviderProfile, api_key: Option<&str>) -> String {
    let protocol = match profile.protocol {
        crate::agent::ProviderProtocol::ChatCompletions => "chat_completions",
        crate::agent::ProviderProtocol::Messages => "messages",
        crate::agent::ProviderProtocol::CustomEndpoint => "custom_endpoint",
    };
    let base = profile
        .base_url
        .trim()
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let mut hasher = Sha256::new();
    hasher.update(b"sungrazer.agent.account.v1\0");
    hasher.update(protocol.as_bytes());
    hasher.update(b"\0");
    hasher.update(base.as_bytes());
    hasher.update(b"\0");
    hasher.update(api_key.unwrap_or("").as_bytes());
    let digest = hasher.finalize();
    let mut tag = String::with_capacity(32);
    for byte in &digest[..16] {
        tag.push_str(&format!("{byte:02x}"));
    }
    tag
}

fn record_model_locked(
    state: &mut UsageState,
    profile: &ProviderProfile,
    thread_id: Uuid,
    usage: &CompletionUsage,
    rate_limits: &RateLimits,
    now_ms: i64,
    account_tag: Option<&str>,
) {
    let now_ms = if now_ms > 0 { now_ms } else { now_epoch_ms() };
    normalize_document(&mut state.document, now_ms);
    if let Some(tag) = account_tag {
        let _ = ensure_account_locked(state, profile.id, tag);
    }
    let profile_id = profile.id;
    if rate_limits != &RateLimits::default() {
        state
            .rate_limits
            .entry(profile_id)
            .or_default()
            .merge_from(rate_limits);
    }
    if let Some(cost) = usage.cost_usd
        && cost.is_finite()
        && cost >= 0.0
    {
        let entry = state.max_request_cost.entry(profile_id).or_insert(0.0);
        if cost > *entry {
            *entry = cost;
        }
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
    if let Some(tag) = account_tag {
        stored.account_tag = Some(tag.to_owned());
    }
    let max_cost = state.max_request_cost.get(&profile_id).copied();
    stored.max_request_cost_usd = max_cost;
    touch(stored, now_ms);
}

/// Compare a profile's account fingerprint with the cached one and reset that
/// profile's in-memory and stored totals when the account changed.
fn ensure_account_locked(state: &mut UsageState, profile: Uuid, tag: &str) -> AccountChange {
    let key = profile.to_string();
    let stored_tag = state
        .document
        .profiles
        .get(&key)
        .and_then(|stored| stored.account_tag.clone());
    let known = stored_tag
        .clone()
        .or_else(|| state.account_tags.get(&profile).cloned());
    let changed = known.as_deref().is_some_and(|known| known != tag);
    let mut change = AccountChange::default();
    if changed {
        change.spend_changed = true;
        state.sessions.remove(&profile);
        state.conversations.retain(|(id, _), _| *id != profile);
        state.turns.retain(|(id, _), _| *id != profile);
        state.turn_generations.retain(|(id, _), _| *id != profile);
        state.confirmed_warnings.retain(|(id, _), _| *id != profile);
        state.rate_limits.remove(&profile);
        state.budgets.remove(&profile);
        state
            .pending
            .retain(|_, reservation| reservation.profile != profile);
        state.max_request_cost.remove(&profile);
        state
            .spend
            .increases
            .retain(|increase| increase.profile_id != profile);
    }
    state.account_tags.insert(profile, tag.to_owned());
    if let Some(stored) = state.document.profiles.get_mut(&key)
        && stored.account_tag.as_deref() != Some(tag)
    {
        if stored.account_tag.is_some() && changed {
            stored.day_totals = UsageTotals::default();
            stored.month_totals = UsageTotals::default();
            stored.max_request_cost_usd = None;
            stored.updated_at_ms = None;
        }
        stored.account_tag = Some(tag.to_owned());
        change.usage_changed = true;
    }
    change
}

fn scope_window(
    kind: SpendScopeKind,
    thread: Option<Uuid>,
    generation: u64,
    now_ms: i64,
) -> Option<String> {
    let (day, month) = utc_day_month(now_ms);
    match kind {
        SpendScopeKind::RequestsPerTurn
        | SpendScopeKind::TokensPerTurn
        | SpendScopeKind::CostPerTurn => Some(format!("turn:{}:{generation}", thread?)),
        SpendScopeKind::CostPerConversation => Some(format!("conv:{}", thread?)),
        SpendScopeKind::CostPerDay => Some(format!("day:{day}")),
        SpendScopeKind::CostPerMonth => Some(format!("month:{month}")),
    }
}

fn effective_limit(
    base: Option<f64>,
    kind: SpendScopeKind,
    profile: Uuid,
    thread: Option<Uuid>,
    generation: u64,
    now_ms: i64,
    increases: &[StoredIncrease],
) -> Option<f64> {
    let base = base?;
    let Some(window) = scope_window(kind, thread, generation, now_ms) else {
        return Some(base);
    };
    let extra: f64 = increases
        .iter()
        .filter(|increase| {
            increase.profile_id == profile && increase.kind == kind && increase.window == window
        })
        .map(|increase| increase.amount)
        .sum();
    Some(base + extra)
}

fn prune_spend_increases(document: &mut SpendDocument, now_ms: i64) {
    let (day, month) = utc_day_month(now_ms);
    let day_window = format!("day:{day}");
    let month_window = format!("month:{month}");
    document.increases.retain(|increase| match increase.kind {
        SpendScopeKind::CostPerDay => increase.window == day_window,
        SpendScopeKind::CostPerMonth => increase.window == month_window,
        _ => true,
    });
}

fn prune_spend_increases_for_state(state: &mut UsageState, now_ms: i64) -> bool {
    let before = state.spend.increases.len();
    let (day, month) = utc_day_month(now_ms);
    let day_window = format!("day:{day}");
    let month_window = format!("month:{month}");
    let generations = &state.turn_generations;
    state
        .spend
        .increases
        .retain(|increase| match increase.kind {
            SpendScopeKind::CostPerDay => increase.window == day_window,
            SpendScopeKind::CostPerMonth => increase.window == month_window,
            SpendScopeKind::RequestsPerTurn
            | SpendScopeKind::TokensPerTurn
            | SpendScopeKind::CostPerTurn => {
                let mut parts = increase.window.split(':');
                matches!(
                    (parts.next(), parts.next(), parts.next(), parts.next()),
                    (Some("turn"), Some(thread), Some(generation), None)
                        if thread.parse::<Uuid>().ok().is_some_and(|thread| {
                            generation.parse::<u64>().ok()
                                == Some(
                                    generations
                                        .get(&(increase.profile_id, thread))
                                        .copied()
                                        .unwrap_or(0),
                                )
                        })
                )
            }
            SpendScopeKind::CostPerConversation => true,
        });
    state.spend.increases.len() != before
}

fn prune_stale_pending(state: &mut UsageState, now_ms: i64) -> bool {
    let before = state.pending.len();
    state.pending.retain(|_, reservation| {
        now_ms.saturating_sub(reservation.created_at_ms) < PENDING_RESERVATION_TTL_MS
    });
    state.pending.len() != before
}

fn load_spend_document(path: &Path) -> SpendDocument {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return SpendDocument::default(),
        Err(error) => {
            crate::diagnostics::warn(
                LOG_TARGET,
                format!("Could not read the AI agent budget settings: {error}"),
            );
            return SpendDocument::default();
        }
    };
    if metadata.len() > MAX_SPEND_FILE_BYTES {
        crate::diagnostics::warn(
            LOG_TARGET,
            "The AI agent budget settings file is larger than the 64 KiB limit.",
        );
        return SpendDocument::default();
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            crate::diagnostics::warn(
                LOG_TARGET,
                format!("Could not read the AI agent budget settings: {error}"),
            );
            return SpendDocument::default();
        }
    };
    let mut document: SpendDocument = match serde_json::from_slice(&bytes) {
        Ok(document) => document,
        Err(error) => {
            crate::diagnostics::warn(
                LOG_TARGET,
                format!("Could not read the AI agent budget settings: {error}"),
            );
            return SpendDocument::default();
        }
    };
    if document.version != SPEND_DOCUMENT_VERSION {
        crate::diagnostics::warn(
            LOG_TARGET,
            "The AI agent budget settings file uses an unsupported version.",
        );
        return SpendDocument::default();
    }
    document.increases.truncate(MAX_INCREASES);
    document
}

fn fmt_usd(value: f64) -> String {
    format!("${value:.4}")
}

/// Countdown wording for a reported reset time, matching the usage bar.
fn format_reset_countdown(reset_ms: Option<i64>, now_ms: i64) -> String {
    let Some(reset_ms) = reset_ms else {
        return "reset time not reported".to_string();
    };
    if reset_ms <= now_ms {
        return "resets now".to_string();
    }
    let total_seconds = (reset_ms - now_ms).saturating_add(999) / 1000;
    if total_seconds < 60 {
        format!("resets in {total_seconds}s")
    } else if total_seconds < 3600 {
        format!("resets in {}m {}s", total_seconds / 60, total_seconds % 60)
    } else if total_seconds < 86_400 {
        format!(
            "resets in {}h {}m",
            total_seconds / 3600,
            (total_seconds % 3600) / 60
        )
    } else {
        format!(
            "resets in {}d {}h",
            total_seconds / 86_400,
            (total_seconds % 86_400) / 3600
        )
    }
}

#[derive(Clone, Debug, Default)]
struct SpendEvaluation {
    hard_stop: Option<(&'static str, String)>,
    confirm: Option<(String, SpendConfirmation)>,
    warnings: Vec<SpendWarningView>,
    limits: SpendLimitsView,
    turn: UsageTotals,
    conversation: UsageTotals,
    day: UsageTotals,
    month: UsageTotals,
    pending_requests: u32,
    effective_max_tokens: u32,
    has_cost_limit: bool,
}

fn set_stop(slot: &mut Option<(&'static str, String)>, code: &'static str, message: String) {
    if slot.is_none() {
        *slot = Some((code, message));
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_spend(
    state: &UsageState,
    profile: Uuid,
    thread: Option<Uuid>,
    policy: &UsagePolicy,
    now_ms: i64,
    max_tokens: u32,
    confirmation: Option<&SpendConfirmation>,
) -> SpendEvaluation {
    let stored = state
        .document
        .profiles
        .get(&profile.to_string())
        .cloned()
        .unwrap_or_default();
    let turn = thread
        .and_then(|thread| state.turns.get(&(profile, thread)).cloned())
        .unwrap_or_default();
    let conversation = thread
        .and_then(|thread| state.conversations.get(&(profile, thread)).cloned())
        .unwrap_or_default();
    let day = stored.day_totals.clone();
    let month = stored.month_totals.clone();
    let generation = thread
        .map(|thread| {
            state
                .turn_generations
                .get(&(profile, thread))
                .copied()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    let increases = &state.spend.increases;
    let pending: Vec<&PendingReservation> = state
        .pending
        .values()
        .filter(|reservation| reservation.profile == profile)
        .collect();
    let thread_pending: Vec<&PendingReservation> = pending
        .iter()
        .copied()
        .filter(|reservation| Some(reservation.thread) == thread)
        .collect();
    let max_cost = state
        .max_request_cost
        .get(&profile)
        .copied()
        .filter(|cost| cost.is_finite() && *cost >= 0.0);

    let lim_requests = effective_limit(
        policy.limits.max_requests_per_turn.map(f64::from),
        SpendScopeKind::RequestsPerTurn,
        profile,
        thread,
        generation,
        now_ms,
        increases,
    );
    let lim_tokens = effective_limit(
        policy.limits.max_tokens_per_turn.map(f64::from),
        SpendScopeKind::TokensPerTurn,
        profile,
        thread,
        generation,
        now_ms,
        increases,
    );
    let lim_turn_cost = effective_limit(
        policy.limits.max_cost_per_turn,
        SpendScopeKind::CostPerTurn,
        profile,
        thread,
        generation,
        now_ms,
        increases,
    );
    let lim_conversation_cost = effective_limit(
        policy.limits.max_cost_per_conversation,
        SpendScopeKind::CostPerConversation,
        profile,
        thread,
        generation,
        now_ms,
        increases,
    );
    let lim_day_cost = effective_limit(
        policy.limits.max_cost_per_day,
        SpendScopeKind::CostPerDay,
        profile,
        thread,
        generation,
        now_ms,
        increases,
    );
    let lim_month_cost = effective_limit(
        policy.limits.max_cost_per_month,
        SpendScopeKind::CostPerMonth,
        profile,
        thread,
        generation,
        now_ms,
        increases,
    );

    let limits_view = SpendLimitsView {
        requests_per_turn: lim_requests.map(|value| value.floor().max(0.0) as u64),
        tokens_per_turn: lim_tokens.map(|value| value.floor().max(0.0) as u64),
        cost_per_turn: lim_turn_cost,
        cost_per_conversation: lim_conversation_cost,
        cost_per_day: lim_day_cost,
        cost_per_month: lim_month_cost,
    };

    let mut hard_stop: Option<(&'static str, String)> = None;
    let mut unknown_items: Vec<(String, String)> = Vec::new();
    let mut effective_max_tokens = max_tokens;
    let has_cost_limit = lim_turn_cost.is_some()
        || lim_conversation_cost.is_some()
        || lim_day_cost.is_some()
        || lim_month_cost.is_some();

    // Provider-reported balance and quota stops. Only reported values are used;
    // a missing balance is never treated as zero.
    if let Some(cache) = state.budgets.get(&profile) {
        if let Some(remaining) = cache.remaining_usd
            && remaining <= 0.0
        {
            set_stop(
                &mut hard_stop,
                "provider_balance_exhausted",
                "AI agent paused: the provider reports no remaining balance for this API key. Top up the account or switch provider in Settings → AI agent.".into(),
            );
        }
        if let Some(window) = cache
            .windows
            .iter()
            .find(|window| window.remaining_percent == 0)
        {
            set_stop(
                &mut hard_stop,
                "provider_budget_exhausted",
                format!(
                    "AI agent paused: the provider reports that its {} usage window is exhausted ({}).",
                    window.label,
                    format_reset_countdown(window.reset_ms, now_ms)
                ),
            );
        }
    }
    if let Some(rate) = state.rate_limits.get(&profile) {
        let active = |reset: Option<i64>| reset.is_none_or(|reset| reset > now_ms);
        if rate.requests_remaining == Some(0) && active(rate.requests_reset_ms) {
            set_stop(
                &mut hard_stop,
                "rate_limit_exhausted",
                "AI agent paused: the provider reports no remaining requests for this key.".into(),
            );
        }
        if rate.tokens_remaining == Some(0) && active(rate.tokens_reset_ms) {
            set_stop(
                &mut hard_stop,
                "rate_limit_exhausted",
                "AI agent paused: the provider reports no remaining tokens for this key.".into(),
            );
        }
    }

    if thread.is_some()
        && let Some(limit) = lim_requests
    {
        let limit_count = limit.floor().max(0.0) as u64;
        let used = turn.requests.saturating_add(thread_pending.len() as u64);
        if used >= limit_count {
            set_stop(
                &mut hard_stop,
                "budget_exceeded",
                format!(
                    "AI agent paused: the requests-per-turn limit of {limit_count} is exhausted ({used} used, including {} in flight). Raise the policy limit in agent.md or explicitly increase it in Settings → AI agent → Usage & budget.",
                    thread_pending.len()
                ),
            );
        }
    }

    if let Some(limit) = lim_tokens {
        let limit_tokens = limit.floor().max(0.0) as u64;
        let known_tokens = match (turn.input_tokens, turn.output_tokens) {
            (None, None) => None,
            (input, output) => Some(input.unwrap_or(0).saturating_add(output.unwrap_or(0))),
        };
        let pending_tokens: u64 = thread_pending
            .iter()
            .map(|reservation| reservation.reserved_tokens)
            .sum();
        if turn.requests > 0 && known_tokens.is_none() {
            unknown_items.push((
                "unknown:tokens".to_string(),
                format!(
                    "AI agent usage is unavailable: the provider did not report token counts for this turn, so the tokens-per-turn limit of {limit_tokens} cannot be verified."
                ),
            ));
        } else {
            let used = known_tokens.unwrap_or(0);
            if used.saturating_add(pending_tokens) >= limit_tokens {
                set_stop(
                    &mut hard_stop,
                    "budget_exceeded",
                    format!(
                        "AI agent paused: the tokens-per-turn limit of {limit_tokens} is exhausted ({used} tokens used, {} reserved in flight). Raise the policy limit in agent.md or explicitly increase it in Settings → AI agent → Usage & budget.",
                        thread_pending.len()
                    ),
                );
            } else {
                let remaining = limit_tokens
                    .saturating_sub(used)
                    .saturating_sub(pending_tokens);
                let cap = remaining.min(u64::from(u32::MAX)).max(1) as u32;
                effective_max_tokens = effective_max_tokens.min(cap).max(1);
            }
        }
    }

    struct CostRow<'a> {
        kind: SpendScopeKind,
        totals: &'a UsageTotals,
        pending: &'a [&'a PendingReservation],
        limit: Option<f64>,
    }
    let cost_rows = [
        CostRow {
            kind: SpendScopeKind::CostPerTurn,
            totals: &turn,
            pending: &thread_pending,
            limit: lim_turn_cost,
        },
        CostRow {
            kind: SpendScopeKind::CostPerConversation,
            totals: &conversation,
            pending: &thread_pending,
            limit: lim_conversation_cost,
        },
        CostRow {
            kind: SpendScopeKind::CostPerDay,
            totals: &day,
            pending: &pending,
            limit: lim_day_cost,
        },
        CostRow {
            kind: SpendScopeKind::CostPerMonth,
            totals: &month,
            pending: &pending,
            limit: lim_month_cost,
        },
    ];
    for row in &cost_rows {
        let Some(limit) = row.limit else {
            continue;
        };
        if matches!(
            row.kind,
            SpendScopeKind::CostPerTurn | SpendScopeKind::CostPerConversation
        ) && thread.is_none()
        {
            continue;
        }
        let pending_count = row.pending.len() as u64;
        let pending_reserved: f64 = row
            .pending
            .iter()
            .map(|reservation| {
                if reservation.reserved_cost_usd > 0.0 {
                    reservation.reserved_cost_usd
                } else {
                    max_cost.unwrap_or(0.0)
                }
            })
            .sum();
        let unknown = row.totals.cost_usd.is_none()
            && (row.totals.requests > 0 || (pending_count > 0 && max_cost.is_none()));
        if unknown {
            unknown_items.push((
                format!("unknown:cost:{}", row.kind.scope_name()),
                format!(
                    "AI agent usage is unavailable: the provider did not report cost for the {} scope, so the {} limit ({}) cannot be verified.",
                    row.kind.scope_name(),
                    row.kind.label(),
                    fmt_usd(limit)
                ),
            ));
            continue;
        }
        let spent = row.totals.cost_usd.unwrap_or(0.0);
        let projected = spent + pending_reserved;
        if projected >= limit - COST_EPSILON {
            let estimated_note = if row.totals.estimated {
                " (estimated)"
            } else {
                ""
            };
            let message = if spent < limit - COST_EPSILON && pending_count > 0 {
                format!(
                    "AI agent paused: the remaining {} budget of {} is reserved by an in-flight AI agent request ({} spent{}). Wait for it to finish or explicitly increase the limit in Settings → AI agent → Usage & budget.",
                    row.kind.label(),
                    fmt_usd(limit),
                    fmt_usd(spent),
                    estimated_note
                )
            } else {
                format!(
                    "AI agent paused: the {} limit of {} is exhausted ({} spent{}). Raise the policy limit in agent.md or explicitly increase it in Settings → AI agent → Usage & budget.",
                    row.kind.label(),
                    fmt_usd(limit),
                    fmt_usd(spent),
                    estimated_note
                )
            };
            set_stop(&mut hard_stop, "budget_exceeded", message);
        }
    }

    // Warnings from policy thresholds, using only recorded totals and reported
    // provider balances. A subscription-only snapshot (usage windows without
    // a dollar balance) never raises dollar low-credit alerts or critical
    // confirmations; its windows warn by remaining percent and reset instead.
    let subscription_only = state
        .budgets
        .get(&profile)
        .is_some_and(BudgetCache::is_subscription_only);
    let mut warnings = Vec::new();
    if let Some(threshold) = policy.warnings.remaining_percent {
        if !subscription_only {
            for row in &cost_rows {
                let Some(limit) = row.limit else { continue };
                if limit <= 0.0 {
                    continue;
                }
                if let Some(spent) = row.totals.cost_usd {
                    let remaining = (limit - spent).max(0.0);
                    let percent = (remaining / limit) * 100.0;
                    if percent <= f64::from(threshold) {
                        let estimated_note = if row.totals.estimated {
                            " estimated"
                        } else {
                            ""
                        };
                        warnings.push(SpendWarningView {
                            code: "remaining_percent".to_string(),
                            scope: row.kind.scope_name().to_string(),
                            message: format!(
                                "AI agent {} budget: {:.1}% remaining ({}{} of {}).",
                                row.kind.scope_name(),
                                percent,
                                fmt_usd(remaining),
                                estimated_note,
                                fmt_usd(limit)
                            ),
                            remaining_percent: Some(percent),
                            remaining_usd: Some(remaining),
                            threshold_percent: Some(threshold),
                            threshold_usd: None,
                            estimated: row.totals.estimated,
                            critical: true,
                            exhausted: remaining <= COST_EPSILON,
                        });
                    }
                }
            }
            if let Some(cache) = state.budgets.get(&profile)
                && let (Some(limit), Some(remaining)) = (cache.limit_usd, cache.remaining_usd)
                && limit > 0.0
            {
                let percent = (remaining.max(0.0) / limit) * 100.0;
                if percent <= f64::from(threshold) {
                    warnings.push(SpendWarningView {
                        code: "remaining_percent".to_string(),
                        scope: "provider_budget".to_string(),
                        message: format!(
                            "Provider-reported balance: {:.1}% remaining (${:.4} of ${:.4}).",
                            percent,
                            remaining.max(0.0),
                            limit
                        ),
                        remaining_percent: Some(percent),
                        remaining_usd: Some(remaining),
                        threshold_percent: Some(threshold),
                        threshold_usd: None,
                        estimated: false,
                        critical: true,
                        exhausted: remaining <= 0.0,
                    });
                }
            }
        }
        if let Some(cache) = state.budgets.get(&profile) {
            for window in &cache.windows {
                if u32::from(window.remaining_percent) <= threshold {
                    warnings.push(SpendWarningView {
                        code: "remaining_percent".to_string(),
                        scope: "provider_window".to_string(),
                        message: format!(
                            "Provider-reported {} subscription window: {}% remaining ({}).",
                            window.label,
                            window.remaining_percent,
                            format_reset_countdown(window.reset_ms, now_ms)
                        ),
                        remaining_percent: Some(f64::from(window.remaining_percent)),
                        remaining_usd: None,
                        threshold_percent: Some(threshold),
                        threshold_usd: None,
                        estimated: false,
                        critical: false,
                        exhausted: window.remaining_percent == 0,
                    });
                }
            }
        }
    }
    if let Some(threshold) = policy.warnings.remaining_credit
        && !subscription_only
    {
        for row in &cost_rows {
            let Some(limit) = row.limit else { continue };
            // An absolute credit threshold only means something when the scope
            // starts above it; otherwise the warning would fire before any
            // spending. Percentage thresholds still cover these budgets.
            if limit <= threshold {
                continue;
            }
            if let Some(spent) = row.totals.cost_usd {
                let remaining = (limit - spent).max(0.0);
                if remaining <= threshold {
                    warnings.push(SpendWarningView {
                        code: "remaining_credit".to_string(),
                        scope: row.kind.scope_name().to_string(),
                        message: format!(
                            "AI agent {} budget: {} remaining, at or below the {} warning threshold.",
                            row.kind.scope_name(),
                            fmt_usd(remaining),
                            fmt_usd(threshold)
                        ),
                        remaining_percent: (limit > 0.0)
                            .then_some((remaining / limit) * 100.0),
                        remaining_usd: Some(remaining),
                        threshold_percent: None,
                        threshold_usd: Some(threshold),
                        estimated: row.totals.estimated,
                        critical: true,
                        exhausted: remaining <= COST_EPSILON,
                    });
                }
            }
        }
        if let Some(cache) = state.budgets.get(&profile)
            && let Some(remaining) = cache.remaining_usd
            && cache.limit_usd.is_none_or(|limit| limit > threshold)
            && remaining <= threshold
        {
            warnings.push(SpendWarningView {
                code: "remaining_credit".to_string(),
                scope: "provider_budget".to_string(),
                message: format!(
                    "Provider-reported balance: ${:.4} remaining, at or below the ${:.4} warning threshold.",
                    remaining.max(0.0),
                    threshold
                ),
                remaining_percent: match cache.limit_usd {
                    Some(limit) if limit > 0.0 => Some((remaining.max(0.0) / limit) * 100.0),
                    _ => None,
                },
                remaining_usd: Some(remaining),
                threshold_percent: None,
                threshold_usd: Some(threshold),
                estimated: false,
                critical: true,
                exhausted: remaining <= 0.0,
            });
        }
    }

    let mut confirm_items: Vec<(String, String)> = Vec::new();
    let unknown_keys: Vec<String> = unknown_items.iter().map(|(key, _)| key.clone()).collect();
    for (key, message) in &unknown_items {
        match policy.on_usage_unavailable {
            UsageUnavailableAction::Stop => {
                set_stop(
                    &mut hard_stop,
                    "usage_unavailable",
                    format!(
                        "AI agent stopped: {message} Choose a provider that reports usage, or change on_usage_unavailable in agent.md."
                    ),
                );
            }
            UsageUnavailableAction::Ask => {
                let satisfied = confirmation
                    .is_some_and(|confirmation| confirmation.unknown_keys.contains(key));
                if !satisfied {
                    confirm_items.push((key.clone(), message.clone()));
                }
            }
        }
    }
    let warning_keys: Vec<String> = warnings
        .iter()
        .filter(|warning| warning.critical && !warning.exhausted)
        .map(|warning| format!("warning:{}:{}", warning.code, warning.scope))
        .collect();
    if state.spend.critical_confirm {
        let confirmed = thread.and_then(|thread| state.confirmed_warnings.get(&(profile, thread)));
        for warning in &warnings {
            if warning.exhausted || !warning.critical {
                continue;
            }
            let key = format!("warning:{}:{}", warning.code, warning.scope);
            if confirmed.is_some_and(|set| set.contains(&key)) {
                continue;
            }
            if confirmation.is_some_and(|confirmation| confirmation.warning_keys.contains(&key)) {
                continue;
            }
            confirm_items.push((
                key,
                format!(
                    "{} Confirm to continue after this warning.",
                    warning.message
                ),
            ));
        }
    }

    let confirm = if hard_stop.is_none() && !confirm_items.is_empty() {
        let body = confirm_items
            .iter()
            .map(|(_, message)| message.as_str())
            .collect::<Vec<_>>()
            .join("\n\n");
        let prompt = format!(
            "{body}\n\nConfirm to send this provider request anyway, or deny to stop the turn."
        );
        Some((
            prompt,
            SpendConfirmation {
                warning_keys,
                unknown_keys,
            },
        ))
    } else {
        None
    };

    SpendEvaluation {
        hard_stop,
        confirm,
        warnings,
        limits: limits_view,
        turn,
        conversation,
        day,
        month,
        pending_requests: pending.len() as u32,
        effective_max_tokens,
        has_cost_limit,
    }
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
                format!("Could not read the AI agent usage totals: {error}"),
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
                format!("Could not read the AI agent usage totals: {error}"),
            );
            return UsageDocument::default();
        }
    };
    let document: UsageDocument = match serde_json::from_slice(&bytes) {
        Ok(document) => document,
        Err(error) => {
            crate::diagnostics::warn(
                LOG_TARGET,
                format!("Could not read the AI agent usage totals: {error}"),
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
    let key_result = state.store().api_key(profile.id);
    match &key_result {
        Ok(key) => {
            let tag = account_tag(&profile, key.as_ref().map(|value| value.as_str()));
            if let Err(message) = tracker.observe_account(profile.id, &tag, now_ms) {
                crate::diagnostics::warn(LOG_TARGET, &message);
            }
        }
        Err(message) => crate::diagnostics::warn(LOG_TARGET, message),
    }
    if tracker.needs_budget_refresh(&profile, refresh, now_ms)
        && agent_provider::key_budget_url(&profile).is_some()
    {
        // Claim the attempt before awaiting the provider so concurrent
        // automatic usage reads reuse the cache instead of fetching twice.
        if let Err(message) = tracker.note_budget_attempt(profile.id, now_ms) {
            crate::diagnostics::warn(LOG_TARGET, &message);
        }
        if let Ok(Some(key)) = key_result {
            match agent_provider::fetch_key_budget(&profile, Some(key.as_str())).await {
                Ok(budget) => {
                    if let Err(message) = tracker.record_budget(profile.id, budget, now_epoch_ms())
                    {
                        crate::diagnostics::warn(LOG_TARGET, &message);
                    }
                }
                Err(message) => crate::diagnostics::warn(LOG_TARGET, &message),
            }
        }
    }
    let thread_id = session_id.and_then(|session| state.thread_id_for_usage(session));
    let view = tracker.view(&profile, thread_id, now_epoch_ms())?;
    Ok(Some(view))
}

fn usage_policy_for_state(state: &AgentState) -> Result<UsagePolicy, String> {
    match state.store().read_instructions()? {
        Some(text) => {
            let policy = crate::agent_policy::AgentPolicy::parse(&text)
                .map_err(|error| error.to_string())?;
            Ok(policy.usage_policy())
        }
        None => Ok(UsagePolicy::default()),
    }
}

fn active_spend_view(
    state: &AgentState,
    session_id: Option<Uuid>,
    now_ms: i64,
) -> Result<Option<AgentSpendView>, String> {
    let Some(profile) = state.store().active()? else {
        return Ok(None);
    };
    let policy = usage_policy_for_state(state)?;
    let tag = match state.store().api_key(profile.id) {
        Ok(key) => Some(account_tag(&profile, key.as_deref().map(String::as_str))),
        Err(message) => {
            crate::diagnostics::warn(LOG_TARGET, &message);
            None
        }
    };
    let thread_id = session_id.and_then(|session| state.thread_id_for_usage(session));
    let view = state.usage().spend_view(
        &profile,
        thread_id,
        &policy,
        tag.as_deref(),
        now_ms,
        crate::agent::MAX_REPLY_TOKENS,
    )?;
    Ok(Some(view))
}

/// IPC: spending gate status for the active provider and optional session.
#[tauri::command]
pub(crate) fn agent_spend_status(
    state: tauri::State<'_, AgentState>,
    session_id: Option<Uuid>,
) -> Result<Option<AgentSpendView>, String> {
    active_spend_view(&state, session_id, now_epoch_ms())
}

/// IPC: pause or resume every in-app agent provider request.
#[tauri::command]
pub(crate) fn agent_spend_set_paused(
    state: tauri::State<'_, AgentState>,
    paused: bool,
) -> Result<SpendSettingsView, String> {
    state.usage().set_paused(paused)
}

/// IPC: toggle the optional confirmation prompt at a policy warning threshold.
#[tauri::command]
pub(crate) fn agent_spend_set_critical_confirm(
    state: tauri::State<'_, AgentState>,
    enabled: bool,
) -> Result<SpendSettingsView, String> {
    state.usage().set_critical_confirm(enabled)
}

/// IPC: explicitly increase one budget counter for the current window.
#[tauri::command]
pub(crate) fn agent_spend_increase(
    state: tauri::State<'_, AgentState>,
    session_id: Option<Uuid>,
    scope: String,
    amount: f64,
    confirm: bool,
) -> Result<AgentSpendView, String> {
    let Some(profile) = state.store().active()? else {
        return Err("Choose an active AI agent provider before increasing a budget.".into());
    };
    let kind = SpendScopeKind::parse(&scope).ok_or_else(|| {
        "Unknown budget scope. Use requests_per_turn, tokens_per_turn, cost_per_turn, cost_per_conversation, cost_per_day, or cost_per_month.".to_string()
    })?;
    let policy = usage_policy_for_state(&state)?;
    let has_base = match kind {
        SpendScopeKind::RequestsPerTurn => policy.limits.max_requests_per_turn.is_some(),
        SpendScopeKind::TokensPerTurn => policy.limits.max_tokens_per_turn.is_some(),
        SpendScopeKind::CostPerTurn => policy.limits.max_cost_per_turn.is_some(),
        SpendScopeKind::CostPerConversation => policy.limits.max_cost_per_conversation.is_some(),
        SpendScopeKind::CostPerDay => policy.limits.max_cost_per_day.is_some(),
        SpendScopeKind::CostPerMonth => policy.limits.max_cost_per_month.is_some(),
    };
    if !has_base {
        return Err(format!(
            "No {} limit is configured in agent.md to increase.",
            kind.label()
        ));
    }
    let thread_id = session_id.and_then(|session| state.thread_id_for_usage(session));
    let now_ms = now_epoch_ms();
    state
        .usage()
        .add_increase(profile.id, thread_id, kind, amount, confirm, now_ms)?;
    active_spend_view(&state, session_id, now_ms)?
        .ok_or_else(|| "Choose an active AI agent provider before increasing a budget.".to_string())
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

    fn tracker_at(directory: &Path, now: i64) -> UsageTracker {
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
        let tracker = tracker_at(dir.path(), day1());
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
        let tracker = tracker_at(dir.path(), day1());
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
        let tracker = tracker_at(dir.path(), day1());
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
            let tracker = tracker_at(dir.path(), first);
            tracker
                .record_model(&p, thread, &sample_usage(), &RateLimits::default(), first)
                .unwrap();
            tracker.record_tool(id, thread, first).unwrap();
        }
        // Same day: totals come back from disk, session totals are app-lifetime only.
        {
            let tracker = tracker_at(dir.path(), first + 1000);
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
            let tracker = tracker_at(dir.path(), next_day);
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
            let tracker = tracker_at(dir.path(), next_day + 1000);
            let view = tracker.view(&p, Some(thread), next_day + 1000).unwrap();
            assert_eq!(view.day.requests, 1);
            assert_eq!(view.month.requests, 2);
        }
        // Next UTC month: both reset.
        let next_month = next_day + 31 * 86_400_000;
        {
            let tracker = tracker_at(dir.path(), next_month);
            let view = tracker.view(&p, Some(thread), next_month).unwrap();
            assert_eq!(view.day, UsageTotals::default());
            assert_eq!(view.month, UsageTotals::default());
            assert_eq!(view.updated_at_ms, Some(next_day));
        }
    }

    #[test]
    fn spending_gate_accessors_expose_scoped_totals_and_cached_budget() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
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
        let tracker = tracker_at(dir.path(), day1());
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
        let tracker = tracker_at(dir.path(), day1());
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
        let tracker = tracker_at(dir.path(), day1());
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
            let tracker = tracker_at(dir.path(), day1());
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

    fn spend_policy(limits: crate::agent_policy::UsageLimits) -> UsagePolicy {
        UsagePolicy {
            tracking: true,
            limits,
            warnings: crate::agent_policy::UsageWarnings {
                remaining_percent: None,
                remaining_credit: None,
            },
            on_budget_exceeded: crate::agent_policy::BudgetExceededAction::Stop,
            on_usage_unavailable: UsageUnavailableAction::Stop,
        }
    }

    fn authorize(
        tracker: &UsageTracker,
        p: &ProviderProfile,
        thread: Uuid,
        policy: &UsagePolicy,
        now: i64,
        confirmation: Option<&SpendConfirmation>,
    ) -> SpendGateOutcome {
        tracker.authorize_request(p.id, thread, policy, "account-a", now, 2048, confirmation)
    }

    fn allowance(outcome: SpendGateOutcome) -> SpendAuthorization {
        match outcome {
            SpendGateOutcome::Allow(authorization) => authorization,
            other => panic!("expected allow, got {other:?}"),
        }
    }

    fn complete(
        tracker: &UsageTracker,
        p: &ProviderProfile,
        thread: Uuid,
        reservation: Uuid,
        usage: CompletionUsage,
        now: i64,
    ) {
        tracker
            .complete_reserved(
                reservation,
                p,
                thread,
                "account-a",
                &usage,
                &RateLimits::default(),
                now,
            )
            .unwrap();
    }

    #[test]
    fn spend_gate_enforces_requests_and_tokens_per_turn_with_reply_cap() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        tracker.begin_turn(id, thread).unwrap();

        let mut limits = crate::agent_policy::UsageLimits {
            max_requests_per_turn: Some(1),
            ..Default::default()
        };
        let requests_policy = spend_policy(limits.clone());
        let first = allowance(authorize(
            &tracker,
            &p,
            thread,
            &requests_policy,
            day1(),
            None,
        ));
        complete(
            &tracker,
            &p,
            thread,
            first.reservation,
            sample_usage(),
            day1(),
        );
        match authorize(&tracker, &p, thread, &requests_policy, day1() + 1, None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "budget_exceeded");
                assert!(
                    message.contains("requests-per-turn limit of 1"),
                    "{message}"
                );
            }
            other => panic!("expected stop, got {other:?}"),
        }

        // Tokens per turn cap the reply size and stop once the turn total is spent.
        tracker.begin_turn(id, thread).unwrap();
        limits.max_requests_per_turn = None;
        limits.max_tokens_per_turn = Some(100);
        let tokens_policy = spend_policy(limits.clone());
        let first = allowance(authorize(
            &tracker,
            &p,
            thread,
            &tokens_policy,
            day1(),
            None,
        ));
        assert_eq!(first.max_tokens, 100);
        complete(
            &tracker,
            &p,
            thread,
            first.reservation,
            CompletionUsage {
                input_tokens: Some(30),
                output_tokens: Some(10),
                cached_tokens: None,
                cost_usd: Some(0.01),
                estimated: false,
            },
            day1(),
        );
        let second = allowance(authorize(
            &tracker,
            &p,
            thread,
            &tokens_policy,
            day1() + 1,
            None,
        ));
        assert_eq!(second.max_tokens, 60);
        complete(
            &tracker,
            &p,
            thread,
            second.reservation,
            CompletionUsage {
                input_tokens: Some(40),
                output_tokens: Some(20),
                cached_tokens: None,
                cost_usd: Some(0.01),
                estimated: false,
            },
            day1() + 1,
        );
        match authorize(&tracker, &p, thread, &tokens_policy, day1() + 2, None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "budget_exceeded");
                assert!(
                    message.contains("tokens-per-turn limit of 100"),
                    "{message}"
                );
            }
            other => panic!("expected stop, got {other:?}"),
        }
    }

    #[test]
    fn spend_gate_enforces_turn_conversation_day_and_month_cost_limits() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let other_thread = Uuid::new_v4();
        let p = profile(id);
        let limits = crate::agent_policy::UsageLimits {
            max_cost_per_turn: Some(1.0),
            max_cost_per_conversation: Some(1.0),
            max_cost_per_day: Some(1.0),
            max_cost_per_month: Some(1.0),
            ..Default::default()
        };
        let policy = spend_policy(limits);

        tracker.begin_turn(id, thread).unwrap();
        let first = allowance(authorize(&tracker, &p, thread, &policy, day1(), None));
        complete(
            &tracker,
            &p,
            thread,
            first.reservation,
            CompletionUsage {
                input_tokens: Some(10),
                output_tokens: Some(5),
                cached_tokens: None,
                cost_usd: Some(0.6),
                estimated: false,
            },
            day1(),
        );
        let second = allowance(authorize(&tracker, &p, thread, &policy, day1() + 1, None));
        complete(
            &tracker,
            &p,
            thread,
            second.reservation,
            CompletionUsage {
                cost_usd: Some(0.4),
                ..CompletionUsage::default()
            },
            day1() + 1,
        );
        match authorize(&tracker, &p, thread, &policy, day1() + 2, None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "budget_exceeded");
                assert!(message.contains("cost per turn"), "{message}");
            }
            other => panic!("expected turn stop, got {other:?}"),
        }
        // A new turn resets the turn total but the conversation total remains.
        tracker.begin_turn(id, thread).unwrap();
        match authorize(&tracker, &p, thread, &policy, day1() + 3, None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "budget_exceeded");
                assert!(message.contains("cost per conversation"), "{message}");
            }
            other => panic!("expected conversation stop, got {other:?}"),
        }
        // A fresh conversation still shares the day and month totals.
        tracker.begin_turn(id, other_thread).unwrap();
        match authorize(&tracker, &p, other_thread, &policy, day1() + 10, None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "budget_exceeded");
                assert!(message.contains("cost per day"), "{message}");
            }
            other => panic!("expected day stop, got {other:?}"),
        }
        // Next UTC day resets the day total; the month total still blocks.
        let next_day = day1() + 86_400_000;
        match authorize(&tracker, &p, other_thread, &policy, next_day, None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "budget_exceeded");
                assert!(message.contains("cost per month"), "{message}");
            }
            other => panic!("expected month stop, got {other:?}"),
        }
    }

    #[test]
    fn spend_gate_reserves_tokens_and_cost_for_in_flight_requests() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);

        // Token reservation: a pending request reserves its reply allowance.
        let limits = crate::agent_policy::UsageLimits {
            max_tokens_per_turn: Some(100),
            ..Default::default()
        };
        let tokens_policy = spend_policy(limits.clone());
        tracker.begin_turn(id, thread).unwrap();
        let held = allowance(authorize(
            &tracker,
            &p,
            thread,
            &tokens_policy,
            day1(),
            None,
        ));
        assert_eq!(held.max_tokens, 100);
        match authorize(&tracker, &p, thread, &tokens_policy, day1() + 1, None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "budget_exceeded");
                assert!(message.contains("reserved in flight"), "{message}");
            }
            other => panic!("expected reserved stop, got {other:?}"),
        }
        tracker.cancel_reserved(held.reservation).unwrap();
        let retry = allowance(authorize(
            &tracker,
            &p,
            thread,
            &tokens_policy,
            day1() + 2,
            None,
        ));
        complete(
            &tracker,
            &p,
            thread,
            retry.reservation,
            CompletionUsage::default(),
            day1() + 2,
        );

        // Cost reservation: shared day budget counts each in-flight request at
        // the largest reported single-request cost.
        let p2 = profile(Uuid::new_v4());
        let thread2 = Uuid::new_v4();
        let other = Uuid::new_v4();
        tracker.begin_turn(p2.id, thread2).unwrap();
        tracker.begin_turn(p2.id, other).unwrap();
        let cost_limits = crate::agent_policy::UsageLimits {
            max_cost_per_day: Some(0.10),
            ..Default::default()
        };
        let cost_policy = spend_policy(cost_limits);
        let seed = allowance(authorize(
            &tracker,
            &p2,
            thread2,
            &cost_policy,
            day1(),
            None,
        ));
        complete(
            &tracker,
            &p2,
            thread2,
            seed.reservation,
            CompletionUsage {
                cost_usd: Some(0.04),
                ..CompletionUsage::default()
            },
            day1(),
        );
        let held_a = allowance(authorize(
            &tracker,
            &p2,
            thread2,
            &cost_policy,
            day1() + 1,
            None,
        ));
        let held_b = allowance(authorize(
            &tracker,
            &p2,
            other,
            &cost_policy,
            day1() + 1,
            None,
        ));
        // 0.04 spent + 0.04 + 0.04 reserved reaches the 0.10 limit.
        match authorize(&tracker, &p2, other, &cost_policy, day1() + 2, None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "budget_exceeded");
                assert!(message.contains("in-flight"), "{message}");
            }
            other_outcome => panic!("expected reservation stop, got {other_outcome:?}"),
        }
        tracker.cancel_reserved(held_b.reservation).unwrap();
        tracker.cancel_reserved(held_a.reservation).unwrap();
        let _ = allowance(authorize(
            &tracker,
            &p2,
            thread2,
            &cost_policy,
            day1() + 3,
            None,
        ));
    }

    #[test]
    fn spend_gate_handles_unknown_usage_ask_or_stop_and_estimated_costs() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        let limits = crate::agent_policy::UsageLimits {
            max_cost_per_day: Some(1.0),
            max_tokens_per_turn: Some(1000),
            ..Default::default()
        };

        // Stop policy: the first request is admitted before any usage is
        // known; once the response omits cost/tokens the next one stops.
        let stop_policy = spend_policy(limits.clone());
        tracker.begin_turn(id, thread).unwrap();
        let first = allowance(authorize(&tracker, &p, thread, &stop_policy, day1(), None));
        complete(
            &tracker,
            &p,
            thread,
            first.reservation,
            CompletionUsage::default(),
            day1(),
        );
        match authorize(&tracker, &p, thread, &stop_policy, day1() + 1, None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "usage_unavailable");
                assert!(message.contains("did not report"), "{message}");
            }
            other => panic!("expected usage unavailable stop, got {other:?}"),
        }

        // Ask policy: confirm covers exactly one request at a time.
        let mut ask_policy = spend_policy(limits);
        ask_policy.on_usage_unavailable = UsageUnavailableAction::Ask;
        let (prompt, confirmation) =
            match authorize(&tracker, &p, thread, &ask_policy, day1() + 2, None) {
                SpendGateOutcome::Confirm {
                    prompt,
                    confirmation,
                } => (prompt, confirmation),
                other => panic!("expected confirm, got {other:?}"),
            };
        assert!(prompt.contains("usage is unavailable"), "{prompt}");
        assert!(
            confirmation
                .unknown_keys
                .contains(&"unknown:cost:day".to_string())
        );
        let allowed = allowance(authorize(
            &tracker,
            &p,
            thread,
            &ask_policy,
            day1() + 3,
            Some(&confirmation),
        ));
        complete(
            &tracker,
            &p,
            thread,
            allowed.reservation,
            CompletionUsage::default(),
            day1() + 3,
        );
        // A confirmation is not reused for the next request.
        assert!(matches!(
            authorize(&tracker, &p, thread, &ask_policy, day1() + 4, None),
            SpendGateOutcome::Confirm { .. }
        ));

        // Estimated cost is tracked and labelled rather than discarded.
        let p2 = profile(Uuid::new_v4());
        let thread2 = Uuid::new_v4();
        tracker.begin_turn(p2.id, thread2).unwrap();
        let estimated = crate::agent_policy::UsageLimits {
            max_cost_per_day: Some(1.0),
            max_cost_per_turn: Some(0.5),
            ..Default::default()
        };
        let estimated_policy = spend_policy(estimated);
        let first = allowance(authorize(
            &tracker,
            &p2,
            thread2,
            &estimated_policy,
            day1(),
            None,
        ));
        complete(
            &tracker,
            &p2,
            thread2,
            first.reservation,
            CompletionUsage {
                cost_usd: Some(0.5),
                estimated: true,
                ..CompletionUsage::default()
            },
            day1(),
        );
        match authorize(&tracker, &p2, thread2, &estimated_policy, day1() + 1, None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "budget_exceeded");
                assert!(message.contains("(estimated)"), "{message}");
            }
            other => panic!("expected estimated stop, got {other:?}"),
        }
    }

    #[test]
    fn spend_gate_warns_at_policy_thresholds_and_confirms_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        let limits = crate::agent_policy::UsageLimits {
            max_cost_per_day: Some(1.0),
            ..Default::default()
        };
        let mut policy = spend_policy(limits);
        policy.warnings = crate::agent_policy::UsageWarnings {
            remaining_percent: Some(25),
            remaining_credit: Some(0.3),
        };
        tracker.begin_turn(id, thread).unwrap();
        let first = allowance(authorize(&tracker, &p, thread, &policy, day1(), None));
        complete(
            &tracker,
            &p,
            thread,
            first.reservation,
            CompletionUsage {
                cost_usd: Some(0.8),
                estimated: true,
                ..CompletionUsage::default()
            },
            day1(),
        );
        let view = tracker
            .spend_view(
                &p,
                Some(thread),
                &policy,
                Some("account-a"),
                day1() + 1,
                2048,
            )
            .unwrap();
        assert!(!view.blocked);
        assert!(view.warnings.len() >= 2, "{:?}", view.warnings);
        assert!(view.warnings.iter().all(|warning| warning.estimated));
        assert!(
            view.warnings
                .iter()
                .any(|warning| warning.code == "remaining_percent" && warning.scope == "day")
        );
        assert!(
            view.warnings
                .iter()
                .any(|warning| warning.code == "remaining_credit" && warning.scope == "day")
        );
        assert_eq!(view.limits.cost_per_day, Some(1.0));

        // Without critical confirm, warnings do not interrupt the turn.
        let allowed_without_confirm =
            allowance(authorize(&tracker, &p, thread, &policy, day1() + 1, None));
        tracker
            .cancel_reserved(allowed_without_confirm.reservation)
            .unwrap();
        tracker.set_critical_confirm(true).unwrap();
        let (prompt, confirmation) =
            match authorize(&tracker, &p, thread, &policy, day1() + 2, None) {
                SpendGateOutcome::Confirm {
                    prompt,
                    confirmation,
                } => (prompt, confirmation),
                other => panic!("expected warning confirm, got {other:?}"),
            };
        assert!(
            prompt.contains("Confirm to continue after this warning"),
            "{prompt}"
        );
        let allowed = allowance(authorize(
            &tracker,
            &p,
            thread,
            &policy,
            day1() + 3,
            Some(&confirmation),
        ));
        complete(
            &tracker,
            &p,
            thread,
            allowed.reservation,
            CompletionUsage::default(),
            day1() + 3,
        );
        // The warning confirmation is remembered for the rest of the turn.
        let allowed_again = allowance(authorize(&tracker, &p, thread, &policy, day1() + 4, None));
        complete(
            &tracker,
            &p,
            thread,
            allowed_again.reservation,
            CompletionUsage::default(),
            day1() + 4,
        );
        // A new turn asks again.
        tracker.begin_turn(id, thread).unwrap();
        assert!(matches!(
            authorize(&tracker, &p, thread, &policy, day1() + 5, None),
            SpendGateOutcome::Confirm { .. }
        ));
    }

    #[test]
    fn spend_gate_stops_on_reported_provider_exhaustion_without_inventing_balances() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        let policy = spend_policy(crate::agent_policy::UsageLimits::default());
        tracker.begin_turn(id, thread).unwrap();

        // No reported budget: warnings stay empty and nothing is blocked.
        let view = tracker
            .spend_view(&p, Some(thread), &policy, Some("account-a"), day1(), 2048)
            .unwrap();
        assert!(view.warnings.is_empty());
        assert!(!view.blocked);
        assert_eq!(view.block_message, None);

        tracker
            .record_budget(
                id,
                KeyBudget {
                    remaining_usd: Some(0.0),
                    limit_usd: Some(10.0),
                    windows: Vec::new(),
                },
                day1(),
            )
            .unwrap();
        match authorize(&tracker, &p, thread, &policy, day1(), None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "provider_balance_exhausted");
                assert!(message.contains("reports"), "{message}");
            }
            other => panic!("expected balance stop, got {other:?}"),
        }

        tracker
            .record_budget(
                id,
                KeyBudget {
                    remaining_usd: None,
                    limit_usd: None,
                    windows: vec![UsageWindow {
                        label: "5-hour".into(),
                        remaining_percent: 0,
                        reset_ms: None,
                    }],
                },
                day1(),
            )
            .unwrap();
        match authorize(&tracker, &p, thread, &policy, day1(), None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "provider_budget_exhausted");
                assert!(message.contains("5-hour"), "{message}");
            }
            other => panic!("expected window stop, got {other:?}"),
        }

        // Rate headers: zero remaining blocks until the reported reset time.
        tracker
            .record_budget(
                id,
                KeyBudget {
                    remaining_usd: None,
                    limit_usd: None,
                    windows: Vec::new(),
                },
                day1(),
            )
            .unwrap();
        let reservation = allowance(authorize(&tracker, &p, thread, &policy, day1(), None));
        tracker
            .complete_reserved(
                reservation.reservation,
                &p,
                thread,
                "account-a",
                &sample_usage(),
                &RateLimits {
                    requests_remaining: Some(0),
                    requests_limit: Some(100),
                    requests_reset_ms: Some(day1() + 1000),
                    ..RateLimits::default()
                },
                day1(),
            )
            .unwrap();
        match authorize(&tracker, &p, thread, &policy, day1() + 10, None) {
            SpendGateOutcome::Stop { code, .. } => assert_eq!(code, "rate_limit_exhausted"),
            other => panic!("expected rate stop, got {other:?}"),
        }
        // Once the reset time has passed the reported zero no longer blocks.
        assert!(matches!(
            authorize(&tracker, &p, thread, &policy, day1() + 2000, None),
            SpendGateOutcome::Allow(_)
        ));
    }

    #[test]
    fn spend_pause_and_explicit_increases_persist_and_expire_with_windows() {
        let dir = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        let limits = crate::agent_policy::UsageLimits {
            max_cost_per_day: Some(1.0),
            max_cost_per_conversation: Some(1.0),
            ..Default::default()
        };
        let policy = spend_policy(limits);

        {
            let tracker = tracker_at(dir.path(), day1());
            tracker.begin_turn(id, thread).unwrap();
            let settings = tracker.set_paused(true).unwrap();
            assert!(settings.paused);
            match authorize(&tracker, &p, thread, &policy, day1(), None) {
                SpendGateOutcome::Stop { code, message } => {
                    assert_eq!(code, "paused");
                    assert!(message.contains("Settings"), "{message}");
                }
                other => panic!("expected paused stop, got {other:?}"),
            }
            assert!(!tracker.set_paused(false).unwrap().paused);
            assert!(tracker.set_critical_confirm(true).unwrap().critical_confirm);

            // Invalid and unconfirmed increases are rejected.
            assert!(
                tracker
                    .add_increase(
                        id,
                        Some(thread),
                        SpendScopeKind::CostPerDay,
                        0.5,
                        false,
                        day1()
                    )
                    .unwrap_err()
                    .contains("Confirm")
            );
            assert!(
                tracker
                    .add_increase(
                        id,
                        Some(thread),
                        SpendScopeKind::CostPerDay,
                        0.0,
                        true,
                        day1()
                    )
                    .is_err()
            );
            assert!(
                tracker
                    .add_increase(
                        id,
                        Some(thread),
                        SpendScopeKind::TokensPerTurn,
                        1.5,
                        true,
                        day1()
                    )
                    .is_err()
            );
            assert!(
                tracker
                    .add_increase(id, None, SpendScopeKind::CostPerTurn, 1.0, true, day1())
                    .is_err()
            );
            assert!(
                tracker
                    .add_increase(
                        id,
                        Some(thread),
                        SpendScopeKind::CostPerDay,
                        0.5,
                        true,
                        day1()
                    )
                    .is_ok()
            );
            assert!(
                tracker
                    .add_increase(
                        id,
                        Some(thread),
                        SpendScopeKind::CostPerConversation,
                        0.5,
                        true,
                        day1()
                    )
                    .is_ok()
            );
            tracker
                .record_model(
                    &p,
                    thread,
                    &CompletionUsage {
                        cost_usd: Some(1.0),
                        ..CompletionUsage::default()
                    },
                    &RateLimits::default(),
                    day1(),
                )
                .unwrap();
            let view = tracker
                .spend_view(
                    &p,
                    Some(thread),
                    &policy,
                    Some("account-a"),
                    day1() + 1,
                    2048,
                )
                .unwrap();
            assert_eq!(view.limits.cost_per_day, Some(1.5));
            assert_eq!(view.limits.cost_per_conversation, Some(1.5));
            assert_eq!(view.limits.cost_per_turn, None);
            assert_eq!(view.limits.requests_per_turn, None);
            assert_eq!(view.increases.len(), 2);
            assert!(!view.blocked, "{:?}", view.block_message);
        }

        // Settings survive a restart; a new UTC day drops the day increase
        // while the conversation increase remains.
        let next_day = day1() + 86_400_000;
        let tracker = tracker_at(dir.path(), next_day);
        assert!(!tracker.lock().unwrap().spend.paused);
        assert!(tracker.lock().unwrap().spend.critical_confirm);
        let view = tracker
            .spend_view(&p, Some(thread), &policy, Some("account-a"), next_day, 2048)
            .unwrap();
        assert_eq!(view.limits.cost_per_day, Some(1.0));
        assert_eq!(view.limits.cost_per_conversation, Some(1.5));
        assert_eq!(view.increases.len(), 1);

        tracker.conversation_reset(thread).unwrap();
        let view = tracker
            .spend_view(&p, Some(thread), &policy, Some("account-a"), next_day, 2048)
            .unwrap();
        assert_eq!(view.limits.cost_per_conversation, Some(1.0));
        assert!(view.increases.is_empty());
    }

    #[test]
    fn account_changes_reset_cached_totals_and_budgets_without_storing_keys() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        let tag_a = account_tag(&p, Some("sk-secret-alpha"));
        let tag_b = account_tag(&p, Some("sk-secret-beta"));
        assert_ne!(tag_a, tag_b);
        assert!(!tag_a.contains("sk-secret"));

        tracker
            .record_model_with_account(
                &p,
                thread,
                &tag_a,
                &sample_usage(),
                &RateLimits::default(),
                day1(),
            )
            .unwrap();
        tracker
            .record_budget(
                id,
                KeyBudget {
                    remaining_usd: Some(4.0),
                    limit_usd: Some(10.0),
                    windows: Vec::new(),
                },
                day1(),
            )
            .unwrap();
        let before = tracker.view(&p, Some(thread), day1()).unwrap();
        assert_eq!(before.day.requests, 1);
        assert_eq!(before.remaining_usd, Some(4.0));

        // A different key for the same profile starts from empty totals and no
        // cached provider balance.
        let meter = ProfileUsageMeter::new_for_account(&tracker, &p, thread, tag_b.clone());
        meter.record_completion(&sample_usage(), &RateLimits::default(), day1() + 10);
        let after = tracker.view(&p, Some(thread), day1() + 10).unwrap();
        assert_eq!(after.day.requests, 1);
        assert_eq!(after.session.requests, 1);
        assert_eq!(after.remaining_usd, None);
        assert!(tracker.cached_budget(id).is_none());

        let text = fs::read_to_string(dir.path().join(USAGE_FILE_NAME)).unwrap();
        for forbidden in ["sk-secret-alpha", "sk-secret-beta", "Bearer", "sk-"] {
            assert!(!text.contains(forbidden), "unexpected {forbidden}");
        }
        assert!(text.contains(&tag_b));

        // Restarting with a third account resets the persisted totals too.
        let tag_c = account_tag(&p, Some("sk-secret-gamma"));
        {
            let tracker2 = tracker_at(dir.path(), day1() + 20);
            tracker2.observe_account(id, &tag_c, day1() + 20).unwrap();
            let view = tracker2.view(&p, None, day1() + 20).unwrap();
            assert_eq!(view.day, UsageTotals::default());
            assert_eq!(view.month, UsageTotals::default());
        }
        let text = fs::read_to_string(dir.path().join(USAGE_FILE_NAME)).unwrap();
        assert!(text.contains(&tag_c));
        for forbidden in ["sk-secret", "apiKey", "authorization"] {
            assert!(!text.contains(forbidden), "unexpected {forbidden}");
        }
    }

    #[test]
    fn spend_document_is_bounded_and_rejects_bad_json_safely() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(SPEND_FILE_NAME), b"not json").unwrap();
        let tracker = tracker_at(dir.path(), day1());
        assert!(!tracker.set_paused(false).unwrap().paused);
        let text = fs::read_to_string(dir.path().join(SPEND_FILE_NAME)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["paused"], false);

        let view_json = serde_json::to_value(SpendScopeKind::CostPerDay).unwrap();
        assert_eq!(view_json, json!("cost_per_day"));
        assert_eq!(
            SpendScopeKind::parse("cost_per_day"),
            Some(SpendScopeKind::CostPerDay)
        );
        assert_eq!(SpendScopeKind::parse("unknown"), None);
    }

    #[test]
    fn stored_profiles_are_pruned_to_a_fixed_bound() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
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

    #[test]
    fn default_policy_does_not_warn_about_local_limits_below_the_credit_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        let policy =
            crate::agent_policy::AgentPolicy::parse(crate::agent_policy::INSTRUCTIONS_TEMPLATE)
                .unwrap()
                .usage_policy();
        tracker.begin_turn(id, thread).unwrap();
        // OpenCode Go reports a zero cost for subscription allowance usage, so
        // the local totals exist with cost 0 before any dollar budget is spent.
        tracker
            .record_model(
                &p,
                thread,
                &CompletionUsage {
                    cost_usd: Some(0.0),
                    ..CompletionUsage::default()
                },
                &RateLimits::default(),
                day1(),
            )
            .unwrap();
        let view = tracker
            .spend_view(
                &p,
                Some(thread),
                &policy,
                Some("account-a"),
                day1() + 1,
                2048,
            )
            .unwrap();
        assert!(
            view.warnings.is_empty(),
            "a pristine local limit at or below the credit threshold must not warn: {:?}",
            view.warnings
        );
    }

    #[test]
    fn configured_local_limits_above_the_credit_threshold_still_warn() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        let limits = crate::agent_policy::UsageLimits {
            max_cost_per_day: Some(10.0),
            ..Default::default()
        };
        let mut policy = spend_policy(limits);
        policy.warnings = crate::agent_policy::UsageWarnings {
            remaining_percent: Some(20),
            remaining_credit: Some(5.0),
        };
        tracker.begin_turn(id, thread).unwrap();
        // An empty or as-yet-unloaded budget snapshot is unknown, not a
        // subscription allowance, so genuine local warnings still apply.
        tracker
            .record_budget(id, KeyBudget::default(), day1())
            .unwrap();
        tracker
            .record_model(
                &p,
                thread,
                &CompletionUsage {
                    cost_usd: Some(5.5),
                    ..CompletionUsage::default()
                },
                &RateLimits::default(),
                day1(),
            )
            .unwrap();
        let view = tracker
            .spend_view(
                &p,
                Some(thread),
                &policy,
                Some("account-a"),
                day1() + 1,
                2048,
            )
            .unwrap();
        let warning = view
            .warnings
            .iter()
            .find(|warning| warning.code == "remaining_credit" && warning.scope == "day")
            .unwrap_or_else(|| panic!("expected a day credit warning: {:?}", view.warnings));
        assert!(warning.critical);
        assert_eq!(warning.remaining_usd, Some(4.5));
        assert!(
            warning
                .message
                .contains("$4.5000 remaining, at or below the $5.0000 warning threshold."),
            "{}",
            warning.message
        );
    }

    #[test]
    fn subscription_windows_warn_by_percent_and_reset_without_dollar_alerts_or_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = provider_profile(
            id,
            ProviderProtocol::ChatCompletions,
            agent_provider::OPENCODE_GO_DEFAULT_BASE_URL,
        );
        let limits = crate::agent_policy::UsageLimits {
            max_cost_per_day: Some(10.0),
            ..Default::default()
        };
        let mut policy = spend_policy(limits.clone());
        policy.warnings = crate::agent_policy::UsageWarnings {
            remaining_percent: Some(50),
            remaining_credit: Some(5.0),
        };
        tracker
            .record_budget(
                id,
                KeyBudget {
                    remaining_usd: None,
                    limit_usd: None,
                    windows: vec![UsageWindow {
                        label: "5-hour".into(),
                        remaining_percent: 15,
                        reset_ms: Some(day1() + 7_200_000),
                    }],
                },
                day1(),
            )
            .unwrap();
        tracker.begin_turn(id, thread).unwrap();
        tracker
            .record_model(
                &p,
                thread,
                &CompletionUsage {
                    cost_usd: Some(5.5),
                    ..CompletionUsage::default()
                },
                &RateLimits::default(),
                day1(),
            )
            .unwrap();
        let view = tracker
            .spend_view(&p, Some(thread), &policy, Some("account-a"), day1(), 2048)
            .unwrap();
        assert_eq!(view.warnings.len(), 1, "{:?}", view.warnings);
        let warning = &view.warnings[0];
        assert_eq!(warning.code, "remaining_percent");
        assert_eq!(warning.scope, "provider_window");
        assert_eq!(warning.remaining_percent, Some(15.0));
        assert!(!warning.critical);
        assert!(
            warning.message.contains("15% remaining"),
            "{}",
            warning.message
        );
        assert!(
            warning.message.contains("resets in 2h 0m"),
            "{}",
            warning.message
        );
        assert!(
            view.warnings
                .iter()
                .all(|warning| warning.code != "remaining_credit")
        );

        // Subscription window warnings stay informational even when critical
        // confirmation is enabled.
        tracker.set_critical_confirm(true).unwrap();
        let allowed = allowance(authorize(
            &tracker,
            &p,
            thread,
            &policy,
            day1() + 1_000,
            None,
        ));
        tracker.cancel_reserved(allowed.reservation).unwrap();

        // The configured local hard limit still stops requests.
        let stricter = spend_policy(crate::agent_policy::UsageLimits {
            max_cost_per_day: Some(5.0),
            ..Default::default()
        });
        match authorize(&tracker, &p, thread, &stricter, day1() + 2_000, None) {
            SpendGateOutcome::Stop { code, message } => {
                assert_eq!(code, "budget_exceeded");
                assert!(message.contains("cost per day"), "{message}");
            }
            other => panic!("expected local limit stop, got {other:?}"),
        }
    }

    #[test]
    fn pay_as_you_go_balance_warnings_and_confirmation_are_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        let mut policy = spend_policy(crate::agent_policy::UsageLimits::default());
        policy.warnings = crate::agent_policy::UsageWarnings {
            remaining_percent: Some(20),
            remaining_credit: Some(5.0),
        };
        tracker
            .record_budget(
                id,
                KeyBudget {
                    remaining_usd: Some(3.0),
                    limit_usd: Some(10.0),
                    windows: Vec::new(),
                },
                day1(),
            )
            .unwrap();
        tracker.begin_turn(id, thread).unwrap();
        let view = tracker
            .spend_view(
                &p,
                Some(thread),
                &policy,
                Some("account-a"),
                day1() + 1,
                2048,
            )
            .unwrap();
        let warning = view
            .warnings
            .iter()
            .find(|warning| {
                warning.code == "remaining_credit" && warning.scope == "provider_budget"
            })
            .unwrap_or_else(|| panic!("expected a provider balance warning: {:?}", view.warnings));
        assert!(warning.critical);
        assert!(
            warning
                .message
                .contains("$3.0000 remaining, at or below the $5.0000 warning threshold."),
            "{}",
            warning.message
        );
        tracker.set_critical_confirm(true).unwrap();
        match authorize(&tracker, &p, thread, &policy, day1() + 2, None) {
            SpendGateOutcome::Confirm { prompt, .. } => {
                assert!(prompt.contains("Provider-reported balance"), "{prompt}");
            }
            other => panic!("expected pay-as-you-go warning confirmation, got {other:?}"),
        }
    }

    #[test]
    fn provider_balance_at_or_below_the_threshold_does_not_warn_or_confirm() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        let mut policy = spend_policy(crate::agent_policy::UsageLimits::default());
        policy.warnings = crate::agent_policy::UsageWarnings {
            remaining_percent: Some(20),
            remaining_credit: Some(5.0),
        };
        tracker
            .record_budget(
                id,
                KeyBudget {
                    remaining_usd: Some(4.0),
                    limit_usd: Some(5.0),
                    windows: Vec::new(),
                },
                day1(),
            )
            .unwrap();
        tracker.begin_turn(id, thread).unwrap();
        tracker.set_critical_confirm(true).unwrap();
        let view = tracker
            .spend_view(
                &p,
                Some(thread),
                &policy,
                Some("account-a"),
                day1() + 1,
                2048,
            )
            .unwrap();
        assert!(view.warnings.is_empty(), "{:?}", view.warnings);
        let allowed = allowance(authorize(&tracker, &p, thread, &policy, day1() + 2, None));
        tracker.cancel_reserved(allowed.reservation).unwrap();

        // A reported balance without a known limit still warns on credit.
        tracker
            .record_budget(
                id,
                KeyBudget {
                    remaining_usd: Some(3.0),
                    limit_usd: None,
                    windows: Vec::new(),
                },
                day1() + 3,
            )
            .unwrap();
        let view = tracker
            .spend_view(
                &p,
                Some(thread),
                &policy,
                Some("account-a"),
                day1() + 3,
                2048,
            )
            .unwrap();
        assert!(
            view.warnings
                .iter()
                .any(|warning| warning.code == "remaining_credit"
                    && warning.scope == "provider_budget"),
            "{:?}",
            view.warnings
        );
    }

    #[test]
    fn spend_view_without_an_account_tag_keeps_persisted_totals() {
        let dir = tempfile::tempdir().unwrap();
        let tracker = tracker_at(dir.path(), day1());
        let id = Uuid::new_v4();
        let thread = Uuid::new_v4();
        let p = profile(id);
        let tag = account_tag(&p, Some("account-key"));
        tracker
            .record_model_with_account(
                &p,
                thread,
                &tag,
                &sample_usage(),
                &RateLimits::default(),
                day1(),
            )
            .unwrap();
        let limits = crate::agent_policy::UsageLimits {
            max_cost_per_day: Some(10.0),
            ..Default::default()
        };
        let policy = spend_policy(limits);
        tracker
            .add_increase(
                id,
                Some(thread),
                SpendScopeKind::CostPerDay,
                5.0,
                true,
                day1(),
            )
            .unwrap();
        // An unreadable key skips account observation; it must not look like a
        // new account and wipe the day totals or the granted increase.
        let view = tracker
            .spend_view(&p, Some(thread), &policy, None, day1() + 1, 2048)
            .unwrap();
        assert_eq!(view.day.requests, 1);
        assert_eq!(view.increases.len(), 1);
        assert_eq!(view.limits.cost_per_day, Some(15.0));
        let stored = tracker.view(&p, Some(thread), day1() + 1).unwrap();
        assert_eq!(stored.day.requests, 1);
        assert!(stored.remaining_usd.is_none());
    }
}
