#![allow(dead_code)]

//! Visible desktop bridge for MCP-owned SSH connections.
//!
//! MCP approval happens before this module is called. `open` reserves a slot,
//! asks the main window to run the existing saved-device connect workflow, and
//! associates the resulting live session with the requesting client. The
//! desktop window remains the owner of terminal UI, prompts, and tab lifecycle;
//! this module owns the live ownership association, caps, and cleanup.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::profiles::{Profiles, SavedSshDevice};
use crate::ssh::{AgentShare, Sessions};

const OPEN_EVENT: &str = "agent-connection-request";
const CLOSED_EVENT: &str = "agent-connection-closed";
const CANCEL_EVENT: &str = "agent-connection-cancel";
const OPEN_FAILED: &str = "The connection could not be opened.";
const NO_LONGER_AVAILABLE: &str = "The connection request is no longer available.";
const SAVED_DEVICE_CHANGED: &str =
    "The saved device changed while this request was waiting. Request it again.";
const UI_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, PartialEq, Eq)]
struct OwnedSession {
    owner: String,
    device: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompletedOpen {
    session: Uuid,
    owner: String,
}

#[derive(Clone, PartialEq)]
struct PendingOpen {
    owner: String,
    device: Uuid,
    replacing: Option<Uuid>,
    claimed: bool,
    profile: SavedSshDevice,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OpenOutcome {
    pub(crate) session: Uuid,
    pub(crate) replacing: Option<Uuid>,
}

#[derive(Clone)]
pub(crate) struct ClaimedOpen {
    pub(crate) device: Uuid,
    pub(crate) profile: SavedSshDevice,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenRequestEvent {
    request_id: Uuid,
    device: Uuid,
    owner: String,
    name: String,
    folder: String,
    replacing: Option<Uuid>,
}

#[derive(Clone)]
enum GuardCancel {
    None,
    Pending,
    Completed(CompletedOpen),
}

#[derive(Default)]
struct State {
    /// Live SSH session ids known to the desktop transport.
    live: HashSet<Uuid>,
    /// Agent-owned live sessions and their client/device association.
    owned: HashMap<Uuid, OwnedSession>,
    /// Every session created through this bridge stays private to its client
    /// even before ownership is assigned, after ownership is released and
    /// when close or completion cleanup fails.
    agent_sessions: HashSet<Uuid>,
    /// Open requests that currently reserve one client concurrency slot.
    pending: HashMap<Uuid, PendingOpen>,
    /// Completed handoffs not yet acknowledged by their waiting caller.
    completed: HashMap<Uuid, CompletedOpen>,
}

impl State {
    fn begin(
        &mut self,
        device: Uuid,
        owner: &str,
        cap: usize,
        replacing: Option<Uuid>,
        profile: SavedSshDevice,
    ) -> Result<Uuid, String> {
        if owner.trim().is_empty() {
            return Err("A client identity is required.".into());
        }
        if let Some(old) = replacing {
            let Some(owned) = self.owned.get(&old) else {
                return Err("The session is no longer available to reconnect.".into());
            };
            if owned.owner != owner || owned.device != device || !self.live.contains(&old) {
                return Err("The session is no longer available to reconnect.".into());
            }
        }
        let owned_for_owner = self.owned.values().filter(|o| o.owner == owner).count();
        let pending_for_owner = self.pending.values().filter(|p| p.owner == owner).count();
        let replacing_slot = usize::from(replacing.is_some());
        // A replacement keeps the same slot count after the fresh session
        // attaches and the old one closes; the old session stays live while
        // the replacement is being established.
        if owned_for_owner
            .saturating_add(pending_for_owner)
            .saturating_add(1)
            > cap.saturating_add(replacing_slot)
        {
            return Err("The concurrent session limit has been reached.".into());
        }
        let request_id = Uuid::new_v4();
        self.pending.insert(
            request_id,
            PendingOpen {
                owner: owner.to_owned(),
                device,
                replacing,
                claimed: false,
                profile,
            },
        );
        Ok(request_id)
    }

    fn claim_target(&mut self, request: Uuid) -> Result<ClaimedOpen, String> {
        let pending = self
            .pending
            .get_mut(&request)
            .ok_or_else(|| NO_LONGER_AVAILABLE.to_string())?;
        if pending.claimed {
            return Err("The connection request is already in progress.".into());
        }
        pending.claimed = true;
        Ok(ClaimedOpen {
            device: pending.device,
            profile: pending.profile.clone(),
        })
    }

    fn claim(&mut self, request: Uuid) -> Result<Uuid, String> {
        self.claim_target(request).map(|claimed| claimed.device)
    }

    fn complete(
        &mut self,
        request: Uuid,
        session: Uuid,
        observed_device: Option<Uuid>,
    ) -> Result<OpenOutcome, String> {
        // Any session presented as an agent handoff must stay private even if
        // this completion is rejected before ownership is assigned.
        self.agent_sessions.insert(session);
        let Some(pending) = self.pending.get(&request).cloned() else {
            return Err(NO_LONGER_AVAILABLE.into());
        };
        if !pending.claimed {
            self.pending.remove(&request);
            return Err(NO_LONGER_AVAILABLE.into());
        }
        if observed_device != Some(pending.device) {
            self.pending.remove(&request);
            return Err("The saved device did not match the requested connection.".into());
        }
        if self.owned.contains_key(&session) {
            self.pending.remove(&request);
            return Err("The session is already associated with a connection.".into());
        }
        self.pending.remove(&request);
        let replacing = pending.replacing.filter(|old| {
            *old != session
                && self.owned.get(old).is_some_and(|owned| {
                    owned.owner == pending.owner && owned.device == pending.device
                })
        });
        let owner = pending.owner.clone();
        self.owned.insert(
            session,
            OwnedSession {
                owner: owner.clone(),
                device: pending.device,
            },
        );
        self.agent_sessions.insert(session);
        self.completed.insert(
            request,
            CompletedOpen {
                session,
                owner,
            },
        );
        Ok(OpenOutcome { session, replacing })
    }

    fn rollback_complete(&mut self, request: Uuid, session: Uuid) {
        if self
            .completed
            .get(&request)
            .is_some_and(|completed| completed.session == session)
        {
            self.completed.remove(&request);
        }
        if self.owned.contains_key(&session) {
            self.owned.remove(&session);
        }
    }

    fn acknowledge(&mut self, request: Uuid) -> bool {
        self.completed.remove(&request).is_some()
    }

    fn take_completed(&mut self, request: Uuid) -> Option<CompletedOpen> {
        self.completed.remove(&request)
    }

    fn abort_pending(&mut self, request: Uuid) -> bool {
        self.pending.remove(&request).is_some()
    }

    fn session_started(&mut self, session: Uuid) {
        self.live.insert(session);
    }

    fn session_started_agent(&mut self, session: Uuid) {
        self.live.insert(session);
        self.agent_sessions.insert(session);
    }

    fn session_ended(&mut self, session: Uuid) {
        self.live.remove(&session);
        self.owned.remove(&session);
        self.agent_sessions.remove(&session);
    }

    fn release_owned(&mut self, session: Uuid, owner: &str) -> Result<(), String> {
        let Some(owned) = self.owned.get(&session) else {
            return Err("This session is not owned by this client.".into());
        };
        if owned.owner != owner {
            return Err("This session is not owned by this client.".into());
        }
        self.owned.remove(&session);
        Ok(())
    }

    fn abandon_owned(&mut self, session: Uuid, owner: &str) -> bool {
        if self
            .owned
            .get(&session)
            .is_some_and(|owned| owned.owner == owner)
        {
            self.owned.remove(&session);
            true
        } else {
            false
        }
    }

    fn owned_device(&self, session: Uuid, owner: &str) -> Option<Uuid> {
        if !self.live.contains(&session) {
            return None;
        }
        self.owned
            .get(&session)
            .filter(|owned| owned.owner == owner)
            .map(|owned| owned.device)
    }

    fn visible_to(&self, session: Uuid, owner: &str) -> bool {
        if !self.live.contains(&session) {
            return false;
        }
        if let Some(owned) = self.owned.get(&session) {
            return owned.owner == owner;
        }
        if self.agent_sessions.contains(&session) {
            // An agent-created session never falls back to manual visibility,
            // including while pending, after close and after cleanup errors.
            return false;
        }
        // Unmanaged sessions keep the existing sharing rules outside this
        // association; this bridge never hides them from that path.
        true
    }
}

#[derive(Default)]
struct Connections {
    state: Mutex<State>,
    waiters: Mutex<HashMap<Uuid, oneshot::Sender<Result<OpenOutcome, String>>>>,
}

impl Connections {
    fn begin(
        &self,
        device: Uuid,
        owner: &str,
        cap: usize,
        replacing: Option<Uuid>,
        profile: SavedSshDevice,
    ) -> Result<Uuid, String> {
        self.state
            .lock()
            .map_err(|_| OPEN_FAILED.to_string())?
            .begin(device, owner, cap, replacing, profile)
    }

    fn register_waiter(
        &self,
        request: Uuid,
        waiter: oneshot::Sender<Result<OpenOutcome, String>>,
    ) -> Result<(), String> {
        self.waiters
            .lock()
            .map_err(|_| OPEN_FAILED.to_string())?
            .insert(request, waiter);
        Ok(())
    }

    fn claim_target(&self, request: Uuid) -> Result<ClaimedOpen, String> {
        self.state
            .lock()
            .map_err(|_| NO_LONGER_AVAILABLE.to_string())?
            .claim_target(request)
    }

    fn claim_request(&self, request: Uuid) -> Result<Uuid, String> {
        self.state
            .lock()
            .map_err(|_| NO_LONGER_AVAILABLE.to_string())?
            .claim(request)
    }

    fn complete_request(
        &self,
        sessions: &Sessions,
        request: Uuid,
        session: Uuid,
        observed_device: Option<Uuid>,
    ) -> Result<(), String> {
        let result = self
            .state
            .lock()
            .map_err(|_| OPEN_FAILED.to_string())
            .and_then(|mut state| state.complete(request, session, observed_device));
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(err) => {
                if let Ok(mut waiters) = self.waiters.lock()
                    && let Some(waiter) = waiters.remove(&request)
                {
                    let _ = waiter.send(Err(OPEN_FAILED.to_string()));
                }
                return Err(err);
            }
        };
        // Ownership is assigned; share with MCP before notifying the owner.
        if sessions
            .set_agent_share(
                session,
                AgentShare {
                    builtin: false,
                    mcp: true,
                },
            )
            .is_err()
        {
            if let Ok(mut state) = self.state.lock() {
                state.rollback_complete(request, session);
            }
            if let Ok(mut waiters) = self.waiters.lock()
                && let Some(waiter) = waiters.remove(&request)
            {
                let _ = waiter.send(Err(OPEN_FAILED.to_string()));
            }
            return Err("The connection could not be shared with its client.".into());
        }
        let waiter = self
            .waiters
            .lock()
            .ok()
            .and_then(|mut waiters| waiters.remove(&request));
        match waiter {
            Some(waiter) => {
                if waiter.send(Ok(outcome)).is_ok() {
                    Ok(())
                } else {
                    let _ = sessions.set_agent_share(session, AgentShare::default());
                    if let Ok(mut state) = self.state.lock() {
                        state.rollback_complete(request, session);
                    }
                    Err(NO_LONGER_AVAILABLE.into())
                }
            }
            None => {
                let _ = sessions.set_agent_share(session, AgentShare::default());
                if let Ok(mut state) = self.state.lock() {
                    state.rollback_complete(request, session);
                }
                Err(NO_LONGER_AVAILABLE.into())
            }
        }
    }

    fn acknowledge(&self, request: Uuid) -> bool {
        self.state
            .lock()
            .ok()
            .is_some_and(|mut state| state.acknowledge(request))
    }

    fn fail_request(&self, request: Uuid, detail: &str) {
        let aborted = self
            .state
            .lock()
            .ok()
            .is_some_and(|mut state| state.abort_pending(request));
        let waiter = self
            .waiters
            .lock()
            .ok()
            .and_then(|mut waiters| waiters.remove(&request));
        if let Some(waiter) = waiter {
            let _ = waiter.send(Err(OPEN_FAILED.to_string()));
        }
        if aborted {
            crate::diagnostics::warn("agent_connection", detail);
        }
    }

    fn abort_request(&self, request: Uuid) -> bool {
        let aborted = self
            .state
            .lock()
            .ok()
            .is_some_and(|mut state| state.abort_pending(request));
        if aborted
            && let Ok(mut waiters) = self.waiters.lock()
        {
            waiters.remove(&request);
        }
        aborted
    }

    fn cancel_for_guard(&self, request: Uuid) -> GuardCancel {
        let aborted = self
            .state
            .lock()
            .ok()
            .is_some_and(|mut state| state.abort_pending(request));
        if aborted {
            if let Ok(mut waiters) = self.waiters.lock() {
                waiters.remove(&request);
            }
            return GuardCancel::Pending;
        }
        if let Ok(mut state) = self.state.lock()
            && let Some(completed) = state.take_completed(request)
        {
            state.abandon_owned(completed.session, &completed.owner);
            return GuardCancel::Completed(completed);
        }
        GuardCancel::None
    }

    fn fail_all_pending(&self, detail: &str) {
        let requests: Vec<Uuid> = self
            .state
            .lock()
            .map(|mut state| {
                let keys = state.pending.keys().copied().collect::<Vec<_>>();
                for request in &keys {
                    state.pending.remove(request);
                }
                keys
            })
            .unwrap_or_default();
        if requests.is_empty() {
            return;
        }
        if let Ok(mut waiters) = self.waiters.lock() {
            for request in requests {
                if let Some(waiter) = waiters.remove(&request) {
                    let _ = waiter.send(Err(OPEN_FAILED.to_string()));
                }
            }
        }
        crate::diagnostics::warn("agent_connection", detail);
    }

    fn session_started(&self, session: Uuid) {
        if let Ok(mut state) = self.state.lock() {
            state.session_started(session);
        }
    }

    fn session_started_agent(&self, session: Uuid) {
        if let Ok(mut state) = self.state.lock() {
            state.session_started_agent(session);
        }
    }

    fn session_ended(&self, session: Uuid) {
        if let Ok(mut state) = self.state.lock() {
            state.session_ended(session);
        }
    }

    fn release_owned(&self, session: Uuid, owner: &str) -> Result<(), String> {
        self.state
            .lock()
            .map_err(|_| "This session is not owned by this client.".to_string())?
            .release_owned(session, owner)
    }

    fn abandon_owned(&self, session: Uuid, owner: &str) -> bool {
        self.state
            .lock()
            .ok()
            .is_some_and(|mut state| state.abandon_owned(session, owner))
    }

    fn owned_device(&self, session: Uuid, owner: &str) -> Option<Uuid> {
        self.state
            .lock()
            .ok()
            .and_then(|state| state.owned_device(session, owner))
    }

    fn visible_to(&self, session: Uuid, owner: &str) -> bool {
        self.state
            .lock()
            .ok()
            .is_some_and(|state| state.visible_to(session, owner))
    }
}

fn connections() -> &'static Connections {
    static CONNECTIONS: OnceLock<Connections> = OnceLock::new();
    CONNECTIONS.get_or_init(Connections::default)
}

/// Reserve and display a saved SSH device through the existing desktop connect
/// workflow. Approval is the caller's responsibility before calling this.
pub(crate) async fn open(
    app: &AppHandle,
    device: Uuid,
    owner: &str,
    cap: usize,
    replacing: Option<Uuid>,
    expected: &SavedSshDevice,
) -> Result<Uuid, String> {
    let saved = app
        .state::<Profiles>()
        .saved_ssh_device(device)
        .map_err(|_| "The saved device is not available.".to_string())?;
    if saved != *expected {
        return Err(SAVED_DEVICE_CHANGED.into());
    }
    if app.get_webview_window("main").is_none() {
        return Err(OPEN_FAILED.into());
    }
    let connections = connections();
    let request_id = connections.begin(device, owner, cap, replacing, saved.clone())?;
    let (sender, mut receiver) = oneshot::channel();
    if connections.register_waiter(request_id, sender).is_err() {
        connections.abort_request(request_id);
        return Err(OPEN_FAILED.into());
    }
    let mut guard = OpenGuard {
        app,
        request_id,
        armed: true,
    };
    let event = OpenRequestEvent {
        request_id,
        device,
        owner: owner.to_owned(),
        name: saved.name,
        folder: saved.folder,
        replacing,
    };
    if app.emit(OPEN_EVENT, event).is_err() {
        guard.armed = false;
        connections.abort_request(request_id);
        return Err(OPEN_FAILED.into());
    }
    let outcome = match tokio::time::timeout(UI_TIMEOUT, &mut receiver).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => return Err(OPEN_FAILED.into()),
        Err(_) => {
            if connections.abort_request(request_id) {
                guard.armed = false;
                let _ = app.emit(
                    CANCEL_EVENT,
                    serde_json::json!({ "requestId": request_id }),
                );
                return Err("The connection request timed out.".into());
            }
            // The completion raced the timeout after taking the pending entry.
            match receiver.await {
                Ok(result) => result,
                Err(_) => return Err(OPEN_FAILED.into()),
            }
        }
    };
    let outcome = outcome?;
    connections.acknowledge(request_id);
    if connections.owned_device(outcome.session, owner).is_none() {
        return Err(OPEN_FAILED.into());
    }
    guard.armed = false;
    if let Some(old) = outcome.replacing {
        // The fresh visible connection is established before the old owned
        // session is closed, so a failed reconnect leaves the old one intact.
        let _ = close(app, old, owner);
    }
    Ok(outcome.session)
}

struct OpenGuard<'a> {
    app: &'a AppHandle,
    request_id: Uuid,
    armed: bool,
}

impl Drop for OpenGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let connections = connections();
        match connections.cancel_for_guard(self.request_id) {
            GuardCancel::None => {}
            GuardCancel::Pending => {
                let _ = self.app.emit(
                    CANCEL_EVENT,
                    serde_json::json!({ "requestId": self.request_id }),
                );
            }
            GuardCancel::Completed(completed) => {
                let sessions = self.app.state::<Sessions>();
                let _ = sessions.set_agent_share(completed.session, AgentShare::default());
                let _ = connections.abandon_owned(completed.session, &completed.owner);
                let _ = sessions.close(completed.session);
                let _ = self.app.emit(
                    CANCEL_EVENT,
                    serde_json::json!({ "requestId": self.request_id }),
                );
            }
        }
    }
}

/// Close one session only when it is live and owned by `owner`.
pub(crate) fn close(app: &AppHandle, session: Uuid, owner: &str) -> Result<(), String> {
    let connections = connections();
    {
        let state = connections
            .state
            .lock()
            .map_err(|_| "This session is not available.".to_string())?;
        if !state.live.contains(&session)
            || state.owned.get(&session).is_none_or(|owned| owned.owner != owner)
        {
            return Err("This session is not owned by this client.".into());
        }
    }
    let sessions = app.state::<Sessions>();
    let close_result = sessions.close(session);
    // A close attempt always revokes MCP access: even when OpenSSH could not
    // be stopped, the agent-created session stays private and unowned until
    // the operator closes the tab instead of becoming visible across clients.
    let _ = sessions.set_agent_share(session, AgentShare::default());
    let _ = connections.release_owned(session, owner);
    match close_result {
        Ok(()) => {
            let _ = app.emit(CLOSED_EVENT, serde_json::json!({ "session": session }));
            Ok(())
        }
        Err(_) => Err("The session could not be closed.".to_string()),
    }
}

/// Saved device behind a live session owned by `owner`.
pub(crate) fn owned_device(session: Uuid, owner: &str) -> Option<Uuid> {
    connections().owned_device(session, owner)
}

/// Whether a live session is visible to `owner`. Manual sessions keep their
/// existing sharing rules; an MCP-opened session is visible only to its owner.
pub(crate) fn visible_to(session: Uuid, owner: &str) -> bool {
    connections().visible_to(session, owner)
}

pub(crate) fn session_started(session: Uuid) {
    connections().session_started(session);
}

pub(crate) fn session_started_agent(session: Uuid) {
    connections().session_started_agent(session);
}

pub(crate) fn session_ended(session: Uuid) {
    connections().session_ended(session);
}

pub(crate) fn claim_open(request: Uuid) -> Result<ClaimedOpen, String> {
    connections().claim_target(request)
}

pub(crate) fn claim_request(request: Uuid) -> Result<Uuid, String> {
    connections().claim_request(request)
}

pub(crate) fn complete_request(
    sessions: &Sessions,
    request: Uuid,
    session: Uuid,
    observed_device: Option<Uuid>,
) -> Result<(), String> {
    connections().complete_request(sessions, request, session, observed_device)
}

pub(crate) fn fail_request(request: Uuid, detail: &str) {
    connections().fail_request(request, detail);
}

pub(crate) fn window_closed() {
    connections().fail_all_pending("the main window closed before the connection was ready");
}

#[tauri::command]
pub(crate) fn agent_connection_failed(request_id: Uuid) -> Result<(), String> {
    fail_request(request_id, "the operator cancelled the connection prompt");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::{SessionKind, Transcript};
    use std::sync::Arc;

    fn profile(name: &str, folder: &str) -> SavedSshDevice {
        SavedSshDevice {
            name: name.to_owned(),
            folder: folder.to_owned(),
            endpoint: serde_json::from_value(serde_json::json!({
                "host": "router",
                "username": "operator"
            }))
            .unwrap(),
        }
    }

    fn insert_session(sessions: &Sessions, id: Uuid) {
        sessions.insert_for_test(id, SessionKind::Ssh, Arc::new(Mutex::new(Transcript::new())));
    }

    fn begin(
        connections: &Connections,
        device: Uuid,
        owner: &str,
        cap: usize,
        replacing: Option<Uuid>,
    ) -> Uuid {
        connections
            .begin(device, owner, cap, replacing, profile("Core", "Lab"))
            .unwrap()
    }

    fn complete_handoff(
        connections: &Connections,
        sessions: &Sessions,
        request: Uuid,
        session: Uuid,
        device: Uuid,
    ) {
        let (sender, mut receiver) = oneshot::channel();
        connections.register_waiter(request, sender).unwrap();
        connections
            .complete_request(sessions, request, session, Some(device))
            .unwrap();
        assert_eq!(receiver.try_recv().unwrap().unwrap().session, session);
        assert!(connections.acknowledge(request));
    }

    #[test]
    fn reservations_count_against_the_client_cap_and_abort_frees_them() {
        let connections = Connections::default();
        let device = Uuid::new_v4();
        let first = begin(&connections, device, "client-a", 1, None);
        assert!(
            connections
                .begin(device, "client-a", 1, None, profile("Core", "Lab"))
                .is_err(),
            "a pending request reserves one concurrency slot"
        );
        let other = connections
            .begin(
                Uuid::new_v4(),
                "client-b",
                1,
                None,
                profile("Edge", "Lab"),
            )
            .expect("the cap is per client");
        assert!(connections.abort_request(first));
        assert!(
            connections
                .begin(device, "client-a", 1, None, profile("Core", "Lab"))
                .is_ok()
        );
        assert!(connections.abort_request(other));
    }

    #[test]
    fn approval_handoff_claims_once_and_owns_a_shared_session() {
        let connections = Connections::default();
        let sessions = Sessions::default();
        let device = Uuid::new_v4();
        let request = begin(&connections, device, "client-a", 2, None);
        let (sender, mut receiver) = oneshot::channel();
        connections.register_waiter(request, sender).unwrap();
        assert_eq!(connections.claim_request(request), Ok(device));
        let remembered = connections.claim_target(request);
        assert!(
            remembered.is_err(),
            "a request is claimed by only one visible connect attempt"
        );
        let session = Uuid::new_v4();
        insert_session(&sessions, session);
        connections.session_started_agent(session);
        connections
            .complete_request(&sessions, request, session, Some(device))
            .unwrap();
        let outcome = receiver.try_recv().unwrap().unwrap();
        assert_eq!(outcome.session, session);
        assert_eq!(outcome.replacing, None);
        assert_eq!(connections.owned_device(session, "client-a"), Some(device));
        assert!(connections.visible_to(session, "client-a"));
        assert!(!connections.visible_to(session, "client-b"));
        assert_eq!(connections.owned_device(session, "client-b"), None);
        let share = sessions.agent_share(session).unwrap();
        assert!(share.mcp, "the agent-opened session is shared with MCP");
        assert!(!share.builtin);
        assert!(connections.acknowledge(request));
        assert!(connections.claim_request(request).is_err());
    }

    #[test]
    fn mismatched_observed_device_fails_handoff_and_releases_the_slot() {
        let connections = Connections::default();
        let sessions = Sessions::default();
        let device = Uuid::new_v4();
        let request = begin(&connections, device, "client-a", 1, None);
        let (sender, mut receiver) = oneshot::channel();
        connections.register_waiter(request, sender).unwrap();
        connections.claim_request(request).unwrap();
        let session = Uuid::new_v4();
        insert_session(&sessions, session);
        connections.session_started_agent(session);
        assert!(
            connections
                .complete_request(&sessions, request, session, Some(Uuid::new_v4()))
                .is_err()
        );
        assert!(receiver.try_recv().unwrap().is_err());
        assert_eq!(connections.owned_device(session, "client-a"), None);
        assert!(!connections.visible_to(session, "client-a"));
        assert!(!connections.visible_to(session, "client-b"));
        assert!(
            connections
                .begin(device, "client-a", 1, None, profile("Core", "Lab"))
                .is_ok(),
            "a failed handoff releases its reservation"
        );
    }

    #[test]
    fn failed_connection_notifies_and_releases_the_reservation() {
        let connections = Connections::default();
        let device = Uuid::new_v4();
        let request = begin(&connections, device, "client-a", 1, None);
        let (sender, mut receiver) = oneshot::channel();
        connections.register_waiter(request, sender).unwrap();
        connections.claim_request(request).unwrap();
        connections.fail_request(request, "prompt cancelled");
        assert!(receiver.try_recv().unwrap().is_err());
        assert!(connections.claim_request(request).is_err());
        assert!(
            connections
                .begin(device, "client-a", 1, None, profile("Core", "Lab"))
                .is_ok()
        );
    }

    #[test]
    fn session_end_cleans_ownership_and_manual_sessions_keep_existing_visibility() {
        let connections = Connections::default();
        let sessions = Sessions::default();
        let manual = Uuid::new_v4();
        connections.session_started(manual);
        assert!(connections.visible_to(manual, "any-client"));
        assert_eq!(connections.owned_device(manual, "any-client"), None);
        connections.session_ended(manual);
        assert!(!connections.visible_to(manual, "any-client"));

        let device = Uuid::new_v4();
        let request = begin(&connections, device, "client-a", 1, None);
        connections.claim_request(request).unwrap();
        let owned = Uuid::new_v4();
        insert_session(&sessions, owned);
        connections.session_started_agent(owned);
        complete_handoff(&connections, &sessions, request, owned, device);
        connections.session_ended(owned);
        assert_eq!(connections.owned_device(owned, "client-a"), None);
        assert!(!connections.visible_to(owned, "client-a"));
    }

    #[test]
    fn replacement_requires_the_same_live_owned_session_and_respects_the_cap() {
        let connections = Connections::default();
        let sessions = Sessions::default();
        let device = Uuid::new_v4();
        let owner = "client-a";
        let first = begin(&connections, device, owner, 1, None);
        connections.claim_request(first).unwrap();
        let old = Uuid::new_v4();
        insert_session(&sessions, old);
        connections.session_started_agent(old);
        complete_handoff(&connections, &sessions, first, old, device);
        assert!(
            connections
                .begin(device, owner, 1, None, profile("Core", "Lab"))
                .is_err(),
            "the cap is full before replacing"
        );
        assert!(
            connections
                .begin(device, "client-b", 1, Some(old), profile("Core", "Lab"))
                .is_err()
        );
        assert!(
            connections
                .begin(
                    Uuid::new_v4(),
                    owner,
                    1,
                    Some(old),
                    profile("Core", "Lab")
                )
                .is_err()
        );
        assert!(
            connections
                .begin(
                    device,
                    owner,
                    1,
                    Some(Uuid::new_v4()),
                    profile("Core", "Lab")
                )
                .is_err()
        );

        let replacement = begin(&connections, device, owner, 1, Some(old));
        connections.claim_request(replacement).unwrap();
        let fresh = Uuid::new_v4();
        insert_session(&sessions, fresh);
        connections.session_started_agent(fresh);
        let (sender, mut receiver) = oneshot::channel();
        connections.register_waiter(replacement, sender).unwrap();
        connections
            .complete_request(&sessions, replacement, fresh, Some(device))
            .unwrap();
        let outcome = receiver.try_recv().unwrap().unwrap();
        assert_eq!(outcome.session, fresh);
        assert_eq!(outcome.replacing, Some(old));
        assert_eq!(
            connections.owned_device(old, owner),
            Some(device),
            "the old session stays live until the fresh one is attached"
        );

        assert!(connections.release_owned(old, "client-b").is_err());
        assert_eq!(connections.owned_device(old, owner), Some(device));
        connections.release_owned(old, owner).unwrap();
        assert_eq!(connections.owned_device(old, owner), None);
        assert!(!connections.visible_to(old, owner));
        assert!(!connections.visible_to(old, "client-b"));
        assert_eq!(connections.owned_device(fresh, owner), Some(device));
        assert!(
            connections
                .begin(device, owner, 1, None, profile("Core", "Lab"))
                .is_err()
        );
        connections.release_owned(fresh, owner).unwrap();
        assert!(
            connections
                .begin(device, owner, 1, None, profile("Core", "Lab"))
                .is_ok()
        );
    }

    #[test]
    fn aborted_replacement_keeps_the_old_session_owned() {
        let connections = Connections::default();
        let sessions = Sessions::default();
        let device = Uuid::new_v4();
        let owner = "client-a";
        let first = begin(&connections, device, owner, 1, None);
        connections.claim_request(first).unwrap();
        let old = Uuid::new_v4();
        insert_session(&sessions, old);
        connections.session_started_agent(old);
        complete_handoff(&connections, &sessions, first, old, device);

        let replacement = begin(&connections, device, owner, 1, Some(old));
        connections.claim_request(replacement).unwrap();
        assert!(connections.abort_request(replacement));
        assert_eq!(connections.owned_device(old, owner), Some(device));
        assert!(connections.claim_request(replacement).is_err());
        assert!(
            connections
                .begin(device, owner, 1, Some(old), profile("Core", "Lab"))
                .is_ok(),
            "the aborted attempt freed its reservation"
        );
    }

    #[test]
    fn closing_requires_the_owning_client_and_keeps_the_session_private() {
        let connections = Connections::default();
        let sessions = Sessions::default();
        let device = Uuid::new_v4();
        let request = begin(&connections, device, "client-a", 1, None);
        connections.claim_request(request).unwrap();
        let session = Uuid::new_v4();
        insert_session(&sessions, session);
        connections.session_started_agent(session);
        complete_handoff(&connections, &sessions, request, session, device);
        assert!(connections.release_owned(session, "client-b").is_err());
        assert_eq!(connections.owned_device(session, "client-a"), Some(device));
        assert!(connections.release_owned(session, "client-a").is_ok());
        assert_eq!(connections.owned_device(session, "client-a"), None);
        assert!(!connections.visible_to(session, "client-a"));
        assert!(!connections.visible_to(session, "client-b"));
        assert!(connections.release_owned(session, "client-a").is_err());
    }

    #[test]
    fn agent_sessions_stay_private_before_ownership_and_after_close_errors() {
        let connections = Connections::default();
        let sessions = Sessions::default();
        let device = Uuid::new_v4();

        // While a visible connect is still running, the fresh session is not
        // yet owned and must not look like a manual session to other clients.
        let pending_session = Uuid::new_v4();
        connections.session_started_agent(pending_session);
        assert!(!connections.visible_to(pending_session, "client-a"));
        assert!(!connections.visible_to(pending_session, "client-b"));

        // A failed completion leaves the session private even while live.
        let request = begin(&connections, device, "client-a", 1, None);
        connections.claim_request(request).unwrap();
        let refused = Uuid::new_v4();
        insert_session(&sessions, refused);
        connections.session_started_agent(refused);
        assert!(
            connections
                .complete_request(&sessions, request, refused, Some(Uuid::new_v4()))
                .is_err()
        );
        assert!(!connections.visible_to(refused, "client-a"));
        assert!(!connections.visible_to(refused, "client-b"));

        // After close releases ownership, the still-live session is hidden
        // from everyone until the transport reports it ended.
        let second = begin(&connections, device, "client-a", 1, None);
        connections.claim_request(second).unwrap();
        let owned = Uuid::new_v4();
        insert_session(&sessions, owned);
        connections.session_started_agent(owned);
        complete_handoff(&connections, &sessions, second, owned, device);
        connections.release_owned(owned, "client-a").unwrap();
        assert!(!connections.visible_to(owned, "client-a"));
        assert!(!connections.visible_to(owned, "client-b"));
        connections.session_ended(owned);
        assert!(!connections.visible_to(owned, "client-a"));
    }

    #[test]
    fn completion_without_a_share_rolls_back_ownership_and_frees_the_slot() {
        let connections = Connections::default();
        let sessions = Sessions::default();
        let device = Uuid::new_v4();
        let request = begin(&connections, device, "client-a", 1, None);
        let (sender, mut receiver) = oneshot::channel();
        connections.register_waiter(request, sender).unwrap();
        connections.claim_request(request).unwrap();
        let session = Uuid::new_v4();
        connections.session_started_agent(session);
        // The session is not present in the transport, so sharing fails.
        assert!(
            connections
                .complete_request(&sessions, request, session, Some(device))
                .is_err()
        );
        assert!(receiver.try_recv().unwrap().is_err());
        assert_eq!(connections.owned_device(session, "client-a"), None);
        assert!(!connections.visible_to(session, "client-a"));
        assert!(
            connections
                .begin(device, "client-a", 1, None, profile("Core", "Lab"))
                .is_ok(),
            "failed completion releases the reservation"
        );
    }

    #[test]
    fn dropped_waiter_rolls_back_ownership_and_clears_the_share() {
        let connections = Connections::default();
        let sessions = Sessions::default();
        let device = Uuid::new_v4();
        let request = begin(&connections, device, "client-a", 1, None);
        let (sender, receiver) = oneshot::channel();
        connections.register_waiter(request, sender).unwrap();
        connections.claim_request(request).unwrap();
        let session = Uuid::new_v4();
        insert_session(&sessions, session);
        connections.session_started_agent(session);
        drop(receiver);
        assert!(
            connections
                .complete_request(&sessions, request, session, Some(device))
                .is_err()
        );
        assert_eq!(connections.owned_device(session, "client-a"), None);
        assert!(!connections.visible_to(session, "client-a"));
        assert!(!sessions.agent_share(session).unwrap().mcp);
        assert!(
            connections
                .begin(device, "client-a", 1, None, profile("Core", "Lab"))
                .is_ok()
        );
    }

    #[test]
    fn unacknowledged_completed_handoff_is_cancelled_but_acknowledged_handoff_stays() {
        let connections = Connections::default();
        let sessions = Sessions::default();
        let device = Uuid::new_v4();

        let request = begin(&connections, device, "client-a", 1, None);
        let (sender, mut receiver) = oneshot::channel();
        connections.register_waiter(request, sender).unwrap();
        connections.claim_request(request).unwrap();
        let session = Uuid::new_v4();
        insert_session(&sessions, session);
        connections.session_started_agent(session);
        connections
            .complete_request(&sessions, request, session, Some(device))
            .unwrap();
        assert_eq!(receiver.try_recv().unwrap().unwrap().session, session);
        match connections.cancel_for_guard(request) {
            GuardCancel::Completed(completed) => {
                assert_eq!(completed.session, session);
                assert_eq!(completed.owner, "client-a");
            }
            _ => panic!("expected the completed handoff to be cancellable"),
        }
        assert_eq!(connections.owned_device(session, "client-a"), None);
        assert!(!connections.visible_to(session, "client-a"));

        let acknowledged = begin(&connections, device, "client-a", 1, None);
        let (sender, mut receiver) = oneshot::channel();
        connections.register_waiter(acknowledged, sender).unwrap();
        connections.claim_request(acknowledged).unwrap();
        let kept = Uuid::new_v4();
        insert_session(&sessions, kept);
        connections.session_started_agent(kept);
        connections
            .complete_request(&sessions, acknowledged, kept, Some(device))
            .unwrap();
        assert_eq!(receiver.try_recv().unwrap().unwrap().session, kept);
        assert!(connections.acknowledge(acknowledged));
        assert!(matches!(
            connections.cancel_for_guard(acknowledged),
            GuardCancel::None
        ));
        assert_eq!(connections.owned_device(kept, "client-a"), Some(device));
        assert!(connections.visible_to(kept, "client-a"));
    }
}
