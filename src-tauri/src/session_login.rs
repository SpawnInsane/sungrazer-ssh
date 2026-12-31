use serde::Serialize;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};
use tauri::Emitter;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Pending sign-in prompts and session-scoped remembered passwords for manual
/// terminal connections.
#[derive(Clone, Default)]
pub struct LoginPrompts(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    pending: HashMap<Uuid, PendingPrompt>,
    remembered: HashMap<Uuid, Zeroizing<String>>,
}

struct PendingPrompt {
    memory: Uuid,
    sender: mpsc::Sender<PromptReply>,
}

/// The operator's answer to one forwarded sign-in prompt. A `None` answer
/// cancels the prompt and the pending sign-in.
pub struct PromptReply {
    pub answer: Option<String>,
    pub remember: bool,
}

impl LoginPrompts {
    pub(crate) fn session(&self, memory: Uuid) -> PromptSession {
        PromptSession::new(self.clone(), memory)
    }

    fn insert_pending(&self, memory: Uuid) -> Option<(Uuid, mpsc::Receiver<PromptReply>)> {
        let id = Uuid::new_v4();
        let (sender, receiver) = mpsc::channel();
        let mut state = self.0.lock().ok()?;
        state.pending.insert(id, PendingPrompt { memory, sender });
        Some((id, receiver))
    }

    fn remove_pending(&self, id: Uuid) {
        if let Ok(mut state) = self.0.lock() {
            state.pending.remove(&id);
        }
    }

    pub(crate) fn take_pending(&self, id: Uuid) -> Option<mpsc::Sender<PromptReply>> {
        self.0
            .lock()
            .ok()?
            .pending
            .remove(&id)
            .map(|pending| pending.sender)
    }

    /// Drop a tab's remembered password and cancel any prompts waiting under
    /// that login memory id.
    pub(crate) fn forget(&self, memory: Uuid) {
        let senders: Vec<mpsc::Sender<PromptReply>> = {
            let Ok(mut state) = self.0.lock() else {
                return;
            };
            state.remembered.remove(&memory);
            let ids: Vec<Uuid> = state
                .pending
                .iter()
                .filter(|(_, pending)| pending.memory == memory)
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter()
                .filter_map(|id| state.pending.remove(&id).map(|pending| pending.sender))
                .collect()
        };
        for sender in senders {
            let _ = sender.send(PromptReply {
                answer: None,
                remember: false,
            });
        }
        crate::diagnostics::debug("session-login", format!("forgot login memory {memory}"));
    }
}

/// Session-scoped remembered password handling for one terminal connection.
pub struct PromptSession {
    prompts: LoginPrompts,
    memory: Uuid,
    remembered_attempted: AtomicBool,
}

impl PromptSession {
    pub(crate) fn new(prompts: LoginPrompts, memory: Uuid) -> Self {
        Self {
            prompts,
            memory,
            remembered_attempted: AtomicBool::new(false),
        }
    }

    /// A remembered password is only offered for the first direct password
    /// prompt of the connection. If OpenSSH asks again the remembered password
    /// was rejected, so forget it and let the operator answer instead.
    pub fn recalled(&self, direct_password: bool) -> Option<Zeroizing<String>> {
        if !direct_password {
            return None;
        }
        let first = !self.remembered_attempted.swap(true, Ordering::SeqCst);
        let Ok(mut state) = self.prompts.0.lock() else {
            return None;
        };
        if first {
            state
                .remembered
                .get(&self.memory)
                .map(|password| Zeroizing::new(password.as_str().to_owned()))
        } else {
            state.remembered.remove(&self.memory);
            None
        }
    }

    /// Keep a typed direct password for later reconnects of the same tab when
    /// the operator asked to remember it.
    pub fn record(&self, direct_password: bool, answer: impl AsRef<str>, remember: bool) {
        if !direct_password || !remember {
            return;
        }
        if let Ok(mut state) = self.prompts.0.lock() {
            state
                .remembered
                .insert(self.memory, Zeroizing::new(answer.as_ref().to_owned()));
        }
    }
}

/// Validate a sign-in answer or password before it is delivered to OpenSSH or
/// the credential store. Mirrors the frontend dialog rules.
pub(crate) fn validate_answer_text(text: &str) -> Result<(), String> {
    if text.is_empty() {
        return Err("Enter a response or Cancel.".into());
    }
    if text.len() > 1023 {
        return Err("Use a response of at most 1,023 characters.".into());
    }
    if text.chars().any(char::is_control) {
        return Err("The response cannot contain control characters.".into());
    }
    Ok(())
}

/// An OpenSSH authentication prompt forwarded from a terminal session to the
/// frontend.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionAuthPrompt {
    pub(crate) id: String,
    pub(crate) host: String,
    pub(crate) username: String,
    pub(crate) prompt: String,
    pub(crate) secret: bool,
    pub(crate) rememberable: bool,
    pub(crate) savable: bool,
    pub(crate) profile_id: Option<Uuid>,
}

/// Forward askpass prompts from a manual terminal connection to the frontend.
/// The returned closure is the broker's `PromptAnswer`: it reuses a remembered
/// password for the first direct password prompt, otherwise registers a
/// pending prompt, emits `session-auth-prompt` and waits for the operator.
#[allow(clippy::too_many_arguments)]
pub fn terminal_prompt_answer(
    app: tauri::AppHandle,
    prompts: LoginPrompts,
    memory: Uuid,
    host: String,
    username: String,
    profile_id: Option<Uuid>,
    savable: bool,
) -> crate::askpass::PromptAnswer {
    terminal_prompt_answer_with(
        prompts,
        memory,
        host,
        username,
        profile_id,
        savable,
        move |request| app.emit("session-auth-prompt", request).is_ok(),
    )
}

/// Build the prompt answerer with a custom emitter so tests can drive the
/// broker without a Tauri app handle.
#[allow(clippy::too_many_arguments)]
pub(crate) fn terminal_prompt_answer_with<F>(
    prompts: LoginPrompts,
    memory: Uuid,
    host: String,
    username: String,
    profile_id: Option<Uuid>,
    savable: bool,
    emit: F,
) -> crate::askpass::PromptAnswer
where
    F: Fn(&SessionAuthPrompt) -> bool + Send + Sync + 'static,
{
    let session = prompts.session(memory);
    Arc::new(move |prompt: &str, hint: u8, timeout: Duration| {
        let direct = crate::askpass::is_direct_password_prompt(prompt, hint, &username, &host);
        let (id, receiver) = prompts.insert_pending(memory)?;
        let recalled = session.recalled(direct);
        let remembered = recalled.is_some();
        if let Some(password) = recalled {
            // Deliver through the same pending reply channel an operator
            // answer uses, so validation and accounting stay identical.
            let reply = PromptReply {
                answer: Some(password.as_str().to_owned()),
                remember: false,
            };
            let Some(sender) = prompts.take_pending(id) else {
                prompts.remove_pending(id);
                return None;
            };
            if sender.send(reply).is_err() {
                prompts.remove_pending(id);
                return None;
            }
        } else {
            let request = SessionAuthPrompt {
                id: id.to_string(),
                host: host.clone(),
                username: username.clone(),
                prompt: prompt.to_owned(),
                secret: hint != 2,
                rememberable: direct,
                savable: direct && savable,
                profile_id,
            };
            if !emit(&request) {
                prompts.remove_pending(id);
                crate::diagnostics::debug(
                    "session-login",
                    format!("sign-in prompt for {host} was cancelled or timed out"),
                );
                return None;
            }
        }
        let reply = receiver.recv_timeout(timeout).ok();
        prompts.remove_pending(id);
        let Some(reply) = reply else {
            crate::diagnostics::debug(
                "session-login",
                format!("sign-in prompt for {host} was cancelled or timed out"),
            );
            return None;
        };
        let Some(answer) = reply.answer else {
            crate::diagnostics::debug(
                "session-login",
                format!("sign-in prompt for {host} was cancelled"),
            );
            return None;
        };
        if validate_answer_text(&answer).is_err() {
            crate::diagnostics::debug(
                "session-login",
                format!("sign-in prompt for {host} was cancelled"),
            );
            return None;
        }
        if remembered {
            crate::diagnostics::debug(
                "session-login",
                format!("reusing remembered password for {host}"),
            );
        }
        session.record(direct, &answer, reply.remember);
        Some(answer)
    })
}

/// Answer (or cancel) one sign-in prompt shown for a manual terminal session.
/// A `None` answer cancels the prompt and the pending sign-in.
#[tauri::command]
pub fn answer_session_prompt(
    state: tauri::State<'_, LoginPrompts>,
    prompt_id: String,
    answer: Option<String>,
    remember: bool,
) -> Result<(), String> {
    if let Some(text) = answer.as_deref() {
        validate_answer_text(text)?;
    }
    let response = answer;
    let id = Uuid::parse_str(prompt_id.trim())
        .map_err(|_| "The sign-in prompt is no longer waiting.".to_owned())?;
    let sender = state
        .take_pending(id)
        .ok_or("The sign-in prompt is no longer waiting.")?;
    let remember = response.is_some() && remember;
    let _ = sender.send(PromptReply {
        answer: response,
        remember,
    });
    Ok(())
}

/// Drop a tab's remembered login password and cancel any prompt still waiting
/// for that tab.
#[tauri::command]
pub fn forget_login_memory(
    state: tauri::State<'_, LoginPrompts>,
    memory_id: String,
) -> Result<(), String> {
    let memory = Uuid::parse_str(memory_id.trim())
        .map_err(|_| "The login memory could not be identified.".to_owned())?;
    state.forget(memory);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn remembered(session: &PromptSession, direct_password: bool) -> Option<String> {
        session
            .recalled(direct_password)
            .map(|password| password.as_str().to_owned())
    }

    #[test]
    fn remembered_password_is_used_on_the_first_direct_prompt_only() {
        let prompts = LoginPrompts::default();
        let memory = Uuid::new_v4();
        let session = prompts.session(memory);
        session.record(true, "secret", true);
        assert_eq!(remembered(&session, true).as_deref(), Some("secret"));
        // The remembered password was rejected, so it is forgotten and the
        // operator is asked from now on.
        assert_eq!(remembered(&session, true), None);
        assert_eq!(remembered(&session, true), None);
    }

    #[test]
    fn non_direct_prompts_never_consult_consume_or_clear_memory() {
        let prompts = LoginPrompts::default();
        let memory = Uuid::new_v4();
        let session = prompts.session(memory);
        session.record(true, "secret", true);
        assert_eq!(remembered(&session, false), None);
        assert_eq!(remembered(&session, false), None);
        assert_eq!(remembered(&session, true).as_deref(), Some("secret"));
    }

    #[test]
    fn remembered_passwords_are_isolated_per_login_memory() {
        let prompts = LoginPrompts::default();
        let first_memory = Uuid::new_v4();
        let second_memory = Uuid::new_v4();
        let first = prompts.session(first_memory);
        let second = prompts.session(second_memory);
        first.record(true, "first-secret", true);
        assert_eq!(remembered(&second, true), None);
        assert_eq!(remembered(&first, true).as_deref(), Some("first-secret"));
    }

    #[test]
    fn record_requires_a_remembered_direct_password() {
        let prompts = LoginPrompts::default();
        let not_remembered = prompts.session(Uuid::new_v4());
        not_remembered.record(true, "secret", false);
        assert_eq!(remembered(&not_remembered, true), None);

        let key_passphrase = prompts.session(Uuid::new_v4());
        key_passphrase.record(false, "secret", true);
        assert_eq!(remembered(&key_passphrase, true), None);
    }

    #[test]
    fn exact_pam_password_prompt_is_rememberable_and_savable_but_other_challenges_are_not() {
        let prompts = LoginPrompts::default();
        let memory = Uuid::new_v4();
        let emitted = Arc::new(Mutex::new(Vec::<SessionAuthPrompt>::new()));
        let emitter_log = Arc::clone(&emitted);
        let answer = terminal_prompt_answer_with(
            prompts.clone(),
            memory,
            "core.example".to_owned(),
            "operator".to_owned(),
            None,
            true,
            move |request| {
                emitter_log.lock().unwrap().push(request.clone());
                false
            },
        );
        assert!(
            answer(
                "(operator@core.example) Password:",
                0,
                Duration::from_secs(1)
            )
            .is_none()
        );
        assert!(
            answer("Password:", 0, Duration::from_secs(1))
                .is_none()
        );
        assert!(
            answer(
                "(operator@core.example) Verification code:",
                0,
                Duration::from_secs(1)
            )
            .is_none()
        );
        let emitted = emitted.lock().unwrap();
        assert_eq!(emitted.len(), 3);
        let direct = &emitted[0];
        assert!(direct.rememberable);
        assert!(direct.savable);
        assert!(direct.secret);
        let bare = &emitted[1];
        assert!(!bare.rememberable);
        assert!(!bare.savable);
        let challenge = &emitted[2];
        assert!(!challenge.rememberable);
        assert!(!challenge.savable);
    }

    #[test]
    fn explicit_forget_clears_memory_and_cancels_pending_prompts() {
        let prompts = LoginPrompts::default();
        let memory = Uuid::new_v4();
        let session = prompts.session(memory);
        session.record(true, "secret", true);
        let (id, receiver) = prompts.insert_pending(memory).unwrap();
        let other_memory = Uuid::new_v4();
        let (other_id, other_receiver) = prompts.insert_pending(other_memory).unwrap();

        prompts.forget(memory);
        let reply = receiver.recv_timeout(Duration::from_millis(100)).unwrap();
        assert!(reply.answer.is_none());
        assert!(!reply.remember);
        assert_eq!(remembered(&session, true), None);
        // Prompts under another login memory stay pending.
        assert!(other_receiver.try_recv().is_err());
        let sender = prompts.take_pending(other_id).unwrap();
        let _ = sender.send(PromptReply {
            answer: Some("other".into()),
            remember: false,
        });
        assert_eq!(
            other_receiver
                .recv_timeout(Duration::from_millis(100))
                .unwrap()
                .answer
                .as_deref(),
            Some("other")
        );
        assert!(prompts.take_pending(id).is_none());
    }
}
