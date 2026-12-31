use portable_pty::CommandBuilder;
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const PORT: &str = "SUNGRAZER_ASKPASS_PORT";
const TOKEN: &str = "SUNGRAZER_ASKPASS_TOKEN";
const PROMPT: &str = "SUNGRAZER_ASKPASS_PROMPT";
const ANY_PROMPT: &str = "SUNGRAZER_ASKPASS_ANY_PROMPT";
const TOKEN_SIZE: usize = 64;
const EXPIRES: Duration = Duration::from_secs(35);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_PROMPT_SIZE: usize = 8192;

/// Confirms a first-use host key. Shared so a legacy host-key retry can reuse it.
pub type HostKeyConfirmation = Arc<dyn Fn(&str, Duration) -> bool + Send + Sync>;

/// Answers an askpass prompt that the stored vault password does not cover.
/// Used by manual file transfer connections so OpenSSH can ask the operator
/// for a password, key passphrase, or keyboard-interactive response. The hint
/// is OpenSSH's `SSH_ASKPASS_PROMPT`: 0 normal (hidden), 1 confirm, 2 echo.
pub type PromptAnswer = Arc<dyn Fn(&str, u8, Duration) -> Option<String> + Send + Sync>;

pub struct Askpass(Arc<AtomicBool>);

impl Drop for Askpass {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// The pieces of the environment an OpenSSH child needs to reach the askpass
/// broker. Implemented for the portable-pty builder (terminal sessions) and
/// the standard library command (the piped file transfer channel).
trait Environment {
    fn set_env(&mut self, key: &str, value: &str);
    fn remove_env(&mut self, key: &str);
}

impl Environment for CommandBuilder {
    fn set_env(&mut self, key: &str, value: &str) {
        self.env(key, value);
    }

    fn remove_env(&mut self, key: &str) {
        self.env_remove(key);
    }
}

impl Environment for std::process::Command {
    fn set_env(&mut self, key: &str, value: &str) {
        self.env(key, value);
    }

    fn remove_env(&mut self, key: &str) {
        self.env_remove(key);
    }
}

pub fn attach(
    command: &mut CommandBuilder,
    prompt_user: &str,
    prompt_host: &str,
    password: Zeroizing<String>,
    confirm_host_key: HostKeyConfirmation,
    prompt_answer: Option<PromptAnswer>,
) -> Result<Askpass, String> {
    attach_to(
        command,
        prompt_user,
        prompt_host,
        password,
        confirm_host_key,
        prompt_answer,
    )
}

/// Attach the same askpass broker to a piped `ssh` child process. A `None`
/// answer keeps the strict vault rules (only the expected password prompt and
/// first-use host keys are answered); `Some` lets a manual connection forward
/// its other prompts to the operator.
pub fn attach_process(
    command: &mut std::process::Command,
    prompt_user: &str,
    prompt_host: &str,
    password: Zeroizing<String>,
    confirm_host_key: HostKeyConfirmation,
    prompt_answer: Option<PromptAnswer>,
) -> Result<Askpass, String> {
    attach_to(
        command,
        prompt_user,
        prompt_host,
        password,
        confirm_host_key,
        prompt_answer,
    )
}

fn attach_to<C: Environment>(
    command: &mut C,
    prompt_user: &str,
    prompt_host: &str,
    password: Zeroizing<String>,
    confirm_host_key: HostKeyConfirmation,
    prompt_answer: Option<PromptAnswer>,
) -> Result<Askpass, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| "Could not open a local authentication channel.")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "Could not configure the local authentication channel.")?;
    let port = listener
        .local_addr()
        .map_err(|_| "Could not open a local authentication channel.")?
        .port();
    let executable = std::env::current_exe()
        .map_err(|_| "Could not locate the Sungrazer SSH password helper.")?
        .to_string_lossy()
        .into_owned();
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    command.set_env("SSH_ASKPASS", &executable);
    command.set_env("SSH_ASKPASS_REQUIRE", "force");
    command.remove_env("SSH_ASKPASS_PROMPT");
    command.set_env(PORT, &port.to_string());
    command.set_env(TOKEN, &token);
    let expected = expected_password_prompt(prompt_user, prompt_host);
    command.set_env(PROMPT, &expected);
    if prompt_answer.is_some() {
        command.set_env(ANY_PROMPT, "1");
    } else {
        command.remove_env(ANY_PROMPT);
    }

    crate::diagnostics::debug(
        "askpass",
        format!(
            "starting local password helper for {prompt_host}: password {}",
            if password.is_empty() {
                "not supplied"
            } else {
                "supplied"
            }
        ),
    );
    let cancelled = Arc::new(AtomicBool::new(false));
    let state = cancelled.clone();
    thread::Builder::new()
        .name("vault-askpass".into())
        .spawn(move || {
            serve(
                listener,
                Zeroizing::new(token),
                password,
                &expected,
                &state,
                confirm_host_key,
                prompt_answer,
            );
        })
        .map_err(|_| "Could not start the local password helper.")?;
    Ok(Askpass(cancelled))
}

#[allow(clippy::too_many_arguments)]
fn serve(
    listener: TcpListener,
    token: Zeroizing<String>,
    password: Zeroizing<String>,
    expected: &str,
    cancelled: &AtomicBool,
    confirm_host_key: HostKeyConfirmation,
    prompt_answer: Option<PromptAnswer>,
) {
    let mut confirmed = false;
    let mut deadline = Instant::now() + EXPIRES;
    while !cancelled.load(Ordering::Relaxed) && Instant::now() < deadline {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_read_timeout(Some(CLIENT_TIMEOUT));
                let _ = stream.set_write_timeout(Some(CLIENT_TIMEOUT));
                let Ok((prompt, hint)) = read_prompt(&mut stream, token.as_bytes()) else {
                    continue;
                };
                if cancelled.load(Ordering::Relaxed) {
                    break;
                }
                if !password.is_empty() && matches_prompt(&prompt, expected, hint != 0) {
                    crate::diagnostics::debug(
                        "askpass",
                        "answered the saved-login password prompt",
                    );
                    let _ = stream.write_all(password.as_bytes());
                    break;
                }
                if !is_host_key_prompt(&prompt) {
                    crate::diagnostics::debug(
                        "askpass",
                        "did not answer: prompt did not match the saved login",
                    );
                }
                if is_host_key_prompt(&prompt) && !confirmed {
                    confirmed = true;
                    crate::diagnostics::debug(
                        "askpass",
                        "delegating host-key confirmation to the operator",
                    );
                    let accepted = confirm_host_key(&prompt, CONFIRM_TIMEOUT);
                    crate::diagnostics::debug(
                        "askpass",
                        format!(
                            "host-key confirmation {}",
                            if accepted { "accepted" } else { "declined" }
                        ),
                    );
                    if !accepted
                        || cancelled.load(Ordering::Relaxed)
                        || stream.write_all(b"yes").is_err()
                    {
                        break;
                    }
                    deadline = Instant::now() + EXPIRES;
                    continue;
                }
                if let Some(answer) = &prompt_answer {
                    if hint == 1 {
                        // Confirmation prompts are only answered by the host-key
                        // dialog above; never send an arbitrary confirmation.
                        continue;
                    }
                    let Some(response) = answer(&prompt, hint, CONFIRM_TIMEOUT) else {
                        break;
                    };
                    if cancelled.load(Ordering::Relaxed)
                        || response.is_empty()
                        || response.len() > 1023
                        || response
                            .bytes()
                            .any(|byte| [0, b'\r', b'\n'].contains(&byte))
                        || stream.write_all(response.as_bytes()).is_err()
                    {
                        break;
                    }
                    deadline = Instant::now() + EXPIRES;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(30))
            }
            Err(_) => break,
        }
    }
}

fn read_prompt(stream: &mut TcpStream, token: &[u8]) -> Result<(String, u8), ()> {
    let mut presented = Zeroizing::new([0u8; TOKEN_SIZE]);
    stream.read_exact(&mut *presented).map_err(|_| ())?;
    if !matches_token(&presented, token) {
        return Err(());
    }
    let mut size = [0; 2];
    stream.read_exact(&mut size).map_err(|_| ())?;
    let size = usize::from(u16::from_be_bytes(size));
    if size == 0 || size > MAX_PROMPT_SIZE {
        return Err(());
    }
    let mut prompt = vec![0; size];
    stream.read_exact(&mut prompt).map_err(|_| ())?;
    let mut hint = [0u8; 1];
    stream.read_exact(&mut hint).map_err(|_| ())?;
    if hint[0] > 2 {
        return Err(());
    }
    let prompt = String::from_utf8(prompt).map_err(|_| ())?;
    Ok((prompt, hint[0]))
}

fn matches_token(presented: &[u8; TOKEN_SIZE], expected: &[u8]) -> bool {
    expected.len() == TOKEN_SIZE
        && presented
            .iter()
            .zip(expected)
            .fold(0, |diff, (a, b)| diff | (a ^ b))
            == 0
}

fn matches_prompt(prompt: &str, expected: &str, has_hint: bool) -> bool {
    if has_hint {
        return false;
    }
    let prompt = prompt.trim_end();
    prompt == expected
        || pam_password_prompt(expected).is_some_and(|pam| prompt == pam)
}

/// The OpenSSH keyboard-interactive form of the direct account password
/// prompt: OpenSSH prefixes the server's PAM prompt with `(user@host) `.
fn pam_password_prompt(expected: &str) -> Option<String> {
    let subject = expected.strip_suffix("'s password:")?;
    let (user, host) = subject.rsplit_once('@')?;
    Some(format!("({user}@{host}) Password:"))
}

/// The exact OpenSSH direct password prompt for `user` at `host`.
fn expected_password_prompt(user: &str, host: &str) -> String {
    format!("{user}@{}'s password:", host.to_ascii_lowercase())
}

/// Whether an askpass prompt is OpenSSH's direct password prompt for this
/// connection: the exact `user@host's password:` wording, or the exact
/// `(user@host) Password:` form OpenSSH uses for PAM keyboard-interactive,
/// with no hint. Arbitrary keyboard-interactive prompts never match.
pub(crate) fn is_direct_password_prompt(prompt: &str, hint: u8, user: &str, host: &str) -> bool {
    matches_prompt(prompt, &expected_password_prompt(user, host), hint != 0)
}

fn is_host_key_prompt(prompt: &str) -> bool {
    prompt.starts_with("The authenticity of host '")
        && prompt.contains("can't be established")
        && prompt.contains("key fingerprint ")
        && prompt
            .trim_end()
            .ends_with("Are you sure you want to continue connecting (yes/no/[fingerprint])?")
        && !prompt.chars().any(|c| c.is_control() && c != '\n')
}

pub fn is_helper() -> bool {
    std::env::var_os(PORT).is_some() && std::env::var_os(TOKEN).is_some()
}

pub fn run_helper() -> Result<(), ()> {
    let prompt = std::env::args().nth(1).ok_or(())?;
    let expected = std::env::var(PROMPT).map_err(|_| ())?;
    let hint = std::env::var_os("SSH_ASKPASS_PROMPT");
    let any_prompt = std::env::var_os(ANY_PROMPT).is_some();
    let confirmation = is_host_key_prompt(&prompt)
        && (hint.is_none() || hint.as_deref() == Some(std::ffi::OsStr::new("confirm")));
    let forwarded = any_prompt
        && !prompt.is_empty()
        && !prompt.chars().any(|c| c == '\0')
        && !is_host_key_prompt(&prompt);
    if prompt.len() > MAX_PROMPT_SIZE
        || (!confirmation && !forwarded && !matches_prompt(&prompt, &expected, hint.is_some()))
    {
        return Err(());
    }
    let hint_code: u8 = match hint.as_deref() {
        Some(value) if value == std::ffi::OsStr::new("confirm") => 1,
        Some(value) if value == std::ffi::OsStr::new("echo") => 2,
        _ => 0,
    };
    let token = Zeroizing::new(std::env::var(TOKEN).map_err(|_| ())?);
    if token.len() != TOKEN_SIZE || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(());
    }
    let port = std::env::var(PORT)
        .map_err(|_| ())?
        .parse()
        .map_err(|_| ())?;
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into();
    let mut stream = TcpStream::connect_timeout(&address, CLIENT_TIMEOUT).map_err(|_| ())?;
    stream
        .set_read_timeout(Some(if confirmation || forwarded {
            CONFIRM_TIMEOUT + CLIENT_TIMEOUT
        } else {
            CLIENT_TIMEOUT
        }))
        .map_err(|_| ())?;
    stream
        .set_write_timeout(Some(CLIENT_TIMEOUT))
        .map_err(|_| ())?;
    stream.write_all(token.as_bytes()).map_err(|_| ())?;
    stream
        .write_all(&(prompt.len() as u16).to_be_bytes())
        .map_err(|_| ())?;
    stream.write_all(prompt.as_bytes()).map_err(|_| ())?;
    stream.write_all(&[hint_code]).map_err(|_| ())?;
    let mut password = Zeroizing::new(Vec::new());
    stream
        .take(1024)
        .read_to_end(&mut password)
        .map_err(|_| ())?;
    if (confirmation && password.as_slice() != b"yes")
        || password.is_empty()
        || password.len() > 1023
        || password.iter().any(|byte| [0, b'\r', b'\n'].contains(byte))
    {
        return Err(());
    }
    let mut stdout = io::stdout().lock();
    stdout.write_all(&password).map_err(|_| ())?;
    stdout.flush().map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST_KEY_PROMPT: &str = "The authenticity of host 'core.example (192.0.2.10)' can't be established.\nED25519 key fingerprint is: SHA256:example\nThis key is not known by any other names.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ";

    fn request(address: std::net::SocketAddr, token: &str, prompt: &str, hint: u8) -> String {
        let mut stream = TcpStream::connect(address).unwrap();
        stream.set_read_timeout(Some(CLIENT_TIMEOUT)).unwrap();
        stream.write_all(token.as_bytes()).unwrap();
        stream
            .write_all(&(prompt.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(prompt.as_bytes()).unwrap();
        stream.write_all(&[hint]).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn first_use_confirmation_does_not_match_changed_keys_or_passwords() {
        assert!(is_host_key_prompt(HOST_KEY_PROMPT));
        assert!(is_host_key_prompt(&HOST_KEY_PROMPT.replace(
            "key fingerprint is: SHA256",
            "key fingerprint is SHA256"
        )));
        assert!(!is_host_key_prompt(
            "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!"
        ));
        assert!(!is_host_key_prompt("operator@core.example's password:"));
        assert!(!is_host_key_prompt(
            &HOST_KEY_PROMPT.replace("SHA256:example", "SHA256:example\x1b")
        ));
    }

    #[test]
    fn broker_confirms_first_use_separately_from_password_delivery() {
        let expected = "operator@core.example's password:";
        let token = "a".repeat(TOKEN_SIZE);
        for accepted in [true, false] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            thread::scope(|scope| {
                scope.spawn(|| {
                    serve(
                        listener,
                        Zeroizing::new(token.clone()),
                        Zeroizing::new("test password".to_owned()),
                        expected,
                        &AtomicBool::new(false),
                        Arc::new(move |prompt: &str, _: Duration| {
                            assert_eq!(prompt, HOST_KEY_PROMPT);
                            accepted
                        }),
                        None,
                    );
                });
                assert_eq!(
                    request(address, &token, HOST_KEY_PROMPT, 0),
                    if accepted { "yes" } else { "" }
                );
                if accepted {
                    assert_eq!(request(address, &token, expected, 0), "test password");
                }
            });
        }
    }

    #[test]
    fn broker_forwards_manual_prompts_to_the_operator() {
        let expected = "operator@core.example's password:";
        let token = "b".repeat(TOKEN_SIZE);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        thread::scope(|scope| {
            scope.spawn(|| {
                let answer: PromptAnswer = Arc::new(|prompt: &str, hint: u8, _: Duration| {
                    if prompt == "Enter passphrase for key '/k':" && hint == 0 {
                        Some("key passphrase".to_owned())
                    } else if prompt == "Verification code:" && hint == 2 {
                        Some("123456".to_owned())
                    } else if prompt == "operator@core.example's password:" && hint == 0 {
                        Some("typed password".to_owned())
                    } else {
                        None
                    }
                });
                serve(
                    listener,
                    Zeroizing::new(token.clone()),
                    Zeroizing::new(String::new()),
                    expected,
                    &AtomicBool::new(false),
                    Arc::new(|_: &str, _: Duration| false),
                    Some(answer),
                );
            });
            assert_eq!(
                request(address, &token, "Enter passphrase for key '/k':", 0),
                "key passphrase"
            );
            assert_eq!(request(address, &token, "Verification code:", 2), "123456");
            assert_eq!(request(address, &token, expected, 0), "typed password");
            // An unanswered prompt closes the exchange without writing a value.
            assert_eq!(request(address, &token, "Unknown prompt:", 0), "");
        });
    }

    #[test]
    fn broker_delivers_a_remembered_password_and_asks_the_operator_when_rejected() {
        let prompts = crate::session_login::LoginPrompts::default();
        let memory = Uuid::new_v4();
        prompts
            .session(memory)
            .record(true, "remembered-secret", true);
        let emitted = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let emitter_prompts = prompts.clone();
        let emitter_log = Arc::clone(&emitted);
        let answer: PromptAnswer = crate::session_login::terminal_prompt_answer_with(
            prompts.clone(),
            memory,
            "core.example".to_owned(),
            "operator".to_owned(),
            None,
            true,
            move |request| {
                let Ok(id) = Uuid::parse_str(&request.id) else {
                    return false;
                };
                let Some(sender) = emitter_prompts.take_pending(id) else {
                    return false;
                };
                emitter_log.lock().unwrap().push(request.prompt.clone());
                sender
                    .send(crate::session_login::PromptReply {
                        answer: Some("typed-secret".to_owned()),
                        remember: false,
                    })
                    .is_ok()
            },
        );
        let expected = "operator@core.example's password:";
        let token = "c".repeat(TOKEN_SIZE);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancelled);
        thread::scope(|scope| {
            scope.spawn(|| {
                serve(
                    listener,
                    Zeroizing::new(token.clone()),
                    Zeroizing::new(String::new()),
                    expected,
                    stop.as_ref(),
                    Arc::new(|_: &str, _: Duration| false),
                    Some(answer),
                );
            });
            // The first direct password prompt reuses the remembered password
            // without emitting a dialog or opening a pending prompt.
            assert_eq!(request(address, &token, expected, 0), "remembered-secret");
            assert!(emitted.lock().unwrap().is_empty());
            // OpenSSH asking again means it was rejected: the remembered value
            // is cleared and the operator is prompted through the same path.
            assert_eq!(request(address, &token, expected, 0), "typed-secret");
            assert_eq!(emitted.lock().unwrap().as_slice(), &[expected.to_owned()]);
            cancelled.store(true, Ordering::Relaxed);
        });
    }

    #[test]
    fn broker_clears_a_rejected_remembered_password_for_the_pam_prompt() {
        let prompts = crate::session_login::LoginPrompts::default();
        let memory = Uuid::new_v4();
        let remembered = format!("synthetic-{}", Uuid::new_v4().simple());
        let typed = format!("synthetic-{}", Uuid::new_v4().simple());
        prompts.session(memory).record(true, &remembered, true);
        let emitted = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let emitter_prompts = prompts.clone();
        let emitter_log = Arc::clone(&emitted);
        let answer_typed = typed.clone();
        let answer: PromptAnswer = crate::session_login::terminal_prompt_answer_with(
            prompts.clone(),
            memory,
            "core.example".to_owned(),
            "operator".to_owned(),
            None,
            true,
            move |request| {
                let Ok(id) = Uuid::parse_str(&request.id) else {
                    return false;
                };
                let Some(sender) = emitter_prompts.take_pending(id) else {
                    return false;
                };
                emitter_log.lock().unwrap().push(request.prompt.clone());
                sender
                    .send(crate::session_login::PromptReply {
                        answer: Some(answer_typed.clone()),
                        remember: false,
                    })
                    .is_ok()
            },
        );
        let expected = "operator@core.example's password:";
        let pam = "(operator@core.example) Password:";
        let token = "e".repeat(TOKEN_SIZE);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancelled);
        thread::scope(|scope| {
            scope.spawn(|| {
                serve(
                    listener,
                    Zeroizing::new(token.clone()),
                    Zeroizing::new(String::new()),
                    expected,
                    stop.as_ref(),
                    Arc::new(|_: &str, _: Duration| false),
                    Some(answer),
                );
            });
            // The exact PAM form of the same connection reuses the remembered
            // password on its first request without emitting a dialog.
            assert_eq!(request(address, &token, pam, 0), remembered);
            assert!(emitted.lock().unwrap().is_empty());
            // OpenSSH asking the PAM prompt again means it was rejected: the
            // remembered password is cleared and the operator is prompted.
            assert_eq!(request(address, &token, pam, 0), typed);
            assert_eq!(emitted.lock().unwrap().as_slice(), &[pam.to_owned()]);
            cancelled.store(true, Ordering::Relaxed);
        });
    }

    #[test]
    fn only_the_expected_direct_password_prompt_matches() {
        let expected = "operator@core.example's password:";
        assert!(matches_prompt(
            "operator@core.example's password: ",
            expected,
            false
        ));
        assert!(!matches_prompt(
            "operator@other.example's password: ",
            expected,
            false
        ));
        assert!(!matches_prompt(
            "Are you sure you want to continue connecting?",
            expected,
            true
        ));
        assert!(!matches_prompt(
            "Enter passphrase for key:",
            expected,
            false
        ));
        assert!(!matches_prompt(expected, expected, true));
    }

    #[test]
    fn only_the_direct_password_prompt_is_rememberable() {
        assert!(is_direct_password_prompt(
            "operator@core.example's password: ",
            0,
            "operator",
            "Core.Example"
        ));
        // An echo or confirmation hint never counts as the account password.
        assert!(!is_direct_password_prompt(
            "operator@core.example's password:",
            2,
            "operator",
            "core.example"
        ));
        assert!(!is_direct_password_prompt(
            "operator@core.example's password:",
            1,
            "operator",
            "core.example"
        ));
        // Keyboard-interactive and passphrase prompts are different prompts.
        assert!(!is_direct_password_prompt(
            "Password:",
            0,
            "operator",
            "core.example"
        ));
        assert!(!is_direct_password_prompt(
            "Enter passphrase for key '/k':",
            0,
            "operator",
            "core.example"
        ));
    }

    #[test]
    fn only_the_exact_pam_password_prompt_matches_the_direct_account_login() {
        assert!(is_direct_password_prompt(
            "(operator@core.example) Password: ",
            0,
            "operator",
            "Core.Example"
        ));
        assert!(is_direct_password_prompt(
            "(operator@core.example) Password:",
            0,
            "operator",
            "core.example"
        ));
        // A bare or differently worded keyboard-interactive prompt is not the
        // direct account password prompt.
        assert!(!is_direct_password_prompt(
            "Password:",
            0,
            "operator",
            "core.example"
        ));
        assert!(!is_direct_password_prompt(
            "(operator@core.example) Password",
            0,
            "operator",
            "core.example"
        ));
        assert!(!is_direct_password_prompt(
            "(operator@core.example) Password for operator@core.example:",
            0,
            "operator",
            "core.example"
        ));
        assert!(!is_direct_password_prompt(
            "(operator@core.example) Verification code:",
            0,
            "operator",
            "core.example"
        ));
        assert!(!is_direct_password_prompt(
            "(operator@other.example) Password:",
            0,
            "operator",
            "core.example"
        ));
        // Echo and confirmation hints never count as the account password.
        assert!(!is_direct_password_prompt(
            "(operator@core.example) Password:",
            2,
            "operator",
            "core.example"
        ));
        assert!(!is_direct_password_prompt(
            "(operator@core.example) Password:",
            1,
            "operator",
            "core.example"
        ));
    }

    #[test]
    fn broker_answers_the_exact_pam_password_prompt_and_refuses_other_challenges() {
        let expected = "operator@core.example's password:";
        let token = "d".repeat(TOKEN_SIZE);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancelled);
        thread::scope(|scope| {
            scope.spawn(|| {
                serve(
                    listener,
                    Zeroizing::new(token.clone()),
                    Zeroizing::new("saved-secret".to_owned()),
                    expected,
                    stop.as_ref(),
                    Arc::new(|_: &str, _: Duration| false),
                    None,
                );
            });
            // An arbitrary keyboard-interactive challenge gets no secret.
            assert_eq!(
                request(
                    address,
                    &token,
                    "(operator@core.example) Verification code:",
                    0
                ),
                ""
            );
            assert_eq!(
                request(address, &token, "Password:", 0),
                ""
            );
            // Only the exact OpenSSH PAM password prompt gets the saved login.
            assert_eq!(
                request(address, &token, "(operator@core.example) Password:", 0),
                "saved-secret"
            );
            cancelled.store(true, Ordering::Relaxed);
        });
    }
}
