//! Conservative, platform-aware command classification.
//!
//! The classifier maps a command to the capabilities it needs. Anything it
//! cannot positively recognise is reported as unclassified, and callers must
//! never treat an unclassified command (or an unknown device platform) as safe
//! to auto-run.

use crate::agent_identity::Platform;
use serde::Serialize;

/// A capability that a command may require. Policy permissions are evaluated
/// per capability and the strictest result wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Capability {
    Diagnostics,
    ConfigurationRead,
    ConfigurationWrite,
    FilesystemRead,
    FilesystemWrite,
    ServiceControl,
    Destructive,
}

impl Capability {
    pub(crate) const ALL: [Capability; 7] = [
        Capability::Diagnostics,
        Capability::ConfigurationRead,
        Capability::ConfigurationWrite,
        Capability::FilesystemRead,
        Capability::FilesystemWrite,
        Capability::ServiceControl,
        Capability::Destructive,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Capability::Diagnostics => "diagnostics",
            Capability::ConfigurationRead => "configuration_read",
            Capability::ConfigurationWrite => "configuration_write",
            Capability::FilesystemRead => "filesystem_read",
            Capability::FilesystemWrite => "filesystem_write",
            Capability::ServiceControl => "service_control",
            Capability::Destructive => "destructive",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Capability> {
        Capability::ALL
            .iter()
            .copied()
            .find(|cap| cap.as_str() == name)
    }
}

/// Whether the command classification is trustworthy enough for a decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ClassificationStatus {
    Known,
    UnknownPlatform,
    UnknownCommand,
}

/// Result of classifying one command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Classification {
    pub(crate) capabilities: Vec<Capability>,
    pub(crate) status: ClassificationStatus,
    pub(crate) detail: String,
}

impl Classification {
    pub(crate) fn can_auto_run(&self) -> bool {
        self.status == ClassificationStatus::Known && !self.capabilities.is_empty()
    }
}

fn push_cap(caps: &mut Vec<Capability>, cap: Capability) {
    if !caps.contains(&cap) {
        caps.push(cap);
    }
}

fn finish(caps: &mut Vec<Capability>) {
    caps.sort();
    caps.dedup();
}

fn clean(token: &str) -> &str {
    token.trim_matches(['"', '\''])
}

fn basename(token: &str) -> &str {
    let token = clean(token);
    token.rsplit('/').next().unwrap_or(token)
}

fn is_dangerous_prog(prog: &str) -> bool {
    matches!(
        prog,
        "rm" | "rmdir"
            | "dd"
            | "shred"
            | "wipe"
            | "format"
            | "erase"
            | "reload"
            | "reboot"
            | "shutdown"
            | "poweroff"
            | "halt"
            | "truncate"
            | "fdisk"
            | "parted"
            | "sfdisk"
            | "factory-reset"
    ) || prog.starts_with("mkfs")
}

fn dangerous_caps(prog: &str, caps: &mut Vec<Capability>) -> bool {
    let dangerous = is_dangerous_prog(prog);
    if !dangerous {
        return false;
    }
    push_cap(caps, Capability::Destructive);
    if matches!(
        prog,
        "rm" | "rmdir" | "dd" | "shred" | "wipe" | "truncate" | "format" | "erase"
    ) {
        push_cap(caps, Capability::FilesystemWrite);
    }
    if matches!(
        prog,
        "reload" | "reboot" | "shutdown" | "poweroff" | "halt" | "factory-reset"
    ) {
        push_cap(caps, Capability::ServiceControl);
    }
    if prog.starts_with("mkfs") {
        push_cap(caps, Capability::FilesystemWrite);
    }
    true
}

/// Split a normalised, lower-cased command on unquoted shell separators. The
/// `char` is the separator that preceded the segment (`' '` for the first).
fn split_segments(command: &str) -> Vec<(char, &str)> {
    let mut result = Vec::new();
    let chars: Vec<(usize, char)> = command.char_indices().collect();
    let mut start = 0usize;
    let mut index = 0usize;
    let mut previous = ' ';
    while index < chars.len() {
        let (offset, c) = chars[index];
        if matches!(c, ';' | '&' | '|') {
            let segment = command[start..offset].trim();
            if !segment.is_empty() {
                result.push((previous, segment));
            }
            let mut next = index + 1;
            if next < chars.len() && chars[next].1 == c && matches!(c, '&' | '|') {
                next += 1;
            }
            previous = c;
            start = if next < chars.len() {
                chars[next].0
            } else {
                command.len()
            };
            index = next;
        } else {
            index += 1;
        }
    }
    let tail = command[start..].trim();
    if !tail.is_empty() {
        result.push((previous, tail));
    }
    result
}

/// Strip leading variable assignments and benign wrapper commands.
fn command_tokens(segment: &str) -> Vec<&str> {
    let mut tokens: Vec<&str> = segment.split_whitespace().map(clean).collect();
    loop {
        while tokens
            .first()
            .is_some_and(|token| !token.starts_with('-') && token.contains('='))
        {
            tokens.remove(0);
        }
        let Some(first) = tokens.first().copied() else {
            break;
        };
        match clean(first) {
            "sudo" | "doas" => {
                tokens.remove(0);
                while let Some(next) = tokens.first().copied() {
                    if matches!(clean(next), "-u" | "-g" | "-h" | "-p" | "-C" | "-U") {
                        tokens.remove(0);
                        if !tokens.is_empty() {
                            tokens.remove(0);
                        }
                    } else if next.starts_with('-') {
                        tokens.remove(0);
                    } else {
                        break;
                    }
                }
            }
            "env" | "command" | "nohup" | "time" | "nice" => {
                tokens.remove(0);
                while tokens.first().is_some_and(|next| next.starts_with('-')) {
                    tokens.remove(0);
                }
            }
            _ => break,
        }
    }
    tokens
}

fn first_non_flag<'a>(tokens: &'a [&'a str]) -> Option<&'a str> {
    tokens.iter().copied().find(|token| !token.starts_with('-'))
}

/// The subcommand xargs will execute, skipping its own options and the
/// separate values those options take (`-n 1`, `-I {}`).
fn xargs_command<'a>(args: &[&'a str]) -> Option<&'a str> {
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index];
        if arg == "--" {
            return args.get(index + 1).copied();
        }
        if !arg.starts_with('-') || arg == "-" {
            return Some(arg);
        }
        // Commands are lower-cased before classification, so both `-I`/`-i`
        // and `-L`/`-l` (and `-E`/`-e`) arrive as the same token.
        let takes_value = matches!(
            arg,
            "-a" | "-d" | "-e" | "-i" | "-j" | "-l" | "-n" | "-p" | "-r" | "-s"
        ) || matches!(
            arg,
            "--arg-file"
                | "--delimiter"
                | "--eof"
                | "--replace"
                | "--max-lines"
                | "--max-args"
                | "--max-procs"
                | "--max-chars"
        );
        let attached = arg.starts_with("--") && arg.contains('=');
        if takes_value && !attached {
            // If the following token is itself a dangerous command it is the
            // subcommand, not this option's value (for example `xargs -i rm`).
            let next_is_command = args
                .get(index + 1)
                .is_some_and(|next| is_dangerous_prog(basename(next)));
            index += if next_is_command { 1 } else { 2 };
        } else {
            index += 1;
        }
    }
    None
}

/// Whether `date` arguments ask to set the system clock (anything other than
/// display options, option values, or a `+format` string).
fn date_sets_clock(args: &[&str]) -> bool {
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index];
        if arg == "--" {
            return args[index + 1..].iter().any(|next| !next.starts_with('+'));
        }
        if arg.starts_with("--") {
            if arg == "--set" || arg.starts_with("--set=") {
                return true;
            }
            let takes_value = matches!(arg, "--date" | "--file" | "--reference");
            index += if takes_value { 2 } else { 1 };
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            if arg.starts_with("-s") {
                return true;
            }
            let takes_value = arg.starts_with("-d")
                || arg.starts_with("-f")
                || arg.starts_with("-r");
            let attached = arg.len() > 2;
            index += if takes_value && !attached { 2 } else { 1 };
            continue;
        }
        if !arg.starts_with('+') {
            return true;
        }
        index += 1;
    }
    false
}

/// Match an argument that names a configuration read, including the common
/// unambiguous prefixes (`show run`, `display cur`).
fn is_config_read_arg(arg: &str, names: &[&str]) -> bool {
    names
        .iter()
        .any(|name| arg == *name || (arg.len() >= 3 && name.starts_with(arg)))
}

fn contains_any(tokens: &[&str], needles: &[&str]) -> bool {
    tokens.iter().any(|token| needles.contains(token))
}

fn starts_any(tokens: &[&str], prefixes: &[&str]) -> bool {
    tokens
        .iter()
        .any(|token| prefixes.iter().any(|prefix| token.starts_with(prefix)))
}

fn classify_generic_danger(segment: &str) -> Option<Vec<Capability>> {
    let tokens = command_tokens(segment);
    let &first = tokens.first()?;
    let prog = basename(first);
    let args = &tokens[1..];
    let mut caps = Vec::new();
    if dangerous_caps(prog, &mut caps) {
        finish(&mut caps);
        return Some(caps);
    }
    if prog == "find"
        && (contains_any(args, &["-delete", "-exec", "-execdir", "-ok", "-okdir"])
            || args
                .iter()
                .any(|arg| arg.starts_with("-exec") || arg.starts_with("-delete")))
    {
        push_cap(&mut caps, Capability::Destructive);
        push_cap(&mut caps, Capability::FilesystemWrite);
        finish(&mut caps);
        return Some(caps);
    }
    if prog == "xargs"
        && let Some(sub) = xargs_command(args)
    {
        let sub = basename(sub);
        if dangerous_caps(sub, &mut caps) {
            finish(&mut caps);
            return Some(caps);
        }
    }
    None
}

fn classify_shell_segment(segment: &str) -> Option<Vec<Capability>> {
    if segment.contains("$(")
        || segment.contains('`')
        || segment.contains("<(")
        || segment.contains(">(")
    {
        return None;
    }
    let tokens = command_tokens(segment);
    let &first = tokens.first()?;
    let prog = basename(first);
    let args = &tokens[1..];
    let mut caps = Vec::new();
    if dangerous_caps(prog, &mut caps) {
        finish(&mut caps);
        return Some(caps);
    }
    let redirect_out = segment.contains('>');
    if prog == "find" {
        push_cap(&mut caps, Capability::FilesystemRead);
        if contains_any(args, &["-delete", "-exec", "-execdir", "-ok", "-okdir"])
            || starts_any(args, &["-exec", "-delete"])
        {
            push_cap(&mut caps, Capability::Destructive);
            push_cap(&mut caps, Capability::FilesystemWrite);
        }
        finish(&mut caps);
        return Some(caps);
    }
    if prog == "xargs" {
        if let Some(sub) = xargs_command(args) {
            let sub = basename(sub);
            if dangerous_caps(sub, &mut caps) {
                finish(&mut caps);
                return Some(caps);
            }
        }
        return None;
    }
    let result = match prog {
        "ping" | "ping6" | "traceroute" | "traceroute6" | "tracepath" | "mtr" | "dig"
        | "nslookup" | "host" | "whois" | "uname" | "whoami" | "id" | "uptime" | "ps" | "top"
        | "htop" | "free" | "lsblk" | "lscpu" | "lspci" | "lsusb" | "w" | "who" | "last"
        | "vmstat" | "iostat" | "mpstat" | "sar" | "ss" | "netstat" | "locale" | "printenv" => {
            push_cap(&mut caps, Capability::Diagnostics);
            Some(())
        }
        "hostname" => {
            if contains_any(args, &["-F", "--file"])
                || args.iter().any(|arg| !arg.starts_with('-'))
            {
                push_cap(&mut caps, Capability::ConfigurationWrite);
            } else {
                push_cap(&mut caps, Capability::Diagnostics);
            }
            Some(())
        }
        "date" => {
            if date_sets_clock(args) {
                push_cap(&mut caps, Capability::ConfigurationWrite);
            } else {
                push_cap(&mut caps, Capability::Diagnostics);
            }
            Some(())
        }
        "journalctl" => {
            if starts_any(args, &["--vacuum"]) {
                push_cap(&mut caps, Capability::FilesystemWrite);
                push_cap(&mut caps, Capability::Destructive);
            } else if contains_any(
                args,
                &[
                    "--rotate",
                    "--flush",
                    "--sync",
                    "--setup-keys",
                    "--update-catalog",
                    "--relinquish-var",
                    "--smart-relinquish-var",
                ],
            ) {
                push_cap(&mut caps, Capability::FilesystemWrite);
            } else {
                push_cap(&mut caps, Capability::Diagnostics);
            }
            Some(())
        }
        "arp" => {
            if contains_any(
                args,
                &["-d", "-s", "-f", "--delete", "--set", "--file"],
            ) {
                push_cap(&mut caps, Capability::ConfigurationWrite);
            } else {
                push_cap(&mut caps, Capability::Diagnostics);
            }
            Some(())
        }
        "dmesg" => {
            if contains_any(args, &["-c", "-C", "--read-clear", "--clear"]) {
                push_cap(&mut caps, Capability::FilesystemWrite);
                push_cap(&mut caps, Capability::Destructive);
            } else if starts_any(
                args,
                &[
                    "-n",
                    "-D",
                    "-E",
                    "--console-level",
                    "--console-off",
                    "--console-on",
                ],
            ) {
                push_cap(&mut caps, Capability::ConfigurationWrite);
            } else {
                push_cap(&mut caps, Capability::Diagnostics);
            }
            Some(())
        }
        "echo" | "printf" => {
            if redirect_out {
                push_cap(&mut caps, Capability::FilesystemWrite);
            } else {
                push_cap(&mut caps, Capability::Diagnostics);
            }
            Some(())
        }
        "ls" | "ll" | "la" | "dir" | "pwd" | "stat" | "file" | "cat" | "tac" | "head" | "tail"
        | "less" | "more" | "grep" | "egrep" | "fgrep" | "rg" | "wc" | "sha256sum" | "sha1sum"
        | "sha512sum" | "md5sum" | "cksum" | "cmp" | "diff" | "tree" | "readlink" | "realpath"
        | "du" | "df" | "strings" | "nl" | "sort" | "uniq" | "cut" | "tr" => {
            push_cap(&mut caps, Capability::FilesystemRead);
            Some(())
        }
        "sed" => {
            if starts_any(args, &["-i", "--in-place"]) {
                push_cap(&mut caps, Capability::FilesystemWrite);
            } else {
                push_cap(&mut caps, Capability::FilesystemRead);
            }
            Some(())
        }
        "touch" | "mkdir" | "cp" | "mv" | "ln" | "chmod" | "chown" | "chgrp" | "tee" | "patch"
        | "install" | "tar" | "unzip" | "zip" | "gzip" | "gunzip" | "bzip2" | "xz" | "mount" => {
            push_cap(&mut caps, Capability::FilesystemWrite);
            Some(())
        }
        "umount" => {
            push_cap(&mut caps, Capability::FilesystemWrite);
            push_cap(&mut caps, Capability::ServiceControl);
            Some(())
        }
        "vi" | "vim" | "nano" | "emacs" | "pico" | "ed" | "crontab" | "useradd" | "usermod"
        | "userdel" | "groupadd" | "groupdel" | "passwd" | "visudo" | "iptables" | "ip6tables"
        | "iptables-save" | "ip6tables-save" | "ufw" | "firewall-cmd" | "nft" | "hostnamectl"
        | "timedatectl" | "localectl" => {
            if matches!(prog, "crontab") && contains_any(args, &["-l"]) {
                push_cap(&mut caps, Capability::Diagnostics);
            } else if matches!(prog, "crontab") && contains_any(args, &["-r"]) {
                push_cap(&mut caps, Capability::Destructive);
            } else if (matches!(prog, "hostnamectl" | "timedatectl" | "localectl")
                && !starts_any(args, &["set-"]))
                || (matches!(prog, "ufw" | "firewall-cmd")
                    && contains_any(args, &["status", "--list-all", "--state"]))
                || (matches!(prog, "iptables" | "ip6tables")
                    && contains_any(args, &["-L", "-S", "--list", "--list-rules"]))
            {
                push_cap(&mut caps, Capability::Diagnostics);
            } else {
                push_cap(&mut caps, Capability::ConfigurationWrite);
            }
            Some(())
        }
        "sysctl" => {
            if contains_any(args, &["-w", "-p"]) || args.iter().any(|arg| arg.contains('=')) {
                push_cap(&mut caps, Capability::ConfigurationWrite);
            } else {
                push_cap(&mut caps, Capability::Diagnostics);
            }
            Some(())
        }
        "ip" => {
            if contains_any(
                args,
                &[
                    "add", "delete", "del", "set", "change", "replace", "flush", "append", "exec",
                ],
            ) {
                push_cap(&mut caps, Capability::ConfigurationWrite);
            } else {
                push_cap(&mut caps, Capability::Diagnostics);
            }
            Some(())
        }
        "ifconfig" => {
            if contains_any(
                args,
                &["up", "down", "add", "del", "delete", "mtu", "netmask"],
            ) || args.iter().filter(|arg| !arg.starts_with('-')).count() >= 2
            {
                push_cap(&mut caps, Capability::ConfigurationWrite);
            } else {
                push_cap(&mut caps, Capability::Diagnostics);
            }
            Some(())
        }
        "route" => {
            if contains_any(args, &["add", "del", "delete", "flush"]) {
                push_cap(&mut caps, Capability::ConfigurationWrite);
            } else {
                push_cap(&mut caps, Capability::Diagnostics);
            }
            Some(())
        }
        "kill" | "pkill" | "killall" | "reboot" | "shutdown" | "poweroff" | "halt" => {
            push_cap(&mut caps, Capability::ServiceControl);
            Some(())
        }
        "systemctl" => {
            let verb = first_non_flag(args).map(clean);
            match verb {
                Some(
                    "status" | "is-active" | "is-enabled" | "is-failed" | "show" | "cat"
                    | "list-units" | "list-unit-files" | "list-timers" | "list-dependencies",
                ) => {
                    push_cap(&mut caps, Capability::Diagnostics);
                    Some(())
                }
                Some("poweroff" | "reboot" | "halt" | "suspend" | "hibernate") => {
                    push_cap(&mut caps, Capability::ServiceControl);
                    push_cap(&mut caps, Capability::Destructive);
                    Some(())
                }
                Some(
                    "start"
                    | "stop"
                    | "restart"
                    | "reload"
                    | "try-restart"
                    | "reload-or-restart"
                    | "try-reload-or-restart"
                    | "enable"
                    | "disable"
                    | "mask"
                    | "unmask"
                    | "kill"
                    | "daemon-reload"
                    | "reset-failed",
                ) => {
                    push_cap(&mut caps, Capability::ServiceControl);
                    Some(())
                }
                Some("edit" | "set-property" | "link" | "preset" | "revert") => {
                    push_cap(&mut caps, Capability::ConfigurationWrite);
                    Some(())
                }
                _ => None,
            }
        }
        "service" => {
            if contains_any(args, &["status"]) {
                push_cap(&mut caps, Capability::Diagnostics);
            } else {
                push_cap(&mut caps, Capability::ServiceControl);
            }
            Some(())
        }
        "docker" | "podman" => {
            let verb = first_non_flag(args).map(clean);
            match verb {
                Some("ps" | "images" | "logs" | "inspect" | "version" | "info" | "stats") => {
                    push_cap(&mut caps, Capability::Diagnostics);
                    Some(())
                }
                Some(
                    "start" | "stop" | "restart" | "kill" | "rm" | "rmi" | "pause" | "unpause",
                ) => {
                    push_cap(&mut caps, Capability::ServiceControl);
                    Some(())
                }
                _ => None,
            }
        }
        "apt" | "apt-get" | "yum" | "dnf" | "zypper" | "apk" | "pacman" | "emerge" | "snap"
        | "pip" | "pip3" | "npm" => {
            if contains_any(
                args,
                &[
                    "install",
                    "remove",
                    "purge",
                    "upgrade",
                    "dist-upgrade",
                    "full-upgrade",
                    "autoremove",
                    "erase",
                    "uninstall",
                    "reinstall",
                    "update",
                    "refresh",
                ],
            ) {
                push_cap(&mut caps, Capability::ConfigurationWrite);
                Some(())
            } else if contains_any(
                args,
                &["list", "search", "show", "info", "policy", "version", "ls"],
            ) {
                push_cap(&mut caps, Capability::Diagnostics);
                Some(())
            } else {
                None
            }
        }
        _ => None,
    };
    if result.is_some() {
        if redirect_out && !caps.contains(&Capability::FilesystemWrite) {
            push_cap(&mut caps, Capability::FilesystemWrite);
        }
        finish(&mut caps);
        Some(caps)
    } else {
        None
    }
}

fn is_cli_filter(segment: &str) -> bool {
    let Some(first) = segment.split_whitespace().next() else {
        return false;
    };
    matches!(
        clean(first),
        "include"
            | "exclude"
            | "begin"
            | "section"
            | "match"
            | "count"
            | "grep"
            | "egrep"
            | "fgrep"
            | "wc"
            | "head"
            | "tail"
    )
}

fn classify_cli_segment(platform: Platform, segment: &str) -> Option<Vec<Capability>> {
    if let Some(caps) = classify_generic_danger(segment) {
        return Some(caps);
    }
    let tokens: Vec<&str> = segment.split_whitespace().map(clean).collect();
    let prog = tokens.first().map(|token| basename(token))?;
    let args = &tokens[1..];
    let mut caps = Vec::new();
    let redirect_out = segment.contains('>');
    let result = match platform {
        Platform::ShowCli => match prog {
            "show" => {
                if args.iter().any(|arg| {
                    is_config_read_arg(
                        arg,
                        &[
                            "running-config",
                            "startup-config",
                            "config",
                            "configuration",
                        ],
                    )
                }) {
                    push_cap(&mut caps, Capability::ConfigurationRead);
                } else if contains_any(args, &["flash", "file", "files", "filesystem"])
                    || starts_any(args, &["flash", "bootflash", "file"])
                {
                    push_cap(&mut caps, Capability::FilesystemRead);
                } else {
                    push_cap(&mut caps, Capability::Diagnostics);
                }
                Some(())
            }
            "ping" | "traceroute" | "tracert" | "mtrace" => {
                push_cap(&mut caps, Capability::Diagnostics);
                Some(())
            }
            "configure" | "conf" | "config" => {
                push_cap(&mut caps, Capability::ConfigurationWrite);
                Some(())
            }
            "write" => {
                if contains_any(args, &["erase"]) {
                    push_cap(&mut caps, Capability::Destructive);
                }
                push_cap(&mut caps, Capability::ConfigurationWrite);
                Some(())
            }
            "copy" => {
                push_cap(&mut caps, Capability::ConfigurationWrite);
                if contains_any(args, &["flash", "disk", "bootflash", "nvram"]) {
                    push_cap(&mut caps, Capability::FilesystemWrite);
                }
                Some(())
            }
            "commit" | "delete" | "set" | "edit" | "no" | "default" | "hostname" | "username"
            | "banner" | "interface" | "router" | "vlan" | "line" | "aaa" | "access-list"
            | "policy-map" | "class-map" | "route-map" | "spanning-tree" | "switchport"
            | "description" | "logging" | "ntp" | "snmp-server" | "crypto" | "ip" | "ipv6"
            | "clear" | "debug" | "undebug" => {
                push_cap(&mut caps, Capability::ConfigurationWrite);
                Some(())
            }
            "enable" => {
                push_cap(&mut caps, Capability::ServiceControl);
                Some(())
            }
            "dir" | "more" | "type" | "pwd" => {
                push_cap(&mut caps, Capability::FilesystemRead);
                Some(())
            }
            "terminal" | "exit" | "end" | "quit" | "logout" => {
                push_cap(&mut caps, Capability::Diagnostics);
                Some(())
            }
            "tclsh" | "guestshell" | "bash" | "shell" | "python" => None,
            _ => None,
        },
        Platform::DisplayCli => match prog {
            "display" => {
                if args.iter().any(|arg| {
                    is_config_read_arg(
                        arg,
                        &[
                            "current-configuration",
                            "configuration",
                            "saved-configuration",
                            "config",
                        ],
                    )
                }) {
                    push_cap(&mut caps, Capability::ConfigurationRead);
                } else if contains_any(args, &["flash", "file", "files"]) {
                    push_cap(&mut caps, Capability::FilesystemRead);
                } else {
                    push_cap(&mut caps, Capability::Diagnostics);
                }
                Some(())
            }
            "ping" | "tracert" | "traceroute" | "mtrace" => {
                push_cap(&mut caps, Capability::Diagnostics);
                Some(())
            }
            "system-view" | "sys" | "sysname" | "interface" | "vlan" | "ip" | "ipv6" | "ospf"
            | "bgp" | "acl" | "user-interface" | "aaa" | "set" | "edit" | "undo" | "no"
            | "delete" | "save" | "commit" => {
                push_cap(&mut caps, Capability::ConfigurationWrite);
                Some(())
            }
            "reset" => {
                push_cap(&mut caps, Capability::Destructive);
                Some(())
            }
            "dir" | "more" | "type" => {
                push_cap(&mut caps, Capability::FilesystemRead);
                Some(())
            }
            "terminal" => {
                push_cap(&mut caps, Capability::Diagnostics);
                Some(())
            }
            "quit" | "return" => {
                push_cap(&mut caps, Capability::Diagnostics);
                Some(())
            }
            _ => None,
        },
        Platform::Shell => unreachable!(),
    };
    if result.is_some() {
        if redirect_out && !caps.contains(&Capability::FilesystemWrite) {
            push_cap(&mut caps, Capability::FilesystemWrite);
        }
        finish(&mut caps);
        Some(caps)
    } else {
        None
    }
}

fn unknown_platform_danger(segment: &str) -> Vec<Capability> {
    let mut caps = Vec::new();
    let tokens = command_tokens(segment);
    for token in &tokens {
        let prog = basename(token);
        let mut found = Vec::new();
        if dangerous_caps(prog, &mut found) {
            for cap in found {
                push_cap(&mut caps, cap);
            }
        }
    }
    if tokens.first().map(|token| basename(token)) == Some("find")
        && (contains_any(&tokens, &["-delete", "-exec", "-execdir", "-ok", "-okdir"])
            || starts_any(&tokens, &["-exec", "-delete"]))
    {
        push_cap(&mut caps, Capability::Destructive);
        push_cap(&mut caps, Capability::FilesystemWrite);
    }
    finish(&mut caps);
    caps
}

/// Classify a raw command against an optional detected device platform.
///
/// `platform == None` deliberately reports [`ClassificationStatus::UnknownPlatform`]
/// and never claims a command is safe to auto-run. Unknown commands on a known
/// platform report [`ClassificationStatus::UnknownCommand`].
pub(crate) fn classify_command(command: &str, platform: Option<Platform>) -> Classification {
    let Some(normalised) = super::normalize_command(command) else {
        return Classification {
            capabilities: Vec::new(),
            status: ClassificationStatus::UnknownCommand,
            detail: "The command is invalid or empty and cannot be classified.".into(),
        };
    };
    let lower = normalised.to_lowercase();
    let segments = split_segments(&lower);
    if segments.is_empty() {
        return Classification {
            capabilities: Vec::new(),
            status: ClassificationStatus::UnknownCommand,
            detail: "The command is empty and cannot be classified.".into(),
        };
    }

    let Some(platform) = platform else {
        let mut caps = Vec::new();
        for (_, segment) in &segments {
            for cap in unknown_platform_danger(segment) {
                push_cap(&mut caps, cap);
            }
        }
        finish(&mut caps);
        return Classification {
            capabilities: caps,
            status: ClassificationStatus::UnknownPlatform,
            detail: "The device platform is unknown, so the command cannot be classified as safe."
                .into(),
        };
    };

    let mut caps = Vec::new();
    let mut unknown = Vec::new();
    for (separator, segment) in &segments {
        if platform != Platform::Shell && *separator == '|' && is_cli_filter(segment) {
            continue;
        }
        let classified = match platform {
            Platform::Shell => classify_shell_segment(segment),
            Platform::ShowCli | Platform::DisplayCli => classify_cli_segment(platform, segment),
        };
        match classified {
            Some(segment_caps) => {
                for cap in segment_caps {
                    push_cap(&mut caps, cap);
                }
            }
            None => unknown.push(*segment),
        }
    }
    finish(&mut caps);
    if !unknown.is_empty() {
        return Classification {
            capabilities: caps,
            status: ClassificationStatus::UnknownCommand,
            detail: format!(
                "The command '{}' is not recognized for the {} platform.",
                unknown[0],
                platform.label()
            ),
        };
    }
    if caps.is_empty() {
        return Classification {
            capabilities: Vec::new(),
            status: ClassificationStatus::UnknownCommand,
            detail: "The command did not match any known capability.".into(),
        };
    }
    Classification {
        capabilities: caps,
        status: ClassificationStatus::Known,
        detail: format!("Classified on the {} platform.", platform.label()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(command: &str, platform: Platform) -> (Vec<Capability>, ClassificationStatus) {
        let result = classify_command(command, Some(platform));
        (result.capabilities, result.status)
    }

    #[test]
    fn show_cli_commands_classify_by_output() {
        assert_eq!(
            caps("show version", Platform::ShowCli),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("show running-config", Platform::ShowCli),
            (
                vec![Capability::ConfigurationRead],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("show flash:", Platform::ShowCli),
            (
                vec![Capability::FilesystemRead],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("configure terminal", Platform::ShowCli),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("set hostname x", Platform::ShowCli),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("write memory", Platform::ShowCli),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("write erase", Platform::ShowCli),
            (
                vec![Capability::ConfigurationWrite, Capability::Destructive],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("reload", Platform::ShowCli),
            (
                vec![Capability::ServiceControl, Capability::Destructive],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("show version | include IOS", Platform::ShowCli),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        // Display-style syntax is not valid on a show-style device.
        assert_eq!(
            caps("display version", Platform::ShowCli).1,
            ClassificationStatus::UnknownCommand
        );
    }

    #[test]
    fn display_cli_commands_classify_by_output() {
        assert_eq!(
            caps("display version", Platform::DisplayCli),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("display current-configuration", Platform::DisplayCli),
            (
                vec![Capability::ConfigurationRead],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("system-view", Platform::DisplayCli),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("reset saved-configuration", Platform::DisplayCli),
            (vec![Capability::Destructive], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("show version", Platform::DisplayCli).1,
            ClassificationStatus::UnknownCommand
        );
    }

    #[test]
    fn shell_read_only_commands_classify_as_read_capabilities() {
        for command in [
            "ls -la",
            "cat /etc/hosts",
            "grep root /etc/passwd",
            "head -n 5 file",
            "tail -f log",
            "find /tmp -name x",
            "df -h",
            "du -sh /var",
        ] {
            let (caps, status) = caps(command, Platform::Shell);
            assert_eq!(status, ClassificationStatus::Known, "{command}");
            assert_eq!(caps, vec![Capability::FilesystemRead], "{command}");
        }
        for command in ["ping 192.0.2.1", "uname -a", "whoami", "uptime", "ps aux"] {
            let (caps, status) = caps(command, Platform::Shell);
            assert_eq!(status, ClassificationStatus::Known, "{command}");
            assert_eq!(caps, vec![Capability::Diagnostics], "{command}");
        }
    }

    #[test]
    fn shell_write_service_and_destructive_commands_classify() {
        assert_eq!(
            caps("touch /tmp/x", Platform::Shell),
            (
                vec![Capability::FilesystemWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("sed -i s/a/b/ file", Platform::Shell),
            (
                vec![Capability::FilesystemWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("sed s/a/b/ file", Platform::Shell),
            (
                vec![Capability::FilesystemRead],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("echo hello > file", Platform::Shell),
            (
                vec![Capability::FilesystemWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("echo hello", Platform::Shell),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("ifconfig eth0", Platform::Shell),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("ifconfig eth0 up", Platform::Shell),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("ip route show", Platform::Shell),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("ip link set eth0 up", Platform::Shell),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("systemctl status sshd", Platform::Shell),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("systemctl restart sshd", Platform::Shell),
            (
                vec![Capability::ServiceControl],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("apt-get install nginx", Platform::Shell),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("rm -rf /tmp/x", Platform::Shell),
            (
                vec![Capability::FilesystemWrite, Capability::Destructive],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("dd if=/dev/zero of=/dev/sda", Platform::Shell),
            (
                vec![Capability::FilesystemWrite, Capability::Destructive],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("find /tmp -delete", Platform::Shell),
            (
                vec![
                    Capability::FilesystemRead,
                    Capability::FilesystemWrite,
                    Capability::Destructive
                ],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("sudo reboot", Platform::Shell),
            (
                vec![Capability::ServiceControl, Capability::Destructive],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("xargs rm -rf", Platform::Shell),
            (
                vec![Capability::FilesystemWrite, Capability::Destructive],
                ClassificationStatus::Known
            )
        );
    }

    #[test]
    fn shell_arguments_are_cleaned_before_option_checks() {
        assert_eq!(
            caps("sed \"-i\" s/a/b/ file", Platform::Shell),
            (
                vec![Capability::FilesystemWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("find / \"-delete\"", Platform::Shell),
            (
                vec![
                    Capability::FilesystemRead,
                    Capability::FilesystemWrite,
                    Capability::Destructive
                ],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("ip link \"set\" eth0 up", Platform::Shell),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
    }

    #[test]
    fn xargs_options_with_values_still_detect_dangerous_subcommands() {
        for command in [
            "xargs -n 1 rm -rf /tmp/x",
            "xargs -I {} rm -rf /tmp/x",
            "xargs -n1 rm -rf /tmp/x",
        ] {
            assert_eq!(
                caps(command, Platform::Shell),
                (
                    vec![Capability::FilesystemWrite, Capability::Destructive],
                    ClassificationStatus::Known
                ),
                "{command}"
            );
        }
    }

    #[test]
    fn cli_configuration_read_abbreviations_are_configuration_reads() {
        for command in ["show run", "show startup", "show conf"] {
            assert_eq!(
                caps(command, Platform::ShowCli),
                (
                    vec![Capability::ConfigurationRead],
                    ClassificationStatus::Known
                ),
                "{command}"
            );
        }
        for command in ["display cur", "display sav", "display conf"] {
            assert_eq!(
                caps(command, Platform::DisplayCli),
                (
                    vec![Capability::ConfigurationRead],
                    ClassificationStatus::Known
                ),
                "{command}"
            );
        }
    }

    #[test]
    fn diagnostic_commands_that_mutate_state_are_classified_by_arguments() {
        assert_eq!(
            caps("hostname", Platform::Shell),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("hostname R1", Platform::Shell),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("date", Platform::Shell),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("date -d tomorrow", Platform::Shell),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("date -s 2020-01-01", Platform::Shell),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("date 010100002020", Platform::Shell),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("journalctl -u sshd", Platform::Shell),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("journalctl --vacuum-time=1d", Platform::Shell),
            (
                vec![Capability::FilesystemWrite, Capability::Destructive],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("arp -a", Platform::Shell),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("arp -d 192.0.2.1", Platform::Shell),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("dmesg", Platform::Shell),
            (vec![Capability::Diagnostics], ClassificationStatus::Known)
        );
        assert_eq!(
            caps("dmesg -n 1", Platform::Shell),
            (
                vec![Capability::ConfigurationWrite],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("dmesg -c", Platform::Shell),
            (
                vec![Capability::FilesystemWrite, Capability::Destructive],
                ClassificationStatus::Known
            )
        );
    }

    #[test]
    fn shell_pipelines_classify_every_segment() {
        assert_eq!(
            caps("ls -l | grep root", Platform::Shell),
            (
                vec![Capability::FilesystemRead],
                ClassificationStatus::Known
            )
        );
        assert_eq!(
            caps("cat file | grep x | wc -l", Platform::Shell),
            (
                vec![Capability::FilesystemRead],
                ClassificationStatus::Known
            )
        );
        let (caps, status) = caps("cat file | rm -rf x", Platform::Shell);
        assert_eq!(status, ClassificationStatus::Known);
        assert!(caps.contains(&Capability::Destructive));
    }

    #[test]
    fn unknown_commands_and_unknown_platforms_are_not_auto_runnable() {
        for command in [
            "python -c print(1)",
            "bash script.sh",
            "frobnicate",
            "ls $(rm x)",
        ] {
            let result = classify_command(command, Some(Platform::Shell));
            assert_eq!(
                result.status,
                ClassificationStatus::UnknownCommand,
                "{command}"
            );
            assert!(!result.can_auto_run(), "{command}");
        }
        let unknown_platform = classify_command("show version", None);
        assert_eq!(
            unknown_platform.status,
            ClassificationStatus::UnknownPlatform
        );
        assert!(!unknown_platform.can_auto_run());
        assert!(unknown_platform.capabilities.is_empty());

        // Destructive intent is still detected without a known platform.
        let danger = classify_command("rm -rf /", None);
        assert_eq!(danger.status, ClassificationStatus::UnknownPlatform);
        assert!(danger.capabilities.contains(&Capability::Destructive));
        assert!(!danger.can_auto_run());
    }

    #[test]
    fn invalid_and_empty_commands_are_unknown() {
        for command in ["", "   ", "show\u{0007}version", &"x".repeat(5000)] {
            let result = classify_command(command, Some(Platform::ShowCli));
            assert_eq!(result.status, ClassificationStatus::UnknownCommand);
            assert!(!result.can_auto_run());
        }
    }

    #[test]
    fn capability_names_and_parsing_are_stable() {
        for capability in Capability::ALL {
            assert_eq!(Capability::parse(capability.as_str()), Some(capability));
        }
        assert_eq!(Capability::parse("unknown"), None);
    }
}
