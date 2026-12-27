mod daemon;

use std::ffi::OsString;
use std::io::{BufRead, IsTerminal};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command as Process;
use std::sync::mpsc;

use clap::{Parser, Subcommand};
use anyhow::{bail, Context};
use hotspot_core::{invoking_user, BlockedDevice, Command, Event, Hotspot, HotspotProfile, ProfileStore};
use serde_json::json;

#[derive(Parser)]
#[command(about = "Share Wi-Fi while staying connected to Wi-Fi")]
struct Cli {

    #[arg(long, global = true)]
    profiles: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {

    Start {
        #[arg(long)]
        profile: String,
        /// One JSON event per line on stdout, JSON commands on stdin (for the UI)
        #[arg(long)]
        json: bool,
    },

    /// Run the engine as a background service on a Unix socket (root, for systemd)
    Daemon,

    /// Upstream Wi-Fi and card support, without root
    Probe {
        #[arg(long)]
        json: bool,
    },

    Stop,

    /// Save a standard profile. Asks for the password, or reads it from stdin (one line)
    Add {
        name: String,
        #[arg(long)]
        ssid: String,
    },

    List,

    /// Internal: prints a profile as JSON (run as the calling user)
    #[command(hide = true)]
    ProfileJson { key: String },

    /// Internal: saves a profile's blocked list, given as JSON (run as the calling user)
    #[command(hide = true)]
    SetBlocked { name: String, blocked: String },

    /// Internal: same for the devices that may reach this computer
    #[command(hide = true)]
    SetTrusted { name: String, trusted: String },
}

const RUNUSER: &str = "runuser";

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let path = cli.profiles.as_deref();

    if let (Some(user), Cmd::Add { .. } | Cmd::List | Cmd::ProfileJson { .. } | Cmd::SetBlocked { .. } | Cmd::SetTrusted { .. }) =
        (caller(), &cli.cmd)
    {
        let status = same_command_as(&user, std::env::args_os().skip(1)).status()?;
        std::process::exit(status.code().unwrap_or(1));
    }

    match cli.cmd {
        Cmd::Add { name, ssid } => {
            let passphrase = read_passphrase()?;
            let written = ProfileStore::store(&name, &ssid, &passphrase, path)?;
            println!("profile {name} saved to {}", written.display());
        }
        Cmd::List => {
            for p in ProfileStore::list(path)? {
                println!("{}\tSSID={}\t{}", p.name, p.ssid, p.subnet);
            }
        }
        Cmd::Stop => {
            Hotspot::system().recover()?;
            println!("stopped");
        }
        Cmd::Probe { json } => match (Hotspot::system().probe(), json) {
            (Ok(probe), true) => println!("{}", serde_json::to_string(&probe)?),
            (Err(e), true) => {
                println!("{}", json!({ "error": e.to_string() }));
                std::process::exit(1);
            }
            (Ok(probe), false) => {
                let up = &probe.uplink;
                println!("uplink {} ({}) on channel {} ({} MHz)", up.iface, up.ssid.as_deref().unwrap_or("?"), up.channel, up.freq_mhz);
                println!("AP+STA supported: {}", probe.ap_sta);
            }
            (Err(e), false) => return Err(e.into()),
        },
        Cmd::Start { profile, json } => start(&profile, path, json)?,
        Cmd::Daemon => daemon::run()?,
        Cmd::ProfileJson { key } => println!("{}", serde_json::to_string(&ProfileStore::get(&key, path)?)?),
        Cmd::SetBlocked { name, blocked } => {
            let blocked = serde_json::from_str(&blocked)?;
            edit_profile(&name, path, |p| p.with_blocked(blocked))?;
        }
        Cmd::SetTrusted { name, trusted } => {
            let trusted = serde_json::from_str(&trusted)?;
            edit_profile(&name, path, |p| HotspotProfile { trusted, ..p })?;
        }
    }
    Ok(())
}

/// Never an argument: those show in `ps` and in the shell history.
fn read_passphrase() -> anyhow::Result<String> {
    let mut stdin = std::io::stdin().lock();
    if !stdin.is_terminal() {
        return Ok(first_line(&mut stdin)?);
    }
    let mut ask = |prompt: &str| -> anyhow::Result<String> {
        eprint!("{prompt}");
        // ponytail: after Ctrl+C here, only the shell turns echo back on; use rpassword if one doesn't
        echo(false)?;
        let line = first_line(&mut stdin);
        echo(true)?;
        eprintln!();
        Ok(line?)
    };
    let passphrase = ask("Password: ")?;
    if ask("Password again: ")? != passphrase {
        bail!("the passwords don't match");
    }
    Ok(passphrase)
}

fn echo(on: bool) -> anyhow::Result<()> {
    let status = Process::new("stty").arg(if on { "echo" } else { "-echo" }).status().context("stty")?;
    if !status.success() {
        bail!("couldn't hide the password: pipe it to stdin instead");
    }
    Ok(())
}

fn first_line(input: &mut impl BufRead) -> std::io::Result<String> {
    let mut line = String::new();
    input.read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).into())
}

fn start(profile: &str, path: Option<&Path>, json: bool) -> anyhow::Result<()> {
    let print = |text: String, value: serde_json::Value| {
        if json {
            println!("{value}");
        } else {
            println!("{text}");
        }
    };
    let p = load_profile(profile, path)?;
    if json {
        println!("{}", json!({ "event": "starting" })); // authorization passed, the UI can say so
    }
    let mut hotspot = Hotspot::system();
    match hotspot.start(&p) {
        Ok(status) => print(status.to_string(), json!({ "event": "started", "status": status })),
        Err(e) => {
            print(format!("error: {e}"), json!({ "event": "error", "message": e.to_string() }));
            std::process::exit(1);
        }
    }
    if !json {
        println!(
            "Commands: cut [mac], restore [mac], block <mac>, unblock <mac>, allow <mac> <minutes|off>, \
             limit <mac> <mbps|off>, trust <mac> [always], untrust <mac>. Enter or `stop` to quit."
        );
    }

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            let parsed = if json { serde_json::from_str(&line).map_err(|e| e.to_string()) } else { parse_text(&line) };
            match parsed {
                Ok(cmd) => {
                    let stop = cmd == Command::Stop;
                    if tx.send(cmd).is_err() || stop {
                        return;
                    }
                }
                Err(e) if json => println!("{}", json!({ "event": "error", "message": e })),
                Err(e) => println!("error: {e}"),
            }
        }
        let _ = tx.send(Command::Stop); // stdin closed: the UI went away
    });

    hotspot.supervise(&rx, |event| {
        if !json && matches!(event, Event::Usage { .. }) {
            return; // byte counters every few seconds would drown the terminal
        }
        print(event.to_string(), serde_json::to_value(event).expect("Event is serializable"));
        let saved = match event {
            Event::BlockedChanged { blocked } => save_devices("set-blocked", &p.name, blocked, path),
            Event::TrustedChanged { trusted, .. } => save_devices("set-trusted", &p.name, trusted, path),
            _ => Ok(()),
        };
        if let Err(e) = saved {
            eprintln!("warning: could not save the device list: {e:#}");
        }
    })?;
    print("stopped".into(), json!({ "event": "stopped" }));
    Ok(())
}

/// Under sudo or pkexec, the user whose profile file we use. Profile files are then read and written
/// as that user, never as root: they live in a directory the user controls, where a symlink could
/// redirect a root write onto a system file.
fn caller() -> Option<String> {
    let root = std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0);
    if root { invoking_user() } else { None }
}

fn as_user(user: &str, path: Option<&Path>, args: &[&str]) -> Process {
    let mut c = Process::new(RUNUSER);
    c.args(["-u", user, "--"]).arg(std::env::current_exe().expect("own executable path"));
    own_command(c, path, args)
}

fn own_command(mut c: Process, path: Option<&Path>, args: &[&str]) -> Process {
    if let Some(p) = path {
        c.arg("--profiles").arg(p);
    }
    c.args(args);
    c
}

/// `args` already hold --profiles if it was given: clap refuses it twice.
fn same_command_as(user: &str, args: impl Iterator<Item = OsString>) -> Process {
    let mut c = as_user(user, None, &[]);
    c.args(args);
    c
}

fn load_profile(key: &str, path: Option<&Path>) -> anyhow::Result<HotspotProfile> {
    let Some(user) = caller() else { return Ok(ProfileStore::get(key, path)?) };
    let out = as_user(&user, path, &["profile-json", key]).output().context(RUNUSER)?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let p: HotspotProfile = serde_json::from_slice(&out.stdout)?;
    p.validate()?;
    Ok(p)
}

/// Reads the file again: the profile may have changed (aliases, settings) since the hotspot started.
fn edit_profile(name: &str, path: Option<&Path>, change: impl FnOnce(HotspotProfile) -> HotspotProfile) -> anyhow::Result<()> {
    let p = ProfileStore::get(name, path)?;
    ProfileStore::upsert(Some(&p.name.clone()), change(p), path)?;
    Ok(())
}

/// Runs our own `set-blocked` or `set-trusted`, as the calling user under sudo or pkexec.
fn save_devices(command: &str, profile: &str, devices: &[BlockedDevice], path: Option<&Path>) -> anyhow::Result<()> {
    let json = serde_json::to_string(devices)?;
    let args = [command, profile, &json];
    let mut save = match caller() {
        Some(user) => as_user(&user, path, &args),
        None => own_command(Process::new(std::env::current_exe()?), path, &args),
    };
    let out = save.output().context("saving the profile")?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

fn parse_text(line: &str) -> Result<Command, String> {
    let mut words = line.split_whitespace();
    let (cmd, mac, value) = (words.next(), words.next().map(String::from), words.next());
    // "off" removes the limit; anything else must be a number
    let number = || match value {
        Some("off") => Ok(None),
        Some(v) => v.parse().map(Some).map_err(|_| format!("not a number: {v}")),
        None => Err(format!("missing value: {line}")),
    };
    Ok(match (cmd, mac) {
        (Some("allow"), Some(mac)) => Command::AllowFor { mac, minutes: number()? },
        (Some("limit"), Some(mac)) => Command::LimitSpeed { mac, mbps: number()? },
        (None | Some("stop"), _) => Command::Stop,
        (Some("cut"), mac) => Command::CutInternet { mac },
        (Some("restore"), mac) => Command::RestoreInternet { mac },
        (Some("block"), Some(mac)) => Command::Block { mac },
        (Some("unblock"), Some(mac)) => Command::Unblock { mac },
        (Some("trust"), Some(mac)) => match value {
            None => Command::Trust { mac, always: false },
            Some("always") => Command::Trust { mac, always: true },
            Some(v) => return Err(format!("expected `always` or nothing: {v}")),
        },
        (Some("untrust"), Some(mac)) => Command::Untrust { mac },
        _ => return Err(format!("unknown command: {line}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_comes_from_stdin_only() {
        assert_eq!(first_line(&mut &b" a long password \r\nnext"[..]).unwrap(), " a long password ");
        assert_eq!(first_line(&mut &b"no newline"[..]).unwrap(), "no newline");
        let add = ["hotspot-cli", "add", "home", "--ssid", "MyHotspot"];
        assert!(Cli::try_parse_from(add).is_ok());
        assert!(Cli::try_parse_from(add.into_iter().chain(["--passphrase", "a long password"])).is_err());
    }

    #[test]
    fn device_lists_are_saved_in_the_profile() {
        let path = std::env::temp_dir().join(format!("hs-cli-{}.toml", std::process::id()));
        ProfileStore::store("home", "MyHotspot", "a long password", Some(&path)).unwrap();
        let device = |mac: &str| BlockedDevice { mac: mac.into(), name: None };
        let both = vec![device("aa:bb:cc:dd:ee:ff"), device("00:00:5e:00:53:01")];
        edit_profile("home", Some(&path), |p| HotspotProfile { trusted: both.clone(), ..p }).unwrap();
        edit_profile("home", Some(&path), |p| p.with_blocked(vec![both[0].clone()])).unwrap();
        let p = ProfileStore::get("home", Some(&path)).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!((p.blocked, p.trusted), (vec![both[0].clone()], vec![both[1].clone()]));
    }

    #[test]
    fn profiles_option_is_forwarded_once() {
        let args = ["--profiles", "x.toml", "list"];
        let forwarded = same_command_as("asha", args.iter().map(OsString::from));
        let forwarded: Vec<_> = forwarded.get_args().skip_while(|a| *a != "--").skip(1).collect();
        assert_eq!(forwarded[1..], args);
        assert!(Cli::try_parse_from(forwarded).is_ok());
    }

    #[test]
    fn text_commands() {
        let mac = || Some("aa:bb:cc:dd:ee:ff".to_string());
        assert_eq!(parse_text(""), Ok(Command::Stop));
        assert_eq!(parse_text("stop"), Ok(Command::Stop));
        assert_eq!(parse_text("cut"), Ok(Command::CutInternet { mac: None }));
        assert_eq!(parse_text("cut aa:bb:cc:dd:ee:ff"), Ok(Command::CutInternet { mac: mac() }));
        assert_eq!(parse_text("restore aa:bb:cc:dd:ee:ff"), Ok(Command::RestoreInternet { mac: mac() }));
        assert_eq!(parse_text("block aa:bb:cc:dd:ee:ff"), Ok(Command::Block { mac: mac().unwrap() }));
        assert!(parse_text("block").is_err());
        assert_eq!(parse_text("trust aa:bb:cc:dd:ee:ff"), Ok(Command::Trust { mac: mac().unwrap(), always: false }));
        assert_eq!(parse_text("trust aa:bb:cc:dd:ee:ff always"), Ok(Command::Trust { mac: mac().unwrap(), always: true }));
        assert!(parse_text("trust aa:bb:cc:dd:ee:ff 30").is_err());
        assert_eq!(parse_text("untrust aa:bb:cc:dd:ee:ff"), Ok(Command::Untrust { mac: mac().unwrap() }));
        assert!(parse_text("trust").is_err());
        assert_eq!(parse_text("allow aa:bb:cc:dd:ee:ff 30"), Ok(Command::AllowFor { mac: mac().unwrap(), minutes: Some(30) }));
        assert_eq!(parse_text("limit aa:bb:cc:dd:ee:ff off"), Ok(Command::LimitSpeed { mac: mac().unwrap(), mbps: None }));
        assert!(parse_text("limit aa:bb:cc:dd:ee:ff fast").is_err());
        assert!(parse_text("allow aa:bb:cc:dd:ee:ff").is_err());
        assert!(parse_text("reboot").is_err());
    }
}
