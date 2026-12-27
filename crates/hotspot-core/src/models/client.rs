use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{HotspotError, Result};
use crate::portal_store::{CouponView, PortalAction, SessionView};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Client {
    pub mac: String,
    pub hostname: Option<String>,
    pub ip: Option<String>,
    pub connected_secs: u64,
    pub internet_cut: bool,
    pub down_bytes: u64,
    pub up_bytes: u64,
    /// Temporary access: the device gets blocked when this reaches 0.
    pub expires_in_secs: Option<u64>,
    pub speed_limit_mbps: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "BlockedRepr")]
pub struct BlockedDevice {
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// May reach the services of this computer.
pub type TrustedDevice = BlockedDevice;

/// Profiles written before names were kept store a bare MAC string.
#[derive(Deserialize)]
#[serde(untagged)]
enum BlockedRepr {
    Mac(String),
    Full { mac: String, name: Option<String> },
}

impl From<BlockedRepr> for BlockedDevice {
    fn from(r: BlockedRepr) -> Self {
        let (mac, name) = match r {
            BlockedRepr::Mac(mac) => (mac, None),
            BlockedRepr::Full { mac, name } => (mac, name),
        };
        // a MAC typed in capitals must still match; `validate` reports an invalid one
        Self { mac: normalize_mac(&mac).unwrap_or(mac), name }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceUsage {
    pub mac: String,
    pub down_bytes: u64,
    pub up_bytes: u64,
}

/// What happened while the hotspot runs, for the CLI (text) and the UI (JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Restarted { channel: u32, freq_mhz: u32 },
    /// The hotspot is down and waits for the uplink.
    UplinkLost { iface: String },
    UplinkRestored { ssid: Option<String>, channel: u32, freq_mhz: u32 },
    /// The uplink is there, but on a channel where the card can't run an AP: the hotspot waits for
    /// another channel.
    UplinkChannelRefused { ssid: Option<String>, channel: u32, freq_mhz: u32 },
    WrongPassword { mac: String },
    Clients { clients: Vec<Client> },
    InternetCutAll { cut: bool },
    Usage { usage: Vec<DeviceUsage> },
    AccessExpired { mac: String },
    PortalSignIn { mac: String, name: String, coupon: String, remaining_secs: u64 },
    PortalSessionEnded { mac: String },
    PortalData { profile: String, coupons: Vec<CouponView>, sessions: Vec<SessionView> },
    /// The profile's blocked list changed: the caller saves it to the profile file.
    /// Its trusted devices that are now blocked are no longer trusted: see `HotspotProfile::with_blocked`.
    BlockedChanged { blocked: Vec<BlockedDevice> },
    /// The devices that may reach this computer changed. The caller saves `trusted` to the profile
    /// file; `until_stop` is never saved.
    TrustedChanged { trusted: Vec<TrustedDevice>, until_stop: Vec<TrustedDevice> },
    Error { message: String },
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::Restarted { channel, freq_mhz } => write!(
                f,
                "uplink moved to channel {channel} ({freq_mhz} MHz): hotspot restarted, clients were disconnected"
            ),
            Event::UplinkLost { iface } => write!(f, "uplink {iface} lost: hotspot paused until it is back"),
            Event::UplinkRestored { ssid, channel, freq_mhz } => write!(
                f,
                "uplink back ({}) on channel {channel} ({freq_mhz} MHz): hotspot restarted",
                ssid.as_deref().unwrap_or("?")
            ),
            Event::UplinkChannelRefused { ssid, channel, freq_mhz } => write!(
                f,
                "uplink ({}) is on channel {channel} ({freq_mhz} MHz), where this card is not allowed to run a hotspot: \
                 paused until the uplink changes channel",
                ssid.as_deref().unwrap_or("?")
            ),
            Event::WrongPassword { mac } => {
                write!(f, "{mac} used the wrong password: forget the network on the device, then reconnect")
            }
            Event::Clients { clients } => {
                let list: Vec<String> = clients
                    .iter()
                    .map(|c| {
                        let ip = c.ip.as_deref().map(|ip| format!(", {ip}")).unwrap_or_default();
                        let cut = if c.internet_cut { ", internet cut" } else { "" };
                        format!("{} ({}{ip}{cut})", c.hostname.as_deref().unwrap_or("unknown"), c.mac)
                    })
                    .collect();
                if list.is_empty() {
                    write!(f, "clients: none")
                } else {
                    write!(f, "clients: {}", list.join(", "))
                }
            }
            Event::Usage { usage } => {
                let list: Vec<String> =
                    usage.iter().map(|u| format!("{} ↓{} ↑{}", u.mac, u.down_bytes, u.up_bytes)).collect();
                write!(f, "usage: {}", list.join(", "))
            }
            Event::PortalSignIn { mac, name, coupon, remaining_secs } => {
                write!(f, "{name} ({mac}) signed in with coupon {coupon}, {} min left", remaining_secs / 60)
            }
            Event::PortalSessionEnded { mac } => write!(f, "{mac}: portal session ended"),
            Event::PortalData { profile, coupons, sessions } => {
                write!(f, "portal {profile}: {} coupons, {} sessions", coupons.len(), sessions.len())
            }
            Event::AccessExpired { mac } => write!(f, "{mac}: temporary access expired, device blocked"),
            Event::InternetCutAll { cut: true } => write!(f, "internet cut for every client"),
            Event::InternetCutAll { cut: false } => write!(f, "internet restored for every client"),
            Event::BlockedChanged { blocked } => write!(f, "blocked: {}", device_list(blocked)),
            Event::TrustedChanged { trusted, until_stop } => write!(
                f,
                "access to this computer: always: {}; until the hotspot stops: {}",
                device_list(trusted),
                device_list(until_stop)
            ),
            Event::Error { message } => write!(f, "error: {message}"),
        }
    }
}

fn device_list(devices: &[BlockedDevice]) -> String {
    let list: Vec<String> =
        devices.iter().map(|d| d.name.as_ref().map_or(d.mac.clone(), |n| format!("{n} ({})", d.mac))).collect();
    if list.is_empty() { "none".into() } else { list.join(", ") }
}

/// Orders sent to a running hotspot. `mac: None` means every client.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    Stop,
    CutInternet { mac: Option<String> },
    RestoreInternet { mac: Option<String> },
    Block { mac: String },
    Unblock { mac: String },
    /// Lets a device reach the services of this computer, until the hotspot stops unless `always`.
    /// Standard profiles only.
    Trust {
        mac: String,
        #[serde(default)]
        always: bool,
    },
    Untrust { mac: String },
    /// `minutes: None` removes the time limit.
    AllowFor { mac: String, minutes: Option<u32> },
    /// `mbps: None` removes the limit.
    LimitSpeed { mac: String, mbps: Option<u32> },
    /// Coupons and sessions of a portal profile; works whether or not it is running.
    Portal { profile: String, #[serde(flatten)] action: PortalAction },
}

/// Lowercase `aa:bb:cc:dd:ee:ff`. Rejects anything else: the value ends up in an nft command.
pub fn normalize_mac(s: &str) -> Result<String> {
    let mac = s.trim().to_ascii_lowercase();
    let groups: Vec<&str> = mac.split(':').collect();
    let valid = groups.len() == 6 && groups.iter().all(|g| g.len() == 2 && g.bytes().all(|b| b.is_ascii_hexdigit()));
    if valid {
        Ok(mac)
    } else {
        Err(HotspotError::InvalidMac(s.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_validation() {
        assert_eq!(normalize_mac(" 00:00:5E:00:53:02 ").unwrap(), "00:00:5e:00:53:02");
        for bad in ["00:00:5e:00:53", "00:00:5e:00:53:6g", "00-00-5e-00-53-02", "00:00:5e:00:53:02 } drop", ""] {
            assert!(normalize_mac(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn events_to_json() {
        let e = Event::WrongPassword { mac: "00:00:5e:00:53:01".into() };
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"event":"wrong_password","mac":"00:00:5e:00:53:01"}"#);
        let c = Client { mac: "aa:bb:cc:dd:ee:ff".into(), hostname: None, ip: None, connected_secs: 5, internet_cut: true, ..Default::default() };
        let e = serde_json::to_value(Event::Clients { clients: vec![c] }).unwrap();
        assert_eq!(e["event"], "clients");
        assert_eq!(e["clients"][0]["internet_cut"], true);
    }

    #[test]
    fn blocked_list_reads_old_and_new_format() {
        #[derive(Deserialize)]
        struct P {
            blocked: Vec<BlockedDevice>,
        }
        let p: P = toml::from_str(r#"blocked = ["AA:BB:CC:DD:EE:FF", { mac = "00:00:5e:00:53:01", name = "phone" }]"#).unwrap();
        assert_eq!(p.blocked[0], BlockedDevice { mac: "aa:bb:cc:dd:ee:ff".into(), name: None });
        assert_eq!(p.blocked[1].name.as_deref(), Some("phone"));
    }

    #[test]
    fn commands_from_json() {
        let c: Command = serde_json::from_str(r#"{"cmd":"cut_internet","mac":"00:00:5e:00:53:02"}"#).unwrap();
        assert_eq!(c, Command::CutInternet { mac: Some("00:00:5e:00:53:02".into()) });
        let c: Command = serde_json::from_str(r#"{"cmd":"restore_internet","mac":null}"#).unwrap();
        assert_eq!(c, Command::RestoreInternet { mac: None });
        let c: Command = serde_json::from_str(
            r#"{"cmd":"portal","profile":"cafe","action":"create_coupons","count":5,"duration_min":60,"time_mode":"connected","max_devices":2}"#,
        )
        .unwrap();
        assert_eq!(
            c,
            Command::Portal {
                profile: "cafe".into(),
                action: PortalAction::CreateCoupons { count: 5, duration_min: 60, time_mode: crate::models::TimeMode::Connected, max_devices: 2 },
            }
        );
    }
}
