use std::collections::HashMap;

use ipnet::Ipv4Net;

use crate::models::{ChannelInfo, WifiAdapter};


/// The group named like the user, else the user's primary group: Debian's dnsmasq package creates
/// no `dnsmasq` group. `passwd` and `groups` are in the format of `getent`.
pub fn group_for_user(user: &str, passwd: &str, groups: &str) -> Option<String> {
    let fields = |l: &str| l.split(':').map(String::from).collect::<Vec<_>>();
    let groups: Vec<_> = groups.lines().map(fields).collect();
    if groups.iter().any(|g| g[0] == user) {
        return Some(user.into());
    }
    let account = passwd.lines().map(fields).find(|u| u[0] == user)?;
    let gid = account.get(3)?;
    groups.into_iter().find(|g| g.get(2) == Some(gid)).map(|g| g[0].clone())
}

pub fn wifi_ifaces(nmcli_output: &str) -> Vec<String> {
    nmcli_output
        .lines()
        .filter_map(|l| l.rsplit_once(':'))
        .filter(|(_, ty)| *ty == "wifi")
        .map(|(dev, _)| dev.to_string())
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
pub struct IwInfo {
    pub adapter: Option<WifiAdapter>,
    /// (channel, frequency MHz, width MHz)
    pub channel: Option<(u32, u32, Option<u32>)>,
}

pub fn iw_info(out: &str) -> IwInfo {
    let mut info = IwInfo { adapter: None, channel: None };
    for l in out.lines().map(str::trim) {
        if let Some(n) = l.strip_prefix("wiphy ") {
            info.adapter = Some(WifiAdapter::new(format!("phy{}", n.trim())));
        } else if let Some(rest) = l.strip_prefix("channel ") {
            // "4 (2427 MHz), width: 20 MHz, center1: 2427 MHz"
            let ch = rest.split_whitespace().next().and_then(|s| s.parse().ok());
            let freq = between(rest, "(", " MHz)").and_then(|s| s.parse().ok());
            let width = between(rest, "width: ", " MHz").and_then(|s| s.parse().ok());
            if let (Some(ch), Some(freq)) = (ch, freq) {
                info.channel = Some((ch, freq, width));
            }
        }
    }
    info
}

/// iw prints every byte outside of plain ASCII as `\xNN`, and a backslash as `\x5c`.
fn unescape_ssid(s: &str) -> String {
    let mut parts = s.split("\\x");
    let mut bytes = parts.next().unwrap_or_default().as_bytes().to_vec();
    for part in parts {
        match part.get(..2).and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
            Some(byte) => {
                bytes.push(byte);
                bytes.extend(&part.as_bytes()[2..]);
            }
            None => bytes.extend(format!("\\x{part}").as_bytes()),
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn iw_link(out: &str) -> Option<(Option<String>, Option<String>)> {
    if out.trim_start().starts_with("Not connected") {
        return None;
    }
    let mut ssid = None;
    let mut bssid = None;
    for l in out.lines().map(str::trim) {
        if let Some(s) = l.strip_prefix("SSID: ") {
            ssid = Some(unescape_ssid(s));
        } else if let Some(s) = l.strip_prefix("Connected to ") {
            bssid = s.split_whitespace().next().map(str::to_string);
        }
    }
    Some((ssid, bssid))
}

pub fn phy_channels(out: &str) -> Vec<ChannelInfo> {
    out.lines()
        .map(str::trim)
        .filter_map(|l| {
            // "* 5260.0 MHz [52] (22.0 dBm) (no IR, radar detection)"
            let rest = l.strip_prefix("* ")?;
            let (freq, rest) = rest.split_once(" MHz [")?;
            let (num, flags) = rest.split_once(']')?;
            Some(ChannelInfo {
                number: num.parse().ok()?,
                freq_mhz: freq.parse::<f64>().ok()? as u32,
                no_ir: flags.contains("no IR"),
                radar: flags.contains("radar detection"),
                disabled: flags.contains("disabled"),
            })
        })
        .collect()
}

pub fn supports_ap_sta(out: &str) -> bool {
    let Some((_, section)) = out.split_once("valid interface combinations:") else {
        return false;
    };
    let body: Vec<&str> = section
        .lines()
        .skip(1)
        .map(str::trim)
        .take_while(|l| l.starts_with("* #{") || l.starts_with("total") || l.contains("<="))
        .collect();
    body.join(" ")
        .split("* #{")
        .any(|combo| combo.contains("managed") && combo.split(|c: char| !c.is_alphanumeric() && c != '-').any(|w| w == "AP"))
}

/// `nft -j list set ip <table> <set>` -> bytes per element, for sets updated with `{ ip daddr counter }`.
pub fn nft_set_counters(json: &str) -> HashMap<String, u64> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else { return HashMap::new() };
    v["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item["set"]["elem"].as_array())
        .flatten()
        .filter_map(|e| {
            let e = &e["elem"];
            Some((e["val"].as_str()?.to_string(), e["counter"]["bytes"].as_u64()?))
        })
        .collect()
}

/// Parse `nmcli -t -f GENERAL.STATE,GENERAL.CONNECTION device show <iface>`.
/// Returns `(state_code, connection_name)`; `None` when there is no state to read.
pub fn nm_device_info(out: &str) -> Option<(u32, Option<String>)> {
    let mut state: Option<u32> = None;
    let mut connection: Option<String> = None;
    for line in out.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("GENERAL.STATE:") {
            state = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("GENERAL.CONNECTION:") {
            let name = rest.trim().to_string();
            if !name.is_empty() && name != "--" {
                connection = Some(name);
            }
        }
    }
    Some((state?, connection))
}

/// `/proc/net/arp` -> MAC of `ip` on `iface` (`IP address  HW type  Flags  HW address  Mask  Device`).
pub fn arp_mac(table: &str, iface: &str, ip: &str) -> Option<String> {
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() >= 6 && f[0] == ip && f[5] == iface && f[3] != "00:00:00:00:00:00").then(|| f[3].to_lowercase())
    })
}

/// `ip -j -4 route show table all`. VPNs split the default route into 0.0.0.0/1 and 128.0.0.0/1:
/// those count as default routes too.
pub fn routes(json: &str) -> Option<Vec<(Ipv4Net, String)>> {
    let routes: Vec<serde_json::Value> = serde_json::from_str(json).ok()?;
    let parsed = routes.iter().filter_map(|r| {
        let dst = r["dst"].as_str()?;
        let net = dst.parse().ok().or_else(|| dst.parse::<std::net::Ipv4Addr>().ok().map(Ipv4Net::from))?;
        Some((net, r["dev"].as_str().unwrap_or("?").to_string()))
    });
    Some(parsed.filter(|(net, _)| net.prefix_len() > 1).collect())
}

fn between<'a>(s: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let i = s.find(start)? + start.len();
    let j = s[i..].find(end)? + i;
    Some(&s[i..j])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ChannelClass;

    const NMCLI: &str = "wlo1:wifi\nlo:loopback\ndocker0:bridge\np2p-dev-wlo1:wifi-p2p\n";

    const IW_INFO: &str = "Interface wlo1\n\tifindex 2\n\twdev 0x1\n\taddr 00:00:5e:00:53:04\n\ttype managed\n\twiphy 0\n\tchannel 4 (2427 MHz), width: 20 MHz, center1: 2427 MHz\n\ttxpower 22.00 dBm\n";
    const IW_INFO_DOWN: &str = "Interface wlo1\n\tifindex 2\n\ttype managed\n\twiphy 0\n\ttxpower 22.00 dBm\n";

    const IW_LINK: &str = "Connected to 00:00:5e:00:53:03 (on wlo1)\n\tSSID: PhoneWiFi\n\tfreq: 2412.0\n";

    const PHY: &str = "\
Wiphy phy0
\tBand 1:
\t\tFrequencies:
\t\t\t* 2412.0 MHz [1] (22.0 dBm)
\t\t\t* 2427.0 MHz [4] (22.0 dBm)
\t\t\t* 2484.0 MHz [14] (disabled)
\tBand 2:
\t\tFrequencies:
\t\t\t* 5180.0 MHz [36] (22.0 dBm) (no IR)
\t\t\t* 5260.0 MHz [52] (22.0 dBm) (no IR, radar detection)
\t\t\t* 5745.0 MHz [149] (22.0 dBm)
\t\t\t* 5825.0 MHz [165] (22.0 dBm) (no IR)
\t\t\t* 5885.0 MHz [177] (disabled)
\tBand 4:
\t\tFrequencies:
\t\t\t* 5955.0 MHz [1] (disabled)
\tvalid interface combinations:
\t\t * #{ managed } <= 1, #{ P2P-client, P2P-GO } <= 1, #{ P2P-device } <= 1,
\t\t   total <= 3, #channels <= 2
\t\t * #{ managed } <= 1, #{ AP, P2P-client, P2P-GO } <= 1, #{ P2P-device } <= 1,
\t\t   total <= 3, #channels <= 1
\tHT Capability overrides:
\t\t * MCS: ff ff ff ff ff ff ff ff ff ff
";

    #[test]
    fn dnsmasq_group_per_distribution() {
        let group = |passwd, groups| group_for_user("dnsmasq", passwd, groups);
        let fedora = "dnsmasq:x:978:978:Dnsmasq DHCP and DNS server:/var/lib/dnsmasq:/usr/sbin/nologin\n";
        assert_eq!(group(fedora, "root:x:0:\ndnsmasq:x:978:\n").as_deref(), Some("dnsmasq"));
        let debian = "dnsmasq:x:999:65534:dnsmasq,,,:/var/lib/misc:/usr/sbin/nologin\n";
        assert_eq!(group(debian, "root:x:0:\nnogroup:x:65534:\n").as_deref(), Some("nogroup"));
        // the user exists in no group we can name, or doesn't exist
        assert_eq!(group(debian, "root:x:0:\n"), None);
        assert_eq!(group("", "root:x:0:\nnogroup:x:65534:\n"), None);
    }

    #[test]
    fn nmcli_keeps_only_wifi() {
        assert_eq!(wifi_ifaces(NMCLI), vec!["wlo1"]);
    }

    #[test]
    fn iw_info_connected_and_not() {
        let i = iw_info(IW_INFO);
        assert_eq!(i.adapter, Some(WifiAdapter::new("phy0")));
        assert_eq!(i.channel, Some((4, 2427, Some(20))));
        assert_eq!(iw_info(IW_INFO_DOWN).channel, None);
    }

    #[test]
    fn network_names_outside_ascii() {
        let ssid = |s: &str| iw_link(&format!("Connected to 00:00:5e:00:53:03 (on wlo1)\n\tSSID: {s}\n")).unwrap().0.unwrap();
        assert_eq!(ssid(r"Dried mango \xf0\x9f\xa5\xad"), "Dried mango 🥭");
        assert_eq!(ssid(r"Caf\xc3\xa9 1"), "Café 1");
        assert_eq!(ssid(r"a\x5cx41"), r"a\x41"); // a real backslash isn't decoded twice
        assert_eq!(ssid(r"\xff\xzz\xé"), "\u{fffd}\\xzz\\xé");
        assert_eq!(ssid("HomeWiFi"), "HomeWiFi");
    }

    #[test]
    fn iw_link_connected_and_not() {
        assert_eq!(
            iw_link(IW_LINK),
            Some((Some("PhoneWiFi".into()), Some("00:00:5e:00:53:03".into())))
        );
        assert_eq!(iw_link("Not connected.\n"), None);
    }

    #[test]
    fn nm_device_info_connected_and_not() {
        let connected = "GENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:HomeWiFi\n";
        assert_eq!(nm_device_info(connected), Some((100, Some("HomeWiFi".into()))));

        let disconnected = "GENERAL.STATE:30 (disconnected)\nGENERAL.CONNECTION:--\n";
        assert_eq!(nm_device_info(disconnected), Some((30, None)));

        // Unavailable
        let unavailable = "GENERAL.STATE:20 (unavailable)\nGENERAL.CONNECTION:--\n";
        assert_eq!(nm_device_info(unavailable), Some((20, None)));

        assert_eq!(nm_device_info(""), None);
    }

    #[test]
    fn phy_classes_by_freq() {
        let chans = phy_channels(PHY);
        let class = |f| chans.iter().find(|c| c.freq_mhz == f).unwrap().class();
        assert_eq!(class(2412), ChannelClass::Free);
        assert_eq!(class(5745), ChannelClass::Free);
        assert_eq!(class(5180), ChannelClass::Restricted);
        assert_eq!(class(5260), ChannelClass::Restricted);
        assert_eq!(class(5885), ChannelClass::Disabled);
        // 6 GHz channel 1 (disabled) must not affect 2.4 GHz channel 1
        assert_eq!(class(5955), ChannelClass::Disabled);
        assert_eq!(chans.iter().filter(|c| c.number == 1).count(), 2);
    }

    #[test]
    fn arp_lookup() {
        let table = "IP address       HW type     Flags       HW address            Mask     Device
192.168.12.100   0x1         0x2         00:00:5E:00:53:01     *        ap0
192.168.12.101   0x1         0x0         00:00:00:00:00:00     *        ap0
10.0.0.1         0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlo1
";
        assert_eq!(arp_mac(table, "ap0", "192.168.12.100").as_deref(), Some("00:00:5e:00:53:01"));
        assert_eq!(arp_mac(table, "ap0", "192.168.12.101"), None);
        assert_eq!(arp_mac(table, "ap0", "10.0.0.1"), None);
    }

    #[test]
    fn routes_without_the_default_ones() {
        let json = r#"[{"dst":"default","gateway":"192.168.1.1","dev":"wlo1"},{"dst":"0.0.0.0/1","dev":"tun0"},
            {"dst":"10.20.0.0/16","dev":"wlo1","scope":"link"},{"type":"local","dst":"172.17.0.1","dev":"docker0"},
            {"type":"unreachable","dst":"10.99.0.0/24"}]"#;
        let found: Vec<String> = routes(json).unwrap().iter().map(|(net, dev)| format!("{net} {dev}")).collect();
        assert_eq!(found, ["10.20.0.0/16 wlo1", "172.17.0.1/32 docker0", "10.99.0.0/24 ?"]);
        assert_eq!(routes("not json"), None);
    }

    #[test]
    fn nft_counters() {
        let json = r#"{"nftables": [{"metainfo": {"json_schema_version": 1}}, {"set": {"family": "ip", "name": "usage_down",
            "table": "hsnat", "type": "ipv4_addr", "flags": ["dynamic"], "elem": [
            {"elem": {"val": "192.168.12.100", "counter": {"packets": 12, "bytes": 3400}}},
            {"elem": {"val": "192.168.12.101", "counter": {"packets": 1, "bytes": 60}}}]}}]}"#;
        let c = nft_set_counters(json);
        assert_eq!(c["192.168.12.100"], 3400);
        assert_eq!(c.len(), 2);
        assert!(nft_set_counters("not json").is_empty());
    }

    #[test]
    fn ap_sta_combination() {
        assert!(supports_ap_sta(PHY));
        assert!(!supports_ap_sta(&PHY.replace("#{ AP, ", "#{ ")));
    }
}
