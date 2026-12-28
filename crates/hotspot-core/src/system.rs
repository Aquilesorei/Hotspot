use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::mpsc::Sender;
use std::path::Path;
use std::process::{Child, Stdio};
use std::thread::sleep;
use std::time::Instant;

use ipnet::Ipv4Net;

use crate::network_backend::{NetworkBackend, NftRules};
use crate::error::{HotspotError, Result};
use crate::models::{normalize_mac, DnsmasqArgs, PhyCaps, UplinkInfo, WifiAdapter};
use crate::parse;
use crate::portal_http::{PageInfo, PortalRequest, PortalServer};
use crate::constants::{PORTAL_HOSTNAME, 
    bin, AP_IFACE, ARP_TABLE, CUT_IFACES_SET, CUT_MACS_SET, TRUSTED_MACS_SET, PORTAL_ALLOWED_SET, PORTAL_CHAIN, USAGE_DOWN_SET, USAGE_UP_SET, FWD_CHAIN, INPUT_CHAIN, IPV6_CHAIN, IP_FORWARD, KILL_POLL, KILL_TIMEOUT, NAT_TABLE,
    PRIVATE_NETWORKS, DNSMASQ_USER, NM_ACTIVATED, NM_UNMANAGED_CONF_PATH,
};
use crate::runner::{command, run, run_ok, run_unit, run_with_input, succeeds};

pub struct SystemBackend;

fn fw_run(tool: &str, args: &[&str]) -> Result<()> {
    run_unit(tool, args).map_err(|e| HotspotError::firewall(tool, e))
}

fn firewalld_iface(op: &str, zone: &str, iface: &str) -> Result<()> {
    fw_run(bin::FIREWALL_CMD, &[&format!("--zone={zone}"), &format!("--{op}-interface={iface}")])
}

fn spawn(program: &str, args: &[String]) -> Result<Child> {
    Ok(command(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?)
}

fn nm_unmanaged_conf() -> String {
    format!("[keyfile]\nunmanaged-devices=interface-name:{AP_IFACE}\n")
}


fn install_unmanaged_conf(conf_path: &Path) -> Result<bool> {
    let conf = nm_unmanaged_conf();
    if fs::read_to_string(conf_path).is_ok_and(|current| current == conf) {
        return Ok(false);
    }
    fs::write(conf_path, conf)
        .map_err(|e| HotspotError::command(format!("write {}", conf_path.display()), e))?;
    run_ok(bin::NMCLI, &["general", "reload", "conf"])?;
    Ok(true)
}

/// `delete` fails on a missing table and would cancel everything else, hence the `add`.
fn nft_remove_script() -> String {
    ["ip", "ip6"].map(|family| format!("add table {family} {NAT_TABLE}\ndelete table {family} {NAT_TABLE}\n")).concat()
}

/// `tables`: output of `nft list tables`. nft can't list tables of two families in one command.
fn has_our_tables(tables: &str) -> bool {
    ["ip", "ip6"].iter().all(|family| tables.lines().any(|l| l == format!("table {family} {NAT_TABLE}")))
}

/// Input for `nft -f`, which applies all of it or nothing.
fn nft_script(rules: &NftRules) -> String {
    let uplink = &rules.uplink;
    let mut script = nft_remove_script();
    let mut add = |line: String| script.push_str(&(line + "\n"));

    // disable_ipv6 on ap0 can be turned back on, and the `trusted` zone would then let IPv6 in.
    // Prerouting comes before both input and forward.
    add(format!("add table ip6 {NAT_TABLE}"));
    add(format!("add chain ip6 {NAT_TABLE} {IPV6_CHAIN} {{ type filter hook prerouting priority -300; }}"));
    add(format!("add rule ip6 {NAT_TABLE} {IPV6_CHAIN} iifname {AP_IFACE} drop"));

    add(format!("add table ip {NAT_TABLE}"));

    add(format!("add chain ip {NAT_TABLE} post {{ type nat hook postrouting priority 100; }}"));
    add(format!("add rule ip {NAT_TABLE} post oifname {uplink} masquerade"));

    add(format!("add set ip {NAT_TABLE} {CUT_IFACES_SET} {{ type ifname; }}"));
    add(format!("add set ip {NAT_TABLE} {CUT_MACS_SET} {{ type ether_addr; }}"));
    if rules.cut_all {
        add(format!("add element ip {NAT_TABLE} {CUT_IFACES_SET} {{ \"{AP_IFACE}\" }}"));
    }
    if !rules.cut_macs.is_empty() {
        add(format!("add element ip {NAT_TABLE} {CUT_MACS_SET} {{ {} }}", rules.cut_macs.join(", ")));
    }

    // a drop in any forward chain is final, even if Docker's chain accepts
    add(format!("add chain ip {NAT_TABLE} {FWD_CHAIN} {{ type filter hook forward priority 0; }}"));
    // ports published by Docker (and other bridges) are reached through forward, not input:
    // the filter in host_input never sees that traffic
    add(format!("add rule ip {NAT_TABLE} {FWD_CHAIN} iifname {AP_IFACE} oifname != {uplink} drop"));
    add(format!("add rule ip {NAT_TABLE} {FWD_CHAIN} iifname @{CUT_IFACES_SET} drop"));
    add(format!("add rule ip {NAT_TABLE} {FWD_CHAIN} ether saddr @{CUT_MACS_SET} drop"));
    if let Some(portal) = &rules.portal {
        // DNS, DHCP and the portal page go through input, not forward
        add(format!("add rule ip {NAT_TABLE} {FWD_CHAIN} iifname {AP_IFACE} ip daddr {{ {PRIVATE_NETWORKS} }} drop"));
        add(format!("add set ip {NAT_TABLE} {PORTAL_ALLOWED_SET} {{ type ether_addr; }}"));
        if !portal.allowed.is_empty() {
            add(format!("add element ip {NAT_TABLE} {PORTAL_ALLOWED_SET} {{ {} }}", portal.allowed.join(", ")));
        }
        add(format!("add rule ip {NAT_TABLE} {FWD_CHAIN} iifname {AP_IFACE} ether saddr != @{PORTAL_ALLOWED_SET} drop"));
    }
    // after the drops, so cut traffic isn't counted
    add(format!("add set ip {NAT_TABLE} {USAGE_DOWN_SET} {{ type ipv4_addr; size 65535; flags dynamic; }}"));
    add(format!("add set ip {NAT_TABLE} {USAGE_UP_SET} {{ type ipv4_addr; size 65535; flags dynamic; }}"));
    add(format!("add rule ip {NAT_TABLE} {FWD_CHAIN} oifname {AP_IFACE} update @{USAGE_DOWN_SET} {{ ip daddr counter }}"));
    add(format!("add rule ip {NAT_TABLE} {FWD_CHAIN} iifname {AP_IFACE} update @{USAGE_UP_SET} {{ ip saddr counter }}"));

    // clients may only reach DHCP, DNS and the portal on this computer: the firewalld zone
    // `trusted` would otherwise expose every local service (SSH, dev servers…)
    add(format!("add chain ip {NAT_TABLE} {INPUT_CHAIN} {{ type filter hook input priority 0; }}"));
    // replies only: a connection opened by a device must end when it loses its access
    add(format!("add rule ip {NAT_TABLE} {INPUT_CHAIN} iifname {AP_IFACE} ct direction reply ct state established,related accept"));
    add(format!("add rule ip {NAT_TABLE} {INPUT_CHAIN} iifname {AP_IFACE} udp dport {{ 53, 67 }} accept"));
    add(format!("add rule ip {NAT_TABLE} {INPUT_CHAIN} iifname {AP_IFACE} tcp dport 53 accept"));
    add(format!("add rule ip {NAT_TABLE} {INPUT_CHAIN} iifname {AP_IFACE} icmp type echo-request accept"));
    if rules.portal.is_none() {
        add(format!("add set ip {NAT_TABLE} {TRUSTED_MACS_SET} {{ type ether_addr; }}"));
        if !rules.trusted_macs.is_empty() {
            add(format!("add element ip {NAT_TABLE} {TRUSTED_MACS_SET} {{ {} }}", rules.trusted_macs.join(", ")));
        }
        add(format!("add rule ip {NAT_TABLE} {INPUT_CHAIN} iifname {AP_IFACE} ether saddr @{TRUSTED_MACS_SET} accept"));
    }
    if let Some(server) = rules.portal.as_ref().and_then(|p| p.server) {
        add(format!("add rule ip {NAT_TABLE} {INPUT_CHAIN} iifname {AP_IFACE} tcp dport {} accept", server.port()));
        add(format!("add chain ip {NAT_TABLE} {PORTAL_CHAIN} {{ type nat hook prerouting priority dstnat; }}"));
        // http://<gateway>/ shows signed-in devices their time left
        add(format!("add rule ip {NAT_TABLE} {PORTAL_CHAIN} iifname {AP_IFACE} ip daddr {} tcp dport 80 dnat to {server}", server.ip()));
        add(format!("add rule ip {NAT_TABLE} {PORTAL_CHAIN} iifname {AP_IFACE} ether saddr != @{PORTAL_ALLOWED_SET} tcp dport 80 dnat to {server}"));
    }
    add(format!("add rule ip {NAT_TABLE} {INPUT_CHAIN} iifname {AP_IFACE} drop"));
    script
}

/// Matches on the MAC: a limit set on the IP would end as soon as the device picks another one.
fn tc_steps(ap: &str, limits: &[(String, u32)]) -> Result<Vec<String>> {
    if limits.is_empty() {
        return Ok(Vec::new());
    }
    // down: htb classes on ap0's egress; up: policing on its ingress (no ifb needed)
    let mut steps = vec![
        format!("qdisc add dev {ap} root handle 1: htb default 1"),
        format!("class add dev {ap} parent 1: classid 1:1 htb rate 10gbit"),
        format!("qdisc add dev {ap} handle ffff: ingress"),
    ];
    for (i, (mac, mbps)) in limits.iter().enumerate() {
        let mac = normalize_mac(mac)?;
        let class = format!("1:{:x}", i + 16);
        steps.push(format!("class add dev {ap} parent 1: classid {class} htb rate {mbps}mbit ceil {mbps}mbit"));
        steps.push(format!("filter add dev {ap} parent 1: protocol ip prio 1 flower dst_mac {mac} classid {class}"));
        steps.push(format!(
            "filter add dev {ap} parent ffff: protocol ip prio 1 flower src_mac {mac} \
             action police rate {mbps}mbit burst 64k conform-exceed drop/ok"
        ));
    }
    Ok(steps)
}

fn dnsmasq_group() -> Result<String> {
    let passwd = run(bin::GETENT, &["passwd", DNSMASQ_USER])?.stdout;
    let groups = run_ok(bin::GETENT, &["group"])?.stdout;
    parse::group_for_user(DNSMASQ_USER, &passwd, &groups)
        .ok_or_else(|| HotspotError::command("dnsmasq", format!("the `{DNSMASQ_USER}` user is missing: is the package installed?")))
}

fn dnsmasq_args(a: &DnsmasqArgs, group: &str) -> Vec<String> {
    let mut args = vec![
        // not --no-daemon: that debug mode never leaves root
        "--keep-in-foreground".to_string(),
        "--log-facility=-".into(),
        // the system configuration could set the user back to root
        "--conf-file=/dev/null".into(),
        // dnsmasq opens the lease file, then switches user and keeps it open: it never needs
        // access to our root-only directory
        format!("--user={DNSMASQ_USER}"),
        format!("--group={group}"),
        "--pid-file".into(), // no pid file
        format!("--interface={}", a.iface),
        "--bind-interfaces".into(),
        "--except-interface=lo".into(),
        format!("--dhcp-range={},{},{}", a.range_start, a.range_end, a.lease),
        format!("--dhcp-leasefile={}", a.leasefile.display()),
        "--no-resolv".into(),
        "--log-dhcp".into(),
    ];
    args.extend(a.upstream_dns.iter().map(|d| format!("--server={d}")));
    args.extend(a.portal_gateway.map(|g| format!("--address=/{PORTAL_HOSTNAME}/{g}")));
    args
}

fn nm_connection(iface: &str) -> Result<Option<String>> {
    let out = run_ok(bin::NMCLI, &["-t", "-f", "GENERAL.STATE,GENERAL.CONNECTION", "device", "show", iface])?;
    nm_active_connection(iface, &out.stdout)
}

/// `UplinkNotConnected` only when NetworkManager says so: the caller tears the hotspot down on it.
fn nm_active_connection(iface: &str, nmcli_output: &str) -> Result<Option<String>> {
    match parse::nm_device_info(nmcli_output) {
        Some((NM_ACTIVATED, connection)) => Ok(connection),
        Some(_) => Err(HotspotError::UplinkNotConnected(iface.into())),
        None => Err(HotspotError::command("nmcli device show", format!("no state for {iface}"))),
    }
}

fn nft_set_element(set: &str, value: &str, add: bool) -> Result<()> {
    let op = if add { "add" } else { "delete" };
    fw_run(bin::NFT, &[op, "element", "ip", NAT_TABLE, set, "{", value, "}"])
}

fn alive(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| s.rsplit_once(") ").is_some_and(|(_, rest)| !rest.starts_with('Z')))
}

impl NetworkBackend for SystemBackend {
    fn detect_wifi_iface(&self) -> Result<String> {
        let out = run_ok(bin::NMCLI, &["-t", "-f", "DEVICE,TYPE", "device"])?;
        parse::wifi_ifaces(&out.stdout).into_iter().next().ok_or(HotspotError::NoWifiInterface)
    }

    fn uplink_info(&self, iface: &str) -> Result<UplinkInfo> {
        let info = parse::iw_info(&run_ok(bin::IW, &["dev", iface, "info"])?.stdout);
        let link = parse::iw_link(&run_ok(bin::IW, &["dev", iface, "link"])?.stdout);
        let (ssid, bssid) = match (info.channel, link) {
            (Some(_), Some(pair)) => pair,
            // background scans in AP+STA mode make iw report a lost connection for a moment
            _ => (nm_connection(iface)?, None),
        };
        let (channel, freq_mhz, width_mhz) = info.channel.ok_or_else(|| {
            HotspotError::command(format!("iw dev {iface} info"), "no channel, but NetworkManager says connected")
        })?;

        Ok(UplinkInfo {
            iface: iface.into(),
            wifi_adapter: info.adapter.ok_or_else(|| {
                HotspotError::command(format!("iw dev {iface} info"), "missing `wiphy N` line")
            })?,
            channel,
            freq_mhz,
            width_mhz,
            ssid,
            bssid,
        })
    }

    fn uplink_ready(&self, iface: &str) -> Result<()> {
        nm_connection(iface).map(drop)
    }

    fn adapter_caps(&self, adapter: &WifiAdapter) -> Result<PhyCaps> {
        let info = run_ok(bin::IW, &["phy", adapter.name(), "info"])?.stdout;
        Ok(PhyCaps { channels: parse::phy_channels(&info), ap_sta: parse::supports_ap_sta(&info) })
    }

    fn ensure_unmanaged_conf(&self) -> Result<()> {
        install_unmanaged_conf(Path::new(NM_UNMANAGED_CONF_PATH)).map(drop)
    }

    fn create_ap_iface(&self, base: &str, ap: &str) -> Result<()> {
        let _ = run(bin::IW, &["dev", ap, "del"]);
        run_unit(bin::IW, &["dev", base, "interface", "add", ap, "type", "__ap"])
            .map_err(|e| HotspotError::ApIfaceCreateFailed(e.to_string()))?;
        // before link up, so no link-local address appears; our ip6 table is only installed later
        Ok(fs::write(format!("/proc/sys/net/ipv6/conf/{ap}/disable_ipv6"), "1\n")?)
    }

    fn delete_ap_iface(&self, ap: &str) -> Result<()> {
        run_unit(bin::IW, &["dev", ap, "del"])
    }

    fn link_up(&self, iface: &str) -> Result<()> {
        run_unit(bin::IP, &["link", "set", "dev", iface, "up"])
    }

    fn add_addr(&self, iface: &str, cidr: &str) -> Result<()> {
        run_unit(bin::IP, &["addr", "add", cidr, "dev", iface])
    }

    fn routes(&self) -> Result<Vec<(Ipv4Net, String)>> {
        let out = run_ok(bin::IP, &["-j", "-4", "route", "show", "table", "all"])?;
        parse::routes(&out.stdout).ok_or_else(|| HotspotError::command("ip route show", "unexpected output"))
    }

    fn enable_ip_forward(&self) -> Result<()> {
        Ok(fs::write(IP_FORWARD, "1")?)
    }

    fn firewalld_running(&self) -> bool {
        succeeds(bin::FIREWALL_CMD, &["--state"])
    }

    fn firewalld_add_iface(&self, zone: &str, iface: &str) -> Result<()> {
        firewalld_iface("add", zone, iface)
    }

    fn firewalld_remove_iface(&self, zone: &str, iface: &str) -> Result<()> {
        firewalld_iface("remove", zone, iface)
    }

    fn firewalld_zone_of(&self, iface: &str) -> Option<String> {
        run_ok(bin::FIREWALL_CMD, &[&format!("--get-zone-of-interface={iface}")])
            .ok()
            .map(|o| o.stdout.trim().to_string())
    }

    fn nft_install(&self, rules: &NftRules) -> Result<()> {
        run_with_input(bin::NFT, &["-f", "-"], &nft_script(rules)).map_err(|e| HotspotError::firewall(bin::NFT, e))
    }

    fn nft_remove_nat(&self) -> Result<()> {
        run_with_input(bin::NFT, &["-f", "-"], &nft_remove_script()).map_err(|e| HotspotError::firewall(bin::NFT, e))
    }

    fn nft_cut_iface(&self, iface: &str, cut: bool) -> Result<()> {
        nft_set_element(CUT_IFACES_SET, &format!("\"{iface}\""), cut)
    }

    fn nft_cut_mac(&self, mac: &str, cut: bool) -> Result<()> {
        nft_set_element(CUT_MACS_SET, mac, cut)
    }

    fn nft_trust_mac(&self, mac: &str, trust: bool) -> Result<()> {
        nft_set_element(TRUSTED_MACS_SET, mac, trust)
    }

    fn nft_portal_allow(&self, mac: &str, allow: bool) -> Result<()> {
        nft_set_element(PORTAL_ALLOWED_SET, mac, allow)
    }

    fn serve_portal(&self, addr: SocketAddr, page: PageInfo, requests: Sender<PortalRequest>) -> Result<Option<PortalServer>> {
        Ok(Some(PortalServer::start(addr, page, requests)?))
    }

    fn mac_of(&self, ap: &str, ip: &str) -> Option<String> {
        parse::arp_mac(&fs::read_to_string(ARP_TABLE).ok()?, ap, ip)
    }

    fn nft_nat_present(&self) -> bool {
        run_ok(bin::NFT, &["list", "tables"]).is_ok_and(|o| has_our_tables(&o.stdout))
    }

    fn nft_usage(&self) -> Result<HashMap<String, (u64, u64)>> {
        let read = |set| -> Result<HashMap<String, u64>> {
            Ok(parse::nft_set_counters(&run_ok(bin::NFT, &["-j", "list", "set", "ip", NAT_TABLE, set])?.stdout))
        };
        let (down, up) = (read(USAGE_DOWN_SET)?, read(USAGE_UP_SET)?);
        let ips: std::collections::BTreeSet<&String> = down.keys().chain(up.keys()).collect();
        Ok(ips
            .into_iter()
            .map(|ip| (ip.clone(), (down.get(ip).copied().unwrap_or(0), up.get(ip).copied().unwrap_or(0))))
            .collect())
    }

    fn tc_limits(&self, ap: &str, limits: &[(String, u32)]) -> Result<()> {
        let steps = tc_steps(ap, limits)?; // checked before removing the limits in place
        let _ = run(bin::TC, &["qdisc", "del", "dev", ap, "root"]);
        let _ = run(bin::TC, &["qdisc", "del", "dev", ap, "ingress"]);
        steps.iter().try_for_each(|step| run_unit(bin::TC, &step.split(' ').collect::<Vec<_>>()))
    }

    fn forward_blocked(&self) -> bool {
        run(bin::NFT, &["list", "ruleset"]).is_ok_and(|o| {
            o.stdout.lines().any(|l| l.contains("hook forward") && l.contains("policy drop"))
        })
    }

    fn iptables(&self, args: &[&str]) -> Result<bool> {
        Ok(run(bin::IPTABLES, args)?.success())
    }

    fn spawn_hostapd(&self, conf: &Path) -> Result<Child> {
        spawn(bin::HOSTAPD, &[conf.display().to_string()])
    }

    fn block_client(&self, ctrl_dir: &Path, ap: &str, mac: &str, block: bool) -> Result<()> {
        let ctl = |args: &[&str]| -> Result<()> {
            let dir = ctrl_dir.display().to_string();
            let mut full = vec!["-p", &dir, "-i", ap];
            full.extend(args);
            // hostapd_cli exits 0 even on failure: the answer is on stdout
            let out = run_ok(bin::HOSTAPD_CLI, &full)?;
            match out.stdout.trim() {
                "OK" => Ok(()),
                other => Err(HotspotError::command(format!("{} {}", bin::HOSTAPD_CLI, full.join(" ")), other)),
            }
        };
        if block {
            ctl(&["deny_acl", "ADD_MAC", mac])?;
            ctl(&["deauthenticate", mac])
        } else {
            ctl(&["deny_acl", "DEL_MAC", mac])
        }
    }

    fn spawn_dnsmasq(&self, a: &DnsmasqArgs) -> Result<Child> {
        spawn(bin::DNSMASQ, &dnsmasq_args(a, &dnsmasq_group()?))
    }

    fn is_running(&self, pid: u32, name: &str) -> bool {
        let is_ours = fs::read(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|c| String::from_utf8_lossy(&c).contains(name));
        is_ours && alive(pid)
    }

    fn stop_process(&self, pid: u32, name: &str) {
        if !self.is_running(pid, name) {
            return;
        }
        let pid_s = pid.to_string();
        let _ = run(bin::KILL, &["-TERM", &pid_s]);
        let deadline = Instant::now() + KILL_TIMEOUT;
        while alive(pid) && Instant::now() < deadline {
            sleep(KILL_POLL);
        }
        if alive(pid) {
            let _ = run(bin::KILL, &["-KILL", &pid_s]);
        }
    }

    fn pgrep(&self, pattern: &str) -> Vec<u32> {
        run(bin::PGREP, &["-f", pattern])
            .map(|o| o.stdout.lines().filter_map(|l| l.trim().parse().ok()).collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::HotspotProfile;
    use crate::network_backend::PortalRules;

    fn script(portal: Option<PortalRules>) -> String {
        nft_script(&NftRules {
            uplink: "wlo1".into(),
            cut_all: true,
            cut_macs: vec!["aa:bb:cc:dd:ee:ff".into()],
            trusted_macs: vec!["00:00:5e:00:53:01".into()],
            portal,
        })
    }

    #[test]
    fn clients_are_only_forwarded_to_the_uplink() {
        let script = script(None);
        let forward: Vec<&str> = script.lines().filter(|l| l.starts_with("add rule ip hsnat clients")).collect();
        assert_eq!(forward[0], "add rule ip hsnat clients iifname ap0 oifname != wlo1 drop");
        assert!(!forward.iter().any(|l| l.contains("accept")));
        assert!(script.contains("add element ip hsnat cut_ifaces { \"ap0\" }\n"));
        assert!(script.contains("add element ip hsnat cut_macs { aa:bb:cc:dd:ee:ff }\n"));
        assert!(!script.contains("portal"));
    }

    #[test]
    fn trusted_devices_reach_this_computer_and_nothing_else() {
        let standard = script(None);
        assert!(standard.contains("add element ip hsnat trusted_macs { 00:00:5e:00:53:01 }\n"));
        assert!(standard.ends_with(
            "host_input iifname ap0 ether saddr @trusted_macs accept\nadd rule ip hsnat host_input iifname ap0 drop\n"
        ));
        assert!(standard.lines().filter(|l| l.contains("@trusted_macs")).all(|l| l.contains(" host_input ")));
        assert!(standard.contains("host_input iifname ap0 ct direction reply ct state established,related accept\n"));

        let server = Some("192.168.12.1:8080".parse().unwrap());
        assert!(!script(Some(PortalRules { allowed: vec![], server })).contains("trusted"));
    }

    #[test]
    fn ipv6_from_devices_is_dropped_even_when_trusted() {
        let server = Some("192.168.12.1:8080".parse().unwrap());
        for script in [script(None), script(Some(PortalRules { allowed: vec!["00:00:5e:00:53:01".into()], server }))] {
            let ipv6: Vec<&str> = script.lines().filter(|l| l.contains(" ip6 ")).collect();
            assert_eq!(
                ipv6,
                [
                    "add table ip6 hsnat",
                    "delete table ip6 hsnat",
                    "add table ip6 hsnat",
                    "add chain ip6 hsnat block { type filter hook prerouting priority -300; }",
                    "add rule ip6 hsnat block iifname ap0 drop",
                ]
            );
        }
        assert!(has_our_tables("table ip nat\ntable ip6 hsnat\ntable ip hsnat\n"));
        for family in ["ip", "ip6"] {
            assert!(!has_our_tables(&format!("table inet firewalld\ntable {family} hsnat\n")));
            assert!(nft_remove_script().contains(&format!("add table {family} hsnat\ndelete table {family} hsnat\n")));
        }
    }

    #[test]
    fn portal_guests_never_reach_private_networks() {
        let private = "clients iifname ap0 ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 } drop\n";
        let portal = script(Some(PortalRules { allowed: vec!["00:00:5e:00:53:01".into()], server: None }));
        assert!(portal.find(private).unwrap() < portal.find("ether saddr != @portal_allowed drop").unwrap());
        assert!(!script(None).contains("ip daddr {"));
    }

    #[test]
    fn portal_is_closed_before_its_server_runs() {
        let blocked = "clients iifname ap0 ether saddr != @portal_allowed drop\n";
        let closed = script(Some(PortalRules { allowed: vec![], server: None }));
        assert!(closed.contains(blocked) && !closed.contains("dnat"));

        let server = Some("192.168.12.1:8080".parse().unwrap());
        let open = script(Some(PortalRules { allowed: vec!["00:00:5e:00:53:01".into()], server }));
        assert!(open.contains(blocked) && open.contains("add element ip hsnat portal_allowed { 00:00:5e:00:53:01 }\n"));
        assert!(open.contains("tcp dport 80 dnat to 192.168.12.1:8080\n"));
        // everything else from ap0 stays dropped, after the portal's port was accepted
        assert!(open.contains("host_input iifname ap0 tcp dport 8080 accept\n"));
        assert!(open.ends_with("host_input iifname ap0 drop\n"));
    }

    #[test]
    fn speed_limits_follow_the_mac() {
        let mac = "00:00:5e:00:53:01".to_string();
        let steps = tc_steps("ap0", &[(mac.clone(), 5)]).unwrap();
        assert!(steps.contains(&format!("filter add dev ap0 parent 1: protocol ip prio 1 flower dst_mac {mac} classid 1:10")));
        assert!(steps.last().unwrap().contains(&format!("src_mac {mac} action police rate 5mbit")));
        assert!(steps.iter().all(|s| !s.contains("  ")));
        assert!(tc_steps("ap0", &[]).unwrap().is_empty());
        // SystemBackend::tc_limits stops here, before touching the existing limits
        assert!(tc_steps("ap0", &[(mac, 5), ("x".into(), 5)]).is_err());
    }

    #[test]
    fn uplink_is_lost_only_when_network_manager_says_so() {
        let connected = nm_active_connection("wlo1", "GENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:HomeWiFi\n");
        assert_eq!(connected.unwrap().as_deref(), Some("HomeWiFi"));
        for state in ["30 (disconnected)", "50 (connecting (configuring))", "70 (connecting (getting IP configuration))"] {
            let out = format!("GENERAL.STATE:{state}\nGENERAL.CONNECTION:--\n");
            assert!(matches!(nm_active_connection("wlo1", &out), Err(HotspotError::UplinkNotConnected(_))));
        }
        assert!(matches!(nm_active_connection("wlo1", ""), Err(HotspotError::CommandFailed { .. })));
    }

    #[test]
    fn dnsmasq_never_stays_root() {
        let profile = HotspotProfile::new_portal("cafe", "Cafe");
        let args = dnsmasq_args(&DnsmasqArgs::new(&profile, "ap0", Path::new("/run/x")), "nogroup");
        for wanted in ["--keep-in-foreground", "--user=dnsmasq", "--group=nogroup", "--conf-file=/dev/null", "--dhcp-leasefile=/run/x/dnsmasq.leases"] {
            assert!(args.iter().any(|a| a == wanted), "{wanted}");
        }
        assert!(!args.iter().any(|a| a == "--no-daemon"));
    }

    #[test]
    fn unmanaged_conf_already_in_place_does_nothing() {
        let path = std::env::temp_dir().join("hs-init-test.conf");
        fs::write(&path, nm_unmanaged_conf()).unwrap();
        assert!(!install_unmanaged_conf(&path).unwrap());
        fs::remove_file(&path).ok();
    }
}
