# Hotspot

Shares a Wi-Fi connection as a hotspot on the same card (AP + STA), on Fedora.
Uses hostapd, dnsmasq, nftables and firewalld.

- `hotspot-core`: engine (Rust library)
- `hotspot-cli`: command line and background service
- `hotspot-ui`: desktop app (Slint) with tray icon

## Requirements

- A Wi-Fi card that supports AP and client mode at the same time. Once installed, check with `hotspot-cli probe`.
- A Rust toolchain, to build.
- System packages, on Fedora:

```bash
sudo dnf install hostapd dnsmasq iw iproute iproute-tc nftables iptables-nft firewalld \
  NetworkManager procps-ng polkit libnotify wl-clipboard
```

On Debian, Ubuntu and Pop!_OS:

```bash
sudo apt install hostapd dnsmasq-base iw iproute2 nftables iptables \
  network-manager procps pkexec libnotify-bin wl-clipboard \
  build-essential pkg-config libfontconfig-dev
```

Take `dnsmasq-base` rather than `dnsmasq`, which also starts a system DNS server on port 53. firewalld is optional: the
hotspot only uses it when it is running.

If `ufw` is active, it blocks DHCP, DNS and internet access for the devices. Let `ap0` through; the hotspot's own rules
still limit [what devices can reach](#what-devices-can-reach):

```bash
sudo ufw allow in on ap0
sudo ufw route allow in on ap0
```

dnsmasq runs as the `dnsmasq` user created by its package, and ignores `/etc/dnsmasq.conf`.

## Install

```bash
./install.sh              # the app asks for the admin password to start the hotspot
./install.sh --service    # background service: no password, survives quitting the app
./install.sh --uninstall
```

Without the service, closing the app stops the hotspot, unless your desktop has a system tray: the app then stays
there, and quitting it from the tray stops the hotspot.

After `--service`, log out and back in once so your account joins the `hotspot` group.
Reinstalling restarts the service and the app if they are running, which stops a running hotspot. To update an
existing service, run `./install.sh --service` again: without the option, the service file is not updated.

When the service starts, it first cleans up what a crash may have left behind. This also stops a hotspot
started outside the service. When systemd stops it, it turns the hotspot off cleanly.

## Profiles

- **Standard**: password-protected network.
- **Portal**: open network with a captive portal that asks for a name, a phone number and a coupon code.
  Starting one from the app requires the background service. Up to 253 devices can have an address at the same time
  (91 on a standard network), and an unused address is free again after 1 hour (12 hours).

A profile's type is fixed when it is created. Profiles are stored in `~/.config/hotspot/profiles.toml`,
passwords included, in plain text.

Devices get addresses in `192.168.12.0/24`. If that network is already in use on this computer (by the upstream
Wi-Fi, Docker or a VPN), the hotspot refuses to start: add `subnet = "192.168.77.0/24"` to the profile in
`profiles.toml`, or any other private `/24`.

To remove a guest, the app offers two actions. **Sign out** ends their session, but they can use the same coupon again
by changing their device's MAC address. **Sign out, revoke coupon** prevents that, and signs out every device using
that coupon.

### What the portal can't prevent

A portal network is open, so anyone nearby can read the MAC addresses in use and copy the one of a guest who has
access. The hotspot can't tell the two devices apart: the copy gets internet on that guest's coupon, and per-device
limits and blocking apply to both. A blocked or limited device can also come back with a new MAC address.
Traffic isn't encrypted by the Wi-Fi either: only HTTPS and similar protocols protect it.

There is no complete fix without a password per guest. If this matters to you, use a standard profile.

### Guests' personal data

Portal coupons and sessions are stored in `/var/lib/hotspot/portal`, in files only root can read. Members of the
`hotspot` group see them in the app. A guest's session (name,
phone number, MAC and IP addresses, connection times) is erased 30 days after their device was last seen, even if
their coupon still has time. They can then sign in again with the same coupon.

The erasing is done by the background service, when it starts and every hour, for all portal profiles. While the
service or the computer is off, nothing is erased.

CSV files exported from the app are never erased: delete them yourself. Values starting with `=`, `+`, `-` or `@` get
a leading apostrophe (`'+919876543210`), so that a spreadsheet shows them as text instead of running a formula.

## What devices can reach

- **Internet**: yes, through the upstream Wi-Fi. On a portal network, only after entering a coupon.
- **This computer**: only DHCP, DNS, ping and the portal page, unless you give a device access (see below).
- **Containers and virtual machines** on this computer: no, even on ports published by Docker.
- **IPv6**: none, neither to this computer nor to the internet, even for a device you give access.
- **Each other**: yes on a standard network, no on a portal network.
- **The upstream private network** (its router, other machines on it): yes on a standard network, like internet
  access. No on a portal network, even with a coupon: every private address (`10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`) is blocked.

### Giving a device access to this computer

On a standard network, **Access to this PC** in a device's menu lets it reach every service of this computer over IPv4:
SSH, shared files, databases, KDE Connect… It is off by default, and you can turn it on:

- **Until the hotspot stops**: kept while the hotspot is paused or changes channel, then forgotten.
- **Always**: saved with the profile, so it applies each time you use it.

Containers and virtual machines stay out of reach, and so does IPv6. Portal networks don't have this option.

The app shows which devices have access and of which kind, even when they aren't connected. Turning it off also ends
the connections the device had open. Blocking a device removes its access, and unblocking it doesn't give it back.

Devices are recognized by their MAC address. Someone who knows the Wi-Fi password can copy the one of a device that
has access: keep passwords on your services.

## What stays after stopping

Stopping removes the access point, the firewall rules and the DHCP server. IPv4 forwarding
(`net.ipv4.ip_forward`) stays on until the next reboot: Docker or a VPN may have started using it in the
meantime, and turning it off would cut their network. To turn it off yourself:
`sudo sysctl -w net.ipv4.ip_forward=0`.

## Command line

```bash
hotspot-cli probe                                        # upstream Wi-Fi and card support
hotspot-cli add home --ssid MyHotspot                    # asks for the password
hotspot-cli list
sudo hotspot-cli start --profile home
sudo hotspot-cli stop
```

`add` creates standard profiles only; create portal profiles in the app. In a script, give it the password on stdin:
`hotspot-cli add home --ssid MyHotspot < password.txt`.

While `start` runs, it accepts these commands:

| Command | Effect |
|---|---|
| `cut [mac]`, `restore [mac]` | Cut or restore internet, for one device or everyone |
| `block <mac>`, `unblock <mac>` | Refuse a device on the network, or accept it again |
| `trust <mac>`, `trust <mac> always` | Give a device access to this computer until the hotspot stops, or always (standard profiles only) |
| `untrust <mac>` | Remove that access |
| `allow <mac> <minutes\|off>` | Give a device access for a limited time |
| `limit <mac> <mbps\|off>` | Limit a device's speed |
| `stop` or Enter | Stop the hotspot |

## When the upstream Wi-Fi changes

The hotspot has to use the same channel as the upstream Wi-Fi.

- **Channel change**: once confirmed for about 6 seconds, the hotspot restarts on the new channel and
  devices are disconnected. After 3 restarts within a minute, the next change stops it with an error.
- **Connection lost**: after about 20 seconds without upstream, as confirmed by NetworkManager, the hotspot
  turns off and waits. It turns back on when Wi-Fi is back, on any channel, with the same cuts, limits,
  blocked devices and portal sessions. Stop the hotspot to cancel the wait. If it can't turn back on after
  3 tries within a minute, it stops with an error.
- **Channel not allowed**: the card can't run a hotspot on some 5 GHz channels, such as radar channels (52 to 144).
  The hotspot then waits until the upstream Wi-Fi uses another channel. If that Wi-Fi also has a 2.4 GHz network, stay
  on it with `nmcli connection modify <name> 802-11-wireless.band bg`, then `nmcli connection up <name>`. Undo with
  `802-11-wireless.band ""`.

If firewalld is reloaded (`firewall-cmd --reload`) while the hotspot runs, new devices may be unable to connect for up
to 30 seconds, until the hotspot repairs its settings.

## Development

```bash
cargo test --workspace
```
