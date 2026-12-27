# Usage

[Back to the README](../README.md)

## Profiles

- **Standard**: password-protected network.
- **Portal** (experimental): open network with a captive portal that asks for a name, a phone number and a coupon
  code. Starting one from the app requires the [background service](install.md#with-the-service). See
  [portal.md](portal.md).

A profile's type is fixed when it is created. Profiles are stored in `~/.config/hotspot/profiles.toml`, passwords
included, in plain text.

| | Standard | Portal |
|---|---|---|
| Devices with an address at the same time | 91 | 253 |
| An unused address is free again after | 12 hours | 1 hour |

### Addresses

Devices get addresses in `192.168.12.0/24`. If that network is already in use on this computer (by the upstream
Wi-Fi, Docker or a VPN), the hotspot refuses to start: add `subnet = "192.168.77.0/24"` to the profile in
`profiles.toml`, or any other private `/24`.

## Command line

```bash
hotspot-cli probe                        # upstream Wi-Fi and card support
hotspot-cli add home --ssid MyHotspot    # asks for the password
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
| `trust <mac>`, `trust <mac> always` | Give a device [access to this computer](security.md#giving-a-device-access-to-this-computer) until the hotspot stops, or always (standard profiles only) |
| `untrust <mac>` | Remove that access |
| `allow <mac> <minutes\|off>` | Give a device access for a limited time |
| `limit <mac> <mbps\|off>` | Limit a device's speed |
| `stop` or Enter | Stop the hotspot |

## When the upstream Wi-Fi changes

The hotspot has to use the same channel as the upstream Wi-Fi.

- **Channel change**: once confirmed for about 6 seconds, the hotspot restarts on the new channel and devices are
  disconnected. After 3 restarts within a minute, the next change stops it with an error.
- **Connection lost**: after about 20 seconds without upstream, as confirmed by NetworkManager, the hotspot turns off
  and waits. It turns back on when Wi-Fi is back, on any channel, with the same cuts, limits, blocked devices and
  portal sessions. Stop the hotspot to cancel the wait. If it can't turn back on after 3 tries within a minute, it
  stops with an error.
- **Channel not allowed**: the card can't run a hotspot on some 5 GHz channels, such as radar channels (52 to 144).
  The hotspot then waits until the upstream Wi-Fi uses another channel. If that Wi-Fi also has a 2.4 GHz network,
  stay on it with `nmcli connection modify <name> 802-11-wireless.band bg`, then `nmcli connection up <name>`. Undo
  with `802-11-wireless.band ""`.

## When firewalld is reloaded

After `firewall-cmd --reload` while the hotspot runs, new devices may be unable to connect for up to 30 seconds,
until the hotspot repairs its settings.

## What stays after stopping

Stopping removes the access point, the firewall rules and the DHCP server. IPv4 forwarding (`net.ipv4.ip_forward`)
stays on until the next reboot: Docker or a VPN may have started using it in the meantime, and turning it off would
cut their network. To turn it off yourself: `sudo sysctl -w net.ipv4.ip_forward=0`.
