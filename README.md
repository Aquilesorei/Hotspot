# Hotspot

Share your Wi-Fi as a hotspot from the same card, on Linux.

It works while NetworkManager, firewalld and Docker are running, and it comes back by itself when the upstream Wi-Fi
changes channel or drops.

<img src="docs/screenshot.png" alt="The Hotspot app, with one device connected" width="400">

## Features

- **Speed limit** and time limit for each device
- **Internet cut** for one device or for everyone
- **Blocking**: refuse a device on the network
- **Access to this PC**, off by default, given device by device
- **Captive portal with coupons** (experimental): an open network where guests enter a code
- **Desktop app** with a **tray icon**: devices, data usage, profiles
- **Command line**, and a background service that needs no password

## Status

Tested on Fedora 44 and 45 with KDE Plasma and an Intel Wi-Fi card. Debian, Ubuntu and Pop!_OS: not tested.

The card must support AP and client mode at the same time. `hotspot-cli probe` tells you once it is installed.

## Install on Fedora

You need a [Rust toolchain](https://rustup.rs) and these packages:

```bash
sudo dnf install hostapd dnsmasq iw iproute iproute-tc nftables iptables-nft firewalld \
  NetworkManager procps-ng polkit libnotify wl-clipboard
```

Then, in a clone of this repository:

```bash
./install.sh --service
```

Log out and back in once, then open **Hotspot** from the applications menu.
For other distributions, `ufw`, or an install without the service, see [docs/install.md](docs/install.md).

## Use

Everything can be done from the app. From a terminal:

```bash
hotspot-cli probe                        # upstream Wi-Fi and card support
hotspot-cli add home --ssid MyHotspot    # asks for the password
sudo hotspot-cli start --profile home    # Enter to stop
```

Profiles, all the commands and what happens when the Wi-Fi changes: [docs/usage.md](docs/usage.md).
Coupons and guests' data: [docs/portal.md](docs/portal.md).

## Security

- Devices get internet over IPv4. They can't reach this computer's services unless you allow it, nor its containers.
- Devices are recognized by their MAC address, which can be copied: keep passwords on your services.
- A portal network is open and not encrypted. Read [docs/security.md](docs/security.md) before using one.

## Development

`crates/hotspot-core` is the engine, `hotspot-cli` the command line and service, `hotspot-ui` the app (Slint).

```bash
cargo test --workspace
```

## License

[MIT](LICENSE). The app uses Slint under its
[royalty-free license](https://github.com/slint-ui/slint/blob/master/LICENSES/LicenseRef-Slint-Royalty-free-2.0.md).

[![Made with Slint](https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png)](https://slint.dev)
