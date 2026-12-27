# Install

[Back to the README](../README.md)

Hotspot uses hostapd, dnsmasq, nftables and, when it is running, firewalld.

## Requirements

- A Wi-Fi card that supports AP and client mode at the same time (AP + STA). Once installed, check with
  `hotspot-cli probe`.
- A [Rust toolchain](https://rustup.rs), to build.
- System packages, listed below.

dnsmasq runs as the `dnsmasq` user created by its package, and ignores `/etc/dnsmasq.conf`.

### Fedora

```bash
sudo dnf install hostapd dnsmasq iw iproute iproute-tc nftables iptables-nft firewalld \
  NetworkManager procps-ng polkit libnotify wl-clipboard
```

### Debian, Ubuntu and Pop!_OS

Not tested yet.

```bash
sudo apt install hostapd dnsmasq-base iw iproute2 nftables iptables \
  network-manager procps pkexec libnotify-bin wl-clipboard \
  build-essential pkg-config libfontconfig-dev
```

Take `dnsmasq-base` rather than `dnsmasq`, which also starts a system DNS server on port 53. firewalld is optional:
the hotspot only uses it when it is running.

### ufw

If `ufw` is active, it blocks DHCP, DNS and internet access for the devices. Let `ap0` through; the hotspot's own
rules still limit [what devices can reach](security.md#what-devices-can-reach):

```bash
sudo ufw allow in on ap0
sudo ufw route allow in on ap0
```

## Install

```bash
./install.sh              # the app asks for the admin password to start the hotspot
./install.sh --service    # background service: no password, survives quitting the app
./install.sh --uninstall
```

After `--service`, log out and back in once so your account joins the `hotspot` group.

### Without the service

Closing the app stops the hotspot, unless your desktop has a system tray: the app then stays there, and quitting it
from the tray stops the hotspot.

### With the service

When the service starts, it first cleans up what a crash may have left behind. This also stops a hotspot started
outside the service. When systemd stops it, it turns the hotspot off cleanly.

## Update

Run `install.sh` again. It restarts the service and the app if they are running, which stops a running hotspot.
To update an existing service, run `./install.sh --service`: without the option, the service file is not updated.
