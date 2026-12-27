# Security

[Back to the README](../README.md)

## What devices can reach

- **Internet**: yes, through the upstream Wi-Fi. On a portal network, only after entering a coupon.
- **This computer**: only DHCP, DNS, ping and the portal page, unless you
  [give a device access](#giving-a-device-access-to-this-computer).
- **Containers and virtual machines** on this computer: no, even on ports published by Docker.
- **IPv6**: none, neither to this computer nor to the internet, even for a device you give access.
- **Each other**: yes on a standard network, no on a portal network.
- **The upstream private network** (its router, other machines on it): yes on a standard network, like internet
  access. No on a portal network, even with a coupon: every private address (`10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`) is blocked.

## Giving a device access to this computer

On a standard network, **Access to this PC** in a device's menu lets it reach every service of this computer over
IPv4: SSH, shared files, databases, KDE Connect… It is off by default, and you can turn it on:

- **Until the hotspot stops**: kept while the hotspot is paused or changes channel, then forgotten.
- **Always**: saved with the profile, so it applies each time you use it.

Containers and virtual machines stay out of reach, and so does IPv6. Portal networks don't have this option.

The app shows which devices have access and of which kind, even when they aren't connected. Turning it off also ends
the connections the device had open. Blocking a device removes its access, and unblocking it doesn't give it back.

Devices are recognized by their MAC address. Someone who knows the Wi-Fi password can copy the one of a device that
has access: keep passwords on your services.

## What the portal can't prevent

A portal network is open, so anyone nearby can read the MAC addresses in use and copy the one of a guest who has
access. The hotspot can't tell the two devices apart: the copy gets internet on that guest's coupon, and per-device
limits and blocking apply to both. A blocked or limited device can also come back with a new MAC address.
Traffic isn't encrypted by the Wi-Fi either: only HTTPS and similar protocols protect it.

There is no complete fix without a password per guest. If this matters to you, use a standard profile.

## Stored passwords

Wi-Fi passwords are stored in plain text, see [profiles](usage.md#profiles). For what the portal stores about guests,
see [portal.md](portal.md#guests-personal-data).
