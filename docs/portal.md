# Captive portal (experimental)

[Back to the README](../README.md)

A portal profile is an open network. Guests enter a name, a phone number and a coupon code to get internet.
Create it in the app; starting it from there requires the [background service](install.md#with-the-service).

<img src="portal.png" alt="The portal page on a phone: first name, last name, phone number and coupon code" width="300">

Read [what the portal can't prevent](security.md#what-the-portal-cant-prevent) before using it.

## Removing a guest

The app offers two actions:

- **Sign out** ends their session, but they can use the same coupon again by changing their device's MAC address.
- **Sign out, revoke coupon** prevents that, and signs out every device using that coupon.

## Guests' personal data

Portal coupons and sessions are stored in `/var/lib/hotspot/portal`, in files only root can read. Members of the
`hotspot` group see them in the app. A guest's session (name, phone number, MAC and IP addresses, connection times)
is erased 30 days after their device was last seen, even if their coupon still has time. They can then sign in again
with the same coupon.

The erasing is done by the background service, when it starts and every hour, for all portal profiles. While the
service or the computer is off, nothing is erased.

CSV files exported from the app are never erased: delete them yourself. Values starting with `=`, `+`, `-` or `@` get
a leading apostrophe (`'+919876543210`), so that a spreadsheet shows them as text instead of running a formula.
