# MAC address randomization

Short version: turn on per-network random MAC addresses in your operating system. Aether
cannot do it for you.

## Why it matters

Your Wi-Fi radio has a hardware MAC address. If the device uses it on every network,
anyone who sees your Wi-Fi traffic (a cafe, a hotel, an airport, a router owner) can
recognise the same device across places and over time. That links you to a physical
device even when your IP is hidden. Tor and Aether's encryption do nothing about it,
because the MAC address is used on the local link, below the layer Aether works on.

LAN discovery (`run --lan-discovery`) is local multicast. It makes this worse on a shared
network, which is why it is refused when `--tor-proxy` is set.

## Why Aether cannot enforce it

- Aether is a user-space program. It opens TCP sockets. It does not own the network
  interface, and the OS decides which MAC address the radio uses.
- Changing a MAC address needs administrator or root rights and OS-specific calls.
  A messenger that asked for those rights would be a larger risk than the problem.
- Aether cannot reliably read whether randomization is on, on every OS. A wrong "yes"
  would be worse than saying nothing.
- Even if Aether could check, the right setting is per network, and the user knows which
  networks matter.

So the guidance is a manual step. Re-check it after OS updates, because defaults change.

## Per-OS guidance

Menu names change between versions. Treat these as pointers and check your OS version.

### iOS and iPadOS

- Settings, Wi-Fi, tap the info button next to the network, turn on **Private Wi-Fi
  Address**. Choose "Rotating" if your version offers it (newer versions can rotate the
  address periodically).
- Default is on for new networks in recent versions. Networks you joined long ago may
  still use the device address, so check old ones.
- Some networks (enterprise, hotel captive portals) may break with it on. Turning it off
  for that network is a trade-off.

### Android

- Settings, Network, Wi-Fi, the network, Privacy (or Advanced): choose **Use randomized
  MAC**. Names vary by vendor.
- Default is randomized per network on Android 10 and later for newly saved networks.
  Older saved networks may not be. Forget and re-add a network to pick up the default.
- Per network, not per connection. Some versions and vendors offer periodic change.
  Check your device.

### macOS

- Recent versions have a **Private Wi-Fi Address** option per network in System Settings,
  Wi-Fi, Details. Choose Rotating if offered.
- Older versions do not have it. Changing the MAC by hand with `ifconfig` is possible
  but fragile and is not recommended here.
- Ethernet addresses are not randomized by this setting.

### Windows

- Settings, Network and Internet, Wi-Fi, **Random hardware addresses**. Turn on per
  network or globally. Some drivers do not support it.
- The setting needs driver support. If the toggle is missing, the driver or adapter
  does not offer it.

### Linux with NetworkManager

- NetworkManager can randomize the Wi-Fi MAC. Example settings (put in a file under
  `/etc/NetworkManager/conf.d/`, check the documentation for your version):

```
[device]
wifi.scan-rand-mac-address=yes

[connection]
wifi.cloned-mac-address=random
ethernet.cloned-mac-address=random
```

- `random` gives a new address on every connection. `stable` gives one address per
  network that stays the same on that network and differs between networks. `stable` is
  often the better choice for networks you rejoin, because it avoids breaking DHCP
  leases and captive portals, and it still cannot be linked across networks.
- `wifi.scan-rand-mac-address=yes` randomizes the address used while scanning for
  networks, which is a separate leak.
- Restart NetworkManager and reconnect for it to apply. Check with `ip link` that the
  address changed.
- Other Linux network managers (`iwd`, `systemd-networkd`, `wpa_supplicant`) have their
  own options. Check their documentation.

## What it does not fix

- The network you joined still sees your IP, the names of hosts you ask for, and the
  timing and size of your traffic. Use Tor for the IP part (see
  [`PRIVACY_NETWORK_3_3.md`](PRIVACY_NETWORK_3_3.md)).
- A cellular connection has its own identifiers (IMSI, IMEI). Aether cannot change those.
- A hostile access point can still track you by other means (for example device
  behaviour, the names of networks you probe for, or the DHCP hostname). Set a generic
  device name in your OS.
- If you log in to a network with a personal account (hotel Wi-Fi, a university), the
  network knows who you are regardless of the MAC.
- Randomization is per network. If you stay on one network for weeks, that network can
  link your sessions on it.

## Checklist

- [ ] Random or private MAC on for every Wi-Fi network you use.
- [ ] Old saved networks reviewed or forgotten.
- [ ] Device name is generic.
- [ ] `--tor-proxy` set and `--lan-discovery` off on networks you do not trust.
- [ ] Re-checked after the last OS update.
