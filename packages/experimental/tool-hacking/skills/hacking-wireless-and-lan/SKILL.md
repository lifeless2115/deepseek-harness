---
name: hacking-wireless-and-lan
description: Assess Wi-Fi and local-network security — discovery, handshake capture, rogue access points, and on-path attacks against devices sharing the network. Use when the task names a wireless network, a router, or a device reachable only over the LAN.
---

# Wireless and LAN assessment

## Prerequisites

Monitor mode is required for 802.11 capture and injection. On Linux: `airmon-ng start wlan0` creates `wlan0mon`. Windows drivers rarely support monitor mode; use a supported adapter or a Linux host. Layer-2 work also needs the interface name — `ip link` on Linux, `netsh interface show interface` on Windows.

## Discovery

| Goal | Command |
|---|---|
| Nearby SSIDs, channels, encryption | `netsh wlan show networks mode=bssid` on Windows, `iw dev wlan0 scan` on Linux |
| Clients and APs with handshake capture | `airodump-ng -w cap wlan0mon` |
| Devices on the wired or wireless LAN | `hack_lan_sweep` |
| Layer-2 inventory with vendor OUI | `arp-scan --localnet` |

## Handshake and PMKID capture

A WPA handshake only exists when a client joins. PMKID capture needs no client at all, so try it first:

```
hcxdumptool -i wlan0mon -o dump.pcapng --enable_status=1
hcxtools -o hashes.22000 dump.pcapng
hack_run hashcat -m 22000 hashes.22000 wordlist.txt
```

For a handshake, target one BSSID and channel, wait for a client, and only then consider a deauth to force a reconnect. A deauth storm drops every client on the network and is a denial of service; it is a separate decision with a stated cost.

## Rogue access point

An evil twin is a second AP broadcasting the same SSID with a stronger signal, so clients associate with it. Two shapes:

- **Open twin** for a captive-portal credential harvester. Clients associate unauthenticated; you serve a login page and collect what they type.
- **WPA-Enterprise twin** with `hostapd-wpe`, which captures the MSCHAPv2 exchange and yields a crackable challenge/response.

`hostapd` needs a config with the interface, SSID, channel, and driver. The client sees a normal network; the difference is who terminates it.

## On-path attacks

`bettercap` covers ARP spoofing, DNS spoofing, and an HTTPS proxy in one session:

```
bettercap -iface eth0 -eval "set arp.spoof.targets 192.168.1.20; arp.spoof on; net.sniff on"
```

ARP spoofing only works inside one broadcast domain and only against hosts without static ARP entries. It also breaks connectivity when it fails halfway, so note how to restore the target's ARP cache before starting.

`responder -I eth0 -wrf` answers LLMNR, NBT-NS, and mDNS broadcasts, which captures NetNTLM hashes from Windows hosts that resolve a nonexistent name.

## Captive portal for a phone

Serve a login page that matches the network's branding, let the phone's captive-portal detection open it, and log the submitted credentials. `hack_run` with `python3 -m http.server` hosting the page is enough for a static harvest; a redirect from every path keeps the portal from being dismissed.

## Evidence

Interface name, channel, BSSID, and the exact capture or command that produced the artifact. A handshake file is evidence with a timestamp; a cracked password is evidence with the wordlist named.

## Reporting

State the encryption actually negotiated, not the one advertised. WPA2-PSK with a weak passphrase and WPA3-SAE are different findings with different fixes, and a rogue AP only matters if clients will associate with it — say whether they did.
