---
name: hacking-network-recon
description: Enumerate hosts, ports, services, and versions on a network you are auditing, choosing the lightest instrument that answers each question. Use when the task names a host, a subnet, or a device on the local network and you do not yet know what is running.
---

# Network reconnaissance

## Order of work

1. **Local presence.** `hack_lan_sweep` with the subnet prefix (`192.168.1.`). It merges an ICMP sweep with the ARP neighbor table, so a phone that drops ping still appears with its MAC. A MAC's OUI names the vendor: the first three octets identify Apple, Samsung, Espressif, and so on.
2. **Open ports.** `hack_lan_targets` finds every host that answers on a phone-relevant port in one call. `hack_port_scan` for one host when you need detail, `hack_run` with `nmap -sV -sC -Pn` when you need version detection and default scripts. `-Pn` matters: many phones and IoT devices drop ICMP and nmap skips them without it.
3. **Service identity.** Read the banner. A version string selects the technique; a wrong version selects the wrong exploit.
4. **Surface.** For each web port, `hack_http_probe` for status, server, and technology fingerprint, then `hack_http_fuzz` against a wordlist.

## Choosing the instrument

| Question | Instrument |
|---|---|
| Is anything on 192.168.1.0/24? | `hack_lan_sweep` |
| Is TCP 5555 open? | `hack_port_scan` with `ports: "5555"` |
| What version is on 80? | `hack_run` `nmap -sV -p80` |
| What framework serves it? | `hack_http_probe` |
| What paths exist? | `hack_http_fuzz` |
| What hosts answer DNS? | `hack_run` `dnsx` or `dig` |

## Android over Wi-Fi

Port `5555` is the ADB daemon. When it answers, `hack_adb` with action `connect` and target `<ip>:5555` attaches, then action `shell` gives a shell on the device. `hack_adb` action `screenshot` captures the screen, `tap` and `text` drive the UI, `install` side-loads an APK, and `pull` takes files off the device. Most current Android builds ship wireless debugging off and authenticated; an open 5555 means it was enabled and left unpaired, which is itself the finding.

Port `5037` is the host-side ADB server, not the device. Do not confuse the two.

## Evidence to keep

For each device: address, MAC, vendor, open ports with service and version, and the exact command that produced each line. A screenshot of a scanner's output is not evidence; the command and its raw text is.

## Reporting

Group by host. Lead with what the host exposes, then the version that makes it exploitable, then the consequence. A device with an open ADB daemon is not "a misconfiguration"; it is unauthenticated code execution on a phone.
