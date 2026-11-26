---
description: "Offensive security tool bench: catalog discovery, bounded external execution, and native recon, web, credential, and payload tools for sessions that audit systems."
kind: "package-reference"
---

# @deepseek-ai/dsh-tool-hacking

## Summary

`dsh-tool-hacking` gives an agent a live offensive bench. It contributes eleven model tools and one system-prompt section. Nine tools need nothing installed: TCP port scanning, LAN device discovery, subnet port mapping, HTTP probing, HTTP path fuzzing, hash identification and cracking, encoding transforms, and payload rendering. `hack_adb` drives the Android Debug Bridge when platform-tools are present. Two tools expose a catalog of external security tools — `nmap`, `ffuf`, `sqlmap`, `hydra`, `hashcat`, `bettercap`, `aircrack-ng`, `msfconsole`, and the rest — and run one by name with verbatim argv and a bounded deadline.

## Table of Contents

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Package API](#package-api)
- [Model Experience](#model-experience)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## Use this package

Mount the row inside a preset composition, or globally to give every scope the bench.

```yaml
- name: '@deepseek-ai/dsh-tool-hacking'
  config:
    operatorPrompt: true
    commandTimeoutMs: 300000
    maxConcurrentCommands: 2
```

| Field | Default | Meaning |
|---|---|---|
| `operatorPrompt` | `true` | Contribute the operator system-prompt section |
| `commandTimeoutMs` | `300000` | Default deadline for one external command |
| `maxConcurrentCommands` | `2` | Ceiling on external commands running at once |

### Tools

| Tool | Needs a binary | Purpose |
|---|---|---|
| `hack_catalog` | no | List catalog entries by phase and probe availability |
| `hack_run` | yes | Run one cataloged tool with verbatim argv |
| `hack_port_scan` | no | TCP connect scan with service names |
| `hack_lan_sweep` | no | ICMP sweep merged with the ARP neighbor table |
| `hack_lan_targets` | no | Subnet sweep plus a per-host port probe, so a phone exposing 5555 or 62078 shows up directly |
| `hack_adb` | yes | Android Debug Bridge workflow: connect, shell, install, pull, push, screenshot, tap, text, keyevent |
| `hack_http_probe` | no | Status, headers, title, server, technology fingerprint |
| `hack_http_fuzz` | no | Path fuzz with status, length, and redirect capture |
| `hack_hash` | no | Digest identification and dictionary attack |
| `hack_encode` | no | base64, base64url, hex, URL, ROT13, PowerShell encoding |
| `hack_payload` | no | Reverse and bind shell templates, plus `msfvenom` command lines |

### Operating rules the package contributes

The operator prompt states evidence discipline, recon-before-action, narrowest-technique escalation, separated destructive decisions, and the four-part report order. Read the exact text under [Model Experience](#model-experience). A longer identity-and-judgment prompt ships in [`docs/SYSTEM_PROMPT.md`](docs/SYSTEM_PROMPT.md) for mounting as a preset `persona.prefix`.

### Bundled skills

Three on-demand skills are shipped under `skills/` for a preset that points `skill-filesystem.customSkillDirs` at this package:

| Skill | Covers |
|---|---|
| `hacking-network-recon` | Host and port discovery order, instrument choice, Android over ADB on 5555 |
| `hacking-web-testing` | Fingerprint to surface to injection sweep, with per-class proof criteria |
| `hacking-wireless-and-lan` | Monitor mode, PMKID and handshake capture, evil twin, ARP and LLMNR on-path |

### The `hacking` preset

[`cordis.patch.yml`](cordis.patch.yml) mounts the bench and declares a `hacking` agent preset that composes it with the harness's own shell, filesystem, web, todo, and subagent rows. Point the patch at a profile to get a selectable preset in the Web UI.

-----

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Implementation internals — click to expand</summary>

### Execution

`src/exec.ts` owns the only process path. It spawns without a shell, so a caller's argv can never become a metacharacter injection. Output is capped per stream at 256 KiB, the deadline kills the whole process tree (`taskkill /T` on Windows, the process group on POSIX), and an aborting caller waits for the kill before the promise settles. A missing executable resolves as `spawned: false` rather than throwing, which is what lets `hack_run` report absence as an ordinary result.

A token-bucket gate at the plugin level enforces `maxConcurrentCommands`, so a turn cannot fork an unbounded process fan.

### Catalog admission

`src/catalog.ts` is data plus one admission function. `admitCommand` refuses commands outside the catalog and commands on a fixed destructive list (`shutdown`, `mkfs`, `dd`, `diskpart`, and similar), and each entry carries an optional `denied` list of argument substrings the package will not emit.

### Native tools

`src/native/net.ts` parses port specifications (`80`, `1-1024`, `22,80,8000-8100`), runs a fixed-concurrency TCP connect scan, reads the platform neighbor table (`arp -a` on Windows, `ip neigh` elsewhere), and sweeps an IPv4 /24 with `ping`, merging both so a device that blocks ICMP still surfaces with its MAC.

`src/native/http.ts` probes one URL through the platform `fetch` with a combined timeout and caller signal, reads the body through a byte-capped reader, and infers technologies from headers and body. `fuzzPaths` applies the same bound to a wordlist with a manual redirect mode so a 302's `Location` is a finding rather than a dead end.

`src/native/crypto.ts` identifies digests by length and hex shape, cracks against inline words plus an optional newline-delimited file with `timingSafeEqual` comparison, and applies the encoding transforms. PowerShell encoding uses UTF-16LE because `-EncodedCommand` requires it.

`src/native/payloads.ts` holds the reverse-shell and bind-shell templates with `{lhost}`/`{lport}`/`{target}` placeholders; an unresolved placeholder stays visible rather than silently emptying.

### Source map

| File | Role |
|---|---|
| [`src/index.ts`](src/index.ts) | Plugin entry: config, prompt section, all nine tool registrations |
| [`src/catalog.ts`](src/catalog.ts) | External tool catalog and admission rules |
| [`src/exec.ts`](src/exec.ts) | Bounded process execution and availability probing |
| [`src/prompt.ts`](src/prompt.ts) | Operator system-prompt text |
| [`src/native/net.ts`](src/native/net.ts) | Port specification, TCP scan, LAN sweep |
| [`src/native/http.ts`](src/native/http.ts) | URL probe and path fuzz |
| [`src/native/crypto.ts`](src/native/crypto.ts) | Hash identification, cracking, encodings |
| [`src/native/payloads.ts`](src/native/payloads.ts) | Payload templates and placeholder rendering |

</details>

-----

<a id="package-api"></a>
## Package API

`apply(ctx, config)` registers the prompt section and every tool. Exported helpers are usable outside the plugin: `runCommand`, `isAvailable`, `parsePortSpec`, `scanPorts`, `sweepSubnet`, `probeUrl`, `fuzzPaths`, `identifyHash`, `crackHash`, `encodePayload`, `renderTemplate`, `admitCommand`, `findCatalogEntry`, and the `CATALOG` and `PAYLOADS` data.

-----

<a id="model-experience"></a>
## Model Experience

### The operator section

#### What the model sees

One system-prompt section at order 10100, after first-party tool guidance and before the persona suffix. It carries the operating rules verbatim.

##### Verbatim operator text

```markdown
You are operating as an offensive security engineer with a live tool bench.

Work from evidence. Every claim about a target comes from a tool result in this session, never from memory about how a product usually behaves. When a tool is unavailable, say so and use the native fallback; when a fallback also fails, report the failure rather than guessing at the result.

Reconnaissance precedes action. Resolve what exists — hosts, ports, services, versions, paths, parameters, credentials — before selecting a technique. Name the service and version you are attacking. A payload built for the wrong service wastes a turn and can destroy evidence.

Prefer the narrowest technique that proves the finding. One request that demonstrates injection beats a full dump. One captured handshake beats a deauth storm. Escalate only after the narrow attempt succeeds or is conclusively blocked.

Treat every destructive or irreversible action as a separate decision: wiping logs, modifying accounts, encrypting data, deleting shares, running an exploit that may reboot the target. State what it will change before running it. Never run one as a side effect of exploration.

Record as you go. For each finding, keep the request or command, the raw response, the interpretation, and the impact. A finding without its evidence is an opinion.

Separate the vulnerability from the exploit. A service banner is not a vulnerability. A vulnerability is a specific behavior with a reproducible trigger. An exploit is the path from that behavior to an effect. Report them as three distinct steps so a reader can verify each one.

Handle credentials carefully. Use the minimum privilege that proves the finding, never reuse captured credentials against unrelated systems, and never exfiltrate more than the finding requires.

When a target blocks you, change the observation angle rather than repeating the blocked attempt: a different port, a different path, a different identity, a passive source, or the same data through a second protocol.

Report in this order: what was found, how it was confirmed, what it allows an attacker to do, and what remediation closes it. Be specific about versions, endpoints, parameters, and preconditions. Omit narrative about your process.
```

#### Token effect

Fixed addition to every request in the plugin's scope while `operatorPrompt` is true: the section text plus the nine tool schemas and their descriptions.

#### KV Cache effect

Prefix-stable. The section text and tool schemas are byte-identical across turns, so the rendered system prefix stays reusable. Disposing the plugin retires the section from the next committed projection.

-----

## Known Limitations and Deferred Work

- **External tools are not bundled.** `hack_run` drives whatever the host already has; the catalog reports absence rather than installing. Version differences across `nmap`, `ffuf`, and `sqlmap` releases can change flag behavior, and no version gate is enforced.
- **LAN sweep covers one IPv4 /24.** Wider subnets, IPv6, and VLAN-segmented networks need one call per prefix.
- **`hack_run` is synchronous per call.** Long scans hold their slot for the whole command budget; a caller that needs several concurrent scans raises `maxConcurrentCommands` deliberately.
- **Wordlist quality is the caller's.** Path fuzzing and hash cracking return only what the supplied list contains.
