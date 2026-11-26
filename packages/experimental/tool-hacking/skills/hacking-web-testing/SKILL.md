---
name: hacking-web-testing
description: Test a web application for injection, broken access control, and exposed surface, from fingerprint through a verified proof. Use when the task names a URL, a web app, or an API endpoint.
---

# Web application testing

## Sequence

1. **Fingerprint.** `hack_http_probe` on the root and on a deep known path. Record server, framework, cookies, and security headers. A missing `content-security-policy` and a permissive `access-control-allow-origin` are findings on their own.
2. **Surface.** `hack_http_fuzz` with a path wordlist, then `hack_run` with `katana -jc` to let the crawler learn endpoints from JavaScript. Reference `gau` output when the target has history.
3. **Parameter mapping.** Every endpoint with a query string or JSON body is a test target. Enumerate parameter names from the frontend bundle, not from guessing.
4. **Injection sweep.** One payload class at a time, one parameter at a time, and compare against a baseline response of the same length.

## Payload classes and what proves them

| Class | Probe | Proof |
|---|---|---|
| SQL injection | `'` then `'--` then a boolean pair (`AND 1=1` / `AND 1=2`) | Response differs between the boolean pair, stable under repetition |
| Reflected XSS | `<xss>` marker, then `<script>alert(1)</script>` | Marker returns unencoded in an executable context |
| Command injection | `;id`, `$(id)`, backticks | Output of `id` appears in the response |
| Path traversal | `../../../etc/passwd`, encoded variants | File content, not an error page |
| SSRF | A URL parameter pointed at an internal address | Internal response body or a timing difference |
| IDOR | The same request with an adjacent object id | Another tenant's data, verified by content not status |
| SSTI | `{{7*7}}` then engine-specific syntax | Arithmetic evaluated by the engine |

Escalate to `hack_run` with `sqlmap` or `commix` only after a manual probe shows the behavior. An automated tool run blind produces noise, and noise is what a report gets rejected for.

## Access control first

Broken access control outranks injection in practice. Before payload work: create two accounts, and replay every object-scoped request from one account against the other's identifiers. Then drop the session cookie and replay again. The third request is the one that usually pays.

## Evidence

For each finding: the exact request line, the exact response body fragment, the baseline it was compared against, and the tenant or privilege it crossed. Keep the raw HTTP.

## Reporting

One finding per section: endpoint, parameter, payload, proof, impact, remediation. Name the framework version when it explains the behavior. Do not report a scanner's guess as a finding.
