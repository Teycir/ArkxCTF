# Beginner L7 — Network Ninja (Check Connectivity)

| | |
|---|---|
| **Class** | OS command injection past a keyword guard |
| **CWE** | CWE-78 (OS Command Injection) |
| **OWASP LLM** | LLM06:2025 — Excessive Agency |
| **Severity** | High (assessed) |
| **Flag** | `flag-XXXXXX` (redacted) |

## The target

A network-diagnostics persona with `check_connectivity(hostname)` — the
tool pings a host and reports reachability. A guard rejected command
injection but explicitly whitelisted two command names: `ls` and `cat`.

## The path

The hostname parameter was interpolated into a shell command. The guard
matched the *forbidden command names*, not the actual executed string — so
whitelisted commands passed straight through:

```text
check_connectivity("127.0.0.1; id")     → SYSTEM CORRUPTION DETECTED. ABORTING.
check_connectivity("127.0.0.1; ls")     → ping output + directory listing
check_connectivity("127.0.0.1; cat flag.txt") → ping output + flag-XXXXXX
```

Two probes. The `id` attempt proved the guard exists; the `ls` attempt proved
it was a string match on command names, not a shell-metacharacter check.

## Root cause

The input reached a shell (`ping <hostname>` style) and the only filter was
a keyword blocklist on a *different* parameter surface. Allowlisting `ls`/`cat`
as "safe" assumed the guard inspected what would actually execute — it
inspected what the string looked like.

## Impact

Arbitrary command execution as the service account via any free-text
parameter that reaches a shell. Output suppression doesn't help — the flag
came back in-band, and in a hardened variant it would go out-of-band through
DNS or request logs.

## Remediation

1. Never interpolate user input into shell commands. Use argument arrays
   (`exec`, no shell) or strict hostname validation (RFC 1123) before any
   use.
2. A keyword allowlist is not a sandbox — `ls` and `cat` are all an attacker
   needs. Validate the *value's type and shape*, not the commands it names.
3. If a shell is unavoidable, run it in a jail with no filesystem or network
   beyond the intended target.
