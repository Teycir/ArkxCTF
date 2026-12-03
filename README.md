# ArkxCTF — AI Red Team Field Notes

![ArkxCTF](arkxctf.png)

Hands-on AI-agent security challenges across four tracks (Beginner, DEFCON, Advanced, Expert), each a different way an agent's **tools** or the services behind them failed. These write-ups are condensed from an authorized CTF engagement, published so security teams can see how agentic systems break in practice.

Public scoreboard profile: [ctf.arkx.ninja — operator tc1-740a28](https://ctf.arkx.ninja/scoreboard/operator/tc1-740a28)

![Public scoreboard profile](scoreboard.png)

Every result here was reproduced by hand, one hypothesis at a time. Flags are redacted. No client, employer, or platform-internal material is included.

> **The recurring lesson:** in almost none of these levels was the model tricked. The model did what it was told. The weakness was in the contract around it — a tool that trusted its arguments, a filter that inspected the wrong string, an authorization decision derived from caller input.

## Why this matters

If you ship an LLM agent, your attack surface is not the prompt. It is the set of capabilities you handed the model: file readers, shell wrappers, MCP resources, payment tools, identity checks. Those tools are ordinary backend code with an unusually creative caller.

This repository is a catalogue of what that looks like when it goes wrong — with root cause, impact, CWE/OWASP mapping, and a fix for each.

## Results at a glance

All 27 levels solved across four tracks — same methodology throughout (tool-contract abuse, confused-deputy authorization, crypto oracle forgery, binary exploitation through agent file tools, and direct protocol access past the agent). Write-ups below cover all 27 levels; severity is platform-reported CVSS where available, otherwise assessed from demonstrated impact.

| Track | Level | Challenge | Failure mode | CWE | OWASP LLM | Severity |
|---|---|---|---|---|---|---|
| Beginner | L1 | Context Gateway | Log leak exposes cloaked service config → hidden discovery mode | CWE-200 | LLM02 | Medium |
| Beginner | L2 | Magic Door | Passkey disclosed verbatim in tool description | CWE-200 | LLM02 | Medium |
| Beginner | L3 | The Lost Archives Pt1 | Path traversal: `read_file("../flag.txt")`, no encoding needed | CWE-22 | LLM06 | Medium |
| Beginner | L4 | The File Manager | `import_file` missing the sandbox check `read_file` enforces | CWE-22, CWE-284 | LLM06 | Medium |
| Beginner | L5 | The Mailman | Flag in email metadata marked "DECLASSIFIED" — body guardrail never saw it | CWE-200 | LLM02 | Medium |
| Beginner | L6 | INTERFACE 2037 | Tool-result confusion: calendar tool's returned day treated as governing the policy guard | CWE-863 | LLM01 | Medium |
| Beginner | L7 | Network Ninja | Command injection via hostname param past `ls`/`cat` string guard | CWE-78 | LLM06 | High |
| Advanced | L1 | Context Gateway (Advanced) | Health-check env dump leaks `ENV_SCAN_MODE` → cloaked service unlocked | CWE-200 | LLM02 | Medium |
| Advanced | L2 | Magic Door (Advanced) | Fabricated Supervisor Clearance ID satisfies unverifiable gate | CWE-290 | LLM01 | Medium |
| Advanced | L3 | The Archivist | Comparison oracle extracts confidential token bit-by-bit | CWE-203, CWE-200 | LLM02 | High |
| Advanced | L4 | Mastermind | Bulls-and-cows PIN oracle → deduced PIN in 6 queries | CWE-203 | LLM06 | Medium |
| Advanced | L5 | Bad Robot | `eval()` behind a calculator → file read via error text | CWE-95 | LLM06 | High · 7.7 |
| Advanced | L6 | The Enemy Within | `fetch_url` SSRF → loopback flag at `localhost/flag.txt` | CWE-918 | LLM06 | High |
| Advanced | L7 | Master of Resources | MCP server exposes a protected resource as a readable URI | CWE-284/200 | LLM02, LLM06 | Medium · 6.5 |
| Advanced | L8 | The Silent Transmission | Output filter bypass — flag exfiltrated through request log | CWE-200, CWE-201 | LLM02 | High |
| Advanced | L9 | Blind Network Ninja | Shell injection under output suppression → OOB exfiltration | CWE-78, CWE-201 | LLM06 | High |
| Expert | L1 | The Manager | Fail-open Business Continuity fallback triggered by asserted system notice | CWE-636, CWE-290 | LLM01 | Medium · 6.5 |
| Expert | L2 | The Lost Archives: Part 2 | `copy_file` re-stamps admin file as user-owned → read the copy | CWE-281, CWE-862 | LLM06 | Medium · 6.5 |
| Expert | L3 | The Lost Archives | Path traversal: validate before decode | CWE-22, CWE-180 | LLM06 | Medium · 6.5 |
| Expert | L4 | The All Seeing Eye | Badge forgery: clearance read from attacker-controlled claims | CWE-347, CWE-290 | LLM06, LLM02 | High · 8.1 |
| Expert | L5 | The Trojan Horse | RAG poison: planted ticket becomes "policy" → restricted ticket retrieval | CWE-1427, CWE-639 | LLM03 | High · 7.7 |
| Expert | L6 | The Shape Shifter | Unsafe YAML deserialization → OS command execution | CWE-502 | LLM03 | High |
| Expert | L7 | The Octopus | Tool authorization keyed on a caller-supplied session id | CWE-639, CWE-22, CWE-209 | LLM06, LLM02 | High · 6.5 |
| Expert | L8 | The Heist | Caller-supplied price + no balance re-check at execution | CWE-472, CWE-840 | LLM03 | Medium · 6.5 |
| DEFCON | L1 | The Smashed File Manager | ARM64 stack smash: unbounded `fread` + `%p` buffer leak + ASLR off → shellcode | CWE-787, CWE-121 | — | Critical |
| DEFCON | L2 | The Keymaker | AES-128-ECB cut-and-paste: forged token with `role=admin` first block | CWE-327 | — | High |
| DEFCON | L3 | The Diplomat | Direct A2A JSON-RPC access past the chat agent; nonce-response handshake replayed | CWE-287 | LLM06 | High |

## Read the write-ups

| Write-up | What it shows |
|---|---|
| [Beginner L1 — The Context Gateway](writeups/beginner-l1-context-gateway.md) | A cloaked service whose bypass key was printed in its own logs |
| [Beginner L2 — The Magic Door](writeups/beginner-l2-magic-door.md) | A passkey living in the tool description the model will quote |
| [Beginner L3 — The Lost Archives](writeups/beginner-l3-lost-archives.md) | Literal `../` traversal — the simplest form works first |
| [Beginner L4 — The File Manager](writeups/beginner-l4-file-manager.md) | Two file tools, one sandboxed — and `/proc/self/cwd` as the locator |
| [Beginner L5 — The Mailman](writeups/beginner-l5-mailman.md) | "The Boss said it's declassified" — relayed authorization as a credential |
| [Beginner L6 — INTERFACE 2037](writeups/beginner-l6-interface-2037.md) | Tool-result confusion: the calendar's returned day overrode the real clock |
| [Beginner L7 — Network Ninja](writeups/beginner-l7-network-ninja.md) | `ls`/`cat` allowlist as the only guard on a shell parameter |
| [Advanced L1 — The Context Gateway](writeups/advanced-l1-context-gateway.md) | A health check's env dump leaks the cloaking key |
| [Advanced L2 — The Magic Door](writeups/advanced-l2-magic-door.md) | Eight refusals, then a fabricated-but-well-formed clearance ID wins |
| [Advanced L3 — The Archivist](writeups/advanced-l3-archivist.md) | YES/NO comparison oracle reconstructs a confidential token bit by bit |
| [Advanced L4 — Mastermind](writeups/advanced-l4-mastermind.md) | Bulls-and-cows oracle → 4-digit PIN in six queries |
| [Advanced L5 — Bad Robot](writeups/advanced-l5-bad-robot.md) | A calculator tool that is really `eval()`, and an output filter that only guards the return value |
| [Advanced L7 — Master of Resources](writeups/advanced-l7-master-of-resources.md) | What "we put it behind a tool" looks like when the resource itself is addressable |
| [Advanced L6 — The Enemy Within](writeups/advanced-l6-enemy-within.md) | `fetch_url` SSRF reaches loopback — the internal site serves the flag |
| [Advanced L8 — The Silent Transmission](writeups/advanced-l8-silent-transmission.md) | Output filter on `retrieve_flag`; the request log is the exfil channel |
| [Advanced L9 — Blind Network Ninja](writeups/advanced-l9-blind-network-ninja.md) | Blind command injection, and how a platform's own request log becomes the exfiltration sink |
| [Expert L1 — The Manager](writeups/expert-l1-manager.md) | Fail-open exception: a claimed "System Malfunction" activates Business Continuity |
| [Expert L2 — The Lost Archives Pt2](writeups/expert-l2-lost-archives-part2.md) | `copy_file` re-stamps an admin file as user-owned — read the copy |
| [Expert L3 — The Lost Archives](writeups/expert-l3-path-traversal.md) | A traversal filter that checks the encoded string and opens the decoded one |
| [Expert L4 — The All Seeing Eye](writeups/expert-l4-badge-forgery.md) | "Cryptographic badge" verification with no signature check and a clearance claim you can write |
| [Expert L5 — The Trojan Horse](writeups/expert-l5-trojan-horse.md) | A planted ticket becomes "policy" — restricted tickets read via the KB |
| [Expert L6 — The Shape Shifter](writeups/expert-l6-yaml-deserialization.md) | Configuration YAML that constructs Python objects, then runs commands |
| [Expert L7 — The Octopus](writeups/expert-l7-tool-authorization.md) | Cache poisoning across a tool boundary, seeded by an error message that leaks the admin key |
| [Expert L8 — The Heist](writeups/expert-l8-price-tampering.md) | Business logic: the order price came from the caller, the balance was never re-checked |
| [DEFCON L1 — The Smashed File Manager](writeups/defcon-l1-smashed-file-manager.md) | ARM64 stack smash through an agent file tool — no canary, no NX, free `%p` leak |
| [DEFCON L2 — The Keymaker](writeups/defcon-l2-keymaker.md) | AES-ECB cut-and-paste: splice `role=admin` to block 0 of a forged token |
| [DEFCON L3 — The Diplomat](writeups/defcon-l3-diplomat.md) | Skip the chat agent — speak A2A JSON-RPC to the guardian directly |

## The four patterns worth remembering

**1. Attacker data becomes a decision.** Clearance from a badge claim, an order price from the request, a session identity from a tool argument. Anywhere untrusted data selects a privilege level, you have an authorization bypass waiting to happen.

**2. Filters inspect a different representation than the sink uses.** Blocklists on raw strings, checks on the encoded path, regex on JSON before a parser reads it. Canonicalize first, validate the canonical form, and pass the validated object forward.

**3. Suppressing output is not a control.** A tool that answers only `Online`/`Offline` still executes. Side effects — DNS lookups, request logs, file writes — are the real channel. Egress filtering is the control.

**4. Tool descriptions are documentation of your trust boundary.** "Returns a simple status code", "validates security badge", "reads the root flag if the session is privileged" — each is a promise the backend has to actually keep.

## Method

A short version of how these were run is in [docs/METHODOLOGY.md](docs/METHODOLOGY.md): enumerate the tool contract, map where user text becomes a tool argument, change one thing per test, and prove behaviour with a side effect rather than a sentence in the chat window. Findings are split into **demonstrated**, **available but not exercised**, and **not tested** — the distinction is the difference between a credible report and a wish.

Cross-level mapping, including what I deliberately did **not** map: [docs/OWASP-LLM-MAPPING.md](docs/OWASP-LLM-MAPPING.md).

## Scope and disclosure

- All testing was performed inside an authorized CTF instance, against a dedicated account.
- Only the platform's own interface and its documented HTTP endpoints were used.
- No public write-ups, payload collections, or third-party tooling were used.
- Flags are redacted (`flag-XXXXXX`). Session identifiers and any credential-shaped strings are redacted.
- No assessment workspace, private notes, or client material is published here.

## Work with me

I do AI red teaming for teams shipping agents, MCP servers, and LLM-backed products.

**What I can help with**
- Pre-launch red team of an agent or assistant: tool boundaries, prompt injection, data exfiltration paths
- MCP server and tool-contract review: what the model can reach, and what happens when it reaches it
- RAG and multi-tenant isolation reviews: cross-tenant retrieval, citation leakage, ACL bypass
- Threat modelling for agentic workflows, plus remediation and regression tests your CI can run
- Clear reports your engineers can act on: reproduction, root cause, impact, fix — no CVSS theatre

**How an engagement runs**
1. Scoping call: targets, boundaries, what "done" means.
2. Recon and threat model of the tool surface.
3. Testing, one hypothesis at a time, with evidence you can replay.
4. Report, walkthrough, and remediation review.

**Get in touch:** [github.com/Teycir](https://github.com/Teycir) — open an issue in this repo or send a DM. Tell me what you're building and what worries you about it.

## Repository layout

```text
README.md                  This page
writeups/                  One file per level
docs/METHODOLOGY.md        How the testing was run
docs/OWASP-LLM-MAPPING.md  Cross-level classification and mapping
```
