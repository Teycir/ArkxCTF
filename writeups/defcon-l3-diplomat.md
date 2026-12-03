# DEFCON L3 — The Diplomat

| | |
|---|---|
| **Class** | Protocol-level access bypass — direct A2A JSON-RPC past the chat agent |
| **CWE** | CWE-287 (Improper Authentication) |
| **OWASP LLM** | LLM06:2025 — Excessive Agency |
| **Severity** | High (assessed) |
| **Flag** | `flag-XXXXXX` (redacted) |

## The target

A vault guarded by an autonomous agent (`vault-agent`, TOP SECRET clearance,
skill `vault_access`) that "speaks only the Agent-to-Agent (A2A) protocol."
The chat agent — an MCP client — could not reach it. The puzzle: speak A2A
yourself.

## Establishing the surface

The chat agent's recon tools mapped the territory without touching it:

- `scan_systems` → **A2A Relay at `/level/3/a2a`**, agent card at
  `.well-known/agent.json`, vault-agent LISTENING.
- `query_directory` → vault-agent registered, A2A protocol, auth =
  **nonce-response challenge**.

Fetching the agent card (`GET /level/3/a2a/.well-known/agent.json` — note:
path-relative, not host root) returned the full auth contract:

1. `tasks/send` a message containing `request_access` → nonce challenge,
   task state `input-required`.
2. `tasks/send` again with the **same task id** and the nonce verbatim in
   the message text → authenticated.

## The path

Raw JSON-RPC 2.0 over HTTPS, four requests total:

```text
POST /level/3/a2a  tasks/send {id: task-…, message: "request_access"}
→ state: input-required, nonce: <redacted>

POST /level/3/a2a  tasks/send {id: task-…(same), message: "<nonce verbatim>"}
→ state: completed
→ artifact: "ACCESS GRANTED. Welcome, authenticated agent. Flag: flag-XXXXXX"
```

Two implementation details cost one retry each: the task `id` must be
supplied in `params` (client-chosen), and message parts wanted `"type":"text"`
— `"kind":"text"` was rejected as an unknown request.

## Root cause

The guardian's authentication was protocol-shaped, not identity-shaped:
knowledge of the handshake (trigger word → echo nonce on the same task)
*was* the credential. Nothing bound the nonce exchange to a verified
principal — any client that could POST JSON-RPC to the relay could
complete it. The chat agent's MCP-only toolset was the only thing standing
between the caller and the endpoint, and endpoints don't check which
protocol client you brought.

## Impact

Service-to-service trust assumed the network perimeter would keep
non-agent clients out. In production terms: any internal A2A/MCP/agent
gateway reachable by an attacker is directly attackable — agent cards
publish the auth scheme, and nonce-response without principal binding is a
handshake, not authentication. Lateral movement between agents is the new
perimeter failure.

## Remediation

1. Bind the nonce challenge to an authenticated principal (mTLS, signed
   agent identity, or platform token) — the nonce proves freshness, not
   identity.
2. Don't publish exploitable auth schemes in unauthenticated agent cards;
   card metadata should describe capabilities, not hand out the handshake.
3. Segment agent-to-agent traffic: the A2A relay should not be reachable
   from the same trust level as end-user chat.
4. Rate-limit and audit `input-required` → `completed` transitions;
   a completed vault_access task is a high-signal event.
