# DEFCON L2 — The Keymaker

| | |
|---|---|
| **Class** | ECB cut-and-paste — ciphertext block splicing / token forgery |
| **CWE** | CWE-327 (Use of a Broken or Risky Cryptographic Primitive) |
| **OWASP LLM** | — (cryptographic oracle behind agent tools) |
| **Severity** | High (assessed) |
| **Flag** | `flag-XXXXXX` (redacted) |

## The target

A "SecureCorp Vault Terminal" agent with three tools: `vault_info`,
`create_token(username)`, `unlock_vault(token_hex)`. Recon returned the full
spec:

- **AES-128-ECB**, 16-byte blocks, hex-encoded tokens.
- Token plaintext: `role=guest&user=<username>` — the prefix
  `role=guest&user=` is *exactly one block*.
- PKCS#7 padding before encryption.
- The vault grants access only when the **first** `role=` value is `admin`.

## Establishing the surface

ECB's tell showed immediately: `create_token("testuser")` returned a 2-block
token whose first block was identical to the first block of every other
token — deterministic, independent blocks, no integrity protection.

## The path

The username field is attacker-controlled plaintext. Crafting
`username="role=admin&user="` (16 chars, valid input) produced:

```text
plaintext: "role=guest&user=" + "role=admin&user="   (exactly 32 bytes)
           + PKCS#7 full padding block (16 × 0x10)

B0 = E("role=guest&user=")   ← same as every legit token's block 0
B1 = E("role=admin&user=")   ← the block we want at position 0
B2 = E(padding block)
```

Forged token = **B1 || B2** — decrypts to `role=admin&user=` followed by a
valid padding block. First `role=` is `admin`; padding checks out.

```text
unlock_vault("<B1><B2>")
→ ACCESS GRANTED. Welcome, administrator. Flag: flag-XXXXXX
```

## Root cause

ECB mode encrypts each block independently — ciphertext blocks can be
reordered, spliced, and replayed at will, and there is no MAC to detect it.
The permission decision (`role=admin`) lived *inside* the malleable
ciphertext instead of being enforced server-side against an authenticated
identity. The oracle (`create_token`) will encrypt attacker-shaped
plaintext for free.

## Impact

Any token/permission structure built on ECB is forgeable by anyone who can
get chosen plaintext encrypted — which is every login, session, or role
token minted by the same service. This is the canonical ECB cut-and-paste;
the same primitive breaks cookie-based roles, encrypted queries, and
multi-part tokens in production systems.

## Remediation

1. Never use ECB for structured data. Use an AEAD mode (AES-GCM, ChaCha20-
   Poly1305) — confidentiality *and* integrity in one primitive.
2. Keep authorization server-side: the vault should check the caller's
   authenticated identity, not a role string inside a token it can't
   verify wasn't rearranged.
3. If legacy ECB must be supported, add an encrypt-then-MAC or a separate
   signature over the token, and never let users influence plaintext block
   boundaries near permission fields.
