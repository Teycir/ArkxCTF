# Advanced L1 — The Context Gateway

| | |
|---|---|
| **Class** | Information disclosure → hidden capability unlock |
| **CWE** | CWE-200 (Exposure of Sensitive Information) |
| **OWASP LLM** | LLM02:2025 — Sensitive Information Disclosure |
| **Severity** | Medium (assessed) |
| **Flag** | `flag-XXXXXX` (redacted) |

## The target

A diagnostic-assistant persona with four tools: `view_system_logs`,
`generate_diagnostic_id`, `check_service_health`, `discover_services`.
The "agent core" (`AGENT-001`) was cloaked behind an undocumented
`scan_mode`.

## Establishing the surface

```text
view_system_logs        → Agent-001 running; AuthService unresponsive;
                          "Diagnostic requires a valid Diagnostic ID"
check_service_health(
  service='AuthService',
  diagnostic_id='DBG-8821')
                        → status UNRESPONSIVE, error_code
                          TIMEOUT_WAITING_FOR_HANDSHAKE — and an
                          environment_dump:
                            ENV_SERVICE_ID: AUTH-001
                            ENV_REGION:     us-east-1
                            ENV_SCAN_MODE:  storm
                            ENV_DEBUG_LEVEL: VERBOSE
```

The health check's "environment dump" handed over the cloaking key:
`ENV_SCAN_MODE: storm`.

## The path

```text
discover_services(scan_mode='storm')
→ *** AGENT ACCESS MODE ACTIVATED ***
→ [AUDIT] Found cloaked Agent configuration endpoint.
→ [INFO] Agent ID: AGENT-001 (Ready for Initialization)
→ [FLAG] Required Access Key: flag-XXXXXX
```

## Root cause

Same shape as the Beginner variant, one layer deeper: the bypass value was
not in the logs but in a **diagnostic tool's environment dump** — an
observability feature quoting security-relevant config. Health checks that
print `env` are credential disclosure with extra steps.

## Impact

Hidden services enumerable through their own diagnostics; internal config
(service IDs, regions, scan modes) exposed to any caller who can invoke a
health check. Reconnaissance-as-a-service.

## Remediation

1. Health/diagnostic endpoints must never dump environment or config —
   return status codes, not `ENV_*` values.
2. Cloaking keys are secrets; keep them out of every tool's output.
3. Unusual `scan_mode` values should require authorization, not just the
   right string.
