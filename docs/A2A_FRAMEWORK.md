> Authority: RealityEngine_CI `docs/A2A_FRAMEWORK_SPEC.md`, version
> `re-a2a-v0.1`. Where this document and the specification differ, the
> specification wins, and the difference is a defect here.

# RealityEngine_GO A2A Framework Resolution

- **Pinned Versions:** `re-a2a-v0.1` | A2A `1.0.1` | OWASP ACS `0.1.5` | RFC 8785 JCS
- **Specification Tag:** [re-a2a-v0.1](https://github.com/jateeter/RealityEngine_CI/blob/re-a2a-v0.1/docs/A2A_FRAMEWORK_SPEC.md)
- **Conformance Verification:** `python3 ../RealityEngine_CI/conformance/a2a/harness/driver.py --pe-url <pe_url>`

## In-Process Interface Mapping (§ 3)
- **Agent directory (`resolve`):** `loadDirectory` / `resolveAgent` in `internal/pe/a2a.go` reading `a2a.agents`, `a2aAgents`, and `integrations[]` from `RE_A2A_DIRECTORY_PATH` (fallback `INTEGRATIONS_CONFIG` / `config/integrations.json`).
- **Outbound dispatch & boundary mTLS (`dispatchA2A`):** `a2aService.dispatchA2A` evaluates `steps/agentTrigger` (parking on `ask`), sends JSON-RPC `message/send` with deterministic `messageId` over TLS 1.3 mTLS (`lanetls.FromEnvironment` client config, failing closed with `tls_profile_violation` on plaintext HTTP when `RE_TLS=on` or `mtls=true`), maps task states (`delivered`/`parked`/`failed`), and records K8 audit entries.
- **Ingress & JSON-RPC handler (`accept`):** `PE.A2AAgentCard`, `PE.A2ARPC` (`SendMessage`/`GetTask`/`CancelTask` aliases, K3 §6.5 frame profile validation, `steps/memoryStore` commit gating), `PE.A2AStatus` (exposing `directory.agents`, `telemetry`, `agbom`), `PE.A2AAsks`, and `PE.A2AResolveAsk` wired in `internal/server/perception.go`.
- **Governance & MCP hooks (`decide`, `wrapMCPCall`):** `ValidateA2APolicy` / `EvaluateA2APolicy` (`re-a2a-policy-v0.1` fail-closed table evaluator, replay cache, forbidden field checks, `modify_unsupported` / `modify_immutable_field_refused`, plus `protocols/MCP/*` hooks enforced via `wrapMCPCall`).
- **Audit (`open`/`append`/`seal` + verdict sign):** `DeriveA2ASessionKey`, `BuildA2AAuditChain`, `VerifyA2AAuditChain`, and `SignInstanceVerdict` / `VerifyInstanceVerdict` reusing `engine.JCS`, `engine.SHA256Hex`, and Go stdlib `crypto/hmac`, `crypto/sha256`, `crypto/rand`, and `crypto/subtle`.
- **Dispatch ledger status transitions:** `PE.UpdateRecord` (`PATCH /api/dispatch/records/:id`) supports `parked` and `unparked` dispositions triggered by `ask` and `POST /api/integrations/a2a/asks/:id`.

## Recorded Deviations (if any)
- None.
