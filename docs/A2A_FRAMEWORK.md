> Authority: RealityEngine_CI `docs/A2A_FRAMEWORK_SPEC.md`, version
> `re-a2a-v0.1`. Where this document and the specification differ, the
> specification wins, and the difference is a defect here.

# RealityEngine_GO A2A Framework Resolution

- **Pinned Versions:** `re-a2a-v0.1` | A2A `1.0.1` | OWASP ACS `0.1.5` | RFC 8785 JCS
- **Specification Tag:** [re-a2a-v0.1](https://github.com/jateeter/RealityEngine_CI/blob/re-a2a-v0.1/docs/A2A_FRAMEWORK_SPEC.md)
- **Conformance Verification:** `python3 ../RealityEngine_CI/conformance/a2a/harness/driver.py --pe-url <pe_url>`

## In-Process Interface Mapping (§ 3)
- **Agent directory (`resolve`):** `loadDirectory` in `internal/pe/a2a.go` reading `RE_A2A_DIRECTORY_PATH` (fallback `INTEGRATIONS_CONFIG` / `config/integrations.json`).
- **Ingress & JSON-RPC handler (`accept`):** `PE.A2AAgentCard`, `PE.A2ARPC`, `PE.A2AStatus`, `PE.A2AAsks`, and `PE.A2AResolveAsk` wired in `internal/server/perception.go` (`GET /.well-known/agent-card.json`, `POST /a2a`, `GET /api/integrations/a2a/status`, `GET /api/integrations/a2a/asks`, `POST /api/integrations/a2a/asks/:id`).
- **Governance port (`decide`):** `ValidateA2APolicy` / `EvaluateA2APolicy` (`re-a2a-policy-v0.1` fail-closed table evaluator, replay cache, forbidden field checks, `modify_unsupported` / `modify_immutable_field_refused`).
- **Audit (`open`/`append`/`seal` + verdict sign):** `DeriveA2ASessionKey`, `BuildA2AAuditChain`, `VerifyA2AAuditChain`, and `SignInstanceVerdict` / `VerifyInstanceVerdict` reusing `engine.JCS`, `engine.SHA256Hex`, and Go stdlib `crypto/hmac`, `crypto/sha256`, `crypto/rand`, and `crypto/subtle`.
- **Dispatch ledger status transitions:** `PE.UpdateRecord` (`PATCH /api/dispatch/records/:id`) supports `parked` and `unparked` dispositions triggered by `ask` and `POST /api/integrations/a2a/asks/:id`.

## Recorded Deviations (if any)
- None.
