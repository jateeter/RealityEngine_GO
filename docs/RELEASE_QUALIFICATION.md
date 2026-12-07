# RealityEngine_GO Release Qualification Status

This document records the build, conformance validation, transport posture, and remaining suite-level release prerequisites for the Go Reality Engine and Perception Engine pair (`RealityEngine_GO#1`, `#2`, `#9`, `#14`, and `RealityEngine_CI#838`).

## Role & Quorum Contract

Under `RealityEngine_CI/docs/QUORUM_CONTRACT.md`, C++, Common Lisp, and Scala are the three quorum voters. `RealityEngine_GO` is a **non-voting conformance follower**: shipping Go artifacts does not admit Go to voting membership, and Go must agree with unanimous voter consensus on qualifying runs (`RealityEngine_CI#842`).

## Surface Coverage

- See `conformance/SURFACE_STATUS.md`: **162 of 162** `SURFACE_SPEC.md` routes are implemented (`GET /`, `GET /api/health`, `/api/machines*`, `/api/perceive`, `/api/engine/*`, `/api/klines*`, `/api/runtime/*`, PE routes, and SSE/WS endpoints).
- K-line stores open on demand after corpus load (owner ruling 2026-12-02; `#53`).
- `re-a2a-v0.1` A2A Framework K2/K4–K11 (`#60`, `#61`, `#62`) and `CI#929` instance verdict signing are implemented in `internal/pe/`.

## Reproducible Validation Tiers

Local execution is gated via `scripts/validate.sh` (hosted CI in `RealityEngine_GO` remains GitGuardian-only per owner ruling 2026-11-22; R2/R3 integrated verification runs from `RealityEngine_CI`):

```bash
# R0: formatting, vet, race detector unit tests, and binaries
bash scripts/validate.sh r0

# R1: surface spec conformance + HTTP corpus replay (ratcheted by conformance/known-failures.json)
bash scripts/validate.sh r1
```

Exit code `3` indicates an unavailable tier input (e.g. absent `RE_MACHINES_DIR`) and is never reported as a pass.

## Transport & Packaging Status

- Fixed release follower ports: `7100` (PE) / `7101` (RE) in `RealityEngine_CI/release/images.json` (`re-go`) and `docker/go/Dockerfile`, with `5850` / `5851` reserved for fixed-port native fallback.
- Under `RE_TLS=on`, Go listeners bind `127.0.0.1` behind `scripts/lib/tls_front.py` (`go-re-pe` compliant on native & docker lanes; `go-front-to-go` recorded accepted deficiency in `RealityEngine_CI/config/transport-inventory.json`).

## Suite Certification Remaining (Non-Local Prerequisites)

1. Execute full candidate live release cut & clean-Mac E1–E3 install verification (`go:1` + `rust:1`) via `RealityEngine_CI` (`CI#838`, `GO#14`).
2. Record three-voter live R2 comparison (`scripts/follower-conformance.sh --follower go`) and release manifest provenance from a certifying run.
