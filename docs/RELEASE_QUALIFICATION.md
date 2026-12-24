# RealityEngine_GO Release Qualification Status

This document records the build, conformance validation, transport posture, and remaining suite-level release prerequisites for the Go Reality Engine and Perception Engine pair (`RealityEngine_GO#1`, `#2`, `#9`, `#14`, and `RealityEngine_CI#838`).

## Role & Quorum Contract

Under `RealityEngine_CI/docs/QUORUM_CONTRACT.md` v2.0, C++, Common Lisp, Scala, Rust and Go are the five quorum voters (owner, 2026-12-09, `RealityEngine_CI#839`). `RealityEngine_GO` was a conformance follower until then; a qualifying run now holds it 5-of-5.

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

- Fixed release ports: `7100` (PE) / `7101` (RE) in `RealityEngine_CI/release/images.json` (`re-go`) and `docker/go/Dockerfile`, with `5850` / `5851` reserved for fixed-port native fallback.
- Under `RE_TLS=on`, Go listeners bind `127.0.0.1` behind `scripts/lib/tls_front.py` (`go-re-pe` compliant on native & docker lanes; `go-front-to-go` recorded accepted deficiency in `RealityEngine_CI/config/transport-inventory.json`).

## Suite Certification Evidence (2026-12-24)

All at CI `c2dcb67`, GO `b085fab`, spec `cpp:1,lsp:1,scala:1,rust:1,go:1`, `RE_TLS=on`, `--no-openclaw`. Full detail is on `GO#14`.

- **Native 5-of-5 regression, `e2native-20261224`:** every stage passes except `healthkit-bridge`, with Go voting. 0 measures where the instances disagree.
- **E1, development form, `e1go-20261224c`:** the `local-containerized` lane with the `re-go` image installed as `go-1`. Every stage passes except `healthkit-bridge`; `sandbox` is skipped (`CI#947`).
  - Getting there needed `RealityEngine_CI#1161`. The container's egress relay must listen before Go starts, or the PE's one boot bootstrap interns no test sources.
- **E2:** native against E1 with `compare-lane-runs.py`. 53 of 93 files are identical after normalisation, and all 40 differences are explained: per-lane clocks, live MQTT traffic, each lane's endpoints, legs not evaluated on the containerized lane, the release install's shape and registry order. No engine measurement differs.
- **`healthkit-bridge`** fails on both lanes for one host reason: Xcode on the test Mac has no signed-in Apple account.

## Suite Certification Remaining

1. **E1 certifying form:** on a published release-v0.0.3 candidate, then the release manifest's provenance from that certifying run.
2. **E3:** the clean-Mac install and rollback with `go:1` and `rust:1` (owner, second Mac).
3. **`healthkit-bridge`** on a Mac with Xcode signed in.
4. **Known behaviour:** the PE reports `success: true` from a boot bootstrap that recorded errors, and does not retry.
