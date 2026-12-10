# RealityEngine_GO development guidance

## Role and authority

The Go RE/PE pair is a **voter** since 2026-12-09 (owner, RealityEngine_CI#839):
under the [quorum contract](https://github.com/jateeter/RealityEngine_CI/blob/main/docs/QUORUM_CONTRACT.md)
v2.0, quorum is 5-of-5 over C++, LSP, Scala, Rust and Go.

Read current versions of these before changing observable behavior:

- [Integrated specification](https://github.com/jateeter/RealityEngine_CI/blob/main/INTEGRATED_SPECIFICATION.md):
  documentation map and specification authority.
- [Surface specification](https://github.com/jateeter/RealityEngine_CI/blob/main/SURFACE_SPEC.md):
  RE/PE routes, canonical wire shapes, participation states and step behavior.
- [Deployment contract](https://github.com/jateeter/RealityEngine_CI/blob/main/DEPLOYMENT_CONTRACT.md):
  environment names, runtime ports and integration boundaries.
- [Arbiter contract](https://github.com/jateeter/RealityEngine_CI/blob/main/docs/ARBITER_CONTRACT.md)
  and [transport security](https://github.com/jateeter/RealityEngine_CI/blob/main/docs/TRANSPORT_SECURITY.md):
  output resolution and suite TLS/PKI requirements.
- [Engineering contract](https://github.com/jateeter/RealityEngine_CI/blob/main/docs/ENGINEERING_CONTRACT.md):
  repository verification and hosted CI rules.
- [RealityEngine_Rust](https://github.com/jateeter/RealityEngine_Rust):
  implementation precedent and `conformance/SURFACE_STATUS.md` for current
  route status. It is not the sole oracle.

Use the canonical Reality Event keys `events`, `outputEvents`, `nextEventIds`,
`inputEvent` and `eventDimension`. When the specification and voters differ,
or the voters split, report the discrepancy for an owner ruling; never invent
a reference result or treat a two-to-one vote as consensus.

## Entry points and validation

`cmd/reality-engine` and `cmd/perception-engine` start the respective local
bootstrap servers; `internal/server` implements their shared lifecycle and
health endpoint. Run the local commands in the README before a PR.

The planned tiers, modeled on the
[Rust validation workflow](https://github.com/jateeter/RealityEngine_CI/blob/main/docs/RUST_VALIDATION_WORKFLOW.md),
are local static/build and unit checks (R0), pinned corpus and surface
conformance (R1), live comparison with the other voters (R2), and
the full suite regression (R3). Only R0 exists here today. R1 is tracked in
[#9](https://github.com/jateeter/RealityEngine_GO/issues/9) and R2/R3 in
[#12](https://github.com/jateeter/RealityEngine_GO/issues/12). Report
unavailable or unrun checks explicitly, not as passing.

The engineering contract permits cheap, checkout-local peripheral checks but
reserves integrated verification for RealityEngine_CI. Rust's self-contained
hosted workflow is an owner-approved exception, not authorization for Go.
**Owner decision, 2026-11-22: no exception for Go.** **2026-11-23: Go's
regression follows Rust's path into RealityEngine_CI.** This repository's only
hosted check is GitGuardian. Run `gofmt -l`, `go vet`, `go test -race` and
`go build` locally before every PR. RealityEngine_CI's `regression-test.sh
--execute` builds the engines with the pinned Go, checks their provenance, and
starts `go-1` as one of the five voters on every native lane. Corpus replay and the surface
probe run locally and from RealityEngine_CI, never as hosted jobs.

As a voter, Go must agree with the other four on every stage: a Go
disagreement, or a Go that did not answer, fails the quorum and blocks the
release. Ports come from `--free-ports`, with 5850 (PE) and
5851 (RE) reserved where a fixed port is required. K-lines are in v0.0.3 scope
(RealityEngine_CI#603, #287), and the agent gateway is A2A
(RealityEngine_CI#841; local resolution in `docs/A2A_FRAMEWORK.md`). The plan is
[GO_ENGINE_ROADMAP.md](https://github.com/jateeter/RealityEngine_CI/blob/main/docs/GO_ENGINE_ROADMAP.md).
