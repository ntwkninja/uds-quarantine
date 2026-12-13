# Security review disposition

The independent review verified source findings against baseline `8cab222`. The table records the dispositions for the fix set.

| Findings | Disposition |
| --- | --- |
| CORE-1, CORE-2, REL-1, REL-2, PERF-1, SEC-7, SEC-13 | API and store deadlines, cancellable write serialization, incident revision checks, committed decision attribution, and bounded Falco replay on transient API errors. |
| REL-4, PERF-2, CODEX-3, CODEX-7, CODEX-13 | Bulk inventory reads, single-flight UI polling, and 256 Unicode code points for reasons. |
| SEC-1, SEC-2, SEC-3, SEC-8, SEC-BR-1, CODEX-5, CODEX-6 | Namespace subresource coverage, canonical selector checks, independent policy reconciliation, controller-specific write restrictions, UID/owner-bound guard, and post-field-management restoration. |
| SEC-6, CODEX-1, CODEX-2 | Exclusion uses known system namespaces and trusted Namespace ownership. The Kubernetes API target port is configurable. |
| SEC-10, SEC-11, SEC-BR-2, CODEX-4 | go-jose v4.1.6 and Go 1.27.5. JWKS refresh bounds retired-key trust and reloads the optional CA bundle without disabling TLS verification. |
| REL-3, SEC-4, SEC-12, CODEX-9, CODEX-12 | Unique development image identity, pinned kubeconfig, Go-free API-only dispatch, pinned actions, read-only build job, version reservation, and digest-pinned released Helm values. |
| REL-5, CODEX-11 | Corrected live-test coverage and checked the cold peer's listener before probing. |
| SEC-5, SEC-9, CODEX-10 | Documented Falco namespace authority and the assumptions and limits of publication-time ordering. |

Kubernetes and Falco infrastructure administrators are trusted. Write or exec access to Falco can influence automatic quarantine. Namespaced Package metadata does not grant infrastructure exemption. Replay ordering assumes synchronized controller and node clocks. The CRI log timestamp records publication and cannot establish when a delayed record was detected.

**An existing ambient HBONE transport can still carry new HTTP requests.** NetworkPolicy enforcement is asynchronous and retains Kubernetes host, loopback and provider-specific protocol limits.

Local checks passed for stale decisions, TLS CA and signing-key rotation, and server-side chart dry-run on Kubernetes v1.37.2+k3s1. Two successive demos used distinct image digests. The Admin Gateway redirected anonymous requests and rejected an invalid bearer token. Live fixtures verified policy suspension during Core reconciliation, restored traffic and SSA ownership, and preserved pod UIDs and restart counts. A benign Falco alert quarantined a fixture at its CRI publication timestamp. Both fixtures were released. Release publication and production behavior were outside local validation. [go-jose advisory](https://github.com/go-jose/go-jose/security/advisories/GHSA-mgcc-cww5-fp2q) · [Go release history](https://go.dev/doc/devel/release#go1.27.minor)
