# UDS Quarantine

**Quarantine does not cut all connections.** It does not guarantee termination of established TCP connections, including those used for HTTP keep-alive. In an Istio ambient test, a TCP connection opened before quarantine received an HTTP 200 response afterward. Two new HTTP requests on separate application TCP connections also succeeded over the same pre-existing HBONE tunnel. Fresh mesh transports to and from a cold peer failed.

Quarantine suspends a discovered UDS application package's namespace NetworkPolicy allows. Workloads keep running. Core components and system namespaces are excluded by default. NetworkPolicy propagation is asynchronous, and **Policies applied** describes API state.

## Run

Kubernetes 1.36 or later with both stable `admissionregistration.k8s.io/v1` admission policy APIs, a working NetworkPolicy provider, and initialized UDS Core are required. The live test uses Kubernetes v1.37.2+k3s1 and UDS Core v1.16.0. The demo uses UDS CLI 0.43, Docker, the Go 1.27.5 toolchain, Node 26, `kubectl`, and `jq`.

Install with a domain that matches UDS Core. Application packages are discovered automatically. Set `DEMO_ELIGIBLE_PACKAGES` to an array of namespace/name pairs to narrow the scope.

```sh
uds run demo --set KUBE_CONTEXT=k3d-uds
```

Open the Admin Gateway URL printed by the task, sign in with `/UDS Core/Admin`, and choose **Quarantine** or **Unquarantine**. Enter a reason and check the package status.

The wrapper accepts an authenticated session cookie jar or a signed bearer token for the `uds-quarantine` client. Use an HTTPS URL with a trusted certificate. For a private CA, set `CURL_CA_BUNDLE` to the CA file.

```sh
export QUARANTINE_URL=https://quarantine.admin.uds.dev
export QUARANTINE_REASON='Investigating a runtime alert'
./quarantine on example/example
QUARANTINE_REASON='Incident reviewed' ./quarantine off example/example
uds run quarantine --set MODE=on --set TARGET=example/example
```

Set `QUARANTINE_COOKIE_JAR` to the path of a protected curl-compatible cookie jar for the Admin Gateway session, or supply `QUARANTINE_TOKEN` through the environment. The command waits for HTTP 202. Policy reconciliation continues asynchronously. Requests pin the observed incident revision. If another decision changed it, reload before submitting again.

`uds run setup-falco` checks the existing Falco ConfigMap, running DaemonSet sources, and a sample of timestamped Pod logs. It requires read access and works without installing UDS Quarantine.

## Build and check

```sh
uds run lint
uds run build-image
./scripts/tasks build-package
helm lint charts/quarantine --kube-version 1.37.2
```

`uds run publish-image` pushes a separately tagged 24-hour test image to ttl.sh. After the repository is uploaded and Actions is enabled, `uds run release --set REF=main --set VERSION=0.1.0` dispatches the release workflow. The workflow tests the change, builds Linux amd64 and arm64 assets, and publishes versioned images, Helm and Zarf packages, and a GitHub Release. Publication reserves the version tag first. A failed partial publication keeps that version reserved.

## Tested scenarios

Live checks ran on 2026-12-13 in single-node arm64 `k3d-uds` with Kubernetes v1.37.2+k3s1, UDS Core v1.16.0 and Istio ambient 1.32.0. They used disposable application packages `ks-fixture-a/app` and `ks-fixture-b/app`. Historical checks are labeled below.

| Evidence | Scenario | Result |
| --- | --- | --- |
| Live | TCP socket opened before quarantine | Held one fixture HTTP request open across quarantine. The same application socket received HTTP 200 after **Policies applied**. |
| Live | New HTTP over an existing HBONE tunnel | Two new application TCP connections from the warm peer returned HTTP 200 during quarantine. Node connection tracking showed the same established HBONE tuple before and after the requests. |
| Live | Fresh mesh ingress and egress, then release | Fresh attempts between the quarantined pod and a new peer with a verified listener were reset or closed in both directions. Both directions returned HTTP 200 after release. Both original fixture pods kept their UIDs and restart counts. [Lifecycle check](scripts/test-live) |
| Live | Core reconciliation, admission and guard repair | Waited for the edited Package generation to be observed and reach **Ready**. Default DNS and newly reconciled allows stayed suspended. Admission rejected dry-run marker and guard removal by a non-controller caller. The controller recreated the guard after an authorized removal. |
| Live | Policy edits and server-side apply (SSA) | Release preserved the updated Core policy's UID and intended rules. An existing SSA manager could make a different selector edit without forcing ownership. |
| Earlier live run | Controller restart | On 2026-12-12, a restart of the controller alone preserved quarantine and blocked a cold peer until release. The current lifecycle script has no restart step. |
| Live | Automatic Falco quarantine and discovery | With default discovery, a benign `Terminal shell in container` alert quarantined fixture B, which was then released. `setup-falco` confirmed an existing JSON stdout source. Falco detection time lagged the CRI publication timestamp by more than 27 hours in that run. The decision used the authenticated CRI log timestamp and live target identity. Replay ordering still assumes synchronized controller and node clocks. |
| Live | Signed-in Admin UI | At `https://quarantine.admin.uds.dev`, a signed-in admin used the UI and entered reasons to quarantine and release fixture A. Its status moved through **Released → Pending → Policies applied → Pending → Released**. Fixture B stayed **Released**. |
| Live | Admin Gateway and SSO | The UI and API redirected anonymous requests to login (HTTP 302). The API rejected an invalid bearer token (HTTP 401). Keycloak OIDC discovery returned HTTP 200. |
| Unit | Protected discovery and state | Covered system and Core-owned namespace exclusions, tenant-editable Package labels, optional narrowing, stale target and incident revisions, lock cancellation, conflict retry, admission probes, partial policy failures and scoped restoration. [Go tests](internal/quarantine) |
| Unit | Admin API and UI | Covered signed-token and group checks, Host and Origin checks, invalid inputs, stale decisions, TLS CA/key rotation, slow polling, request identity and Unicode reason length. [Admin tests](internal/admin) · [UI tests](ui/src/lib/api.test.ts) |
| Unit | Falco config, freshness and identity | Covered rule and priority filters, stale or future CRI timestamps, wrong pod and container identity, ambiguous prefixes and transient retry within the freshness window. [Falco tests](internal/falco/falco_test.go) |
| Build and static | Tooling and package | Go format, vet, lint and race tests passed, along with Svelte diagnostics, four UI tests, static build, Helm lint and render, server dry-run and actionlint. Both Linux image architectures and Zarf packages built locally. The four packaged documentation attachments matched their source files. |
| Live | Demo rollout | Two successive demos rolled out distinct images and pods. The selected kube context stayed the same. |
| Earlier live smoke | CLI dependency | With Go absent from `PATH`, the CLI reached the Admin Gateway and received 401 with an invalid credential. |
| Static | Maru tasks | Task listing and quarantine/release dry-runs passed. |

Packet tests used in-cluster fixture paths. External Internet egress and Tenant Gateway ingress were outside their scope. Standalone TCP keep-alive probes, HTTP keep-alive reuse, WebSockets, long-running downloads or streams, UDP, SCTP, host-network traffic, multi-node clusters, and other providers were untested. Authenticated CLI mutation, amd64 runtime and release publication were also untested. Kubernetes host, loopback and protocol limitations still apply.

[Architecture and security](docs/architecture.md) · [Configuration and operations](docs/operations.md)
