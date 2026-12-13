# UDS Quarantine

**Quarantine does not cut all connections.** It does not guarantee termination of established TCP connections, including those used for HTTP keep-alive. In an Istio ambient test, a TCP connection opened before quarantine received an HTTP 200 response afterward. Two new HTTP requests on separate application TCP connections also succeeded over the same pre-existing HBONE tunnel. Fresh mesh transports to and from a cold peer failed.

Quarantine suspends a discovered UDS application package's namespace NetworkPolicy allows. Workloads keep running. Core components and system namespaces are excluded by default. NetworkPolicy propagation is asynchronous, and **Policies applied** describes API state.

## Install v0.0.1

Use `kubectl` and UDS CLI 0.43.0 with a context that can deploy to an existing, initialized UDS Core cluster. Kubernetes 1.36 or later, stable `admissionregistration.k8s.io/v1` `MutatingAdmissionPolicy` and `ValidatingAdmissionPolicy` APIs, and a working NetworkPolicy provider are required. The default configuration uses Core's Admin Gateway, authservice, and Falco. The Zarf package contains the chart and image. Deployment works without a source checkout, Go, Node.js, or Docker. [UDS CLI 0.43.0](https://github.com/defenseunicorns/uds-cli/releases/tag/v0.43.0)

Check your kubeconfig context. Set `ARCH` to match the cluster nodes (`amd64` or `arm64`) and `CORE_DOMAIN` to the domain configured in UDS Core.

```sh
kubectl config current-context
ARCH=amd64
CORE_DOMAIN=uds.dev
uds zarf package deploy "oci://ghcr.io/slaskawi/packages/uds-quarantine:0.0.1-${ARCH}" \
  --architecture "$ARCH" --set-values "admin.domain=$CORE_DOMAIN" --confirm
```

To deploy a local archive, download `zarf-package-uds-quarantine-<arch>-0.0.1.tar.zst` from the [v0.0.1 GitHub release](https://github.com/slaskawi/uds-quarantine/releases/tag/v0.0.1) and use its local path in place of the OCI reference.

Wait for the rollout and for UDS Core to report the current Package generation as Ready. Then print the Admin Gateway URL.

```sh
kubectl -n uds-quarantine rollout status deployment/uds-quarantine --timeout=120s &&
generation=$(kubectl -n uds-quarantine get package.uds.dev/uds-quarantine -o jsonpath='{.metadata.generation}') &&
kubectl -n uds-quarantine wait package.uds.dev/uds-quarantine \
  --for="jsonpath={.status.observedGeneration}=$generation" --for='jsonpath={.status.phase}=Ready' --timeout=120s &&
kubectl -n uds-quarantine get package.uds.dev uds-quarantine -o 'jsonpath=https://{.status.endpoints[0]}{"\n"}'
```

Open the printed URL (for example, `https://quarantine.admin.uds.dev`) and sign in as a member of `/UDS Core/Admin`.

## Run from source

Development requires mise 2026.12.2 or later. [`mise.toml`](mise.toml) pins Go, Node.js (with npm), the UDS CLI, golangci-lint, Helm, kubectl, jq, actionlint, and the GitHub CLI. Image builds, local packaging, and the demo also need the host Docker CLI and a running daemon.

Install mise using the [installation guide](https://mise.jdx.dev/installing-mise.html). From the repository root, install the tools and list the Maru tasks.

```sh
mise install
mise exec -- uds run --list
```

In a [mise-activated shell](https://mise.jdx.dev/shell-setup.html), run the same commands without the `mise exec --` prefix. Maru (`uds run`) remains the project task runner.

Install with a domain that matches UDS Core. Application packages are discovered automatically. Set `DEMO_ELIGIBLE_PACKAGES` to an array of namespace/name pairs to narrow the scope.

```sh
mise exec -- uds run demo --set KUBE_CONTEXT=k3d-uds
```

Open the Admin Gateway URL printed by the task, sign in with `/UDS Core/Admin`, and choose **Quarantine** or **Unquarantine**. Enter a reason and check the package status.

The wrapper accepts an authenticated session cookie jar or a signed bearer token for the `uds-quarantine` client. Use an HTTPS URL with a trusted certificate. For a private CA, set `CURL_CA_BUNDLE` to the CA file.

```sh
export QUARANTINE_URL=https://quarantine.admin.uds.dev
export QUARANTINE_REASON='Investigating a runtime alert'
mise exec -- ./quarantine on example/example
QUARANTINE_REASON='Incident reviewed' mise exec -- ./quarantine off example/example
mise exec -- uds run quarantine --set MODE=on --set TARGET=example/example
```

Set `QUARANTINE_COOKIE_JAR` to the path of a protected curl-compatible cookie jar for the Admin Gateway session, or supply `QUARANTINE_TOKEN` through the environment. The command waits for HTTP 202. Policy reconciliation continues asynchronously. Requests pin the observed incident revision. If another decision changed it, reload before submitting again.

`uds run setup-falco` checks the existing Falco ConfigMap, running DaemonSet sources, and a sample of timestamped Pod logs. It requires read access and works without installing UDS Quarantine.

## Build and check

```sh
mise exec -- uds run lint
mise exec -- uds run build-image
mise exec -- ./scripts/tasks build-package
mise exec -- helm lint charts/quarantine --kube-version 1.37.2
```

`uds run publish-image` pushes a separately tagged 24-hour test image to ttl.sh. `uds run release --set REF=main --set VERSION=0.1.0` dispatches the release workflow. The workflow tests the change, builds Linux amd64 and arm64 assets, and publishes versioned images, Helm and Zarf packages, and a GitHub Release. Publication reserves the version tag first. A failed partial publication keeps that version reserved.

## Tested scenarios

Live checks ran on 2026-12-13 in single-node arm64 `k3d-uds` with Kubernetes v1.37.2+k3s1, UDS Core v1.16.0 and Istio ambient 1.32.0. They used disposable application packages `ks-fixture-a/app` and `ks-fixture-b/app`. These live cluster checks predate v0.0.1.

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
| Build and static | Tooling and package | Full Maru lint passed in an earlier isolated run with four tools linked at the same pins. It covered Go format, vet, lint and race tests, Svelte diagnostics, four UI tests and static build. Helm lint and render, server dry-run and actionlint also passed. Both Linux image architectures and Zarf packages built locally. The four packaged documentation attachments matched their source files. |
| Build and static | Clean mise bootstrap | Mise 2026.12.2 installed all nine pinned tools in a fresh store with default verification and no manual links. Mise-selected version checks, actionlint, Helm lint and render, Zarf lint, and Maru task checks passed. |
| Live | Demo rollout | Two successive demos rolled out distinct images and pods. The selected kube context stayed the same. |
| Earlier live smoke | CLI dependency | With Go absent from `PATH`, the CLI reached the Admin Gateway and received 401 with an invalid credential. |
| Static | Maru tasks | Task listing and quarantine/release dry-runs passed. |
| Hosted CI | Main branch checks | Checks passed for commit `73a1eac`. [GitHub Actions CI](https://github.com/slaskawi/uds-quarantine/actions/runs/49150235143) |
| Release | v0.0.1 artifacts | Anonymous GHCR pulls succeeded for both Zarf packages and the digest-pinned Helm chart. Anonymous manifest inspection confirmed the linux/amd64 and linux/arm64 image index. Both unsigned Zarf release archives passed checksum, package inspection, and custom-domain render checks. [Release workflow](https://github.com/slaskawi/uds-quarantine/actions/runs/49150689772) |

Packet tests used in-cluster fixture paths. External Internet egress and Tenant Gateway ingress were outside their scope. Standalone TCP keep-alive probes, HTTP keep-alive reuse, WebSockets, long-running downloads or streams, UDP, SCTP, host-network traffic, multi-node clusters, and other providers were untested. Authenticated CLI mutation, amd64 runtime, and deployment of v0.0.1 to a cluster were also untested. Kubernetes host, loopback and protocol limitations still apply.

[Architecture and security](docs/architecture.md) · [Configuration and operations](docs/operations.md)
