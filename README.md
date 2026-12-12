# UDS Kill-switch

Quarantine a discovered UDS application package by suspending its namespace's NetworkPolicy allows. Workloads keep running. Core components and system namespaces are excluded by default.

**An existing Istio ambient tunnel can carry new HTTP requests after policies are applied.** NetworkPolicy restricts fresh network transports after propagation.

## Run

Kubernetes 1.36 or later with both stable `admissionregistration.k8s.io/v1` admission policy APIs, a working NetworkPolicy provider, and initialized UDS Core are required. The live test uses Kubernetes v1.37.2+k3s1 and UDS Core v1.16.0. The demo uses UDS CLI 0.43, Docker, Go 1.26+, Node 26, `kubectl`, and `jq`.

Install with a domain that matches UDS Core. Application packages are discovered automatically. Set `DEMO_ELIGIBLE_PACKAGES` to an array of namespace/name pairs to narrow the scope.

```sh
uds run demo --set KUBE_CONTEXT=k3d-uds
```

Open the Admin Gateway URL printed by the task, sign in with `/UDS Core/Admin`, and choose **Quarantine** or **Unquarantine**. Enter a reason and check the package status.

The wrapper accepts an authenticated session cookie jar or a signed bearer token for the `uds-killswitch` client. Use an HTTPS URL with a trusted certificate. For a private CA, set `CURL_CA_BUNDLE` to the CA file.

```sh
export KILLSWITCH_URL=https://killswitch.admin.uds.dev
export KILLSWITCH_REASON='Investigating a runtime alert'
./killswitch on example/example
KILLSWITCH_REASON='Incident reviewed' ./killswitch off example/example
uds run killswitch --set MODE=on --set TARGET=example/example
```

Set `KILLSWITCH_COOKIE_JAR` to the path of a protected curl-compatible cookie jar for the Admin Gateway session, or supply `KILLSWITCH_TOKEN` through the environment. The command waits for HTTP 202. Policy reconciliation continues asynchronously.

`uds run setup-falco` checks the existing Falco ConfigMap, running DaemonSet sources, and a sample of timestamped Pod logs. It requires read access and works without installing the kill-switch.

## Build and check

```sh
uds run lint
uds run build-image
./scripts/tasks build-package
helm lint charts/killswitch --kube-version 1.37.2
```

`uds run publish-image` pushes a separately tagged 24-hour test image to ttl.sh. After the repository is uploaded and Actions is enabled, `uds run release --set REF=main --set VERSION=0.1.0` dispatches the release workflow. The workflow tests the change, builds Linux amd64 and arm64 assets, and publishes versioned images, Helm and Zarf packages, and a GitHub Release.

[Architecture and security](docs/architecture.md) · [Configuration and operations](docs/operations.md)
