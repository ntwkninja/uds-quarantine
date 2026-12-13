# Configuration and operations

Set Helm chart values directly or pass them in a Zarf values file. The package uses the existing UDS Core installation.

| Value | Default | Purpose |
| --- | --- | --- |
| `kubeAPIPort` | `6443` | Kubernetes API target port for the UDS-generated egress policy. |
| `eligiblePackages` | `[]` | Empty discovers all eligible application packages. Exact namespace/name pairs narrow the scope. Quarantine applies to every pod in the namespace. |
| `admin.enabled` | `true` | Register the UDS Admin Gateway route and authservice client. |
| `admin.host`, `admin.domain` | `killswitch`, `uds.dev` | Admin hostname and UDS domain. |
| `admin.realm`, `admin.tokenHeader` | `uds`, `Authorization` | Keycloak realm and header carrying its signed bearer token. Match the Core authservice configuration. |
| `admin.caConfigMap` | `uds-killswitch-ca` | Optional ConfigMap in the app namespace with `ca-bundle.pem` for private issuer CAs. Core creates the default ConfigMap when its CA bundle is populated. |
| `admin.issuerDialAddress` | UDS tenant gateway service on port 443 | Internal address used for JWKS HTTPS. TLS still verifies the public Keycloak hostname using public roots and any configured issuer CA. |
| `falco.enabled` | `true` | Follow the configured Falco logs when enabled. |
| `falco.namespace`, `falco.daemonSet`, `falco.container`, `falco.configMap` | `falco` | Existing log source and ConfigMap. |
| `falco.priority`, `falco.rules` | `debug`, `[]` | Minimum priority and optional exact rule names. An empty list accepts any matching syscall rule. |

Discovery excludes Kubernetes, Istio, and UDS system namespaces, the configured Falco namespace, and the kill-switch. A `zarf.dev/package` owner of `core` or any known Core layer on the namespace also excludes it.

For an installation that must avoid restarting the shared authservice, run the demo with `--set DEMO_ADMIN_ENABLED=false`. This creates no public admin URL. Standard Core v1.16 authservice registration changes the shared Deployment checksum and rolls its pods.

`setup-falco` compares recent syscall detection times with Kubernetes log publication times when samples are available. It reports clock differences. The live consumer rejects records published more than one minute ago and records published before its startup.

## Inspect and recover

```sh
kubectl -n uds-killswitch get quarantines
kubectl -n uds-killswitch logs deploy/uds-killswitch
kubectl -n example get networkpolicies
```

- **Pending** means the desired state has changed or native admission is still converging.
- **Policies applied** describes API state. Verify fresh connections from an approved probe when packet evidence is needed.
- **Error** means reconciliation hit a conflict, an identity change, or an API failure. Check the operator log and current object UIDs. The controller retries failed work. Reload the package view before confirming a decision after an incident revision conflict.
- **Released** means the controller removed its suspension terms and guard.

Reserve the `killswitch.uds.dev/quarantine` namespace label, the `killswitch.uds.dev/suspended` selector key, and the `uds-killswitch-deny` policy name for the operator. Keep native admission installed while any quarantine exists. Release active states before removing eligible entries or uninstalling the chart. If the state is deleted out of band, the lock persists. Treat an orphaned marker as a cluster-admin recovery incident and identify policy ownership before making any changes.

## Live verification

`scripts/test-live setup` creates two disposable application packages in an existing k3d UDS cluster. Run the demo against the existing cluster. Run `scripts/test-live check` to exercise admission, fresh ingress and egress, and restoration. A fresh peer is created after quarantine so the test cannot reuse a mesh tunnel established during the baseline. The check can run repeatedly using the same baseline workloads and quarantine record.
