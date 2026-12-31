# rampart-tracker-github

Installs the [GitHub tracker](https://github.com/Rampart-Aspm/github-tracker) for Rampart: a Deployment and a Service, and the resource that tells Rampart about it, a
`ClusterExternalTracker` (for every tenant) or an `ExternalTracker` (for one tenant's namespace). Rampart must be installed first: the chart needs its CRDs.

```sh
helm install rampart-tracker-github oci://ghcr.io/rampart-aspm/charts/rampart-tracker-github --version 0.1.0 -n tools --create-namespace --set tracker.name=github
```

The repository and the token are not values of this chart. Each tenant names them in its `TicketTracker`, and Rampart sends them with each call.

`values.yaml` says what each value does. The ones that matter:

| Value | Default | |
|---|---|---|
| `tracker.scope` | `cluster` | `cluster` creates a `ClusterExternalTracker`; `namespace` creates an `ExternalTracker` for one tenant: install the chart in that tenant's namespace, because Rampart lets it name only a Service there. |
| `tracker.name` | the release's | The name that a `TicketTracker` uses in `trackerRef`. |
| `tracker.timeoutSeconds` | `30` | How long Rampart waits for one answer. |
| `replicaCount` | `1` | It stores nothing, so more than one works. |
| `extraEnv`, `extraVolumes`, `extraVolumeMounts` | `[]` | A proxy, or the certificate authority of a GitHub Enterprise Server. |
| `networkPolicy.enabled` | `false` | With it on, `networkPolicy.ingressFrom` (who may call the tracker) is required. It may then reach DNS and port 443, and `egressExtra`. |
| `tls.secretName` | `""` | Serve gRPC over TLS, and tell Rampart to use it. Rampart accepts only a certificate of a public authority. |

Rampart sends the tenant's token over this connection. Without TLS, keep the service inside the cluster and turn the network policy on.
