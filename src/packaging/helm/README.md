# FastNetMon Community Helm Chart

Helm chart for deploying [FastNetMon Community](https://github.com/pavel-odintsov/fastnetmon) on Kubernetes.

Supports sFlow and NetFlow collectors, persistent configuration and attack logs, and optional GoBGP integration.

## Installation

From the `src/packaging/helm` directory:

```bash
helm upgrade --install fnm . \
  --namespace fastnetmon-community \
  --create-namespace
```

To enable GoBGP:

```bash
helm upgrade --install fnm . \
  --namespace fastnetmon-community \
  --create-namespace \
  --set gobgp.enabled=true
```

By default, the sFlow collector is exposed through UDP NodePort `30343`. You can override it with:

```bash
--set fastnetmon.ports.sflow.nodePort=30344
```

See `values.yaml` for the available configuration options.

## Persistent configuration

On first startup, the chart copies the default `fastnetmon.conf` from the Docker image to a persistent volume.

Configuration files are stored under:

```text
/etc/fastnetmon/
├── fastnetmon.conf
├── networks_list
└── networks_whitelist
```

Attack logs are persisted separately in `/var/log/fastnetmon_attacks`.

Existing configuration files are preserved across Pod restarts and Helm upgrades.

### Editing configuration

You can edit files directly in the container or copy them locally using `kubectl`.

For example, download the configuration:

```bash
kubectl -n fastnetmon-community exec \
  deployment/fnm-fastnetmon -c fastnetmon -- \
  cat /etc/fastnetmon/fastnetmon.conf > fastnetmon.conf
```

After editing, upload it:

```bash
kubectl -n fastnetmon-community exec -i \
  deployment/fnm-fastnetmon -c fastnetmon -- \
  sh -c 'cat > /etc/fastnetmon/fastnetmon.conf' < fastnetmon.conf
```

Apply changes by restarting the Deployment:

```bash
kubectl -n fastnetmon-community rollout restart deployment/fnm-fastnetmon
```

## GoBGP integration

GoBGP is optional and disabled by default.

When enabled, `gobgpd` runs as a sidecar container in the same Pod as FastNetMon. Both containers share the Pod network, allowing FastNetMon to communicate with GoBGP through `localhost:50051`.

GoBGP configuration is stored persistently at:

```text
/etc/fastnetmon-gobgp/gobgpd.conf
```

An initial configuration is created automatically, without BGP peers or an active BGP listener.

Before using BGP mitigation:

1. Configure your ASN, router ID, and BGP peers in `gobgpd.conf`.
2. Set `gobgp = on` in `/etc/fastnetmon/fastnetmon.conf`.
3. Configure the required BGP mitigation settings and network connectivity.
4. Restart the Deployment.

For fresh installations with `gobgp.enabled=true`, the chart enables `gobgp = on` during initial FastNetMon configuration setup. For existing installations, you must enable it manually because the chart does not overwrite existing configuration files.

See the [FastNetMon GoBGP integration guide](https://fastnetmon.com/docs/gobgp-integration/) for BGP configuration details.

**Security:** GoBGP's gRPC API listens only on `127.0.0.1:50051`. Incoming BGP TCP/179 is disabled in the initial configuration and must be explicitly configured when needed.
