# The Rust engine on Kubernetes

In every setup you change the image tag and keep the rest. Requests, plugins
and the Admin API work as in Kong 3.9. The differences are in
[compatibility](compatibility.md).

| You have or want | Go to |
|---|---|
| Kong installed with its chart (`kong/ingress`) | [Swap the image](#coming-from-kong-swap-the-image) |
| A new gateway with Kong Ingress Controller | [Kyorux chart](#new-installation-with-kong-ingress-controller) |
| A gateway without cluster-admin permissions | [Gateway alone](#gateway-alone-without-cluster-admin) |
| Configuration in PostgreSQL | [PostgreSQL](#with-postgresql) |
| A web console | [KyUI](#edit-from-kyui) |

This is a beta. Try it in staging first. Custom Lua plugins need the
[Lua sidecar](migrate-from-kyorux-lua.md#check-custom-lua-plugins).

## Coming from Kong: swap the image

```bash
helm upgrade kong kong/ingress -n kong --reuse-values \
  --set gateway.image.repository=ghcr.io/kyoruxhq/kyorux-gateway \
  --set gateway.image.tag=2.0.0-beta.7 \
  --set gateway.image.effectiveSemver=3.9.4
```

Use your own release name and namespace. To go back to Kong:

```bash
helm rollback kong -n kong
```

Keep `effectiveSemver=3.9.4`. The chart uses it to choose the readiness probe.

We ran both commands three times in kind, from Kong 3.9 to Rust beta 7 and
back, with two gateway replicas and constant light traffic. None of the 4,472
requests failed.

## New installation with Kong Ingress Controller

Follow [New installation](https://github.com/kyoruxhq/kyorux-gateway/blob/main/docs/guides/kubernetes.md#new-installation-the-kyorux-chart)
and add one setting to the `helm` command:

```bash
  --set ingress.gateway.image.tag=2.0.0-beta.7
```

## Gateway alone, without cluster-admin

The configuration comes from a ConfigMap. You only need permissions in your
namespace.

```bash
docker run --rm --entrypoint kong ghcr.io/kyoruxhq/kyorux-gateway:2.0.0-beta.7 \
  kyorux admin-token --name admin --role rw
kubectl -n my-namespace create secret generic kyorux-admin-token \
  --from-literal=token='<token>'
kubectl -n my-namespace create configmap kyorux-config --from-file=kong.yml
helm upgrade --install kyorux oci://ghcr.io/kyoruxhq/charts/kyorux \
  --version 1.0.5 -n my-namespace \
  --set ingress.enabled=false --set standalone.configMap=kyorux-config \
  --set standalone.image.tag=2.0.0-beta.7
```

Use beta 7 or later here. Earlier betas do not have the `kong-health` command
that the chart uses as the liveness probe.

## With PostgreSQL

Follow [PostgreSQL](https://github.com/kyoruxhq/kyorux-gateway/tree/main/charts/kyorux#postgresql)
in the chart guide and add `--set standalone.image.tag=2.0.0-beta.7`. The
migration Jobs run with the same image.

## Edit from KyUI

This needs chart 1.0.6 or later. Follow
[Edit a standalone gateway with KyUI](https://github.com/kyoruxhq/kyorux-gateway/tree/main/charts/kyorux#edit-a-standalone-gateway-with-kyui)
and add `--set standalone.image.tag=2.0.0-beta.7`.

With Kong Ingress Controller, the configuration comes from Kubernetes
resources, so KyUI only shows it.
