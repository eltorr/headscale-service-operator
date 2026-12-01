# headscale-service-operator

**Give each Kubernetes service its own device on your
[headscale](https://headscale.net) tailnet, by adding one annotation.**

> **Pre-release.** There is no tagged version or published image yet, and it
> is not fully hardened: [TODO.md](TODO.md) lists what a security review
> found, what was fixed and what is still open. Read
> [Limits](#limits-to-know-before-relying-on-it) before you rely on it.

- **One device per service.** Each gets its own name, its own tags and its own
  single-use key, so your ACL can speak about that service alone.
- **Annotate what you already have:** a Service, an Ingress, an HTTPRoute or a
  KubeVirt VM. There are no custom resources.
- **The operator decides the tags**, not whoever writes the annotation.
- **Nothing is public.** No load balancer, no open port, no privileged pod:
  proxies run non-root with userspace networking.
- **Careful by default.** The shipped manifest starts in dry run. It deletes a device only by the
  key it joined with, and limits how much it may take down at once.
- **Works with headscale 0.29**, which Tailscale's own operator cannot drive.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.svg">
  <img alt="The operator reads the annotation on a Service, asks headscale for a single-use, tagged key and starts a proxy. The proxy joins the tailnet as a device named postgres. Your laptop connects to that device, which passes the bytes through to the Service." src="docs/images/how-it-works-light.svg">
</picture>

1. You annotate an object, in a namespace the operator is told to serve.
2. The operator asks headscale for a key that works once and carries the tags
   *it* chose, and checks that this is what came back.
3. It starts a small tailscale proxy with that key.
4. The proxy joins the tailnet as a device named after the service.
5. Whoever your policy allows connects to it. Bytes are passed through
   untouched, so TLS stays end to end.

Remove the annotation, or delete the object, and the device, its key and the
proxy go too.

## Quick start

You need headscale 0.29, an API key for it, and a cluster that can reach it.

```sh
docker build -t REGISTRY/headscale-service-operator:VERSION .
docker push REGISTRY/headscale-service-operator:VERSION

kubectl create namespace headscale-system
headscale apikeys create --expiration 90d      # paste it into ./apikey
kubectl -n headscale-system create secret generic headscale-operator-apikey --from-file=apikey
rm apikey

# Set the image (by digest), LOGIN_SERVER, HEADSCALE_URL, HEADSCALE_USER,
# ALLOWED_NAMESPACES, and PUBLISH_SERVICES=true for the example below.
kubectl apply -f config/deploy.yaml
kubectl apply -f config/operator-policy.yaml   # Kubernetes 1.30 or newer
```

Then publish something:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: postgres
  namespace: apps
  annotations:
    headscale.local/expose: "true"
spec:
  selector: { app: postgres }
  ports:
    - { name: postgres, port: 5432 }
```

`postgres.<your tailnet domain>:5432` now reaches that Service and nothing
else. The operator reports back on the object itself:

```sh
kubectl -n apps get service postgres -o yaml | grep headscale.local/status
kubectl -n apps describe service postgres     # its Events say what was refused, and why
```

The manifest ships with `DRY_RUN=true`: new services are enrolled, and
anything that would remove or change an existing device is only logged. Turn
it off when you agree with what the log says.

## What you can publish

| Object | What the device forwards to | Turned on by |
|---|---|---|
| Service | that Service's TCP ports, and nothing else | `PUBLISH_SERVICES=true` |
| Ingress, HTTPRoute | port 443 of your ingress controller or Gateway ([shared, see limits](#limits-to-know-before-relying-on-it)) | on |
| KubeVirt VM | the VM, behind a proxy; SSH unless `headscale.local/ssh: "false"` | `PUBLISH_VMS=true` |
| KubeVirt VM, agent mode | nothing: the VM joins by itself, with Tailscale SSH | `VM_AGENT_NAMESPACES` |
| Egress (the other way) | a tailnet device, for workloads in the cluster | `EGRESS=true` |

| Annotation | Meaning |
|---|---|
| `headscale.local/expose: "true"` | publish this object |
| `headscale.local/tags` | ask for other tags; only ones the operator's owner allowed |
| `headscale.local/hostname` | the device's name (Service; defaults to its name) |
| `headscale.local/ports` | which ports (Service, VM) |
| `headscale.local/ssh: "false"` | no SSH (VM) |
| `headscale.local/egress-target` | `<device>:<port>` to reach from the cluster (Service) |

The prefix is [a setting](docs/ANNOTATION-DOMAIN.md).

## Security principles

Secure by design is the goal this project is held to. These are the
principles, how each is kept, and where it is not kept yet.

| Principle | How it is kept | Not yet |
|---|---|---|
| **Closed until opened** | It does not start until you name the namespaces that may publish. Services, VMs and egress are off by default | Ingress and HTTPRoute publishing is on; any Gateway counts until `GATEWAY_NAME` is set |
| **One identity per service** | A single-use key per device, checked when minted and withdrawn if unused | A device's real tags are not compared with what was asked for |
| **Only who is allowed publishes** | An [admission policy](config/admission-policy.yaml) asks for a permission per namespace and per tag, with ordinary RBAC, and protects what the operator writes | Optional, applied separately, and reports only until you [say otherwise](config/admission-binding.yaml); its file lists what it does not cover |
| **The asker does not choose the privilege** | Tags outside the owner's list are refused and nothing is minted | Names are first come, first served unless `NAMESPACE_NAMES` is set |
| **Remove only what is provably ours** | Devices are deleted by the key they joined with, never by name; dry run, and a cap on teardowns | A forged label in the proxy namespace can still point at another tagged, single-use device |
| **Least privilege** | Restricted, non-root pods; each proxy reads only its own state; permissions trimmed to what is used. [A second policy](config/operator-policy.yaml) holds the operator to the Services it makes | That policy is applied separately, and without it the operator may write any Service; one namespace for the API key and the proxies; no NetworkPolicy ships |
| **Pinned supply chain** | Images by digest, unpinned ones refused; dependencies scanned | No signed release; the egress forwarder is a third-party image |
| **Say what happened** | Status annotation and Events on the object, every held-back action logged, no key in a log | Metrics exist but are unauthenticated, so they listen on loopback only |

## Limits to know before relying on it

- **A hostname's device is not a boundary around that hostname.** A proxy for
  an Ingress or HTTPRoute passes raw TLS to the Gateway or ingress controller
  behind `TARGET_SERVICE`. Whoever may reach one such device can ask that
  Gateway for any other hostname it serves, so an ACL on the device's tag
  limits who reaches the Gateway, not which route they reach. Publish the
  Service directly where a per-service ACL has to mean what it says.
- **Unless the [admission policy](config/admission-policy.yaml) refuses, whoever may
  annotate an object in an allowed namespace may publish it**,
  under any tag in `NODE_TAGS` or `ALLOWED_TAGS`. `ALLOWED_NAMESPACES` has to
  be set for the operator to start; `"*"` allows every namespace and is for a
  cluster only you can write to. Give a team its own tag with
  `NAMESPACE_TAGS` rather than `ALLOWED_TAGS`.
- **Tailnet names are first come, first served** until `NAMESPACE_NAMES` says
  which namespace owns which.
- **The operator holds a headscale API key** (unless you put the
  [broker](config/broker.yaml) in front, which is new), which is full control of the
  tailnet; headscale has no narrower one. Its Service permission is
  cluster-wide and includes delete, for the egress `<name>-mesh` Services
  and a published VM's Service; apply
  [config/operator-policy.yaml](config/operator-policy.yaml) to hold it to those.
- **The proxy namespace is trusted.** The shipped manifest runs the operator,
  its API key and every proxy in one namespace, and the operator reads whose
  a proxy is from labels there. Anyone who can create pods or edit
  Deployments, Secrets or ConfigMaps in that namespace can reach the key or
  repoint a device. Give nobody but the operator write access to it.
- **An egress proxy's Service is open to every pod in the cluster** unless a
  NetworkPolicy says otherwise: a workload in another namespace can dial it
  and reach the tailnet device as that proxy.

## Why this exists, and the alternatives

Tailscale's Kubernetes operator talks to Tailscale's **v2 API**. headscale up
to 0.29 speaks its own API instead, so that operator cannot drive it, and this
project fills that gap.

**That is about to change.** The notes for headscale 0.30, unreleased when
this was written (December 2026), say its v2 API will let the Tailscale
operator drive headscale unchanged, with OAuth clients limited to given scopes
and tags. That credential is a better one than the all-powerful API key this
operator holds today. If you can wait for 0.30, look at the Tailscale operator
first. This project has not been run against 0.30.

| | What it is for |
|---|---|
| **This operator** | Publishes Services, routes and KubeVirt VMs as devices, on headscale 0.29, with annotations only |
| [Tailscale operator](https://tailscale.com/kb/1236/kubernetes-operator) | The same idea, maintained by Tailscale; needs the v2 API |
| [infradohq/headscale-operator](https://github.com/infradohq/headscale-operator), [guilhem/headscale-operator](https://github.com/guilhem/headscale-operator), [headmaster](https://github.com/potatonode/headmaster) | Run and configure *headscale itself* on Kubernetes |
| [tailnet-operator](https://github.com/fff0x/tailnet-operator) | Egress into, and ingress out of, a headscale tailnet per namespace, through custom resources |
| [surge](https://github.com/unrouted/surge) | Exposes `LoadBalancer` Services to headscale |

The descriptions are the projects' own; none of them was tested for this
table.

What this one brings: no custom resources to learn, KubeVirt VMs as devices
(with Tailscale SSH), and a cautious approach to deletion. Where it falls
short: it is young, has no release, depends on a full-power API key, and
cannot isolate hostnames behind a shared Gateway.

## Status

One live cluster runs it on headscale 0.29.8 with tailscale 1.104.7 proxies:
twelve services as devices of their own, two VMs in agent mode, the
one-at-a-time roll to a new proxy image, teardown and retagging. That cluster
runs a build from part-way through the hardening described in
[TODO.md](TODO.md), without the broker and the operator's write policy.

The whole of it, with the broker holding the key and both policies refusing,
was run once on a throwaway cluster against the same headscale: Services, an
Ingress, an HTTPRoute, VMs in both modes and egress as far as its proxy
joining, each published and taken down again, and headscale restarted under an
open connection, which held.

Not yet run live: a changed annotation domain on a fresh install, key renewal,
the reaper outside its dry run, and traffic through egress on the current
build. Tests cover them offline, against an in-memory headscale and a
Kubernetes client that enforces the RBAC in `config/deploy.yaml`.

## Documentation

| | |
|---|---|
| [docs/BEHAVIOUR.md](docs/BEHAVIOUR.md) | what it does and holds back, rule by rule |
| [docs/DESIGN.md](docs/DESIGN.md) | why it is built this way |
| [docs/POLICY.md](docs/POLICY.md) | a headscale policy to go with it |
| [docs/EGRESS-EXAMPLE.md](docs/EGRESS-EXAMPLE.md) | egress, by example |
| [docs/ANNOTATION-DOMAIN.md](docs/ANNOTATION-DOMAIN.md) | the annotation prefix, and changing it |
| [docs/HEADSCALE-API.md](docs/HEADSCALE-API.md) | what we learned about headscale's API |
| [TODO.md](TODO.md) | security gaps and their status |

## Developing

Go 1.26.11 or newer, as `go.mod` says.

```sh
go vet ./... && go test -count=1 -race ./...
```

The live API tests need a control plane and skip without one; set
`HEADSCALE_URL` and `HEADSCALE_APIKEY` to run them against a throwaway one.

## License

Apache License 2.0; see [LICENSE](LICENSE). Security reports: see
[SECURITY.md](SECURITY.md).
