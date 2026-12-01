# headscale-service-operator

Puts Kubernetes services onto a [headscale](https://headscale.net) mesh, the
way Tailscale's own operator does for a Tailscale tailnet.

## Why this exists

Tailscale's Kubernetes operator talks to the control server over Tailscale's
**v2 API**. headscale implements its own gRPC/v1 API and nothing compatible, so
the operator cannot drive it. Upstream tracks this as
[headscale#3086](https://github.com/juanfont/headscale/issues/3086), filed as a
*tracking* issue — meaning hard to implement and possibly out of scope, not
planned work.

The two existing headscale operators
([infradohq](https://github.com/infradohq/headscale-operator),
[guilhem](https://github.com/guilhem/headscale-operator)) manage headscale
*itself* — deploying instances, users, keys. Neither exposes workloads onto the
mesh. That is the gap here.

## What it does

Annotate an Ingress or a Gateway API HTTPRoute, and each of its hostnames
becomes a mesh node:

```yaml
metadata:
  annotations:
    headscale.local/expose: "true"
    headscale.local/tags: "tag:svc"   # optional; see below
spec:
  hostnames: ["gitlab.example.com"]         # becomes gitlab.<base-domain>
```

For each hostname the operator mints a **single-use** pre-auth key, starts a
tailscale proxy that registers under the hostname's first label, and forwards
TCP 443 to the ingress controller's or Gateway's Service (`TARGET_SERVICE`),
so TLS stays end to end. The proxy's node state lives in a Secret of its own.

Annotate a Service with the same `expose` annotation and it gets a mesh node
of its own, forwarding its TCP ports straight to that Service and to nothing
else. This is for what does not go through the Gateway: a database, a second
port, a workload that terminates its own TLS.

```yaml
apiVersion: v1
kind: Service
metadata:
  name: cobalt
  namespace: apps
  annotations:
    headscale.local/expose: "true"
    headscale.local/tags: "tag:svc"       # optional; see below
    # headscale.local/hostname: cobalt    # optional; defaults to the name
    # headscale.local/ports: "443,9000"   # optional; defaults to every TCP port
spec:
  selector: { app: cobalt }
  ports:
    - { name: https, port: 443 }
    - { name: api, port: 9000 }
```

That is one node, `cobalt.<base-domain>`, listening on 443 and 9000 and
passing each connection to `cobalt.apps.svc.cluster.local` on the same port,
untouched. Ports are named by number or by name; UDP ports are skipped and an
Event says so. `DEFAULT_EXPOSE` does not apply to Services. Publishing
Services is off unless `PUBLISH_SERVICES=true`, which `config/deploy.yaml`
does not set: a Service may already carry the expose annotation for some
other reason, and turning it on publishes every one that does. See
`docs/DESIGN.md`, "Publishing a Service directly".

A KubeVirt VirtualMachine takes the same annotations with `PUBLISH_VMS=true`,
and gets a device of its own in front of it, with nothing installed in the
guest. SSH (port 22) is open unless `headscale.local/ssh: "false"`, and
`headscale.local/ports` adds others. See
[docs/DESIGN.md](docs/DESIGN.md), "Publishing a KubeVirt VM".

Annotate a Service with `headscale.local/egress-target:
"<mesh-hostname>:<port>"` for the other direction: workloads dial
`<name>-mesh.<namespace>.svc` and reach a service that exists only on the
mesh. See `docs/EGRESS-EXAMPLE.md`.

How it keeps that straight:

- **A node is known by the key it joined with.** The id of each minted key is
  recorded on the proxy's auth-key Secret. Removing a proxy deletes the node
  that registered with that key, never a node that merely has the right name.
  A proxy enrolled before ids were recorded is given its id on its next
  reconcile, when exactly one node joined with the key its Secret still
  holds, that key is single-use and the node carries one of the operator's
  tags. Otherwise nothing is recorded and the log says why, once.
- **One proxy, one owner.** Several routes or Ingresses publishing the same
  hostname share its proxy: one owns it, the others inherit it when the owner
  goes, and an Ingress hands over to the HTTPRoute replacing it without the
  pod or the node changing. Two different hostnames that reduce to the same
  mesh name do not share; the second is refused and says so in an Event.
- **A dead key is replaced.** If a proxy never joined before its key lapsed,
  or its node was deleted in headscale, a new key is minted and the pod
  restarted onto it: at most once a day for a proxy, never on a node listing
  that comes back empty or without keys, and only after headscale has
  confirmed by id that the node the proxy was last seen as is gone.
- **A key does not outlive what it was minted for.** A device taken down
  before anything joined with its key has that key withdrawn in headscale, so
  it cannot enrol a device later for whoever read it while its Secret existed.
- **The operator decides the tags.** Nodes get `NODE_TAGS`. The tags
  annotation may ask only for tags listed in `ALLOWED_TAGS`; anything else is
  refused, because the operator mints with an admin API key.
- **The API key is a mounted file** (`HEADSCALE_APIKEY_FILE`), re-read when it
  is replaced. The shipped manifest also sets `HEADSCALE_APIKEY` from the same
  Secret for now, so that the previous build, which reads only that, can still
  start after a rollback; the file wins when both are set. The pod reports not ready while headscale rejects the key, and
  logs how long the key has left, with a daily warning in its last two weeks.
- **Proxy pods meet the `restricted` Pod Security profile**: userspace
  networking, non-root, no capabilities.
- **Proxy images are pinned by digest.** The defaults are in
  `cmd/images.go`; `PROXY_IMAGE` and `FORWARDER_IMAGE` override them and must
  carry a digest too, unless `ALLOW_UNPINNED_IMAGES=true`. A new image reaches
  running proxies as `PROXY_ROLL` says.
- **The parent says what was published.** The operator writes a
  `headscale.local/status` annotation on each Service, Ingress and
  HTTPRoute it publishes: a JSON list with, for each device, its tailnet
  hostname, a state (`Pending`, `Joined`, `Refused` with the reason), and
  once joined the node id, tailnet addresses and tags. It is rewritten only
  when it changes, and a device entering `Pending` or `Joined` raises an
  Event.
- **Cleanup.** A finalizer on the parent removes the node and the proxy. A
  periodic pass picks up what no finalizer got to, working from the same
  record: it removes a node only when a Secret records its key, never one that
  joined with a reusable key, and one it cannot place only with
  `REAP_UNRECORDED=true`. It starts in dry-run (`REAP_DRY_RUN=true`) and logs
  what it would remove; it also removes nothing while `DRY_RUN` is on.

- **Nothing irreversible on the first run.** `DRY_RUN=true`, which is how
  `config/deploy.yaml` ships, holds back every deletion, retagging, key
  replacement and change of owner, in every controller, and logs each as a
  line beginning `dry run: would `. New parents are still enrolled and status
  is still written. Turn it off when you agree with what the log says it
  would do. Separately, `MAX_TEARDOWNS` (default 1) caps how many proxies are
  torn down in any ten minutes, so that a wrong `GATEWAY_NAME` cannot take
  every proxy off the tailnet at once; it caps key replacements the same
  way, counted apart, and at most one node is retagged in ten minutes. What
  it allowed is kept in a ConfigMap, so a restart does not allow it all
  again, and while that record cannot be read or written nothing goes.

- **Upgrades do not restart or repoint every proxy at once.** `PROXY_ROLL`
  decides how a running proxy gets a changed pod template or serve config
  (where it forwards to, which changes with `TARGET_SERVICE`, `TARGET_PORT`
  or a published Service's ports): `none` (not at all, which is how
  `config/deploy.yaml` ships), `one` (one proxy at a time by name, each only
  after the last is healthy and ten minutes have passed; the default) or
  `all`. While `DRY_RUN` is on, a running proxy's serve config is not
  rewritten at all, and the log says from where to where it would have been.

Every setting is in `config/deploy.yaml` with what it means, and the reasons
behind the design are in `docs/DESIGN.md`.

## The annotation domain

Every annotation, label and finalizer of the operator is filed under one
domain, `headscale.local` unless you say otherwise: `headscale.local/expose`,
`headscale.local/tags` and the rest. It is a name nobody can register, so a
manifest written against it depends on nobody's domain.

`ANNOTATION_DOMAIN` replaces it, for a cluster that already has objects filed
under another name. It is read once at start and is part of the operator's
identity: an operator started under another domain sees none of the
annotations, proxies or finalizers the earlier one knew. **Choose it before
the first object is annotated and do not change it afterwards**; to change it
on a live cluster, take every published object down first.

## Why per-service keys matter

A reusable pre-auth key is a standing credential to join the mesh. Anyone
holding one can register a node, and if the key is untagged that node inherits
the *user's* ACL rights rather than a service's. Scoping one key to one proxy
means revoking it revokes exactly that proxy.

## headscale API notes

Findings from building against headscale **0.29.3**, recorded because each one
fails silently rather than loudly.

**The CLI and the HTTP gateway use different field casing.** `headscale nodes
list -o json` emits snake_case (`given_name`); the gateway emits camelCase
(`givenName`). Copying field names from CLI output into an API client produces
structs that decode to zero values without erroring.

**`tags` is one field, not three.** Older releases split valid/forced/invalid
tags. A struct expecting `validTags` decodes to an empty slice against 0.29 —
which would make a reaper conclude every node is untagged and act on it.

**Tagged nodes are reparented to a synthetic `tagged-devices` user.** Ownership
therefore cannot identify what a node belongs to, and a tag only says what it
may reach. The pre-auth key it joined with does identify it: a node carries
that key as `preAuthKey` (`null` for an interactive login), with an `id`.

**A key string is shown once.** The answer to a mint carries the key. Key
listings and the `preAuthKey` inside a node carry it masked, as
`hskey-auth-<12 characters>-***`.

**Listing pre-auth keys ignores `?user=`.** `ListPreAuthKeysRequest` has no
fields; the answer is every key of every user, some with a null user.

**Expiring a pre-auth key takes its id only**: `{"id": "<uint64>"}`. A
request naming the key by `{user, key}` is not understood.

**There is no "which API key am I".** `GET /api/v1/apikey` lists each key with
a masked prefix (`hskey-api-<12 characters>-***`); the token in use begins
with exactly one of them once the `***` is removed, which is how the operator
finds its own key's expiry.

**Deleting an absent node returns 404.** Treat that as success, or a finalizer
retries forever against a node that is already gone — the classic way to strand
a resource in `Terminating`.

Available API surface, from the v1 proto:

| Resource | Methods |
|---|---|
| PreAuthKey | Create, Expire, Delete, List |
| Node | Get, List, Delete, Expire, Rename, SetTags, SetApprovedRoutes |
| Policy | Get, Set, **Check** |
| User | Create, Rename, Delete, List |
| ApiKey | Create, Expire, Delete, List |

`CheckPolicy` validates a policy without applying it, which is what makes
automated ACL edits safe to attempt at all.

## Status

Pre-release. It runs one live cluster, on headscale 0.29.8 with tailscale
1.104.7 proxies, and has no tagged version or published image yet: build the
image yourself (see Building).

Run live there:

- Twelve services, each its own device with its own single-use key: HTTPRoute
  hostnames through a Gateway, and Services published directly.
- Proxies under the restricted pod profile (non-root) on images pinned by
  digest, and the one-at-a-time roll onto a new proxy image.
- Teardown of a device with everything made for it, and a tag change on a
  live device.
- KubeVirt VMs on throwaway machines, both behind a proxy and joining by
  themselves with Tailscale SSH, including taking the SSH tag off an open
  session.

Not yet run live: key renewal, the reaper outside its dry run, Ingress (the
live cluster uses the Gateway API), and egress on the current build. Those are
covered by tests that run offline against an in-memory headscale and a
Kubernetes client enforcing the RBAC in `config/deploy.yaml`.

## Limits to know before relying on it

- **A hostname's device is not a boundary around that hostname.** A proxy for
  an Ingress or HTTPRoute passes raw TLS to the Gateway or ingress controller
  behind `TARGET_SERVICE`. Whoever may reach one such device can ask that
  Gateway for any other hostname it serves, so an ACL on the device's tag
  limits who reaches the Gateway, not which route they reach. Publish the
  Service directly where a per-service ACL has to mean what it says.
- **Whoever may annotate an object may publish it**, under any tag in
  `NODE_TAGS` or `ALLOWED_TAGS`, from any namespace, until you say otherwise.
  In a shared cluster set `ALLOWED_NAMESPACES`, and give a team its own tag
  with `NAMESPACE_TAGS` rather than `ALLOWED_TAGS`.
- **The operator holds a headscale API key**, which is full control of the
  tailnet; headscale has no narrower one. Its Service permission is
  cluster-wide and includes delete, for the egress `<name>-mesh` Services.

## Building

```sh
docker build -t REGISTRY/headscale-service-operator:VERSION .
```

Push it to a registry your cluster can pull from and put that reference, by
digest, in `config/deploy.yaml`. For development:

```sh
go build ./... && go vet ./...
go test -count=1 -race ./...
```

The live API tests need a control plane and skip without one:

```sh
HEADSCALE_URL=http://localhost:18080 HEADSCALE_APIKEY=<key> go test ./... -v
```

Mint a key with `headscale apikeys create --expiration 2h`.

Go 1.22 or newer is required on macOS — earlier toolchains link test binaries
without `LC_UUID`, which recent macOS refuses to execute.

## License

Apache License 2.0; see [LICENSE](LICENSE). Security reports: see
[SECURITY.md](SECURITY.md).
