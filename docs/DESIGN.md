# Design

Why this operator is shaped the way it is. Read alongside the README, which
says what has and has not been run live.

## The enrollment model

A service is enrolled by naming it in an Ingress and giving it a tag:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: gitlab-webservice-default
  annotations:
    headscale.local/expose: "true"
    headscale.local/tags: "tag:svc"
spec:
  ingressClassName: cilium
  rules:
    - host: gitlab.example.com
```

The operator mints a pre-auth key carrying `tag:svc`, starts a proxy whose
hostname is `gitlab`, and headscale republishes it as `gitlab.<base-domain>`
over MagicDNS. Authorization follows from the tag: ACL rules written against
`tag:svc` apply to every service enrolled under it, without naming any of them
individually.

The annotation is a request. The operator hands out its default tags
(`NODE_TAGS`) and whatever else its owner has listed in `ALLOWED_TAGS`, and
refuses a parent that asks for any other tag: it mints keys with an admin API
key, so without that list the right to edit an Ingress would be the right to
put a node under any tag in the policy. Editing the annotation later retags
the node in place.

What retags a node is the request changing, and nothing else. The auth-key
Secret records the tags the node has (`headscale.local/applied-tags`)
and the tags its parent was asking for when that was settled
(`headscale.local/requested-tags`); a node is retagged when the parent
asks for something other than the recorded request. A proxy with no record
at all — enrolled by an earlier build, or one whose key id has only just
been found — has its node's tags written down as found and is not touched:
they may have been set by hand in headscale, and overwriting them on the
first reconcile after an upgrade is not a decision an upgrade should make.
If they differ from what the parent asks for, the parent gets a
`TagsDiffer` Warning naming both. To have the node carry other tags, change
the tags annotation (or `NODE_TAGS`) to them, or set them in headscale by
hand; deleting the `requested-tags` annotation from the Secret makes the next
reconcile apply what the parent asks for now.

That is the whole point of tagging here. Nodes registered *without* a tag are
owned by the human who registered them and inherit that user's ACL rights —
which on a typical policy means full mesh access. A tag is what makes an
enrolled service a service rather than an extension of its operator's
credentials.

### Namespaces

`ALLOWED_NAMESPACES` limits who may publish at all and `NAMESPACE_TAGS` gives
a namespace tags of its own (`namespaces.go`). Both are the operator's
settings; a label on the namespace would be a right held by whoever may edit
it. A parent outside the list is refused the way refused tags are: nothing new
is made, and a proxy it already has keeps running and still goes when the
parent does, so shortening the list is not a teardown. With `DEFAULT_EXPOSE`
on, every Ingress and HTTPRoute outside the list is refused and says so.

A proxy whose owner goes is passed only to a parent that would itself have
been published (`mayInherit`). It keeps its node and the node's tags, and a
refused parent is never reconciled far enough to change them.

## Why Ingress and not Service

Charts already declare their hostnames in Ingress objects — GitLab's alone
produces three. Watching Ingress means a chart installed unchanged gets its
hosts on the mesh with no extra objects, no wrapper templates, and no fork of
someone else's chart.

Watching Service would mean one annotation per Service and a second source of
truth for hostnames that Ingress already holds.

That is the answer for web services. A Service can also be published by
itself, for what has no Ingress or route to annotate; see "Publishing a
Service directly".

## HTTPRoutes

A cluster that has moved to the Gateway API declares its hostnames in
HTTPRoutes instead, and the same model applies: the expose annotation on a
route, one proxy per concrete hostname (wildcards are skipped; a MagicDNS name
is a concrete one). `GATEWAY_NAME` narrows this to the routes attached to one
Gateway; left empty, a route is considered whichever Gateway it is attached
to. `TARGET_SERVICE` is then the Gateway's Service rather than an ingress
controller's. All proxies forward to that one Service.

A hostname being migrated has an Ingress and an HTTPRoute for a while. They
would both come to the same proxy name, so the proxy is handed from one to the
other in place — relabelled, with its pod, state and node untouched — rather
than torn down and enrolled again.

Handing a proxy on, or refusing a name that is taken, means asking which
routes want a hostname. On a cluster without the Gateway API that question
has no kind to ask about, and the operator is run there with
`WATCH_HTTPROUTES=false`: "no such kind" then means there are no routes. With
route watching on, the kind is known to be served, so the same answer during
a reconcile is the API server's discovery failing for a moment. It is treated
as an error and retried, never as "no routes": read that way, a finalizer
would tear down a proxy the live route was about to inherit, and a parent
arriving at a route's proxy name would take the route for gone. The reaper
follows the same rule.

## Why an annotation and not the ingress class

An Ingress carries exactly one `ingressClassName`, and the real ingress
controller needs it. The class cannot also mean "put this on the mesh". So the
operator watches a configured class and takes its decision from an annotation.

`DEFAULT_EXPOSE` inverts the default for clusters where everything behind the
ingress should be on the mesh; the annotation still wins either way, so opting
out stays possible.

## Why one proxy per hostname

Each proxy is a headscale node, and a node has one MagicDNS name. Per-hostname
proxies give each service its own mesh identity, its own address, and its own
ACL position.

The alternative — a single node advertising a subnet route to the ingress —
needs one pod for any number of services, but collapses every service to one
identity, requires `--accept-routes` on every client, and exposes a route
rather than a service. It is a reasonable choice for some clusters and a poor
default.

## Why raw TCP forwarding

The proxy forwards TCP to the ingress rather than terminating TLS. The ingress
already holds a certificate for these hostnames, so passthrough keeps TLS
end-to-end between client and ingress, and the proxy never handles a private
key.

It forwards to the Service's **cluster DNS name**, not its ClusterIP: a
reinstall that changes the address would otherwise leave proxies pointing
somewhere nothing answers, and that failure is silent — the pod stays healthy
and connections simply hang.

## Why userspace networking

Kernel-mode tailscale needs `NET_ADMIN`, which the `baseline` Pod Security
profile withholds and `restricted` certainly does. Userspace mode runs under
`restricted` with no capabilities at all.

The proxy pods set what the profile asks for: a non-root UID (1000, as in
Tailscale's own userspace examples; neither image declares one), no privilege
escalation, all capabilities dropped, and the runtime's default seccomp
profile. The forwarder's root filesystem is read-only. Tailscale's is not:
containerboot and tailscaled write a socket and look for a log directory, and
making that read-only is worth doing only once it has been tried on a live
proxy.

The cost is that `TS_DEST_IP` is unavailable — it requires kernel networking —
hence the serve-config approach above. This is not a workaround for a missing
feature; it is the supported path for unprivileged proxies.

## Ownership: labels, not owner references

Proxies live in the operator's namespace while their parent Ingress lives in
the application's. Kubernetes forbids cross-namespace owner references, so
parentage is recorded in labels and cleanup is driven by the finalizer on the
parent.

Owner references are still used *within* the proxy namespace, where they are
valid and let the garbage collector do the work.

## Where node state lives

In a Kubernetes Secret (`TS_KUBE_SECRET`), not a volume. Secret-backed state
survives pod restarts and is garbage-collected with its owner, so losing a
proxy cannot strand a node registration. Volume-backed state has neither
property: a lost volume produces a re-registration under a new name and an
orphan nothing will clean up.

Each proxy gets its own ServiceAccount whose Role names *only its own Secret*
in `resourceNames`. Node state is a credential; one proxy must not be able to
read another's.

## Replacing a key that can no longer register its proxy

A pre-auth key registers one node, once, within a day. A proxy whose pod
could not start for a day, or whose node was deleted in headscale, holds a
key that will never work again, and the operator replaces it: the old key is
expired, the node identity in the state Secret emptied, a new key minted and
the pod restarted onto it (`key_renewal.go`).

That remedy wipes a node identity, so the evidence has to be more than one
lookup that found nothing. All of this must hold:

- **No node joined with the recorded key, in a listing that can be
  believed.** A node listing that is empty, or in which no node at all shows
  the key it joined with, is not taken to mean this proxy has no node: an
  answer like that says the same about every proxy at once, and each then
  had its state wiped and its key replaced on every resync. The price is a
  tailnet whose only keyed node is this proxy's; there the key is not
  replaced, and the log says how to re-enrol the proxy by hand.
- **Headscale reports the key as used, or as lapsed.**
- **The node the proxy was last seen as is gone.** The first reconcile that
  sees a proxy's node records its id on the auth-key Secret
  (`headscale.local/node-id`), and the status annotation on the parent
  carries it too. Before anything is wiped, headscale is asked for that node
  by id. Only "not found" lets the renewal go on; a node that is still there
  means the listing was wrong, and an error means headscale could not say.
- **The proxy has not been re-keyed in the last 24 hours.** The time of each
  renewal is recorded on the Secret (`headscale.local/key-renewed-at`).
  Whatever the evidence, a wrong conclusion then costs one restart and not
  one every resync.

## Proxies enrolled before key ids were recorded

A node is known by the id of the pre-auth key it joined with, recorded on the
proxy's auth-key Secret when the key is minted. A proxy enrolled by a build
that did not record it has nothing there, and without the id its key cannot
be renewed, its tags cannot follow its parent, and its node has to be found
some other way when the proxy goes (see "Removing the node of a proxy with no
recorded id" below).

The id can still be found. The Secret holds the whole key the proxy joined
with, and headscale shows the first part of each key on the node that used it
(`hskey-auth-<12 characters>-***`). On each reconcile of a proxy with no
recorded id the operator lists the nodes and records the id when all of this
holds:

- the Secret holds a whole key;
- exactly one node joined with a key beginning with the shown part, and the
  shown part is at least `hskey-auth-` and eight characters, so that it tells
  keys apart;
- that key is single-use, as every key the operator mints is;
- the node carries one of the operator's tags (`NODE_TAGS` or
  `ALLOWED_TAGS`).

The node's name plays no part. No node, or several, or a reusable key, or an
untagged node records nothing: the proxy stays as it was, and the operator
says why once in its log. A wrong id would be a wrong node deleted later, and
a proxy left without one still works.

Recording the id mints nothing and restarts nothing; the proxy is already on
the tailnet. It costs one listing of nodes per reconcile for as long as a
proxy has no id, and nothing once it has. No part of a key is logged, the
shown part included.

### Enrolling a proxy afresh by hand

A proxy left without an id works; it is only not looked after. To have it
enrolled again from nothing, the order matters:

1. delete its node in headscale (`headscale nodes list`, then
   `headscale nodes delete -i <id>`);
2. delete both of its Secrets, `<proxy>-authkey` and `<proxy>-state`;
3. once the operator has recreated them (its next reconcile, at most
   `RESYNC_INTERVAL` later), delete its pod.

Deleting the Secrets without the node first leaves the old node holding the
name. The proxy then registers beside it, headscale gives it a suffixed name,
and the old node is recorded nowhere and removed by nothing.

### Removing the node of a proxy with no recorded id

Teardown deletes the node that joined with the recorded key. For a proxy that
never got an id there are three cases, and each errs towards leaving a node
behind: a leaked node is removed by a person in a minute, and a deleted one
that was somebody else's cannot be put back.

- **The auth-key Secret is gone.** Nothing records which node was the
  proxy's, so none is deleted. A Secret that could not be read is an error
  and the teardown is retried; it is never taken to mean "nothing recorded".
- **The Secret exists, and the release is not the parent's own teardown.** A
  parent that stops naming one of its hosts, a newcomer releasing what a
  vanished parent left under the name it wants, and the reaper all remove the
  proxy's objects and no node.
- **The Secret exists, and the parent itself is being deleted or
  un-exposed**, meaning its expose annotation says `false`. A parent that is
  merely no longer selected by the operator's settings, because
  `INGRESS_CLASS` or `GATEWAY_NAME` now names something else, is not its own
  teardown: a wrong setting is exactly how every proxy comes to look
  unwanted at once, and it says nothing about a node's name. Nor is a parent
  with no expose annotation at all, which only `DEFAULT_EXPOSE` published:
  turning `DEFAULT_EXPOSE` from on to off cannot be told apart from the
  annotation being taken off, and an absent annotation is never counted as
  the parent's own word, whatever `DEFAULT_EXPOSE` is. Either way its proxy
  is torn down like any other, braked and held by `DRY_RUN`, and no node is
  looked for by name; the log says which setting it was.
  The key in the Secret is tried first, by the rule above: one
  node joined with it, on a single-use key, under one of the operator's tags,
  and that node is deleted. Only if no node shows that key is the name
  consulted, and then a node is deleted only when it is the *one* node called
  by the hostname that carries one of the operator's tags (`NODE_TAGS` or
  `ALLOWED_TAGS`, never the parent's own annotation), joined with a
  single-use key, and is not shown by headscale to have joined with some
  other key. No such node, or two, deletes nothing.

Whenever a node may have been left, the log says why and the parent gets a
`NodeNotRemoved` Warning naming the hostname, so that a person can look at
`headscale nodes list` and remove it by hand.

## The reaper, and why it is a backstop

Finalizers handle deliberate deletion, and each reconcile removes the proxies
a parent still has for hostnames it no longer names. Neither runs for a parent
that went away without its finalizer — removed while the operator was down, a
namespace force-deleted — or for what an interrupted cleanup left behind.

So a periodic pass looks at what exists. It decides by **recorded identity**,
never by a node's name and never by its tags alone:

- **What the operator owns is what the proxy namespace records.** Every object
  of a proxy carries its parent and host in labels, and the auth-key Secret
  carries the id of the pre-auth key its node joined with
  (`headscale.local/preauth-key-id`). A tailnet node is the operator's
  when a Secret records its key id.
- **A proxy whose recorded parent no longer wants it is released** by the same
  code that parent's reconcile would have run: passed on to another parent
  publishing the same hostname, or torn down — the node that joined with the
  recorded key first, then every object. This covers leftovers with no Secret
  and no Deployment at all, such as a ServiceAccount, Role and RoleBinding an
  earlier cleanup missed. The node is removed only if it still carries one of
  the operator's tags (`NODE_TAGS` or `ALLOWED_TAGS`); one that has been
  retagged is left, with its proxy, for a person to look at.
- **A node no Secret records is not provably the operator's.** Headscale keys
  have no description to mark, and people enrol proxies by hand under the same
  tags, with pre-auth keys too. Such a node is touched only if it carries one
  of the operator's tags *and* joined with a key, and then:
  - joined with a **reusable** key: never removed. The operator mints only
    single-use keys, so it is somebody else's.
  - named for a host a proxy still exists for: left alone. That is how the
    node of a proxy enrolled before key ids were recorded looks. A name is
    enough to spare a node and never enough to delete one.
  - otherwise: removed only when `REAP_UNRECORDED=true` is set, which is off
    by default; without it the node is reported once in the log and left.
- **Ownership is read from the top-level objects only** — Secret, Deployment,
  ConfigMap, ServiceAccount, Role, RoleBinding, Service — never from Pods or
  ReplicaSets. Those carry the pod template's labels as they were when the pod
  was made, and a template is not rewritten when a proxy changes parent
  (that would restart it), so a proxy handed from an Ingress to an HTTPRoute
  can have pods that still say Ingress.

Three properties make that safe to run at all:

- **Any list that fails ends the pass** with nothing removed: Ingresses,
  HTTPRoutes, Services, the proxy namespace's objects, or headscale's nodes.
  A failed list is never read as "there are none"; that includes HTTPRoutes
  answering "no such kind" while the operator is watching them.
- **Nothing exposed at all skips the pass.** If the lists are empty because of
  a problem rather than because nothing is wanted, every proxy would look
  abandoned at once. Skipping a cycle is recoverable.
- **Deleting is opt-in.** `REAP_DRY_RUN` starts on. A dry run removes nothing
  and logs one line for each node and each object a real pass would remove, so
  the first thing an operator does in a new cluster is describe its intentions
  rather than act on them.

A pass also has a deadline (two minutes, or the resync interval if that is
shorter) and logs a line when it starts and when it ends. Reads go through
the manager's cache, and a read of a kind whose informer cannot sync waits
without end and without a word: a pass that started and never finished is
now visible, and gives up to try again. The usual cause is an informer
looking further than RBAC lets it, so where each kind's informer looks is
declared once (`internal/controller/cache_scope.go`), `cmd/main.go` builds
the cache from that, and a test checks it against `config/deploy.yaml`.
PersistentVolumeClaims are the case that prompted this: the operator has
created none since node state moved into Secrets, but still lists them in the
proxy namespace so that a state volume left by the earlier layout is removed
with its proxy.

With Secret-backed state the orphan class mostly disappears, which is the
intent: the reaper should be catching exceptions, not doing routine work.

## Dry run, and the teardown brake

The reaper is not the only thing that removes. A finalizer deletes a node, a
reconcile tears down the proxy of a hostname its parent dropped, a dead key
is replaced and the node identity behind it emptied, a changed annotation
retags a node. Each is right when the operator has understood the cluster,
and each is how a wrong setting does damage: a `GATEWAY_NAME` that matches
no route makes every route look un-exposed, and every route's own reconcile
then tears its proxy down.

**`DRY_RUN`** (default `false`; the shipped manifest sets `true`). While it
is on, nothing destructive or identity-changing happens anywhere:

- no headscale node is deleted or retagged, and no pre-auth key is expired;
- no proxy object is deleted;
- no state Secret is emptied and no key replaced;
- no proxy is relabelled for another parent, neither when its owner goes nor
  when an HTTPRoute arrives beside the Ingress it replaces.

Each such decision is logged in one line beginning `dry run: would `, with
what and why, and raises no Event. What only adds is still done, because a
dry run that did nothing would show nothing: a newly exposed parent gets its
key and its proxy, a key id found for an older proxy is recorded, a node's
tags are recorded as found, and the status annotation is written.

A parent deleted or un-exposed while `DRY_RUN` is on keeps its finalizer, so
an object being deleted stays `Terminating` until it is turned off, and its
device stays on the tailnet, reachable exactly as before, until then too:
taking the annotation off or deleting the object does not take the service
off the mesh while `DRY_RUN` is on. That is the honest state: the cleanup
has not been done. Letting the object go would
lose the one moment at which its proxy's node can be identified. A parent
that needs a proxy name still recorded for a parent that is gone waits, and
its status annotation says so.

The checks sit where each decision is made, because only there is the reason
known (`releaseProxies`, `renewDeadAuthKey`, `syncTags`, `standingOf`, the
reaper). Underneath them every controller and the reaper reach headscale
through `guardAPI`, which refuses `DeleteNode`, `SetTags` and
`ExpirePreAuthKey` outright while `DRY_RUN` is on, so that a path which
forgot to ask fails safe (`dryrun.go`). A key that lapsed unused is replaced
without any of those three calls, there being nothing to expire, so the two
steps that replacement is made of, emptying the proxy's node state and
minting its new key, go through functions of their own that refuse under
`DRY_RUN` whoever calls them (`wipeNodeState`, `mintReplacementKey`).
Minting for a proxy that is new is not refused.

`REAP_DRY_RUN` remains the reaper's own switch. The reaper removes nothing
while either is on.

**`MAX_TEARDOWNS`** (default `1`). However a teardown was decided, no more
than this many proxies are torn down in any ten minutes, counted across every
controller and the reaper. Past that the operator refuses, logs an error
naming the setting, puts a `TeardownsHeld` Warning on the parent, and asks
again later; a finalizer keeps its object meanwhile. A teardown that fails
and is retried counts once. `0` allows none. Deleting more proxies than the
limit on purpose simply takes a few windows.

Two other changes are braked the same way, each counted on its own. A key
replacement empties a proxy's node state and restarts it, on evidence that
is a few answers from one headscale, and an answer wrong about one proxy is
likely wrong about all of them: no more than `MAX_TEARDOWNS` keys are
replaced in ten minutes, and the rest are looked at again on their next
reconcile. A retag changes what a node may reach, and a `NODE_TAGS` with a
typo in it asks for every node to be retagged in one pass: at most one node
is retagged in ten minutes (none with `0`), and the log says which were
held. A handover is not braked: it keeps the node and its tags as they are.

What the brake has allowed is recorded in the ConfigMap
`headscale-operator-teardowns` in the proxy namespace. Kept only in memory,
every restart of the operator, a crash loop included, allowed
`MAX_TEARDOWNS` more at once. The record is read past the cache before each
decision and written before what it allows is done, with the
resourceVersion it was read at, so two writers cannot both count the same
slot. It fails closed: while the record cannot be read or written, nothing
is torn down, re-keyed or retagged, and the log says why on every refusal.
A start at which the record could not be read, or did not exist (the first
start of all, or after someone deleted it), has no way to know what the
last ten minutes held, so its first ten minutes count as full. An entry
dated more than two minutes after the operator's clock is not counted:
nothing the brake allowed can be dated in the future, and one that was (a
clock far out, a hand edit) never aged out of the window and held every
teardown until its date. It is logged as an error naming the record and the
entry, and left out when the record is next written. The
operator's Role already grants `get`, `create` and `update` on ConfigMaps in
the proxy namespace, for the serve configs; a ConfigMap was chosen over a
Lease for that reason, and no rule was added. The record carries no parent
labels, so the reaper never takes it for a proxy's leftover.

**`PROXY_ROLL`** (default `one`; the shipped manifest sets `none`). The
operator rebuilds each proxy's Deployment on every reconcile, so a version
that builds the pod template differently restarts every existing proxy, and
used to do so within seconds of starting: all of them, into a template none
had run. The serve config is the same hazard without the restart:
containerboot reloads it when the kubelet refreshes the file, so a changed
`TARGET_SERVICE` or `TARGET_PORT` written straight away repointed every
running proxy within a minute. `PROXY_ROLL` decides how an existing proxy
gets a changed template or serve config, both in one decision (`roll.go`):

- `none`: it does not. The proxy keeps the template and serve config it
  has, is not restarted and forwards where it did, while its labels and the
  rest of its Deployment are kept current. A proxy created from now on gets
  the new template and serve config.

  Kept means kept exactly. A template is written only in the reconcile
  allowed to replace it, never merged with what was built, so what a person
  put on a running proxy's template (an env var, the annotation
  `kubectl rollout restart` stamps) stays until that proxy's turn, under
  every setting. The operator's comparison ignores what it does not set, so
  it used to judge such a template unchanged, write its own over it all the
  same, and restart the pod under `PROXY_ROLL=none` and `DRY_RUN`.
- `one`: one proxy at a time, in order of name. Nothing is rolled in the
  first minute, until each proxy has been looked at once, which is what
  makes the order one of names and not of reconciles. The next follows ten
  minutes after the last, and only once the last is healthy: its Deployment
  reports an available pod on the template it now specifies, and its node,
  found by the key id its Secret records, is online in headscale. If the
  last is still not healthy five minutes after it was rolled the roll stops:
  an error in the log, and a `ProxyRollStopped` Warning on each parent left
  waiting. Nothing is rolled back; the old template is not kept anywhere,
  and a person looking at one broken proxy is better placed than a second
  automatic change. The roll goes on by itself once that proxy is healthy.
  A further change to the template, such as a corrected `PROXY_IMAGE`,
  reaches that proxy first, ahead of the others and whatever its health; with
  nothing new to give it, it is left as it is.
  What was rolled last is read from an annotation on the Deployment
  (`headscale.local/template-rolled-at`), so an operator restarted
  mid-roll neither starts over nor skips the wait. The roll this process
  made last is kept in memory too, and the later of the two counts: the
  Deployments are read through a cache that trails the operator's own
  writes, and the next proxy in line, reading them a moment after a roll,
  would otherwise find none and be rolled alongside. For the same reason a
  proxy given its turn holds it until its roll is written, or it is found
  not to go: the controllers ask from goroutines of their own, and a proxy
  that asked in that moment, first by name, used to be given a turn as well.
- `all`: every proxy as it is reconciled.

A proxy whose Secret records no key id is not rolled by `one` at all. Its
node is found by that id, so once rolled its health could never be shown,
and the roll used to stop at it for good, with advice to look at a pod that
was fine. It keeps the template and serve config it has, the log says once
why and what to do (have its key id recorded by re-enrolling it, or use
`PROXY_ROLL=all`), and it takes no place in line, so the others are rolled
without it. A rolled proxy whose health cannot be checked later on still
counts as unwell and stops the roll, and the error then says that its pod
may be fine and its key id is what is missing. A
restart onto a replacement pre-auth key is not a roll and is not held: that
proxy is already off the tailnet, and it restarts on the template it has.

`DRY_RUN` does not hold a template roll; the two are separate settings
because they answer different questions. Setting `PROXY_ROLL=one` while
`DRY_RUN=true` therefore does restart proxy pods, one at a time onto the new
template, each only after the last is healthy. That is intended: it is the
canary for the restricted security context, and the one change the operator
makes to running proxies while everything else is still held. It does hold a running proxy's serve
config: that changes what the proxy forwards to, and while `DRY_RUN` is on it
is not rewritten, whatever `PROXY_ROLL` says. The log says
`dry run: would rewrite the serve config of a running proxy`, with each port
and where it forwards now and would forward, once for each proxy and each
change rather than on every reconcile. A new proxy gets its serve
config as usual, written once its Deployment has been created.

A serve ConfigMap missing from beside an existing Deployment is the same
kind of change. The running pod forwards where the copy the kubelet last
mounted says, and one written afresh from what this build makes repoints
it; it used to be recreated at once, from the current `TARGET_SERVICE`,
whatever `DRY_RUN` and `PROXY_ROLL` said. It is recreated only in the
proxy's turn, never under `DRY_RUN`, which logs
`dry run: would recreate the serve config of a running proxy`. Until then
the pod keeps forwarding as it did, but cannot start again if it is
restarted, since the ConfigMap it mounts is not there; recreating it by
hand, or letting the proxy roll, brings it back.

**The startup line.** The operator logs, once, every setting that decides
what it manages and what it may remove, as it will act on them: `GATEWAY_NAME`,
`INGRESS_CLASS`, `DEFAULT_EXPOSE`, `NODE_TAGS`, `ALLOWED_TAGS`,
`WATCH_HTTPROUTES`, `DRY_RUN`, `REAP_DRY_RUN`, `REAP_UNRECORDED`,
`MAX_TEARDOWNS`, `PROXY_ROLL`, `PUBLISH_SERVICES`. `DRY_RUN`, `REAP_DRY_RUN`,
`REAP_UNRECORDED` and `PUBLISH_SERVICES` accept `true` or `false` and nothing
else: read loosely, `DRY_RUN=True` used to mean off.

## Rolling back

Going back to a build from before these changes is not symmetrical with
going forward: the older build does not know what this one wrote, and it
acts on a tailnet by rules this one was written to replace.

**Roll back the whole Deployment spec, not the image alone.** The live
operator is deployed from another repository, and a rollback there must
restore the previous Deployment as it was, environment and volumes
included. This build reads the API key from `HEADSCALE_APIKEY_FILE`; the
older one reads only `HEADSCALE_APIKEY` and stops at startup without it. The
shipped manifest sets both, from the same Secret, so that an image-only
rollback still starts, but it brings none of the older settings back: this
manifest's `DRY_RUN`, `PROXY_ROLL` and `MAX_TEARDOWNS` mean nothing to the
older build, and its own safety settings are only what that spec had.

Before running it again:

- **Un-expose every published Service first, with this build still
  running** (remove `headscale.local/expose` from each, with `DRY_RUN`
  off so that it is carried out). A published Service holds the finalizer
  `headscale.local/published-node-cleanup`, which the older build has
  never heard of. It will neither act on it nor remove it, so such a Service
  can no longer be deleted, and its proxy and node are nobody's to clean up.
- **Keep `REAP_DRY_RUN=true` on the older build**, in the spec restored
  for it: it knows nothing of `DRY_RUN`, so that is the only thing holding
  its reaper back. Its reaper decides by
  tag and name: it deletes every node carrying the first of `NODE_TAGS`
  whose name is not a hostname it wants. That takes proxies built by hand
  under the same tag, the node of any proxy headscale has renamed with a
  suffix, and everything this build enrolled that the older one does not
  recognise as wanted, published Services' devices included.
- **Egress proxies are named differently.** This build names them
  `egress-<namespace>-<name>`, the older one `egress-<name>`. A proxy this
  build created is not the one the older build looks for: it creates a
  second proxy and a second node beside it, and leaves the first. Proxies
  that existed before this build kept their old name and are unaffected.
- **Proxies restart again, all at once.** The older build writes its own
  pod template and serve config over each proxy on its first reconcile,
  with no `PROXY_ROLL` to pace it. Every proxy this build created, or rolled
  onto the restricted security context, restarts at once, and an egress
  proxy to a privileged port has its Service sent back to the port the older
  template listens on in the same reconcile. Proxies left untouched by
  `PROXY_ROLL=none` still carry the older template and do not restart, but
  their serve config is rewritten from the older build's `TARGET_SERVICE`
  with nothing holding it back.

What this build recorded stays behind and does no harm: the key id label and
the tag, node id and renewal annotations on the auth-key Secrets, and the
`template-rolled-at` annotation on Deployments, are ignored by the older
build. The `headscale.local/status` annotation on parents is no longer
kept up to date and goes stale; remove it by hand if that matters.

## Publishing a Service directly

A hostname's device forwards 443 to the Gateway, and the Gateway decides
which service answers. That fits web services and nothing else. A database
has no route. A workload that terminates its own TLS, or listens on a second
port, cannot be reached through a device that only knows the Gateway. And a
device that fronts the Gateway can, as far as an ACL is concerned, reach
everything the Gateway serves.

So a Service can be annotated itself, and gets a device of its own:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: cobalt
  namespace: apps
  annotations:
    headscale.local/expose: "true"
    headscale.local/tags: "tag:svc"
spec:
  selector: { app: cobalt }
  ports:
    - { name: https, port: 443 }
    - { name: api, port: 9000 }
```

The operator mints a single-use key carrying `tag:svc`, starts a proxy whose
tailnet hostname is `cobalt`, and has it listen on 443 and 9000, passing each
connection to `cobalt.apps.svc.cluster.local` on the same port. Nothing is
created next to the Service and the Service is not changed. This is the
Tailscale operator's "expose a Service", on headscale: one device per
Service, enrolled and tagged by the operator, with access then granted in
the headscale policy per tag or per device. A device that forwards to exactly
one Service cannot be used to reach another.

### Turning it on

Publishing Services is off unless `PUBLISH_SERVICES=true` (default `false`,
and the shipped manifest says `false`). It is a new kind of parent, and a
Service may already carry `headscale.local/expose: "true"` for reasons
that have nothing to do with this operator, a chart that copies its Ingress
annotations onto its Services for one; with publishing on by default, the
first rollout would have made each such Service a device, `DRY_RUN` or not,
since enrolling only adds. List the Services that carry the annotation
before turning it on.

While it is off the Service controller is not started, and no Service is a
published parent anywhere: not to the reaper, whose "nothing exposed"
guard does not count them, and not to a route or Ingress arriving at the
same proxy name. A device published while it was on is left exactly as it
is, its proxy taken to belong to a parent this run cannot judge, the way a
parent of an unknown kind's is: it is neither looked after nor removed, and
the log says so once. Turning publishing off with Services still published
therefore leaves them, and their `published-node-cleanup` finalizer, as they
are; un-publish them first if they should go.

### The annotation contract

- `headscale.local/expose: "true"` is the trigger, and the only one.
  `DEFAULT_EXPOSE` does not apply to Services: it exists to put everything
  behind an ingress on the mesh, and read for Services it would publish
  every Service in the cluster.
- `headscale.local/hostname` sets the tailnet hostname; without it the
  device is named after the Service. It must be a single DNS label of at most
  58 characters.
- `headscale.local/ports` narrows the ports: a comma-separated list of
  port numbers or port names of the Service. Without it every TCP port is
  published. The device listens on the Service's own port numbers.
- `headscale.local/tags` works as everywhere else: `NODE_TAGS` by
  default, an override only from `ALLOWED_TAGS`.

UDP ports are skipped, by default and when named, and a `PortsSkipped` Event
on the Service lists them: tailscale's serve configuration forwards TCP only.
A hostname that is not a DNS label, a port the Service does not have, or no
TCP port at all refuses the request as a whole with a `NotPublished` Event;
publishing the ports that did resolve would look like success to whoever was
waiting for the one that did not. A refused Service gets nothing, and a
device it already had is left running until the annotation is corrected or
removed.

### How it is told apart from egress

A Service annotation already had a meaning: `egress-target` makes a Service a
way out of the cluster. The two are told apart by which annotation is
present, and neither changes what the other means. `expose: "true"` on a
Service means what it means on an Ingress or a route, reachable from the
tailnet; before this it meant nothing on a Service. `egress-target` is
egress, exactly as before, and the egress controller reads nothing else.

Two controllers watch Services, so they share nothing that either could undo
for the other. A published Service has a finalizer of its own
(`headscale.local/published-node-cleanup`), because the egress
controller takes the common one off any Service without an egress
annotation. And its proxy's objects carry the parent kind
`PublishedService` in `headscale.local/parent-kind`, where an egress
proxy's carry `Service`: under one kind each controller would find the
other's proxy among its Service's children and remove it as a host it no
longer wants. A Service may carry both annotations. It then has two proxies,
`<hostname>-mesh` and `egress-<namespace>-<name>`, and taking either
annotation off removes that one.

### Names and ownership

The proxy is called `<hostname>-mesh`, the same as a route's proxy for a
hostname with that first label. That is deliberate: the name is what
ownership is decided on, and a tailnet has one device per name. A Service
that would be `cobalt` on the tailnet while a route publishes
`cobalt.example.com` meets it at `cobalt-mesh`, and whichever came second is
refused with the same `ProxyNameConflict` Event two colliding routes get. So
are two Services of one name in different namespaces; the hostname
annotation gives one of them a name of its own.

A Service's device is never shared and never passed on. Hostname proxies are
interchangeable between parents publishing that hostname, because they all
forward to the Gateway. A Service's device forwards to one Service and was
minted with that Service's tags, so when the Service goes its device goes,
and a route waiting for the name enrols a device of its own.

### Why the serve configuration, again

The existing proxies already forward raw TCP with tailscale's serve
configuration (`TS_SERVE_CONFIG`), a file with one `TCPForward` entry under
the port it listens on. The format takes any number of ports, each with a
`host:port` destination that may be a DNS name, so a Service's device is the
same pod with more entries in the file: no sidecar, no second mechanism, and
still no TLS termination. `TS_DEST_IP` would have meant kernel networking and
one destination address.

A change of ports rewrites the ConfigMap and nothing else. The key, the node
and the pod template are untouched, so the pod is not restarted. The running
pod picks the change up by itself: the kubelet refreshes the mounted file,
and containerboot watches its serve configuration. Both have been seen on a
live cluster, within about two minutes of the ConfigMap being written.

Which change waits depends on whose it is. What the Service's owner asks for
(its ports, and the `ports` annotation) is recorded on the serve ConfigMap in
`headscale.local/asked-ports`, in the owner's words and not in what the
operator makes of them. When that differs, the owner changed it: under
`PROXY_ROLL=one` it is written at once, takes no turn and holds up no other
proxy. When it does not differ and the serve configuration would still come
out otherwise, the operator changed, and it is paced like a pod template; so
is a ConfigMap with no record. It used to be paced either way, and closing a
VM's SSH and opening it again took ten minutes. `PROXY_ROLL=none` and
`DRY_RUN` hold both kinds.

The status lists the ports the proxy can be expected to answer on, and its
reason says when they are not the ones asked for. A running pod follows a
change only once the kubelet has refreshed the mounted file, and nothing
reports when that was. So when each port last changed is recorded on the
serve ConfigMap (`headscale.local/port-changes`), and for two minutes
the reason says the port is opening, or closing; an opening port is listed
only after them, a closing one no longer. 64 to 71 seconds were measured on a
live cluster.

### Everything else is shared

The key id is recorded on the auth-key Secret and the node is found by it. A
dead key is replaced. Tag changes are applied to the live node. The pod is
the same one held to the `restricted` profile. A hostname change releases
the old device by its recorded key and enrols a new one; removing the
annotation or deleting the Service tears the device down through the
finalizer; while `PUBLISH_SERVICES` is on, the reaper counts a published
Service as a live claim on its proxy and releases the proxy of one that is
gone. The operator needs no RBAC
it did not already have: it reads and patches Services cluster-wide for
egress.

## Publishing a KubeVirt VM

```yaml
apiVersion: kubevirt.io/v1
kind: VirtualMachine
metadata:
  name: dev
  namespace: vms
  annotations:
    headscale.local/expose: "true"
    headscale.local/ssh: "true"         # the default; "false" closes 22
    headscale.local/ports: "443,8443"   # besides 22; numbers
    headscale.local/tags: "tag:vm"      # VM_TAGS when left out
```

The operator keeps one Service for it, `dev-tailnet`, selecting the pod
KubeVirt runs the VM in, and publishes that Service as above. A device called
`dev` then leads to that VM's ports and to nothing else. All that is new is
the Service (`vm_controller.go`); enrolling, tags, pacing, dry run, the brake
and teardown are the Service's. The Service is owned by its VM, so deleting
the VM removes it and its finalizer takes the device off the tailnet. Edits
to it are put back, except the status, which is where what was published is
reported. A Service of that name the VM does not own is never touched; the VM
is refused instead.

It needs `PUBLISH_VMS=true` and `PUBLISH_SERVICES=true`. `VM_TAGS` gives VMs
a default tag of their own, which their namespace must be allowed:
`VM_TAGS=tag:vm` with `NAMESPACE_TAGS=vms=tag:vm`.

**The operator only reads VMs.** Whoever may patch a VirtualMachine may run
what they like on a node. There is therefore no finalizer and no status on
the VM; refusals are Events on it.

**Nothing is put in the guest**: no client, no key, no cloud-init to merge,
any operating system. What follows from that:

- The device leads in. What the VM sends carries no tailnet identity, and an
  ACL cannot name the VM as a source. Reaching one tailnet service from VMs is
  what egress is for; a VM that needs an identity of its own runs a client.
- SSH is the VM's own sshd with its own keys. The VM sees the proxy's address
  and not the caller's, and the tailnet's SSH rules do not apply: they are for
  a client in the guest.
- Tailnet ACLs say who reaches the device. Other pods can still reach the VM
  over the pod network; a NetworkPolicy is what limits that.
- A VM that already runs a client keeps its own device, and two devices cannot
  have one name. Set `hostname`, or retire the client first.
- A pod in the VM's namespace that carries the labels KubeVirt sets would be
  selected too. Who may create pods there may already reach the VM.

Closing a port takes it off the Service first, so a new connection has
no way to the VM even before the proxy has reloaded its serve configuration.
Until it has, the proxy still accepts the client's TCP connection. On a live cluster (Cilium) an SSH session already open stopped within seconds of
the port being closed; whether one is cut depends on the cluster's Service
implementation, so do not rely on it elsewhere.

### A VM that is on the tailnet itself: agent mode

In the namespaces of `VM_AGENT_NAMESPACES` a published VM is by default its
own device (`vm_agent.go`); `headscale.local/mode: proxy` asks for the
proxy instead. It is what Tailscale SSH needs, which ends in the tailscaled
of the machine one logs in to, and it gives what the VM sends an identity the
ACL can name.

```yaml
metadata:
  annotations:
    headscale.local/expose: "true"
    headscale.local/ssh: "true"         # the default
    headscale.local/tags: "tag:vm"      # VM_TAGS when left out
spec:
  template:
    spec:
      domain:
        devices:
          disks: [{name: tailnet, serial: tailnet, disk: {bus: virtio}}]
      volumes: [{name: tailnet, secret: {secretName: dev-tailnet-join}}]
```

and, the same in every VM, a unit that mounts that disk and runs its
`join.sh` at every boot. `config/examples/vm-agent.yaml` is a whole VM that
was run this way, with the unit, the package install and a NetworkPolicy for
its namespace. Three things in it are not optional:

- a root disk that outlives a restart, because the node's identity is on it
  and the key it joined with is spent;
- a pinned `macAddress`: KubeVirt picks a new one for every start, cloud-init
  wrote the guest's network settings for the first, and a VM without it comes
  back from its first restart with no network at all;
- Tailscale 1.104.4 or newer in the guest.

The status and the Events about the device are on the Service
`<vm>-tailnet`, which the operator makes and the VM owns; a request the
operator refuses is a `NotPublished` warning on the VM itself.

The operator mints a single-use key and puts it into the Secret
`<vm>-tailnet-join`, which goes with the VM; the key is taken out once the
node is there. The VM waits for that Secret to start. The node is known by
its key as a proxy's is, so tags, refusals, the brake, the status and removal
are the same code.

**SSH is a tag.** The guest always runs the Tailscale SSH server. The policy's
`ssh` rule names `VM_SSH_TAG`; the annotation puts that tag on the node or
takes it off. Nobody may ask for the tag, and the operator refuses to start
where it is in a tag list. Taking it off is not held by the brake, which
otherwise lets one device be retagged in ten minutes: it only takes access
away. `DRY_RUN` holds it like any retag. The operator does not edit the
policy: until its `ssh` rule names that tag and no other tag these VMs carry,
`ssh: "false"` takes nothing away.
Seen on a live tailnet (headscale 0.29.8, Tailscale 1.104.7): with the tag
taken off through headscale, a login was refused and an open session was closed
within a second, without the client reconnecting; put back, a login worked as
fast.

Its limits:

- The guest holds an identity. Who breaks into the VM has the device and what
  its tags may reach.
- Ports are the ACL's business; a `ports` annotation is refused, not ignored.
- An agent may have only the tags `NAMESPACE_TAGS` gives its namespace, and
  never `NODE_TAGS` or `ALLOWED_TAGS`: the guest is the device, and a guest
  with `tag:svc` is a service to every rule that trusts services. Keep those
  two kinds of tag out of an agent namespace's list.
- What the Service says of itself is not believed. Whoever may write Services
  can give one the annotations and an owner reference to any VM, so the VM is
  read, and the Service must be the one it is published through and be what
  it asks for. Who may edit the VM decides.
- The operator needs `create` and `patch` on Secrets in those namespaces
  (`config/vm-agent-role.yaml`) and cannot read any. It creates the Secret,
  which fails on one already there, records its UID in its own namespace and
  patches only that UID, so one made by somebody else is left as it is
  whatever it holds. If the record is lost between the two, the Secret has to
  be deleted by hand; the error says so. A Secret in a namespace can be read
  by whoever may read Secrets or create pods there: until the VM has joined,
  that includes its key.
- The Secret is read into the disk when the VM starts. A key replaced later
  reaches a running VM with its next restart. A wiped disk on the same VM
  needs its node deleted in headscale first, since its key is spent.
- A change of mode takes the device off the tailnet and makes a new one.

## What was published, on the parent

Tailscale's operator leaves "what did this annotation come to" to be worked
out from its own objects. Here the answer is written on the parent, in one
annotation:

```yaml
metadata:
  annotations:
    headscale.local/status: >-
      [{"hostname":"cobalt","state":"Joined","nodeId":"41",
        "addresses":["100.64.0.41","fd7a:115c:a1e0::29"],
        "tags":["tag:svc"],"ports":[443,9000]}]
```

It is a JSON list with one entry per device, ordered by hostname: one for a
Service, one per hostname for an Ingress or HTTPRoute. `state` is one of:

- `Pending`: a key is minted and the proxy exists; no node has joined yet.
- `Joined`: the node is on the tailnet; `nodeId` and `addresses` are its.
  When the name asked for was held by another device as this one joined,
  headscale gives the node another, and MagicDNS answers for that one: the
  entry then carries it as `name`, `reason` says what to do, and the parent
  gets a `DeviceRenamed` warning. Remove or rename the other device and
  rename the node (`headscale nodes rename`); the note goes by itself.
- `Refused`: nothing was done, and `reason` says why (tags outside the
  allow-list, a proxy name that belongs to another parent, an annotation
  that cannot be used).
- `Shared`, on an Ingress or HTTPRoute only: another parent publishing the
  same hostname owns the device, and `reason` names it.
- `Unknown`: the proxy exists but its node cannot be told, because it was
  enrolled before key ids were recorded and could not be matched, or because
  headscale could not be asked and nothing was reported before.

`tags` are the tags the node has as far as the operator knows, `ports` the
ports a Service's device listens on, and `skippedPorts` the ones left out
for not being TCP. `hostname` is the name asked for; headscale may have
given the node a suffixed one, and `nodeId` is what identifies it.

The annotation is written only when it would change, as a patch of that one
annotation, and the controllers ignore an update that touches nothing else,
so the operator's own write does not wake the reconcile that made it. Headscale
being unreachable for a moment is not a change of state: what was last
reported stays. A device entering `Pending` or `Joined` raises a Normal
Event (`DevicePending`, `DeviceJoined`); a refusal already has its own
Warning. Reporting costs headscale nothing: it reuses the one node lookup
every reconcile already makes. The annotation is removed when the parent is
no longer published.

## Egress

Ingress proxies put cluster services on the mesh. Egress is the reverse: a
cluster workload needs to reach a service that only exists on the tailnet —
say an ollama API on a mesh node — and the connection should leave the
cluster as a tagged tailscale identity that headscale ACLs govern, not as
whatever the node's uplink happens to be.

### The annotation contract

Annotate any Service:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: ollama
  namespace: apps
  annotations:
    headscale.local/egress-target: "omni.example.com:11434"
    # optional; defaults to the operator's NODE_TAGS
    headscale.local/tags: "tag:svc"
```

- `headscale.local/egress-target` — **required trigger**, value is
  `<mesh-hostname>:<port>`. The hostname is resolved *inside the tailnet*
  (MagicDNS), not by cluster DNS.
- `headscale.local/tags` — optional comma-separated ACL tags for the
  egress node; defaults to the operator's default tags. Like ingress, only
  tags in `NODE_TAGS` or `ALLOWED_TAGS` are honoured, and a Service asking
  for another is refused.
- `headscale.local/expose` has no effect on egress. On a Service it
  asks for the other direction, and the two can be set together; see
  "Publishing a Service directly".
- `DEFAULT_EXPOSE` has no effect on egress. Initiating connections out of
  the cluster is a different decision from being reachable, so egress is
  opt-in by annotation only.

The operator then creates, in the proxy namespace: an
`egress-<namespace>-<name>` proxy Deployment (mesh hostname the same,
prefixed so it can never collide with an ingress host, and carrying the
namespace so the same Service name in two namespaces is two proxies; a proxy
enrolled before the namespace was added keeps its `egress-<name>` for as long
as its Service does), the same per-proxy identity ingress proxies get
(authkey Secret, state Secret, ServiceAccount, Role, RoleBinding), and a
ClusterIP Service fronting the pod. Next to the annotated Service it creates
`<name>-mesh`, an ExternalName alias into the proxy namespace — a
selector-bearing Service cannot select pods across namespaces. Workloads dial
`http://<name>-mesh.<ns>.svc:<port>`.

`<name>-mesh` lives in the application's namespace, where a person may already
have a Service of that name, so the operator writes to or deletes it only when
its labels say the operator made it for this very Service (managed-by, and
parent labels naming it; the host label is not consulted, so a mesh Service
from before proxy names carried the namespace is still recognised). If the
name is held by anything else, the egress Service is refused with a
`MeshServiceConflict` Warning before any key is minted or object created, and
it is retried with backoff. At teardown a Service of that name that is not the
operator's is left as it is and does not hold the finalizer. The delete
carries the UID and resourceVersion that were checked, so a Service replaced
between the read and the delete is not removed in its place. The proxy's own
Service in the proxy namespace, `egress-<namespace>-<name>`, is held to the
same rule: one of that name not labelled as this proxy's refuses the egress
Service before anything is minted, and is never overwritten.

### Why SOCKS5 + socat, not TS_DEST_IP

`TS_DEST_IP` is containerboot's egress knob, but it programs iptables DNAT
and therefore requires kernel networking — exactly what these proxies gave up
to run under the restricted Pod Security profile. What userspace tailscaled
*does* offer is a local SOCKS5 server (`TS_SOCKS5_SERVER=localhost:1055`)
whose CONNECT handler resolves MagicDNS names inside the tailnet.

So the egress pod runs two containers: containerboot in userspace mode with
the SOCKS server on loopback, and socat forwarding
`TCP-LISTEN:<port>,fork,reuseaddr` to
`SOCKS5-CONNECT:localhost:1055:<mesh-hostname>:<port>`. socat 1.8's
`SOCKS5-CONNECT` sends a non-IP target as a SOCKS5 domain address
(ATYP=domain), so name resolution happens in tailscaled — the property the
whole path depends on, since the target's name does not exist outside the
tailnet. The pod runs as a non-root user with no capabilities, which cannot
be relied on to bind a port below 1024, so for such a target socat listens
on `<port>+10000` and the proxy Service maps `<port>` onto it; what workloads
dial is unchanged. The proxy Service is written from the pod template the
Deployment actually has, not from the one this build would write: a proxy
that `PROXY_ROLL` keeps on an earlier template, whose forwarder listens on the
target's port itself, keeps a Service that sends there, and the Service
changes in the same reconcile that rolls the template. Pointing it at the new
port early would break every connection through a pod that looks healthy.
socat 1.7 has no SOCKS5 support at all, hence `FORWARDER_IMAGE`
defaults to an `alpine/socat` 1.8 tag. `fork` gives one child per connection,
so a dead upstream fails that connection rather than the listener.

`tailscale nc` per-connection was rejected as the forwarder: it would spawn a
process per connection through the CLI and has no listener half anyway.

### Verifying egress actually works

1. Annotate a Service whose target hostname resolves on the mesh and is
   permitted by an ACL rule for the egress node's tag.
2. Confirm a pre-auth key was minted, the `egress-<namespace>-<name>` Deployment is
   `Running` in the proxy namespace, and `<name>-mesh` exists beside the
   annotated Service.
3. Confirm the node appears in `headscale nodes list` as `egress-<namespace>-<name>`
   **with the expected tag** — untagged means the ACL position is wrong.
4. From a workload pod: `curl http://<name>-mesh.<ns>.svc:<port>/...` and
   confirm the answer comes from the mesh target.
5. Remove the annotation and confirm the node, the proxy objects, and the
   `<name>-mesh` Service are all cleaned up.

## Rejected alternatives

**Forking Tailscale's operator.** Licensing permits it, but the codebase's
centre of gravity is its control-plane client — OAuth credentials, the tailnet
API for keys, devices and tags — which is exactly the part that does not
transfer. What remains is Kubernetes plumbing, plus several CRDs this project
does not need and a fast-moving upstream to diverge from permanently.

**A CRD instead of annotations.** A CRD is a better fit when the thing being
described has no existing home. Hostnames already live in Ingress objects, and
annotations compose with charts nobody controls; a CRD would mean maintaining a
parallel object per service.

**Subnet router.** Covered above: fewer pods, worse identity, and a client-side
requirement.
