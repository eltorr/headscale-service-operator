# What the operator does, and what it holds back

The rules it keeps, one by one. The reasons behind them are in
[DESIGN.md](DESIGN.md); every setting is in
[config/deploy.yaml](../config/deploy.yaml) with what it means.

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
  is replaced, and is not in the pod's environment. The pod reports not ready
  while headscale rejects the key, and logs how long the key has left, with a
  daily warning in its last two weeks. An `http` `HEADSCALE_URL` is warned
  about at start: the key crosses the network on every call.
- **A minted key is checked before it is used.** It must be single-use and
  carry exactly the tags asked for, or it is withdrawn. A key whose Secret
  cannot be stored is withdrawn too.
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

## Why per-service keys matter

A reusable pre-auth key is a standing credential to join the mesh. Anyone
holding one can register a node, and if the key is untagged that node inherits
the *user's* ACL rights rather than a service's. Scoping one key to one proxy
means revoking it revokes exactly that proxy.
