# Security gaps and their status

An independent security review answered "is this hardened
and secure by design?" with **no**, and listed what stood in the way. This
file is that list, with what has been done about each item. It is kept so
that nobody has to take "hardened" on trust.

A second review read those fixes and found some of them incomplete. They
were corrected, and this file with them; the corrections themselves have had
no review.

"Fixed" means changed in code or in the shipped manifest. Most of what is
marked fixed below has run on a throwaway cluster at most. The rows on the lease namespace
(8) and the startup warning (13g) are tested in part only: the pieces are,
the wiring in `main` is not.

## Fixed

| # | Gap | Severity | What changed |
|---|---|---|---|
| 1 | An `egress-target` annotation reached the forwarder's command line as written, so one annotation ran a command in a proxy pod | high | The host must be a DNS name or an IPv4 tailnet address |
| 2a | Egress was started for every installation | medium | Off unless `EGRESS=true`. Off, an earlier proxy is left alone, and a deleted Service is still released |
| 2b | A tailnet peer allowed to reach an egress node's SOCKS port got a proxy onto the tailnet as that node | medium | Egress proxies are made with `--shields-up`. One made by an older version has it only after it is rolled |
| 2c | An egress target could be a name or address inside the cluster, a way round the asking namespace's NetworkPolicy | medium | The target must be a device headscale lists, and the proxy dials its address and not its name. A proxy already running with a refused target is reported and not removed |
| 3 | A minted key whose Secret could not be stored stayed valid for a day, and every retry minted another; a wildcard Ingress host and an over-long parent name did it without end | medium | Withdrawn on any failure to store, in a dry run too; nothing minted for a Secret the API server would refuse; wildcard Ingress hosts skipped |
| 4 | The VM controller deleted the Service an operator under another annotation domain kept for the same VM | medium | A Service labelled for the VM under another domain is left alone |
| 6 | The answer to a mint was not checked: a reusable or untagged key would be stored and reported as tagged | medium | The key must be single-use with exactly the tags asked for, or it is withdrawn |
| 7 | A compromised proxy could label its own state Secret so that the operator refused to start | low | The start-up check judges only auth-key Secrets and Deployments, which no proxy can write |
| 8 | The start-up check ran once, before leadership, and the lease lived in the pod's namespace; `LEADER_ELECT=True` silently turned election off | low | The lease is held in the proxy namespace, the check runs again on winning it, and the setting is read strictly |
| 9 | Other gaps in the domain guards: the reaper ignored another domain's hosts, leftovers of another domain's proxy were relabelled, an object carrying two domains' labels passed | low | Closed; leftovers are looked for before a key is minted, the serve config included |
| 13a | `HEADSCALE_APIKEY` was set in the pod's environment beside the mounted file | low | Removed from the shipped manifest |
| 13b | `WATCH_HTTPROUTES` and `DEFAULT_EXPOSE` accepted anything and read it as false | low | Read strictly |
| 13c | A node id from a tenant-writable annotation went into a URL path as written | low | Only a number is sent |
| 13d | A response body was read without limit | low | Capped at 64 MiB |
| 13e | A rolling update could run two operators at once when the lease name changed | low | The shipped Deployment recreates its pod |
| 13f | The namespace carried no Pod Security labels, so whoever held the operator's token could make a privileged pod there and read the node's Secrets | high | `baseline` is enforced; `restricted` is warned about and audited. Enforcing that is a step for after every proxy is rolled |
| 13g | An `http` `HEADSCALE_URL` sent the API key in clear text without a word | low | Warned about at start. It is still accepted |
| 13h | The metrics endpoint was open and unauthenticated | low | Loopback unless asked otherwise. Still unauthenticated |
| — | The Role granted verbs the code does not use | low | `patch` only where a proxy needs it, no PersistentVolumeClaim writes, leases by name |
| — | `ALLOWED_NAMESPACES` unset meant every namespace may publish | medium | The operator does not start without it; `"*"` is how every namespace is asked for |
| 12 | Tailnet names were first come, first served across namespaces | low | `NAMESPACE_NAMES` gives each name one owner. Unset, it is as before |
| — | Whoever could edit an object in an allowed namespace could publish it, and forge what the operator writes there | medium | `config/admission-policy.yaml` asks for an RBAC permission per namespace and tag. It is applied separately |
| — | `TARGET_PORT` had no range check | low | One port parser, sixteen bits |
| — | Fourteen known vulnerabilities reachable through the HTTP client (Go standard library before 1.26.11, `golang.org/x/net`, `golang.org/x/text`) | — | `go.mod` requires Go 1.26.11; `x/net` 0.62.0 |

## Partly fixed

| # | Gap | Severity | Done | Still open |
|---|---|---|---|---|
| 5 | The shipped manifest puts the proxies and the API key in one namespace, where labels decide ownership | medium | A node found by a forged key id is not deleted when it is untagged or joined on a reusable key | Ship a separate proxy namespace with its own Role. Rewrite a serve config the operator did not write. A tagged, single-use node named by a forged label can still be deleted |
| — | The operator holds an API key that is full control of the tailnet | high | A [broker](config/broker.yaml) that holds the key in headscale's own pod and does only what the operator needs, under its own limits. Reviewed three times; the last corrections are not reviewed. Run against headscale 0.29.8 on a throwaway cluster, with the operator behind it and no key of its own | It is optional, and has not run on a cluster in use. What it reads of headscale is everything the operator lists: names, addresses and tags of every device |
| — | The operator may write Services anywhere, headscale's own included, and could answer tailnet clients in its place | high | [A policy](config/operator-policy.yaml) that lets it write only the Services it makes, only its own finalizers and status on anything else, and bindings only among its namespace's ServiceAccounts. Reviewed once; what the review found is corrected, the corrections are not reviewed. Run with the real operator on a throwaway cluster | It is applied separately, and the right is still cluster-wide; its file lists what it does not cover |

## Open

| # | Gap | Severity | What it would take |
|---|---|---|---|
| — | A device in front of a shared Gateway or ingress controller is not a boundary around its hostname: whoever reaches it can ask the Gateway for any other hostname it serves | design | One listener per hostname on a Gateway kept for the mesh. Until then, publish the Service directly where a per-service ACL has to hold |
| 2d | An egress proxy's Service and listener accept any pod in the cluster | medium | A NetworkPolicy per egress proxy admitting only the parent's namespace, and the RBAC to make it |
| 2e | Egress nodes take `NODE_TAGS` like published devices | low | A separate default tag for egress |
| — | Deleting a published object, and changing what it leads to (pods, backing Services, sibling routes, VM disks), takes no permission of its own | medium | Match DELETE with exemptions for the garbage collector and namespace controller; the rest is the namespace's own rights |
| — | An egress proxy keeps its target when the device is gone or its name has become ambiguous; a reassigned address would be another device | low | Scale the proxy down when its target no longer resolves |
| — | Root in an agent VM may be able to rename its device (`tailscale set --hostname`), past `NAMESPACE_NAMES`. Not checked | medium | Compare the node's name with the one asked for and report or rename |
| — | Egress nodes are not held to `NAMESPACE_NAMES` | low | Reserve the prefix, or give egress its own list |
| — | A tag an admin took off can still be on the device when somebody with publish repoints the object; the same when a route without the tag inherits a device that has it. Until the retag | medium | Keep the old tags where the policy can see them until the device has lost them |
| 10 | Beside another domain's objects, one refused name stops a parent's other hostnames and its finalizer, with no Event | low | An Event on the parent, and carry on with the rest |
| 11 | A tenant can hold the single teardown slot: an egress name meeting a route's name takes it on every retry, and the brake is global | low | Derive the owner's host from the owner's record; do not count a teardown that found nothing |
| 12 | A route's parentRefs are trusted without checking the Gateway accepted it | low | Check the route's status |
| 13i | No NetworkPolicy ships for the operator or the proxies | low | Ship them with the manifest |
| — | Cluster-wide write on Services remains, for egress and published VMs; the policy above limits what it can be used for | low | A per-namespace Role for them |
| — | The proxy's tailscale container has a writable root filesystem and no limits; the ServiceAccount token is mounted into the forwarder, which does not need it | low | Read-only root with an emptyDir for state; a projected token for the one container that needs it |
| — | `docker.io/alpine/socat` is a third-party image with a shell | low | A forwarder built from this repository |
| — | The image digests were not checked against their registries | low | Verify at release, and sign the released image |
| — | The node's real tags are not compared with what was asked for when it first joins | low | Compare on first sight and report a difference |

## Not security, still owed before a release

- A review of the corrections made after the second review.
- A run of all of them on a live cluster.
- A run against headscale 0.30 once it is released: its notes change the v1 API this operator uses (expiring a key that does not exist becomes an error, revoked keys leave listings).
- A tagged version and a published, signed image.
