# A headscale policy to go with the operator

[`config/policy.hujson`](../config/policy.hujson) is a policy for a tailnet the
operator publishes into. The operator never writes a policy. It gives devices
tags, and the policy decides what a tag means; this is one that fits the tags
the operator gives.

## Two kinds of tag

A **role** says what a device is, and decides what it may reach. Every tagged
device has one. A **capability** says what may be done to a device and gives it
no reach: it is only ever a destination.

| Tag | Kind | Means | Operator setting |
|---|---|---|---|
| `tag:svc` | role | a published service | `NODE_TAGS` |
| `tag:vm` | role | a VM | `VM_TAGS`, allowed by `NAMESPACE_TAGS` |
| `tag:ai` | role | a model or GPU host | `ALLOWED_TAGS`, if services may ask for it |
| `tag:infra` | role | DNS, routers | none: not through the operator |
| `tag:client` | role | an endpoint with no owner signed in | none |
| `tag:ssh` | capability | Tailscale SSH is allowed into it | `VM_SSH_TAG`, by the `ssh` annotation |

Why two kinds: with the SSH rule on a role, a device cannot be a VM and not
open to SSH. With it on a capability, `ssh: "false"` takes one tag off and
nothing else about the device changes. Further capabilities go the same way:
a tag, a rule that names it as destination, a test that it reaches nothing.

```
NODE_TAGS=tag:svc
ALLOWED_TAGS=tag:ai
VM_TAGS=tag:vm
NAMESPACE_TAGS=vms=tag:vm
VM_AGENT_NAMESPACES=vms
VM_SSH_TAG=tag:ssh
```

`NAMESPACE_TAGS` is what a VM that is its own device may ask for. Do not give
an agent namespace `tag:svc`, `tag:ai` or `tag:infra` there.

## What it allows

| From | To |
|---|---|
| admins | everything; SSH into `tag:ssh`, not as root |
| a member | their own devices, SSH included, not as root |
| every role | `tag:infra` on 53 |
| `tag:vm`, `tag:ai` | `tag:svc` on 443 |
| `tag:svc`, `tag:vm` | `tag:ai` on 11434 |

Nothing else: no VM to VM, no service to anything but DNS and the model API, no
tagged device to SSH anywhere. A device that is broken into has its own role's
reach, which is what keeping the roles narrow is for. An admin's VM should have
`tag:vm` and not be registered to the admin: untagged, it has the admin's reach.

## Tests are part of it

`tests` and `sshTests` hold what must be reachable and what must not. Headscale
rejects a write or reload that fails them, **but at start it only logs a
warning**. A policy shipped as a file that restarts headscale must be checked
first, against the live users and devices:

```
headscale policy check -f policy.hujson
```

A test naming a tag that no device has fails too. Add a role with its first
device, and remove its tests with its last.

## Changing a live policy

Narrowing can lock people out, so add before taking away:

1. Declare the new tag and add it beside the old in the rule.
2. Put the tag on the devices that need it. A node can only be given a tag the
   policy declares.
3. Take the old one out of the rule. Check, deploy, and try it from a device of
   each role, both what must work and what must not.
