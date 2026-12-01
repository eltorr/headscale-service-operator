# The annotation domain

Every annotation, label and finalizer of the operator is filed under one
domain, `headscale.local` unless you say otherwise: `headscale.local/expose`,
`headscale.local/tags` and the rest. It is a name nobody can register, so a
manifest written against it depends on nobody's domain.

`ANNOTATION_DOMAIN` replaces it, for a cluster whose objects were made under
another name. It is read once at start and is part of the operator's
identity. **Choose it before the first object is annotated and do not change
it afterwards.**

It is not a way to run two operators side by side. Proxies are found by name
in one namespace, and nodes on one tailnet, whatever the domain. So one proxy
namespace serves one operator and one domain, and the operator holds to that:

- it refuses to start in a proxy namespace that holds proxies filed under
  another domain, and says which;
- it never takes over a proxy filed under another domain, even one whose
  name it wants;
- the reaper counts a key recorded under any domain as recorded;
- the leader lease has one name whatever the domain, so two copies running
  in the same namespace cannot both lead.

To change the domain of a live installation, take every published object
down with the operator that made it, then start again under the new one. Two
operators in different namespaces or clusters that share a headscale user
and tags are still each other's strangers: keep `REAP_UNRECORDED` off there.
