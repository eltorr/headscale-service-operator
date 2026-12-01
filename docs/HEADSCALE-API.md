# headscale API notes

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
