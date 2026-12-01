# Egress by example: reaching a mesh-only service from cluster workloads

The worked example below is the pattern's first real deployment (2026-08:
Coder's AI gateway reaching an Ollama API on a Windows box that exists only
on the mesh). Hostnames are placeholders per repo convention; swap in your
own.

## The problem this solves

A pod can RESOLVE a MagicDNS name (if cluster DNS forwards or pins it) but
cannot REACH the 100.64/10 address it gets back: plain pods hold no
tailscale interface, so there is no route into the mesh address family.
Resolving is not reaching. The wrong fixes are firewall pinholes to the
target's LAN IP (bypasses mesh ACLs) or hand-run sidecars (per-app
snowflakes). The right fix is an egress proxy that IS a mesh member, owned
by the operator, governed by headscale ACLs like everything else.

## Manifest

One Service, anywhere, any namespace. No workload changes.

```yaml
apiVersion: v1
kind: Service
metadata:
  name: ollama                # consumers will dial <name>-mesh
  namespace: ai-apps          # wherever the CONSUMERS live
  annotations:
    # required trigger: <mesh-hostname>:<port>. The hostname is resolved
    # INSIDE the tailnet (MagicDNS via the proxy's tailscaled), so it needs
    # no cluster DNS entry at all.
    headscale.local/egress-target: "gpu-box.example.com:11434"
    # optional: ACL identity for this path; defaults to NODE_TAGS (tag:svc)
    headscale.local/tags: "tag:svc"
spec:
  # Selectorless on purpose -- this Service only carries the annotation.
  # The operator answers with a companion Service next to it.
  ports:
    - name: http
      port: 11434
      targetPort: 11434
```

## What the operator does with it

    watch Service (annotation)                      [egress_controller]
      -> mint single-use pre-auth key, tagged       [headscale API]
      -> Deployment egress-ai-apps-ollama (proxy ns):
           tailscaled userspace + SOCKS5 :1055
           socat: TCP-LISTEN:11434 -> SOCKS5-CONNECT:localhost:gpu-box.example.com:11434
      -> mesh node "egress-ai-apps-ollama", tags [tag:svc]
      -> ExternalName Service ollama-mesh (ai-apps ns)
             -> egress-ai-apps-ollama.<proxy-ns>.svc

Consumers dial `http://ollama-mesh.ai-apps.svc:11434` — a boring cluster
name. Traffic leaves the egress pod as the tagged mesh identity; the
headscale ACL decides whether that identity may reach the target
(`tag:svc -> tag:ai:11434` in the first deployment). Deleting the Service
tears down the Deployment, the companion Service, the state Secret AND the
mesh node (finalizer + label parentage).

## Use cases this pattern fits

- Cluster app -> model API on a mesh-only GPU box (the original case).
- Cluster app -> database/NAS/API on any mesh node or mesh-routed VM.
- Per-consumer identities: two apps get two annotated Services with
  different tags, so the ACL can allow one and deny the other -- per-path
  segmentation without touching the network.

## Verifying (five steps, same shape as ingress)

1. Annotated Service exists -> operator log line "egress reconciled".
2. `kubectl -n <proxy-ns> get deploy egress-<ns>-<name>` is 2/2 Running.
3. `headscale nodes list` shows `egress-<ns>-<name>` online WITH the expected
   tag (an untagged node inherits user rights: privilege bug, not cosmetic).
4. From a consumer pod: `wget -qO- http://<name>-mesh.<ns>.svc:<port>/...`
   answers with the target's payload.
5. Delete the Service; node and children disappear.

## What to know before turning it on

- Egress is off unless the operator runs with `EGRESS=true`.
- The target is a device headscale knows: its short name, its IPv4 tailnet
  address, or its full name when `TAILNET_DOMAIN` says what the tailnet's
  names end in. Anything else is refused with an `EgressTargetRefused`
  Warning on the Service: names inside the cluster, public names, addresses
  behind a subnet router, IPv6 literals. The operator looks again later, in
  case the device joins.
- A device the proxy's own ACL does not let it see is not in its tailscale's
  view of the tailnet, and the name then falls back to the pod's DNS. Give
  the proxy's tag access to the target before annotating the Service.
- The proxy's Service is a ClusterIP anyone in the cluster can dial. Whoever
  reaches it reaches the tailnet device as the proxy's node. Put a
  NetworkPolicy on the proxy namespace that admits only the namespaces meant
  to use each proxy; the operator does not make one yet.
- The proxy's node carries `NODE_TAGS` like a published device. Its tailscale
  runs with `--shields-up`, so nothing on the tailnet can connect to it. A
  proxy made by an older version gets that only once it is rolled
  (`PROXY_ROLL`).

## Sharp edges (all hit in the first deployment)

- headscale 0.29 preauthkey endpoints take NUMERIC user ids; names 400
  with "invalid value for uint64 field user". The client resolves names.
- socat must be 1.8+ (SOCKS5-CONNECT); 1.7 has no SOCKS5 at all.
- The SOCKS5 CONNECT carries the hostname (ATYP=domain), so the mesh name
  is resolved by tailscaled -- do NOT pin it in CoreDNS for this to work.
- Consumer sees "connection refused" -> proxy up but ACL denies; timeout ->
  usually no WireGuard path (check the cross-subnet UDP 41641 pinhole and
  `tailscale status` inside the ts container for direct vs relay).
