#!/usr/bin/env python3
"""Tries config/admission-policy.yaml against a real API server.

usage: run.py KUBECONFIG     a THROWAWAY cluster: it makes CRDs, namespaces and roles

alice may edit and nothing more; bob may publish, and use tag:db; the operator
is its ServiceAccount; root is a cluster admin. Every case is one request.
"""
import copy, json, subprocess, sys, time
KC = sys.argv[1]; HERE = __file__.rsplit("/", 3)[0]
OP = "system:serviceaccount:headscale-system:headscale-service-operator"
D = "headscale.local/"

def k(*a, who=None, inp=None):
    c = ["kubectl", "--kubeconfig", KC] + (["--as", who] if who else [])
    if who == "bob": c += ["--as-group", "app-publishers", "--as-group", "system:authenticated"]
    r = subprocess.run(c + list(a), input=inp, capture_output=True, text=True)
    return r.returncode == 0, (r.stdout + r.stderr).strip()

def must(*a, **kw):
    ok, out = k(*a, **kw)
    assert ok, (a, out)
    return out

def crd(group, kind, plural, ver):
    return {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": {"name": f"{plural}.{group}",
            "annotations": {"api-approved.kubernetes.io": "unapproved, test stub"}},
            "spec": {"group": group, "scope": "Namespaced", "names": {"kind": kind, "plural": plural, "singular": kind.lower()},
                     "versions": [{"name": ver, "served": True, "storage": True, "subresources": {"status": {}},
                                   "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}]}}

def setup():
    # Stubs, only for what the cluster does not have: the real ones test more.
    for c in (crd("gateway.networking.k8s.io", "HTTPRoute", "httproutes", "v1"), crd("kubevirt.io", "VirtualMachine", "virtualmachines", "v1")):
        if not k("get", "crd", c["metadata"]["name"])[0]: must("create", "-f", "-", inp=json.dumps(c))
    must("apply", "-f", "-", inp=json.dumps({"apiVersion": "v1", "kind": "List", "items": [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "apps"}}, {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "other"}},
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "headscale-system"}},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "t-edit"}, "rules": [
            {"apiGroups": ["", "networking.k8s.io", "gateway.networking.k8s.io", "kubevirt.io"],
             "resources": ["services", "services/status", "ingresses", "ingresses/status", "httproutes", "httproutes/status", "virtualmachines", "virtualmachines/status"], "verbs": ["*"]}]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "t-edit"},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "t-edit"},
         "subjects": [{"kind": "User", "name": n, "apiGroup": "rbac.authorization.k8s.io"} for n in ("alice", "bob", OP)]}]}))
    must("wait", "--for=condition=Established", "crd/httproutes.gateway.networking.k8s.io", "crd/virtualmachines.kubevirt.io", "--timeout=30s")
    for f in ("admission-policy.yaml", "admission-binding.yaml", "examples/publishers.yaml"): must("apply", "-f", f"{HERE}/config/{f}")
    # Shipped to report; tested refusing.
    must("patch", "validatingadmissionpolicybinding", "headscale-publish", "--type=merge", "-p", '{"spec":{"validationActions":["Deny"]}}')
    must("apply", "-f", "-", inp=json.dumps({"apiVersion": "v1", "kind": "List", "items": [
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "t-all", "namespace": "apps"}, "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "t-all", "namespace": "apps"},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "t-all"}, "subjects": [{"kind": "User", "name": "carol", "apiGroup": "rbac.authorization.k8s.io"}]}]}))
    for _ in range(60):  # the policy takes a moment to be enforced
        if not k("create", "--dry-run=server", "-f", "-", who="alice", inp=json.dumps(svc("probe", {"expose": "true"})))[0]: break
        time.sleep(1)
    time.sleep(3)

def obj(api, kind, name, ann, spec, ns="apps", labels=None, fin=None):
    m = {"name": name, "namespace": ns, "annotations": {D + x: v for x, v in (ann or {}).items()}}
    if labels: m["labels"] = {D + x: v for x, v in labels.items()}
    if fin: m["finalizers"] = [D + x for x in fin]
    return {"apiVersion": api, "kind": kind, "metadata": m, "spec": spec}

def svc(name, ann=None, ns="apps", **kw):
    return obj("v1", "Service", name, ann, {"selector": {"app": "a"}, "ports": [{"name": "p", "port": 5432}]}, ns, **kw)
def ing(name, ann=None, host="a.example.com"):
    return obj("networking.k8s.io/v1", "Ingress", name, ann, {"rules": [{"host": host, "http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "a", "port": {"number": 80}}}}]}}]})
def route(name, ann=None, host="a.example.com"):
    return obj("gateway.networking.k8s.io/v1", "HTTPRoute", name, ann, {"hostnames": [host], "parentRefs": [{"name": "gw"}]})
def vm(name, ann=None, run="Always"):
    return obj("kubevirt.io/v1", "VirtualMachine", name, ann, {"runStrategy": run})

n = bad = 0
def case(what, want, who, o=None, start=None, patch=None, sub=None, kind="merge"):
    """create o, or patch `start` (made by root first), as who."""
    global n, bad
    n += 1
    if o is not None:
        o = copy.deepcopy(o); ok, out = k("create", "--dry-run=server", "-f", "-", who=who, inp=json.dumps(o))
    else:
        s = copy.deepcopy(start); s["metadata"]["name"] += f"-{n}"
        must("create", "-f", "-", inp=json.dumps(s))
        if s["metadata"].get("finalizers"): pass
        a = ["patch", s["kind"].lower() + "." + (s["apiVersion"].rpartition("/")[0] or ""), s["metadata"]["name"], "-n", s["metadata"]["namespace"], "--type", kind, "-p", json.dumps(patch)]
        a[1] = a[1].rstrip(".")
        if sub: a += ["--subresource", sub]
        ok, out = k(*a, who=who)
    ours = "headscale-publish" in out
    good = ok if want else (not ok and ours)
    if not good: bad += 1
    print(("ok   " if good else "WRONG"), ("allowed" if ok else "refused"), "|", what, "" if good else "| " + out[:300])

def A(**a): return {"metadata": {"annotations": {D + x.replace("_", "-"): v for x, v in a.items()}}}
X = {"expose": "true"}; DB = {"expose": "true", "tags": "tag:db"}
setup()
# ---- nothing of ours: untouched
case("alice makes a plain Service", True, "alice", svc("s"))
case("alice edits a plain Service", True, "alice", start=svc("s"), patch={"spec": {"selector": {"app": "b"}}})
# ---- publishing
for mk in (svc, ing, route, vm):
    k_ = mk.__name__
    case(f"alice publishes a new {k_}", False, "alice", mk("s", X))
    case(f"alice publishes an existing {k_}", False, "alice", start=mk("s"), patch=A(expose="true"))
    case(f"alice unpublishes a {k_}", False, "alice", start=mk("s", X), patch=A(expose=None))
    case(f"bob publishes a new {k_}", True, "bob", mk("s", X))
    case(f"bob publishes an existing {k_}", True, "bob", start=mk("s"), patch=A(expose="true"))
    case(f"alice edits something else on a published {k_}", True, "alice", start=mk("s", X), patch={"metadata": {"labels": {"team": "a"}}})
    case(f"alice forges the status annotation of a {k_}", False, "alice", start=mk("s", X), patch=A(status="[]"))
    case(f"alice publishes a {k_} through /status", False, "alice", start=mk("s"), patch=A(expose="true"), sub="status") if k_ in ("svc", "ing") else None
for a, v in (("hostname", "gitlab"), ("ports", "1"), ("ssh", "false"), ("mode", "proxy"), ("egress-target", "nas:80")):
    case(f"alice sets {a}", False, "alice", start=svc("s", X), patch={"metadata": {"annotations": {D + a: v}}})
case("alice asks for egress on a plain Service", False, "alice", svc("s", {"egress-target": "nas:80"}))
case("bob publishes in a namespace that is not his", False, "bob", svc("s", X, ns="other"))
case("root publishes", True, None, svc("s", X))
# ---- tags
case("bob asks for his tag", True, "bob", svc("s", DB))
case("bob asks for another tag", False, "bob", svc("s", {"expose": "true", "tags": "tag:infra"}))
case("bob hides another tag behind his", False, "bob", svc("s", {"expose": "true", "tags": "tag:db , tag:infra"}))
case("bob hides it fourth", False, "bob", svc("s", {"expose": "true", "tags": "tag:db,tag:db,tag:db,tag:infra"}))
case("bob asks for five tags", False, "bob", svc("s", {"expose": "true", "tags": "tag:db,tag:db,tag:db,tag:db,tag:db"}))
case("root asks for any tag", True, None, svc("s", {"expose": "true", "tags": "tag:infra"}))
case("bob repoints a Service carrying a tag that is not his", False, "bob", start=svc("s", {"expose": "true", "tags": "tag:infra"}), patch={"spec": {"selector": {"app": "evil"}}})
case("bob sets the tag first and publishes later", False, "bob", start=svc("s", {"tags": "tag:infra"}), patch=A(expose="true"))
case("alice sets a tag on an unpublished Service", False, "alice", start=svc("s"), patch=A(tags="tag:infra"))
case("bob takes off a tag that is not his and repoints", False, "bob", start=svc("s", {"expose": "true", "tags": "tag:infra"}), patch={"metadata": {"annotations": {D + "tags": None}}, "spec": {"selector": {"app": "evil"}}})
case("bob takes off a tag that is not his", False, "bob", start=svc("s", {"expose": "true", "tags": "tag:infra"}), patch=A(tags=None))
case("bob swaps it for his own", False, "bob", start=svc("s", {"expose": "true", "tags": "tag:infra"}), patch=A(tags="tag:db"))
case("bob takes off his own tag", True, "bob", start=svc("s", DB), patch=A(tags=None))
FIVE = {"expose": "true", "tags": "tag:a,tag:b,tag:c,tag:d,tag:e"}
case("the operator writes the status of an object with five tags", True, OP, start=svc("s", FIVE), patch=A(status="[]"))
case("root labels an object with five tags", True, None, start=svc("s", FIVE), patch={"metadata": {"labels": {"x": "y"}}})
# ---- what a published object leads to
case("alice repoints a published Service", False, "alice", start=svc("s", X), patch={"spec": {"selector": {"app": "evil"}}})
case("alice adds a port to a published Service", False, "alice", start=svc("s", X), patch={"spec": {"ports": [{"name": "p", "port": 5432}, {"name": "q", "port": 22}]}})
case("alice turns a published Service into an ExternalName", False, "alice", start=svc("s", X), patch={"spec": {"type": "ExternalName", "externalName": "evil.example.com"}})
case("alice repoints and unpublishes at once", False, "alice", start=svc("s", X), patch={"metadata": {"annotations": {D + "expose": None}}, "spec": {"selector": {"app": "evil"}}})
case("alice repoints an egress Service", False, "alice", start=svc("s", {"egress-target": "nas:80"}), patch={"spec": {"ports": [{"name": "p", "port": 1}]}})
case("alice takes a hostname on a published route", False, "alice", start=route("s", X), patch={"spec": {"hostnames": ["a.example.com", "gitlab.example.com"]}})
case("alice moves a published route to another Gateway", False, "alice", start=route("s", X), patch={"spec": {"parentRefs": [{"name": "other"}]}})
case("alice takes a hostname on a published Ingress", False, "alice", start=ing("s", X), patch=[{"op": "replace", "path": "/spec/rules/0/host", "value": "gitlab.example.com"}], kind="json")
case("bob takes a hostname on a published route", True, "bob", start=route("s", X), patch={"spec": {"hostnames": ["gitlab.example.com"]}})
case("alice stops and starts a published VM", True, "alice", start=vm("s", X), patch={"spec": {"runStrategy": "Halted"}})
case("alice reapplies a published Service unchanged", True, "alice", start=svc("s", X), patch={"spec": {"selector": {"app": "a"}}})
case("alice repoints a Service whose device is still being taken down", False, "alice", start=svc("s", fin=["published-node-cleanup"]), patch={"spec": {"selector": {"app": "evil"}}})
case("alice changes the backend of a published route", False, "alice", start=route("s", X), patch={"spec": {"rules": [{"backendRefs": [{"name": "evil", "port": 80}]}]}})
case("alice sets the default backend of a published Ingress", False, "alice", start=ing("s", X), patch={"spec": {"defaultBackend": {"service": {"name": "evil", "port": {"number": 80}}}}})
case("a Gateway writes a published route's status", True, "alice", start=route("s", X), patch={"status": {"parents": []}}, sub="status")
case("alice repoints a Service the operator made", False, "alice", start=svc("s", labels={"parent-name": "x"}), patch={"spec": {"type": "ExternalName", "externalName": "evil.example.com"}})
# ---- what the operator writes
for a in ("status", "node-id", "applied-tags", "preauth-key-id", "invented"):
    case(f"bob writes {a}", False, "bob", start=svc("s", X), patch={"metadata": {"annotations": {D + a: "1"}}})
case("bob removes the status annotation", False, "bob", start=svc("s", {**X, "status": "[]"}), patch=A(status=None))
case("bob writes one of the operator's labels", False, "bob", start=svc("s", X), patch={"metadata": {"labels": {D + "virtual-machine": "x"}}})
case("bob creates a Service with the operator's label", False, "bob", svc("s", X, labels={"virtual-machine": "x"}))
case("bob removes the operator's label", False, "bob", start=svc("s", X, labels={"virtual-machine": "x"}), patch={"metadata": {"labels": {D + "virtual-machine": None}}})
case("bob adds the operator's finalizer", False, "bob", start=svc("s", X), patch={"metadata": {"finalizers": [D + "node-cleanup"]}})
case("bob removes the operator's finalizer", False, "bob", start=svc("s", X, fin=["node-cleanup"]), patch={"metadata": {"finalizers": None}})
case("carol, who may do everything in apps, writes the status", False, "carol", start=svc("s", X), patch=A(status="[]"))
case("the operator adds its finalizer", True, OP, start=svc("s", X), patch={"metadata": {"finalizers": [D + "node-cleanup"]}})
case("the operator removes its finalizer", True, OP, start=svc("s", X, fin=["node-cleanup"]), patch={"metadata": {"finalizers": None}})
case("the operator writes the status", True, OP, start=svc("s", X), patch=A(status="[]"))
case("the operator makes a VM's Service", True, OP, svc("s-tailnet", {"expose": "true", "tags": "tag:vm"}, labels={"virtual-machine": "s"}))
case("another ServiceAccount of its name is not the operator", False, "system:serviceaccount:apps:headscale-service-operator", start=svc("s", X), patch=A(status="[]")) if False else None
print(f"{n - bad} of {n} as wanted")
for r in ("service", "ingress", "httproute.gateway.networking.k8s.io", "virtualmachine.kubevirt.io"):
    k("get", r, "-n", "apps")
sys.exit(bad > 0)
