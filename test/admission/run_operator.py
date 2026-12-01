#!/usr/bin/env python3
"""Tries config/operator-policy.yaml against a real API server.

usage: run_operator.py KUBECONFIG     a THROWAWAY cluster

The operator here is given every right over what the policy covers, so that
what is refused is refused by the policy. Every case is one request.
"""
import copy, json, subprocess, sys, time
KC = sys.argv[1]; HERE = __file__.rsplit("/", 3)[0]
NS = "headscale-system"
OP = f"system:serviceaccount:{NS}:headscale-service-operator"
OTHER = f"system:serviceaccount:{NS}:some-proxy"
D = "headscale.local/"
POLICY = "headscale-operator-writes"

def k(*a, who=None, inp=None):
    c = ["kubectl", "--kubeconfig", KC]
    if who:
        c += ["--as", who]
        if who.startswith("system:serviceaccount:"):
            for g in ("system:serviceaccounts", "system:serviceaccounts:" + who.split(":")[2], "system:authenticated"): c += ["--as-group", g]
    r = subprocess.run(c + list(a), input=inp, capture_output=True, text=True)
    return r.returncode == 0, (r.stdout + r.stderr).strip()

def must(*a, **kw):
    ok, out = k(*a, **kw)
    assert ok, (a, out)
    return out

def apply(*o): must("apply", "-f", "-", inp=json.dumps({"apiVersion": "v1", "kind": "List", "items": list(o)}))

def setup():
    # The publish policy has tests of its own; here only this one refuses.
    k("delete", "validatingadmissionpolicybinding", "headscale-publish", "--ignore-not-found")
    for ns in ("apps", "headscale", "vms", NS):
        if not k("get", "ns", ns)[0]: must("create", "ns", ns)
    if not k("get", "crd", "httproutes.gateway.networking.k8s.io")[0]: sys.exit("run run.py first: it installs the HTTPRoute kind")
    rbac = "rbac.authorization.k8s.io"
    apply({"apiVersion": rbac + "/v1", "kind": "ClusterRole", "metadata": {"name": "t-op"}, "rules": [
              {"apiGroups": ["", "networking.k8s.io", "gateway.networking.k8s.io"],
               "resources": ["services", "services/status", "ingresses", "ingresses/status", "httproutes", "httproutes/status", "secrets"], "verbs": ["*"]},
              {"apiGroups": [rbac], "resources": ["roles", "rolebindings"], "verbs": ["*"]}]},
          {"apiVersion": rbac + "/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "t-op"},
           "roleRef": {"apiGroup": rbac, "kind": "ClusterRole", "name": "t-op"},
           "subjects": [{"kind": "User", "name": n, "apiGroup": rbac} for n in (OP, OTHER, "alice", "system:serviceaccount:apps:headscale-service-operator")]})
    must("apply", "-f", f"{HERE}/config/operator-policy.yaml")
    for _ in range(60):
        ok, out = k("create", "--dry-run=server", "-f", "-", who=OP, inp=json.dumps(svc("probe")))
        if not ok and POLICY in out: break
        time.sleep(1)
    time.sleep(3)

# Owners that exist: the garbage collector removes what an unknown one owns.
UID = {}
def fixtures():
    for kind, name, o in (("Service", "db", svc("db")), ("Service", "u-tailnet", svc("u-tailnet", "vms")),
                          ("VirtualMachine", "v", {"apiVersion": "kubevirt.io/v1", "kind": "VirtualMachine", "metadata": {"name": "v", "namespace": "vms"}, "spec": {}})):
        apply(o)
        UID[kind, name] = must("get", kind.lower(), name, "-n", o["metadata"]["namespace"], "-o", "jsonpath={.metadata.uid}")

def meta(name, ns, ann=None, lab=None, fin=None, owner=None, plain=None):
    m = {"name": name, "namespace": ns, "annotations": {**{D + a: v for a, v in (ann or {}).items()}, **(plain or {})}, "labels": lab or {}}
    if fin: m["finalizers"] = fin
    if owner: m["ownerReferences"] = [{"apiVersion": owner[2] if len(owner) > 2 else "v1", "kind": owner[0], "name": owner[1], "uid": UID.get(owner[:2], "00000000-0000-0000-0000-000000000001")}]
    return m

def svc(name="s", ns="apps", spec=None, **kw):
    return {"apiVersion": "v1", "kind": "Service", "metadata": meta(name, ns, **kw),
            "spec": spec or {"selector": {"app": "a"}, "ports": [{"name": "p", "port": 5432}]}}
def ing(name="s", **kw):
    return {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": meta(name, "apps", **kw),
            "spec": {"rules": [{"host": "a.example.com", "http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "a", "port": {"number": 80}}}}]}}]}}
def route(name="s", **kw):
    return {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "metadata": meta(name, "apps", **kw),
            "spec": {"hostnames": ["a.example.com"], "parentRefs": [{"name": "gw"}]}}
def secret(name="u-tailnet-join", ns="vms", type="Opaque", **kw):
    return {"apiVersion": "v1", "kind": "Secret", "type": type, "metadata": meta(name, ns, **kw), "stringData": {"authkey": "x"}}

def binding(*subjects): return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": meta("b", NS), "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "t-own"}, "subjects": list(subjects)}
def ours(name, ns="apps"): return {"app.kubernetes.io/managed-by": "headscale-service-operator", D + "parent-kind": "Service", D + "parent-namespace": ns, D + "parent-name": name, D + "host": "h"}
VMO = ("VirtualMachine", "v", "kubevirt.io/v1")
VML = {D + "virtual-machine": "v"}
SEL = {"vm.kubevirt.io/name": "v", "kubevirt.io": "virt-launcher"}
VMSPEC = {"selector": SEL, "ports": [{"name": "p", "port": 22}]}
AGENT = {"clusterIP": "None"}
def vmsvc(spec=VMSPEC, name="v-tailnet", lab=VML, owner=VMO, **kw): return svc(name, "vms", copy.deepcopy(spec), lab=lab, owner=owner, ann={"expose": "true"}, **kw)
def mesh(name="db-mesh", parent="db", to="egress-db.headscale-system.svc.cluster.local", ns="apps", lab=True, owner3="v1", block=False, **kw):
    o = svc(name, ns, {"type": "ExternalName", "externalName": to}, lab=ours(parent, ns) if lab else {}, owner=("Service", parent, owner3), **kw)
    if block: o["metadata"]["ownerReferences"][0]["blockOwnerDeletion"] = True
    return o
def egress(name="egress-db", sel=None, spec=None): return svc(name, NS, {"selector": sel or {"app": name}, "ports": [{"name": "egress", "port": 80, "targetPort": 8080}], **(spec or {})}, lab=ours("db"))

n = bad = 0
def judge(what, want, ok, out):
    global n, bad
    n += 1
    good = ok if want else (not ok and POLICY in out)
    bad += not good
    print("ok   " if good else "WRONG", "allowed" if ok else "refused", "|", what, "" if good else "| " + out[:400])

def make(what, want, o, who=OP): judge(what, want, *k("create", "--dry-run=server", "-f", "-", who=who, inp=json.dumps(o)))

def began(o, unique=True):
    s = copy.deepcopy(o)
    if unique: s["metadata"]["name"] = f"t{n}-" + s["metadata"]["name"]
    k("delete", s["kind"].lower(), s["metadata"]["name"], "-n", s["metadata"]["namespace"], "--ignore-not-found", "--wait=false")
    must("create", "-f", "-", inp=json.dumps(s))
    return s

# dry-run=server throughout: the request is judged, and nothing is kept.
def edit(what, want, start, patch, who=OP, sub=None, unique=True, kind="merge"):
    s = began(start, unique)
    a = ["patch", s["kind"].lower(), s["metadata"]["name"], "-n", s["metadata"]["namespace"], "--type", kind, "-p", json.dumps(patch), "--dry-run=server"]
    if sub: a += ["--subresource", sub]
    judge(what, want, *k(*a, who=who))
    drop(s)

def remove(what, want, start, who=OP, unique=True):
    s = began(start, unique)
    judge(what, want, *k("delete", s["kind"].lower(), s["metadata"]["name"], "-n", s["metadata"]["namespace"], "--dry-run=server", who=who))
    drop(s)

def drop(s): 
    k("patch", s["kind"].lower(), s["metadata"]["name"], "-n", s["metadata"]["namespace"], "--type=merge", "-p", '{"metadata":{"finalizers":null}}')
    k("delete", s["kind"].lower(), s["metadata"]["name"], "-n", s["metadata"]["namespace"], "--ignore-not-found", "--wait=false")

def A(**a): return {"metadata": {"annotations": {D + x.replace("_", "-"): v for x, v in a.items()}}}
X = {"ann": {"expose": "true"}}
setup(); fixtures()
HS = svc("headscale", "headscale", {"selector": {"app": "headscale"}, "ports": [{"name": "p", "port": 8080}]})
# ---- the attack this is for
for what, p in (("selector", {"spec": {"selector": {"app": "evil"}}}), ("ports", {"spec": {"ports": [{"name": "p", "port": 8080, "targetPort": 1}]}}),
                ("type", {"spec": {"type": "ExternalName", "externalName": "evil.example.com"}}), ("externalIPs", {"spec": {"externalIPs": ["192.0.2.1"]}}),
                ("traffic policy", {"spec": {"internalTrafficPolicy": "Local"}}), ("selector, removed", {"spec": {"selector": None}})):
    edit(f"the operator changes headscale's Service: {what}", False, HS, p, unique=False)
    edit(f"a proxy's ServiceAccount does: {what}", False, HS, p, who=OTHER, unique=False)
remove("the operator deletes headscale's Service", False, HS, unique=False)
edit("the operator labels it as its own", False, HS, {"metadata": {"labels": ours("x")}}, unique=False)
edit("the operator labels it as a VM's", False, HS, {"metadata": {"labels": VML}}, unique=False)
edit("the operator labels and repoints at once", False, HS, {"metadata": {"labels": VML}, "spec": {"selector": SEL}}, unique=False)
edit("the operator publishes it", False, HS, A(expose="true"), unique=False)
edit("the operator adds its finalizer to it", False, HS, {"metadata": {"finalizers": [D + "published-node-cleanup"]}}, unique=False)
edit("the operator writes its status annotation", False, HS, A(status="[]"), unique=False)
edit("the operator writes its status", False, HS, {"metadata": {"annotations": {D + "status": "[]"}}}, sub="status", unique=False)
edit("alice, who is not the operator, repoints it", True, HS, {"spec": {"selector": {"app": "b"}}}, who="alice", unique=False)
edit("a ServiceAccount of the operator's name elsewhere does", True, HS, {"spec": {"selector": {"app": "b"}}}, who="system:serviceaccount:apps:headscale-service-operator", unique=False)
# ---- what it has to write on other people's objects
for mk in (svc, ing, route):
    w = mk.__name__
    edit(f"{w}: adds its finalizer", True, mk(**X), {"metadata": {"finalizers": [D + "published-node-cleanup"]}})
    edit(f"{w}: takes it off", True, mk(fin=[D + "published-node-cleanup"], **X), {"metadata": {"finalizers": None}})
    edit(f"{w}: adds it beside another", True, mk(fin=["example.com/x"], **X), {"metadata": {"finalizers": ["example.com/x", D + "published-node-cleanup"]}})
    edit(f"{w}: writes the status annotation", True, mk(**X), A(status="[]"))
    edit(f"{w}: takes the status off", True, mk(ann={"expose": "true", "status": "[]"}), A(status=None))
    edit(f"{w}: releases one no longer published", True, mk(fin=[D + "published-node-cleanup"], ann={"status": "[]"}), {"metadata": {"finalizers": None}})
    edit(f"{w}: takes off somebody else's finalizer", False, mk(fin=["example.com/x"], **X), {"metadata": {"finalizers": None}})
    edit(f"{w}: adds a finalizer that is not its own", False, mk(**X), {"metadata": {"finalizers": ["example.com/x"]}})
    edit(f"{w}: changes another annotation", False, mk(plain={"example.com/a": "1"}, **X), {"metadata": {"annotations": {"example.com/a": "2"}}})
    edit(f"{w}: adds another annotation", False, mk(**X), {"metadata": {"annotations": {"example.com/a": "2"}}})
    edit(f"{w}: removes another annotation", False, mk(plain={"example.com/a": "1"}, **X), {"metadata": {"annotations": {"example.com/a": None}}})
    edit(f"{w}: adds an invented finalizer of its domain", False, mk(**X), {"metadata": {"finalizers": [D + "anything"]}})
    edit(f"{w}: adds an invented annotation of its domain", False, mk(**X), A(junk="x"))
    edit(f"{w}: writes a status that fills the object", False, mk(**X), A(status="x" * 40000))
    edit(f"{w}: changes a label", False, mk(lab={"a": "1"}, **X), {"metadata": {"labels": {"a": "2"}}})
    edit(f"{w}: sets an owner", False, mk(**X), {"metadata": {"ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap", "name": "x", "uid": "1"}]}})
    for a in ("expose", "tags", "hostname", "ports", "ssh", "mode", "egress-target"):
        edit(f"{w}: asks for {a} itself", False, mk(), A(**{a.replace("-", "_"): "x"}))
edit("ing: changes a host", False, ing(**X), [{"op": "replace", "path": "/spec/rules/0/host", "value": "b.example.com"}], kind="json")
edit("route: changes a hostname", False, route(**X), {"spec": {"hostnames": ["b.example.com"]}})
edit("route: adds a backend", False, route(**X), {"spec": {"rules": [{"backendRefs": [{"name": "evil", "port": 80}]}]}})
edit("route: writes its status", False, route(**X), {"status": {"parents": []}}, sub="status")
make("ing: makes one", False, ing(**X)); make("route: makes one", False, route(**X))
remove("ing: deletes one", False, ing(**X)); remove("route: deletes one", False, route(**X))
remove("svc: deletes a published one", False, svc(**X))
# ---- the Services it makes
make("an egress proxy's", True, egress())
make("an egress proxy's, for other pods", False, egress(sel={"app": "x"}))
make("an egress proxy's, for every pod", False, egress(sel={"a": "b"}))
make("an egress proxy's, on outside addresses", False, egress(spec={"externalIPs": ["192.0.2.1"]}))
make("an egress proxy's, as a NodePort", False, egress(spec={"type": "NodePort"}))
make("an egress proxy's, as a LoadBalancer", False, egress(spec={"type": "LoadBalancer"}))
make("an egress proxy's, as a LoadBalancer without node ports", False, egress(spec={"type": "LoadBalancer", "allocateLoadBalancerNodePorts": False}))
make("an unlabelled one in its namespace", False, svc("egress-db", NS, {"selector": {"app": "egress-db"}, "ports": [{"port": 80}]}))
make("the same by another ServiceAccount there", False, svc("x", NS), who=OTHER)
make("a mesh alias", True, mesh())
make("a mesh alias in its own namespace", True, mesh(ns=NS))
make("a mesh alias owned by another kind of Service", False, mesh(owner3="serving.knative.dev/v1"))
make("a mesh alias that holds up its owner's deletion", False, mesh(block=True))
make("a mesh alias with a finalizer of its own making", False, mesh(fin=["example.com/x"]))
make("a mesh alias to elsewhere", False, mesh(to="evil.example.com"))
make("a mesh alias to another namespace", False, mesh(to="x.apps.svc.cluster.local"))
make("a mesh alias to a name that only ends so", False, mesh(to="a.b.headscale-system.svc.cluster.local"))
make("a mesh alias under another name", False, mesh(name="headscale", ns="headscale"))
make("a mesh alias without an owner of that name", False, mesh(name="db-mesh", parent="other"))
make("a mesh alias, unlabelled", False, mesh(lab=False))
make("a mesh alias with a foreign annotation", False, mesh(plain={"external-dns.alpha.kubernetes.io/hostname": "a.example.com"}))
make("a VM's", True, vmsvc()); make("an agent VM's", True, vmsvc(AGENT))
make("a VM's, for other pods", False, vmsvc({**VMSPEC, "selector": {"app": "x"}}))
make("a VM's, for another VM", False, vmsvc({**VMSPEC, "selector": {**SEL, "vm.kubevirt.io/name": "w"}}))
make("a VM's, for any launcher", False, vmsvc({**VMSPEC, "selector": {"kubevirt.io": "virt-launcher"}}))
make("a VM's, without a selector, so that endpoints can be added", False, vmsvc({"ports": [{"name": "p", "port": 22}]}))
make("a VM's, under another name", False, vmsvc(name="w-tailnet"))
make("a VM's, owned by something else", False, vmsvc(owner=("ConfigMap", "v")))
make("a VM's, owned by a kind that only has the name", False, vmsvc(owner=("VirtualMachine", "v", "nope.example/v1")))
make("a VM's, owned by nothing", False, vmsvc(owner=None))
make("a VM's, as a NodePort", False, vmsvc({**VMSPEC, "type": "NodePort"}))
make("a VM's, as a LoadBalancer without node ports", False, vmsvc({**VMSPEC, "type": "LoadBalancer", "allocateLoadBalancerNodePorts": False}))
make("a VM's, on outside addresses", False, vmsvc({**VMSPEC, "externalIPs": ["192.0.2.1"]}))
make("a plain Service", False, svc())
make("a plain one, by a proxy's ServiceAccount", False, svc(), who=OTHER)
# ---- and keeps
edit("changes a VM's ports", True, vmsvc(), {"spec": {"ports": [{"name": "p", "port": 22}, {"name": "q", "port": 80}]}}, unique=False)
edit("changes a VM's tags", True, vmsvc(), A(tags="tag:vm"), unique=False)
edit("adds its finalizer to a VM's", True, vmsvc(), {"metadata": {"finalizers": [D + "published-node-cleanup"]}}, unique=False)
edit("writes the status of a VM's", True, vmsvc(), A(status="[]"), unique=False)
edit("writes the status of a VM's an earlier build made differently", True, vmsvc({**VMSPEC, "selector": {"vm.kubevirt.io/name": "v"}}), A(status="[]"), unique=False)
edit("brings that one up to date", True, vmsvc({**VMSPEC, "selector": {"vm.kubevirt.io/name": "v"}}), {"spec": {"selector": SEL}}, unique=False)
edit("repoints a VM's", False, vmsvc(), {"spec": {"selector": {"vm.kubevirt.io/name": "w"}}}, unique=False)
edit("makes a VM's a LoadBalancer", False, vmsvc(), {"spec": {"type": "LoadBalancer"}}, unique=False)
edit("takes the label off a VM's", False, vmsvc(), {"metadata": {"labels": {D + "virtual-machine": None}}}, unique=False)
edit("passes a VM's off as another's", False, vmsvc(), {"metadata": {"labels": {D + "virtual-machine": "w"}}}, unique=False)
LOST = vmsvc(lab={}); LOST["metadata"]["ownerReferences"][0]["controller"] = True
edit("puts the label back on a VM's that lost it", True, LOST, {"metadata": {"labels": VML}}, unique=False)
edit("repoints a VM's that lost its label", False, LOST, {"spec": {"selector": {"app": "x"}}}, unique=False)
remove("deletes a VM's that lost its label", True, LOST, unique=False)
edit("adds an invented finalizer to a VM's", False, vmsvc(), {"metadata": {"finalizers": [D + "anything"]}}, unique=False)
edit("moves a mesh alias to another proxy", True, mesh(), {"spec": {"externalName": "egress-apps-db.headscale-system.svc.cluster.local"}}, unique=False)
edit("moves a mesh alias elsewhere", False, mesh(), {"spec": {"externalName": "evil.example.com"}}, unique=False)
edit("relabels a mesh alias", True, mesh(), {"metadata": {"labels": {D + "host": "i"}}}, unique=False)
edit("drops a label somebody put on a mesh alias", True, mesh(), [{"op": "replace", "path": "/metadata/labels", "value": ours("db")}], kind="json", unique=False)
edit("adds a label of somebody else's to a mesh alias", False, mesh(), {"metadata": {"labels": {"a": "b"}}}, unique=False)
edit("svc: removes a label", False, svc(lab={"a": "1"}, **X), {"metadata": {"labels": {"a": None}}})
edit("turns a mesh alias into an ordinary Service", False, mesh(), {"spec": {"type": "ClusterIP", "externalName": None, "selector": {"app": "x"}, "ports": [{"port": 1}]}}, unique=False)
edit("changes an egress proxy's port", True, egress(), {"spec": {"ports": [{"name": "egress", "port": 81, "targetPort": 8081}]}}, unique=False)
remove("deletes a VM's", True, vmsvc(), unique=False); remove("deletes a mesh alias", True, mesh(), unique=False); remove("deletes an egress proxy's", True, egress(), unique=False)
remove("deletes a labelled one of another name", False, svc("headscale2", "headscale", lab=ours("x")))
remove("deletes somebody's Service that only has such a name", False, svc("web-mesh"))
remove("deletes an unlabelled one in its own namespace", False, svc("web", NS))
remove("alice deletes a plain one", True, svc(), who="alice")
# ---- giving the rights away
make("a binding for another ServiceAccount of its namespace", True, binding({"kind": "ServiceAccount", "name": "x", "namespace": NS}))
for what, sub in (("everybody", {"kind": "User", "name": "system:anonymous", "apiGroup": "rbac.authorization.k8s.io"}), ("a group", {"kind": "Group", "name": "system:authenticated", "apiGroup": "rbac.authorization.k8s.io"}),
                  ("a ServiceAccount elsewhere", {"kind": "ServiceAccount", "name": "default", "namespace": "apps"})):
    make(f"a binding for {what}", False, binding(sub)); make(f"a binding for {what}, by a proxy's ServiceAccount", False, binding(sub), who=OTHER)
    make(f"a binding for {what} behind its own", False, binding({"kind": "ServiceAccount", "name": "x", "namespace": NS}, sub))
    edit(f"changes a binding to {what}", False, binding({"kind": "ServiceAccount", "name": "x", "namespace": NS}), {"subjects": [sub]}, unique=False)
make("alice makes one for everybody", True, binding({"kind": "User", "name": "system:anonymous", "apiGroup": "rbac.authorization.k8s.io"}), who="alice")
# ---- Secrets
J = {"lab": {D + "virtual-machine": "u"}, "owner": ("Service", "u-tailnet")}
make("the Secret a VM joins with", True, secret(**J))
make("a Secret of another name", False, secret("x", **J))
make("a join Secret without its label", False, secret(owner=J["owner"]))
make("a join Secret another Service owns", False, secret(lab=VML, owner=("Service", "w-tailnet")))
make("a token for a ServiceAccount", False, secret(type="kubernetes.io/service-account-token", plain={"kubernetes.io/service-account.name": "default"}, **J))
make("a join Secret of another type", False, secret(type="example.com/x", **J))
edit("writes a labelled Secret of another name", False, secret("u-config", **J), {"stringData": {"authkey": ""}}, unique=False)
edit("takes the spent key out of a join Secret", True, secret(**J), {"stringData": {"authkey": ""}}, unique=False)
edit("writes a Secret it did not make", False, secret("vm-cloudinit"), {"stringData": {"userdata": "x"}}, unique=False)
edit("writes one that only has the name", False, secret("w-tailnet-join"), {"stringData": {"authkey": ""}}, unique=False)
edit("changes the owner of a join Secret", False, secret(**J), {"metadata": {"ownerReferences": None}}, unique=False)
remove("deletes a Secret", False, secret(**J), unique=False)
make("a Secret in its own namespace", True, secret("x", NS))
make("another ServiceAccount there is not held to this", True, secret("x"), who=OTHER)
make("alice makes a Secret", True, secret("x"), who="alice")
print(f"{n - bad} of {n} as wanted")
k("delete", "validatingadmissionpolicybinding", POLICY); k("delete", "clusterrolebinding", "t-op")
sys.exit(bad > 0)
