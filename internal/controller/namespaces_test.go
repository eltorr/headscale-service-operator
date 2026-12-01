package controller

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestNamespaceSettings(t *testing.T) {
	allowed, tags, err := NamespaceSettings(" apps, media,", "media = tag:media, tag:tv ; apps=tag:web;")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"apps", "media"}; !reflect.DeepEqual(allowed, want) {
		t.Errorf("namespaces = %v, want %v", allowed, want)
	}
	if want := map[string][]string{"media": {"tag:media", "tag:tv"}, "apps": {"tag:web"}}; !reflect.DeepEqual(tags, want) {
		t.Errorf("tags = %v, want %v", tags, want)
	}
	if allowed, tags, err := NamespaceSettings("", ""); err != nil || len(allowed) != 0 || len(tags) != 0 {
		t.Errorf("unset: %v, %v, %v", allowed, tags, err)
	}
	for name, tc := range map[string]struct{ allowed, tags, names string }{
		"only commas allows nobody, not everybody": {",", "", "ALLOWED_NAMESPACES"},
		"not a namespace":                          {"Apps", "", "ALLOWED_NAMESPACES"},
		"a pattern":                                {"team-*", "", "ALLOWED_NAMESPACES"},
		"no equals sign":                           {"", "media", "NAMESPACE_TAGS"},
		"no tag":                                   {"", "media=", "NAMESPACE_TAGS"},
		"not a tag":                                {"", "media=web", "NAMESPACE_TAGS"},
		"no namespace":                             {"", "=tag:web", "NAMESPACE_TAGS"},
		"twice":                                    {"", "a=tag:x;a=tag:y", "NAMESPACE_TAGS"},
		"semicolon typed as comma":                 {"", "a=tag:x,b=tag:y", "NAMESPACE_TAGS"},
		"tags for a namespace that may not":        {"apps", "media=tag:media", "NAMESPACE_TAGS"},
	} {
		if _, _, err := NamespaceSettings(tc.allowed, tc.tags); err == nil || !strings.Contains(err.Error(), tc.names) {
			t.Errorf("%s: got %v, want an error naming %s", name, err, tc.names)
		}
	}
}

// Nothing is published from a namespace that is not listed, on any path,
// default tags or not.
func TestUnlistedNamespaceIsRefusedWithNothingMinted(t *testing.T) {
	parents := tagParents("", true)
	for kind, p := range parents {
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t, p)
			w.cfg.AllowedNamespaces = []string{"other"}
			if _, err := w.reconcile(p); !errors.Is(err, errNamespaceRefused) {
				t.Fatalf("reconcile error = %v, want a refusal", err)
			}
			w.noHeadscaleWrites()
			w.nothingInProxyNamespace()
			w.wantOneEvent("Warning", ReasonNamespaceRefused, p.GetNamespace(), "ALLOWED_NAMESPACES")
			got := p.DeepCopyObject().(client.Object)
			if err := w.admin.Get(w.ctx, client.ObjectKeyFromObject(p), got); err != nil {
				t.Fatal(err)
			}
			if len(got.GetFinalizers()) != 0 {
				t.Errorf("a refused parent was given a finalizer: %v", got.GetFinalizers())
			}
		})
		t.Run(kind+"/listed", func(t *testing.T) {
			p := p.DeepCopyObject().(client.Object)
			p.SetResourceVersion("")
			w := newWorld(t, p)
			w.cfg.AllowedNamespaces = []string{p.GetNamespace()}
			w.mustReconcile(p)
		})
	}
}

// Taking a namespace off the list is not a teardown.
func TestNamespaceTakenOffTheListKeepsItsProxy(t *testing.T) {
	for kind, p := range tagParents("", false) {
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t, p)
			w.mustReconcile(p)
			before := w.deployment(proxyOf(p)).ResourceVersion
			w.drainEvents()
			w.cfg.AllowedNamespaces = []string{"other"}
			if _, err := w.reconcile(p); !errors.Is(err, errNamespaceRefused) {
				t.Fatalf("reconcile error = %v, want a refusal", err)
			}
			if got := w.deployment(proxyOf(p)).ResourceVersion; got != before {
				t.Errorf("the proxy of a parent now refused was written")
			}
			// Its own removal still takes it down.
			w.remove(p)
			if !w.gone(p) {
				t.Errorf("a refused parent could not be deleted")
			}
		})
	}
}

// A namespace's tags are that namespace's alone.
func TestNamespaceTagsAreForTheirNamespace(t *testing.T) {
	for kind, p := range tagParents("tag:media", true) {
		for _, tc := range []struct {
			name, namespace string
			refused         bool
		}{{"its own", p.GetNamespace(), false}, {"another's", "other", true}} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				p := p.DeepCopyObject().(client.Object)
				w := newWorld(t, p)
				w.cfg.NamespaceTags = map[string][]string{tc.namespace: {"tag:media"}}
				_, err := w.reconcile(p)
				if tc.refused != errors.Is(err, errTagsRefused) {
					t.Fatalf("reconcile error = %v, want refused %v", err, tc.refused)
				}
				if tc.refused {
					w.noHeadscaleWrites()
				} else if err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

// A device is not passed on to a parent the operator would not have given it
// to. It would keep the tags it has, and a refused parent is never reconciled
// far enough to change them.
func TestDeviceIsNotInheritedByARefusedParent(t *testing.T) {
	for name, tc := range map[string]struct {
		ann       map[string]string
		namespace []string
		inherits  bool
	}{
		"asks for a tag of another namespace": {map[string]string{AnnTags: "tag:admin"}, nil, false},
		"in a namespace that may not publish": {nil, []string{"apps"}, false},
		"allowed":                             {nil, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			owner := exposedRoute("owner", nil, "nas.example.com")
			other := exposedRoute("other", tc.ann, "nas.example.com")
			other.SetNamespace("elsewhere")
			w := newWorld(t, owner, other)
			w.mustReconcile(owner)
			w.cfg.AllowedNamespaces = tc.namespace
			if owner.GetNamespace() != "apps" {
				t.Fatalf("the owner is in %s", owner.GetNamespace())
			}
			if !tc.inherits {
				if _, err := w.reconcile(other); err == nil {
					t.Fatal("the other parent was not refused")
				}
			}
			w.remove(owner)
			claims, err := claimsOn(w.ctx, w.c, w.cfg, "nas")
			if err != nil {
				t.Fatal(err)
			}
			if got := len(claims) == 1; got != tc.inherits {
				t.Errorf("claims left on the host: %v, want one: %v", claims, tc.inherits)
			}
			hosts, err := proxyHostsOf(w.ctx, w.admin, w.cfg, parentRef{kind: "HTTPRoute", namespace: "elsewhere", name: "other"})
			if err != nil {
				t.Fatal(err)
			}
			if got := len(hosts) == 1; got != tc.inherits {
				t.Errorf("proxies of the other parent: %v, want one: %v", hosts, tc.inherits)
			}
		})
	}
}

func TestPublishedServiceIsHeldToItsNamespace(t *testing.T) {
	svc := minio(map[string]string{AnnTags: "tag:media"})
	w := newWorld(t, svc)
	w.cfg.AllowedNamespaces = []string{"other"}
	if _, err := w.publish(svc); !errors.Is(err, errNamespaceRefused) {
		t.Fatalf("publish error = %v, want the namespace refused", err)
	}
	w.cfg.AllowedNamespaces = nil
	w.cfg.NamespaceTags = map[string][]string{"other": {"tag:media"}}
	if _, err := w.publish(svc); !errors.Is(err, errTagsRefused) {
		t.Fatalf("publish error = %v, want another namespace's tag refused", err)
	}
	w.noHeadscaleWrites()
	w.nothingInProxyNamespace()
	w.cfg.NamespaceTags = map[string][]string{svc.Namespace: {"tag:media"}}
	if _, err := w.publish(svc); err != nil {
		t.Fatalf("publish with the namespace's own tag: %v", err)
	}
}

func TestIngressRefusedItsTagsInheritsNothing(t *testing.T) {
	owner := exposedIngress("owner", nil, "nas.example.com")
	other := exposedIngress("other", map[string]string{AnnTags: "tag:admin"}, "nas.example.com")
	other.Namespace = "elsewhere"
	w := newWorld(t, owner, other)
	w.mustReconcile(owner)
	w.remove(owner)
	hosts, err := proxyHostsOf(w.ctx, w.admin, w.cfg, parentRef{kind: "Ingress", namespace: "elsewhere", name: "other"})
	if err != nil || len(hosts) != 0 {
		t.Errorf("a refused Ingress inherited %v (%v)", hosts, err)
	}
}

// A node under a namespace's tag is as much the operator's as one under
// ALLOWED_TAGS: backfill and the reaper both go by this list.
func TestManagedTagsIncludeEveryNamespaces(t *testing.T) {
	cfg := Config{Tags: []string{"tag:svc"}, AllowedTags: []string{"tag:web"},
		NamespaceTags: map[string][]string{"media": {"tag:media"}, "ci": {"tag:ci"}}}
	if got, want := cfg.allowedTags(), []string{"tag:svc", "tag:web", "tag:ci", "tag:media"}; !reflect.DeepEqual(got, want) {
		t.Errorf("managed tags = %v, want %v", got, want)
	}
	if got, want := cfg.allowedTagsIn("ci"), []string{"tag:svc", "tag:web", "tag:ci"}; !reflect.DeepEqual(got, want) {
		t.Errorf("tags allowed in ci = %v, want %v", got, want)
	}
}

// Who may publish is closed until someone opens it: an unset list stops the
// operator, and every namespace has to be asked for by name.
func TestNamespacesMustBeNamedOrAllAskedFor(t *testing.T) {
	for _, unset := range []string{"", " ", "\t"} {
		if err := RequireNamespaces(unset); err == nil {
			t.Errorf("an ALLOWED_NAMESPACES of %q was taken for an answer", unset)
		}
	}
	for _, set := range []string{"apps", "apps,media", "*"} {
		if err := RequireNamespaces(set); err != nil {
			t.Errorf("ALLOWED_NAMESPACES=%q was refused: %v", set, err)
		}
	}

	allowed, _, err := NamespaceSettings("*", "media=tag:media")
	if err != nil || len(allowed) != 0 {
		t.Fatalf("* read as %v, %v; want every namespace and no error", allowed, err)
	}
	if !(Config{AllowedNamespaces: allowed}).namespaceAllowed("anything") {
		t.Error("* does not allow every namespace")
	}
	if allowed, _, err := NamespaceSettings("apps", ""); err != nil || (Config{AllowedNamespaces: allowed}).namespaceAllowed("media") {
		t.Errorf("a list of apps allows media, or was refused: %v", err)
	}
	for _, bad := range []string{"*,apps", "apps,*", "**", "CHANGEME", "Apps"} {
		if _, _, err := NamespaceSettings(bad, ""); err == nil {
			t.Errorf("ALLOWED_NAMESPACES=%q was accepted", bad)
		}
	}
}

// With NAMESPACE_NAMES set a namespace has the names it was given and no
// others, whichever kind of parent asks.
func TestANamespaceUsesOnlyItsOwnNames(t *testing.T) {
	names := map[string][]string{"apps": {"nas", "apps-*"}, "other": {"gitlab"}}
	for what, tc := range map[string]struct {
		parent client.Object
		ok     bool
	}{
		"a route with its own name":          {exposedRoute("r", nil, "nas.example.com"), true},
		"a route under its prefix":           {exposedRoute("r", nil, "apps-db.example.com"), true},
		"a route with another's name":        {exposedRoute("r", nil, "gitlab.example.com"), false},
		"a route with one of each":           {exposedRoute("r", nil, "nas.example.com", "gitlab.example.com"), false},
		"an Ingress with another's name":     {exposedIngress("i", nil, "gitlab.example.com"), false},
		"a name nobody owns":                 {exposedIngress("i", nil, "free.example.com"), false},
		"the prefix without what follows it": {exposedIngress("i", nil, "apps.example.com"), false},
		"a Service named like another's":     {publishedService("gitlab", nil, tcpPort("p", 80)), false},
		"a Service asking for another's":     {publishedService("nas", map[string]string{hostnameAnnotation: "gitlab"}, tcpPort("p", 80)), false},
		"a Service with its own name":        {publishedService("nas", nil, tcpPort("p", 80)), true},
	} {
		t.Run(what, func(t *testing.T) {
			w := newWorld(t, tc.parent)
			w.cfg.PublishServices, w.cfg.NamespaceNames = true, names
			var err error
			if svc, isService := tc.parent.(*corev1.Service); isService {
				_, err = w.publish(svc)
			} else {
				_, err = w.reconcile(tc.parent)
			}
			if ok := err == nil && len(w.hs.keys) == 1; ok != tc.ok {
				t.Errorf("err %v, %d keys; want allowed=%v", err, len(w.hs.keys), tc.ok)
			}
			if !tc.ok {
				if len(w.hs.keys) != 0 {
					t.Error("a key was minted")
				}
				if ev := w.drainEvents(); len(ev) != 1 || !strings.Contains(ev[0], ReasonNameRefused) {
					t.Errorf("events %q, want one %s", ev, ReasonNameRefused)
				}
			}
		})
	}
}

// A device already there stays when its name stops being allowed.
func TestANameTakenAwayIsNotATeardown(t *testing.T) {
	route := exposedRoute("r", nil, "nas.example.com")
	w := newWorld(t, route)
	w.mustReconcile(route)
	w.joined("7", "nas")
	w.cfg.NamespaceNames = map[string][]string{"other": {"nas"}}
	if _, err := w.reconcile(route); err == nil {
		t.Error("not refused")
	}
	w.reap(&Reaper{})
	if w.deployment("nas-mesh") == nil || len(w.hs.deleted) != 0 {
		t.Error("the device was taken down")
	}
}

func TestNameSettings(t *testing.T) {
	if n, err := NameSettings(" ", nil); err != nil || n != nil {
		t.Errorf("unset: %v, %v", n, err)
	}
	if n, err := NameSettings("media=jellyfin,media-*; ci=gitlab", []string{"media", "ci"}); err != nil || len(n) != 2 {
		t.Errorf("%v, %v", n, err)
	}
	for _, good := range []string{"a=*", "a=x,x-*,*", "a=web-*;b=webhook"} {
		if _, err := NameSettings(good, nil); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{
		";", "media", "media=", "=x", "Media=x", "a=x;a=y", "a=x;b=x", "a=x-*;b=x-y", "b=x-y;a=x-*",
		"a=x-*;b=x-y-*", "a=x-y-*;b=x-*", "a=*;b=x", "a=x;b=*", "a=*;b=*", "a=*-x", "a=X", "a=x_y", "a=x*y",
	} {
		if n, err := NameSettings(bad, nil); err == nil {
			t.Errorf("%q was accepted as %v", bad, n)
		}
	}
	if _, err := NameSettings("a=x;c=y", []string{"a"}); err == nil {
		t.Error("a namespace outside ALLOWED_NAMESPACES was given names")
	}
}

// A parent that would be refused for one of its names inherits none of them:
// handed a proxy, it would hold a device whose tags nothing corrects.
func TestARefusedParentInheritsNothing(t *testing.T) {
	cfg := cleanupCfg()
	cfg.NamespaceNames = map[string][]string{"apps": {"nas"}}
	both := exposedRoute("r", nil, "nas.example.com", "gitlab.example.com")
	if mayInherit(cfg, both, meshHosts(httpRouteHostnames(both))) {
		t.Error("a route that also asks for a name it does not own may inherit")
	}
	own := exposedRoute("r", nil, "nas.example.com")
	if !mayInherit(cfg, own, meshHosts(httpRouteHostnames(own))) {
		t.Error("a route with its own name may not inherit")
	}
}
