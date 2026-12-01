package controller

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// These tests cover who decides a proxy's ACL tags. The tags annotation used
// to go straight into the pre-auth key request, made with the admin API key,
// so anyone able to edit a Service, Ingress or HTTPRoute could put a node on
// the tailnet under any tag the policy knows -- an admin tag included. The
// operator now owns the tags: a parent gets the defaults, or an override
// from a list the operator's owner approved, or nothing at all.

// appliedTagsAnnotation is spelled out so the name is pinned: it is read
// back from Secrets written by earlier reconciles, and a rename would have
// every proxy looked up in headscale again.
var appliedTagsAnnotation = Domain() + "/applied-tags"

// tagParents is one parent of each kind the operator watches, exposed and
// carrying the given tags annotation ("" for none). fresh leaves the
// finalizer off, as on a parent the operator has never touched.
func tagParents(tags string, fresh bool) map[string]client.Object {
	ann := map[string]string{}
	if tags != "" {
		ann[AnnTags] = tags
	}
	ing := exposedIngress("nas", ann, "nas.example.com")
	route := exposedRoute("nas", ann, "nas.example.com")
	svc := egressParent()
	for k, v := range ann {
		svc.Annotations[k] = v
	}
	out := map[string]client.Object{"Ingress": ing, "HTTPRoute": route, "Service": svc}
	if fresh {
		for _, p := range out {
			p.SetFinalizers(nil)
		}
	}
	return out
}

func proxyOf(p client.Object) string {
	if _, ok := p.(*corev1.Service); ok {
		return "egress-apps-ollama"
	}
	return "nas-mesh"
}

// hostOf is the tailnet name of the device p's proxy is, which is the name
// headscale gives its node where nothing else holds it.
func hostOf(p client.Object) string {
	if _, ok := p.(*corev1.Service); ok {
		return "egress-apps-ollama"
	}
	return "nas"
}

// setTagsAnnotation edits a parent's tags annotation the way a person would.
func (w *world) setTagsAnnotation(obj client.Object, tags string) {
	w.t.Helper()
	if err := w.admin.Get(w.ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		w.t.Fatal(err)
	}
	ann := obj.GetAnnotations()
	if tags == "" {
		delete(ann, AnnTags)
	} else {
		ann[AnnTags] = tags
	}
	obj.SetAnnotations(ann)
	if err := w.admin.Update(w.ctx, obj); err != nil {
		w.t.Fatal(err)
	}
}

// nothingInProxyNamespace asserts a refusal left no object behind.
func (w *world) nothingInProxyNamespace() {
	w.t.Helper()
	for _, list := range []client.ObjectList{
		&corev1.SecretList{}, &corev1.ConfigMapList{}, &corev1.ServiceAccountList{},
		&corev1.ServiceList{}, &rbacv1.RoleList{}, &rbacv1.RoleBindingList{},
	} {
		if err := w.admin.List(w.ctx, list, client.InNamespace(w.cfg.Namespace)); err != nil {
			w.t.Fatal(err)
		}
		if n := reflect.ValueOf(list).Elem().FieldByName("Items").Len(); n != 0 {
			w.t.Errorf("%T: %d objects were created for a refused parent", list, n)
		}
	}
	if !w.proxyGone("nas-mesh") || !w.proxyGone("egress-apps-ollama") {
		w.t.Errorf("a proxy was created for a refused parent")
	}
}

// noHeadscaleWrites asserts nothing was minted, retagged, expired or deleted.
func (w *world) noHeadscaleWrites() {
	w.t.Helper()
	if len(w.hs.keys) != 0 || w.hs.keyLists != 0 {
		w.t.Errorf("headscale key calls were made for a refused parent: %d minted, %d listings", len(w.hs.keys), w.hs.keyLists)
	}
	if len(w.hs.tagged) != 0 || len(w.hs.deleted) != 0 || len(w.hs.expired) != 0 {
		w.t.Errorf("headscale was written to: tagged %v, deleted %v, expired %v", w.hs.tagged, w.hs.deleted, w.hs.expired)
	}
}

func (w *world) wantOneEvent(kind string, contains ...string) {
	w.t.Helper()
	events := w.drainEvents()
	if len(events) != 1 {
		w.t.Fatalf("events = %q, want exactly one", events)
	}
	for _, s := range append([]string{kind}, contains...) {
		if !strings.Contains(events[0], s) {
			w.t.Errorf("event %q does not mention %q", events[0], s)
		}
	}
}

func TestTagSettingsAreValidatedAtStartup(t *testing.T) {
	tags, allowed, err := TagSettings(" tag:svc , tag:k8s ", "tag:web, tag:db,")
	if err != nil {
		t.Fatalf("valid settings refused: %v", err)
	}
	if !reflect.DeepEqual(tags, []string{"tag:svc", "tag:k8s"}) || !reflect.DeepEqual(allowed, []string{"tag:web", "tag:db"}) {
		t.Errorf("parsed NODE_TAGS %q and ALLOWED_TAGS %q", tags, allowed)
	}

	// Unset ALLOWED_TAGS is the default, and means no overrides.
	if _, allowed, err := TagSettings("tag:svc", ""); err != nil || len(allowed) != 0 {
		t.Errorf("unset ALLOWED_TAGS: allowed %q, err %v", allowed, err)
	}

	for _, tc := range []struct{ node, allowed, names string }{
		{"svc", "", "NODE_TAGS"},
		{"tag:", "", "NODE_TAGS"},
		{"tag:a b", "", "NODE_TAGS"},
		{"Tag:svc", "", "NODE_TAGS"},
		// A node with no tag at all inherits its user's rights.
		{" , ", "", "NODE_TAGS"},
		{"tag:svc", "web", "ALLOWED_TAGS"},
		{"tag:svc", "tag:web,tag:", "ALLOWED_TAGS"},
		{"tag:svc", "tag:we\tb", "ALLOWED_TAGS"},
	} {
		_, _, err := TagSettings(tc.node, tc.allowed)
		if err == nil {
			t.Errorf("NODE_TAGS=%q ALLOWED_TAGS=%q was accepted", tc.node, tc.allowed)
			continue
		}
		if !strings.Contains(err.Error(), tc.names) {
			t.Errorf("error %q does not name the setting %s", err, tc.names)
		}
	}
}

// The core of it: an annotation asking for a tag outside the allow-list gets
// nothing. Not the allowed part of what it asked for, and not a key.
func TestDisallowedTagIsRefusedWithNothingMinted(t *testing.T) {
	for _, tc := range []struct{ name, annotation, rejected string }{
		{"outside the list", "tag:admin", "tag:admin"},
		{"one bad among good", "tag:svc, tag:admin", "tag:admin"},
		{"no tag: prefix", "admin", "admin"},
		{"empty name", "tag:", "tag:"},
		{"whitespace inside", "tag:a b", "tag:a b"},
	} {
		for kind, p := range tagParents(tc.annotation, true) {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				w := newWorld(t, p)
				w.cfg.AllowedTags = []string{"tag:web"}

				_, err := w.reconcile(p)
				if !errors.Is(err, errTagsRefused) {
					t.Fatalf("reconcile error = %v, want a refusal so the workqueue backs off", err)
				}
				w.noHeadscaleWrites()
				w.nothingInProxyNamespace()
				w.wantOneEvent("Warning", ReasonTagsRefused, tc.rejected, "tag:svc", "tag:web")

				got := p.DeepCopyObject().(client.Object)
				if err := w.admin.Get(w.ctx, client.ObjectKeyFromObject(p), got); err != nil {
					t.Fatal(err)
				}
				if len(got.GetFinalizers()) != 0 {
					t.Errorf("a refused parent was given a finalizer: %v", got.GetFinalizers())
				}
				w.noDenials()
			})
		}
	}
}

// Overrides are off until the operator's owner turns them on: with
// ALLOWED_TAGS unset the only tags a parent can have are the defaults.
func TestOverridesAreOffUnlessAllowedTagsIsSet(t *testing.T) {
	for kind, p := range tagParents("tag:web", true) {
		t.Run("refused/"+kind, func(t *testing.T) {
			w := newWorld(t, p)
			if _, err := w.reconcile(p); !errors.Is(err, errTagsRefused) {
				t.Fatalf("reconcile error = %v, want a refusal", err)
			}
			w.noHeadscaleWrites()
			w.nothingInProxyNamespace()
		})
	}
	// Naming the default explicitly asks for nothing new.
	for kind, p := range tagParents("tag:svc", true) {
		t.Run("default named/"+kind, func(t *testing.T) {
			w := newWorld(t, p)
			w.mustReconcile(p)
			if len(w.hs.keys) != 1 || !reflect.DeepEqual(w.hs.keys[0].ACLTags, []string{"tag:svc"}) {
				t.Errorf("minted %+v, want one key tagged tag:svc", w.hs.keys)
			}
			w.noDenials()
		})
	}
}

func TestAllowedOverrideIsMintedAndRecorded(t *testing.T) {
	for kind, p := range tagParents("tag:web, tag:public", true) {
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t, p)
			w.cfg.AllowedTags = []string{"tag:public", "tag:web"}
			w.mustReconcile(p)

			if len(w.hs.keys) != 1 || !reflect.DeepEqual(w.hs.keys[0].ACLTags, []string{"tag:web", "tag:public"}) {
				t.Fatalf("minted %+v, want one key tagged tag:web, tag:public", w.hs.keys)
			}
			if got := w.secret(proxyOf(p) + "-authkey").Annotations[appliedTagsAnnotation]; got != "tag:public,tag:web" {
				t.Errorf("recorded tags = %q, want the minted ones", got)
			}
			if w.deployment(proxyOf(p)) == nil {
				t.Errorf("no proxy was created")
			}
			if len(w.hs.tagged) != 0 {
				t.Errorf("SetTags called at enrolment: %v", w.hs.tagged)
			}
			if ev := w.drainEvents(); len(ev) != 0 {
				t.Errorf("events at enrolment: %q", ev)
			}
			w.noDenials()
		})
	}
}

// A parent edited to ask for a different allowed set: the node is retagged
// in place, once. The annotation used to be read only when the key was
// minted, so a later edit did nothing and said nothing.
func TestTagChangeIsAppliedToTheLiveNodeOnce(t *testing.T) {
	for kind, p := range tagParents("", false) {
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t, p)
			w.cfg.AllowedTags = []string{"tag:web"}
			w.mustReconcile(p)
			w.hs.keys[0].Used = true
			w.joined("7", hostOf(p))
			w.mustReconcile(p)
			if len(w.hs.tagged) != 0 {
				t.Fatalf("SetTags called with nothing to change: %v", w.hs.tagged)
			}

			w.setTagsAnnotation(p, "tag:web")
			w.mustReconcile(p)

			if !reflect.DeepEqual(w.hs.tagged, []string{"7=tag:web"}) {
				t.Fatalf("SetTags calls = %v, want one retagging node 7", w.hs.tagged)
			}
			if !reflect.DeepEqual(w.hs.nodes[0].Tags, []string{"tag:web"}) {
				t.Errorf("node tags = %v", w.hs.nodes[0].Tags)
			}
			if got := w.secret(proxyOf(p) + "-authkey").Annotations[appliedTagsAnnotation]; got != "tag:web" {
				t.Errorf("recorded tags = %q, want tag:web", got)
			}
			w.wantOneEvent("Normal", ReasonTagsApplied, "tag:web")

			lookups := w.hs.nodeLookups
			w.mustReconcile(p)
			w.mustReconcile(p)
			if len(w.hs.tagged) != 1 {
				t.Errorf("SetTags called again on an unchanged parent: %v", w.hs.tagged)
			}
			// renewDeadAuthKey asks once per reconcile; the tags must not add to it.
			if got := w.hs.nodeLookups - lookups; got != 2 {
				t.Errorf("%d node lookups over two unchanged reconciles, want 2", got)
			}
			if len(w.hs.keys) != 1 {
				t.Errorf("minted %d keys, want only the enrolment key", len(w.hs.keys))
			}
			if ev := w.drainEvents(); len(ev) != 0 {
				t.Errorf("events on unchanged reconciles: %q", ev)
			}
			if ann := w.deployment(proxyOf(p)).Spec.Template.Annotations; len(ann) != 0 {
				t.Errorf("pod template annotations %v would restart the proxy", ann)
			}
			w.noDenials()
		})
	}
}

// Changing NODE_TAGS is the same request made for every parent at once.
func TestChangedDefaultTagsReachExistingNodes(t *testing.T) {
	p := exposedIngress("nas", nil, "nas.example.com")
	w := newWorld(t, p)
	w.mustReconcile(p)
	w.hs.keys[0].Used = true
	w.joined("7", "nas")

	w.cfg.Tags = []string{"tag:k8s"}
	w.mustReconcile(p)
	if !reflect.DeepEqual(w.hs.tagged, []string{"7=tag:k8s"}) {
		t.Errorf("SetTags calls = %v, want one retagging node 7", w.hs.tagged)
	}
}

// The pod has not registered yet, so there is no node to retag. A second key
// would leave two live credentials for one proxy; the change waits for the
// node, or for key renewal if the node never comes.
func TestTagChangeBeforeTheNodeJoinsWaits(t *testing.T) {
	p := exposedIngress("nas", nil, "nas.example.com")
	w := newWorld(t, p)
	w.cfg.AllowedTags = []string{"tag:web"}
	w.mustReconcile(p)

	w.setTagsAnnotation(p, "tag:web")
	w.mustReconcile(p)
	if len(w.hs.keys) != 1 || len(w.hs.tagged) != 0 || len(w.hs.expired) != 0 {
		t.Fatalf("keys %d, tagged %v, expired %v: want the enrolment key left alone", len(w.hs.keys), w.hs.tagged, w.hs.expired)
	}
	if got := w.secret("nas-mesh-authkey").Annotations[appliedTagsAnnotation]; got != "tag:svc" {
		t.Errorf("recorded tags = %q, want still the minted tag:svc", got)
	}

	// It joins with the key it has, and so with the old tags.
	w.hs.keys[0].Used = true
	w.joined("7", "nas")
	w.mustReconcile(p)
	if !reflect.DeepEqual(w.hs.tagged, []string{"7=tag:web"}) {
		t.Errorf("SetTags calls = %v, want one once the node exists", w.hs.tagged)
	}
}

// If the node never comes, the replacement key carries the tags asked for
// now, and that is what gets recorded.
func TestRenewedKeyCarriesTheRequestedTags(t *testing.T) {
	rw := newRenewalWorld(t, exposedIngress("nas", nil, "nas.example.com"))
	rw.cfg.AllowedTags = []string{"tag:web"}
	rw.setTagsAnnotation(rw.parent, "tag:web")
	rw.keyUsed()

	rw.mustReconcile(rw.parent)

	fresh := rw.wantRenewed()
	if !reflect.DeepEqual(fresh.ACLTags, []string{"tag:web"}) {
		t.Errorf("replacement key tags = %v", fresh.ACLTags)
	}
	if got := rw.secret("nas-mesh-authkey").Annotations[appliedTagsAnnotation]; got != "tag:web" {
		t.Errorf("recorded tags = %q, want the replacement key's", got)
	}
	if len(rw.hs.tagged) != 0 {
		t.Errorf("SetTags called with no node: %v", rw.hs.tagged)
	}
}

// requestedTagsAnnotation is spelled out for the reason appliedTagsAnnotation
// is: it is read back from Secrets written by earlier runs.
var requestedTagsAnnotation = Domain() + "/requested-tags"

// unrecorded is a joined proxy whose Secret says nothing about tags, as one
// enrolled by a build that kept no record does, and as one whose key id has
// just been found by backfill does. Its node carries nodeTags.
func unrecorded(t *testing.T, nodeTags ...string) (*world, client.Object) {
	t.Helper()
	p := exposedIngress("nas", nil, "nas.example.com")
	w := newWorld(t, p)
	w.cfg.AllowedTags = []string{"tag:web"}
	w.mustReconcile(p)
	w.hs.keys[0].Used = true
	w.hs.nodes = []headscale.Node{node("7", "nas", "nas", w.hs.keys[0].ID, nodeTags...)}
	s := w.secret("nas-mesh-authkey")
	delete(s.Annotations, appliedTagsAnnotation)
	delete(s.Annotations, requestedTagsAnnotation)
	if err := w.admin.Update(w.ctx, s); err != nil {
		t.Fatal(err)
	}
	w.drainEvents()
	return w, p
}

// A proxy with no record of its tags. Its node says what it has, and that
// is written down. It is never the occasion to change them: the operator
// has no idea how the node came by its tags, and a person who set them by
// hand in headscale did so on purpose. The first reconcile after a key id
// was backfilled used to overwrite them with the parent's.
func TestProxyWithoutATagRecord(t *testing.T) {
	t.Run("node already has what the parent asks for", func(t *testing.T) {
		w, p := unrecorded(t, "tag:svc")
		w.mustReconcile(p)
		if len(w.hs.tagged) != 0 {
			t.Errorf("SetTags called for a node that already had the tags: %v", w.hs.tagged)
		}
		if got := w.secret("nas-mesh-authkey").Annotations[appliedTagsAnnotation]; got != "tag:svc" {
			t.Errorf("recorded tags = %q, want tag:svc", got)
		}
		if ev := w.drainEvents(); len(ev) != 0 {
			t.Errorf("events: %q", ev)
		}
	})

	t.Run("node carries tags set by hand", func(t *testing.T) {
		w, p := unrecorded(t, "tag:svc", "tag:storage")
		w.mustReconcile(p)

		if len(w.hs.tagged) != 0 {
			t.Fatalf("SetTags calls = %v; tags found on a node are recorded, not overwritten", w.hs.tagged)
		}
		if got := w.secret("nas-mesh-authkey").Annotations[appliedTagsAnnotation]; got != "tag:storage,tag:svc" {
			t.Errorf("recorded tags = %q, want what the node carries", got)
		}
		w.wantOneEvent("Warning", ReasonTagsDiffer, "tag:storage", AnnTags)
		if st := w.status(p); len(st) != 1 || !reflect.DeepEqual(st[0].Tags, []string{"tag:storage", "tag:svc"}) {
			t.Errorf("status = %+v, want the tags the node really has", st)
		}

		// Nothing changes by itself afterwards, and nothing is said twice.
		w.hs.nodeLookups = 0
		w.mustReconcile(p)
		w.mustReconcile(p)
		if len(w.hs.tagged) != 0 {
			t.Errorf("SetTags calls on later reconciles = %v, want none while the parent asks for the same", w.hs.tagged)
		}
		if ev := w.drainEvents(); len(ev) != 0 {
			t.Errorf("the difference was reported again: %q", ev)
		}

		// The parent's request changing is what retags.
		w.setTagsAnnotation(p, "tag:web")
		w.mustReconcile(p)
		if !reflect.DeepEqual(w.hs.tagged, []string{"7=tag:web"}) {
			t.Errorf("SetTags calls = %v, want node 7 set to tag:web once the annotation changed", w.hs.tagged)
		}
		if got := w.secret("nas-mesh-authkey").Annotations[appliedTagsAnnotation]; got != "tag:web" {
			t.Errorf("recorded tags = %q after the retag", got)
		}
		w.wantOneEvent("Normal", ReasonTagsApplied, "tag:web")
		w.noDenials()
	})

	// A node somebody stripped of its tags is recorded as carrying none,
	// once, and not found afresh on every reconcile.
	t.Run("node carries no tags at all", func(t *testing.T) {
		w, p := unrecorded(t)
		w.mustReconcile(p)
		w.wantOneEvent("Warning", ReasonTagsDiffer)
		w.mustReconcile(p)
		if ev := w.drainEvents(); len(ev) != 0 || len(w.hs.tagged) != 0 {
			t.Errorf("second reconcile: events %q, SetTags %v; want the empty record to stand", ev, w.hs.tagged)
		}
	})

	// Changing NODE_TAGS is a change of request too.
	t.Run("changed defaults reach a node whose tags were recorded as found", func(t *testing.T) {
		w, p := unrecorded(t, "tag:svc", "tag:storage")
		w.mustReconcile(p)
		w.cfg.Tags = []string{"tag:k8s"}
		w.mustReconcile(p)
		if !reflect.DeepEqual(w.hs.tagged, []string{"7=tag:k8s"}) {
			t.Errorf("SetTags calls = %v, want node 7 set to the new default", w.hs.tagged)
		}
	})

	// A Secret written before requests were recorded has only the applied
	// tags, which were then always the ones asked for.
	t.Run("a record without a request is read as the request", func(t *testing.T) {
		w, p := unrecorded(t, "tag:svc")
		s := w.secret("nas-mesh-authkey")
		s.Annotations[appliedTagsAnnotation] = "tag:svc"
		if err := w.admin.Update(w.ctx, s); err != nil {
			t.Fatal(err)
		}
		w.mustReconcile(p)
		if len(w.hs.tagged) != 0 {
			t.Fatalf("SetTags calls = %v with nothing changed", w.hs.tagged)
		}
		w.setTagsAnnotation(p, "tag:web")
		w.mustReconcile(p)
		if !reflect.DeepEqual(w.hs.tagged, []string{"7=tag:web"}) {
			t.Errorf("SetTags calls = %v, want the changed annotation applied", w.hs.tagged)
		}
	})
}

// The whole path the finding was about: a proxy enrolled before key ids
// were kept, whose node somebody tagged by hand, has its id found. Finding
// the id must not cost the node its tags.
func TestBackfillDoesNotRetagTheNode(t *testing.T) {
	lw := newLegacyWorld(t, "nas")
	lw.hs.nodes = []headscale.Node{joinedWith("1", "nas", lw.keyID, legacyKeyShown, "tag:svc", "tag:storage")}

	lw.mustReconcile(lw.parent)
	lw.mustReconcile(lw.parent)

	if got := lw.recordedKeyID(); got != lw.keyID {
		t.Fatalf("recorded key id = %q, want %q", got, lw.keyID)
	}
	if len(lw.hs.tagged) != 0 {
		t.Errorf("SetTags calls = %v; the node's hand-set tags were overwritten on the reconcile after backfill", lw.hs.tagged)
	}
	if got := lw.secret("nas-mesh-authkey").Annotations[appliedTagsAnnotation]; got != "tag:storage,tag:svc" {
		t.Errorf("recorded tags = %q, want what the node carries", got)
	}
	lw.wantNotDisturbed()
}

// A proxy that is running with tags the list no longer has -- enrolled
// before there was a list, or the list was shortened. It is not taken off
// the tailnet behind its owner's back: the parent is refused and says so,
// and the proxy stays exactly as it is.
func TestRunningProxyWithTagsNoLongerAllowedIsLeftAlone(t *testing.T) {
	for kind, p := range tagParents("tag:storage", false) {
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t, p)
			w.cfg.AllowedTags = []string{"tag:storage"}
			w.mustReconcile(p)
			w.hs.keys[0].Used = true
			w.hs.nodes = []headscale.Node{node("7", proxyOf(p), proxyOf(p), w.hs.keys[0].ID, "tag:storage")}
			before := w.deployment(proxyOf(p)).ResourceVersion

			w.cfg.AllowedTags = nil
			_, err := w.reconcile(p)

			if !errors.Is(err, errTagsRefused) {
				t.Fatalf("reconcile error = %v, want a refusal", err)
			}
			w.wantOneEvent("Warning", ReasonTagsRefused, "tag:storage", "tag:svc", "keeps running")
			if len(w.hs.deleted) != 0 || len(w.hs.tagged) != 0 || len(w.hs.keys) != 1 || !w.hs.hasNode("7") {
				t.Errorf("headscale was changed: deleted %v, tagged %v, %d keys", w.hs.deleted, w.hs.tagged, len(w.hs.keys))
			}
			dep := w.deployment(proxyOf(p))
			if dep == nil || w.secret(proxyOf(p)+"-authkey") == nil || w.secret(proxyOf(p)+"-state") == nil {
				t.Fatalf("the running proxy was torn down")
			}
			if dep.ResourceVersion != before {
				t.Errorf("the running proxy's Deployment was rewritten")
			}

			// Deleting the parent still cleans up: a refusal must never strand
			// it in Terminating.
			w.remove(p)
			if !w.gone(p) || !w.proxyGone(proxyOf(p)) || w.hs.hasNode("7") {
				t.Errorf("deleting a refused parent left it, its proxy or its node behind")
			}
			w.noDenials()
		})
	}
}

// The lists as the reconcilers see them: defaults are always allowed.
func TestRequestedTags(t *testing.T) {
	cfg := Config{Tags: []string{"tag:svc"}, AllowedTags: []string{"tag:web", "tag:svc"}}
	for _, tc := range []struct {
		annotation string
		want       []string
		refused    bool
	}{
		{"", []string{"tag:svc"}, false},
		{"  ", []string{"tag:svc"}, false},
		{" , ", []string{"tag:svc"}, false},
		{"tag:web", []string{"tag:web"}, false},
		{" tag:web ,tag:svc", []string{"tag:web", "tag:svc"}, false},
		{"tag:web,tag:web", []string{"tag:web"}, false},
		{"tag:db", nil, true},
		{"tag:web,tag:db", nil, true},
		{"web", nil, true},
	} {
		got, err := requestedTags(cfg, "apps", map[string]string{AnnTags: tc.annotation})
		if tc.refused != (err != nil) {
			t.Errorf("%q: err = %v, want refused %v", tc.annotation, err, tc.refused)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: tags = %v, want %v", tc.annotation, got, tc.want)
		}
	}
}
