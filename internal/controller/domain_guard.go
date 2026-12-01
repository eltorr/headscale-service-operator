package controller

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// CheckNamespaceDomain refuses a proxy namespace that holds proxy objects
// filed under another annotation domain. main calls it before any controller
// runs.
//
// Such objects are another operator's, or this operator's from before
// ANNOTATION_DOMAIN was changed. Either way this operator cannot tell whose
// they are: it finds a proxy by its name and reads the owner off labels under
// its own domain. Starting beside them would mean publishing under names that
// are taken and judging nodes it has no record of, so it does not start.
func CheckNamespaceDomain(ctx context.Context, r client.Reader, namespace string) error {
	found := map[string][]string{}
	for _, k := range proxyKinds {
		list := k.list()
		if err := r.List(ctx, list, client.InNamespace(namespace), client.MatchingLabels{LabelManaged: managedBy}); err != nil {
			return fmt.Errorf("listing %ss in %s to check their annotation domain: %w", k.kind, namespace, err)
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			return err
		}
		for _, item := range items {
			obj := item.(client.Object)
			if !decidesOwnership(k.kind, obj.GetName()) {
				continue
			}
			if d := anyOtherDomain(obj.GetLabels()); d != "" {
				found[d] = append(found[d], k.kind+" "+obj.GetName())
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	var parts []string
	for d, objs := range found {
		sort.Strings(objs)
		shown := objs
		if len(shown) > 3 {
			shown = shown[:3]
		}
		parts = append(parts, fmt.Sprintf("%q (%d objects, such as %s)", d, len(objs), strings.Join(shown, ", ")))
	}
	sort.Strings(parts)
	return fmt.Errorf("namespace %s holds proxies filed under another annotation domain: %s. This operator uses %q. Set %s to the domain they were made under, or take them down with the operator that made them; one proxy namespace serves one operator and one domain",
		namespace, strings.Join(parts, "; "), domain, DomainEnv)
}

// decidesOwnership is whether an object is one of the two a proxy's owner is
// read from (proxyOwner): its auth-key Secret and its Deployment. Only those
// are judged at start. A proxy's pod may write its own state Secret, so a
// label there says nothing about whose the proxy is, and judging it would
// let one compromised proxy keep the operator from starting.
func decidesOwnership(kind, name string) bool {
	switch kind {
	case "Deployment":
		return true
	case "Secret":
		return strings.HasSuffix(name, authKeySuffix)
	}
	return false
}

// DomainGuard is CheckNamespaceDomain asked again by whoever wins the lead,
// before it has led for long. Its error stops the manager.
type DomainGuard struct {
	Reader    client.Reader
	Namespace string
}

// NeedLeaderElection makes the check run when the lead is won, and not in a
// standby that may wait hours for it.
func (g *DomainGuard) NeedLeaderElection() bool { return true }

// Start checks once and then waits to be stopped.
func (g *DomainGuard) Start(ctx context.Context) error {
	checkCtx, cancel := context.WithTimeout(ctx, time.Minute)
	err := CheckNamespaceDomain(checkCtx, g.Reader, g.Namespace)
	cancel()
	if err != nil {
		return fmt.Errorf("refusing to lead: %w", err)
	}
	<-ctx.Done()
	return nil
}
