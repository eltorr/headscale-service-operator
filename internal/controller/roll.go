// Rolling a changed pod template out to proxies that are already running.
//
// The operator builds each proxy's Deployment from scratch on every
// reconcile and writes it over what is there, so that an upgrade reaches
// existing proxies. A change to the pod template therefore restarted every
// proxy within seconds of the new operator starting, all of them into a
// template none had run. If that template does not work -- a security
// context the image cannot start under, say -- the whole tailnet's services
// go at once and nothing is left running to compare with.
//
// PROXY_ROLL decides how an existing proxy gets a changed template:
//
//   - "none": never. Existing proxies keep the template they have; a proxy
//     created from now on gets the new one.
//   - "one": one proxy at a time, in order of name. The next is not started
//     until ten minutes after the last, and only once the last is healthy:
//     its Deployment has an available pod on the new template, and its node,
//     found by the key id its Secret records, is online in headscale. A
//     proxy whose Secret records no key id is not rolled at all: its health
//     could never be shown, and the roll would stop at it for good. If
//     the last is still not healthy five minutes after it was rolled, the
//     roll stops there, with an error in the log and a Warning on each
//     parent still waiting. Nothing is rolled back: the old template is not
//     kept anywhere, and a person looking at one broken proxy is better
//     placed than a second automatic change.
//   - "all": every proxy as it is reconciled, as before.
//
// A proxy's serve configuration goes the same way, in the same decision.
// containerboot reloads it without a restart, so rewriting it repoints a
// running proxy as surely as a new template restarts it, and a changed
// TARGET_SERVICE written straight away would repoint them all at once.
//
// A restart for a replacement key is not a roll. That is one proxy whose
// node is already gone, restarted onto the template it has, and it happens
// whatever this setting says.
//
// What was rolled last is read from the Deployments themselves (AnnRolledAt),
// so an operator that restarts mid-roll neither starts over nor forgets to
// wait. The roll this process made last is remembered as well, because the
// Deployments are read through a cache that can trail it.
package controller

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// The values of PROXY_ROLL.
const (
	RollNone = "none"
	RollOne  = "one"
	RollAll  = "all"
)

var (
	// AnnRolledAt records, on a proxy's Deployment (not its pod template),
	// when its template was last replaced under PROXY_ROLL=one.
	AnnRolledAt = key("template-rolled-at")

	// AnnAskedPorts records, on a proxy's serve ConfigMap, what its parent
	// asked to have served when that configuration was written.
	AnnAskedPorts = key("asked-ports")

	// AnnPortChanges records, on a proxy's serve ConfigMap, when ports were
	// last added or taken off while the proxy was running.
	AnnPortChanges = key("port-changes")
)

const (
	// ReasonRollStopped is the Event reason on a parent whose proxy was not
	// given the new template because the proxy rolled before it is unwell.
	ReasonRollStopped = "ProxyRollStopped"

	// rollInterval is the least time between two proxies being rolled.
	rollInterval = 10 * time.Minute
	// rollHealthyWithin is how long a rolled proxy has to become healthy
	// before the roll is declared stopped.
	rollHealthyWithin = 5 * time.Minute
	// rollSettle is how long after the first proxy asks before any is
	// rolled. Reconciles arrive in no particular order; waiting until each
	// has asked once is what makes "in order of name" true.
	rollSettle = time.Minute
	// rollAskFor is how long a proxy's place in the order is held after it
	// last asked. A waiting proxy asks again every minute, so one that has
	// been silent this long is gone, and must not hold up those behind it.
	rollAskFor = 5 * time.Minute
)

// ProxyRoll decides when an existing proxy may have its pod template
// replaced. One is shared by every controller.
type ProxyRoll struct {
	mode string

	mu sync.Mutex
	// first is when the first proxy asked.
	first time.Time
	// asked is when each proxy with a pending template last asked.
	asked map[string]time.Time
	// said is what has been logged or reported once already.
	said map[string]bool
	// rolling is the proxy given its turn and not yet rolled, "" for none.
	// Being first in line and being rolled are two steps with reads of the
	// cluster between them, and the controllers ask from goroutines of their
	// own: without this, a proxy that asked in between, and came first by
	// name, was given a turn too and rolled alongside. It is cleared when
	// that proxy is rolled, is taken out of line, gives up its turn, or
	// stops asking.
	rolling string
	// lastName and lastAt are the roll this process made last, as recorded
	// in AnnRolledAt. The Deployments are read through a cache that trails
	// the operator's own writes, and rolling a proxy takes it out of line at
	// once: the next in line could read the Deployments before the cache
	// had the roll, find none, and go too. So the later of this and what
	// the Deployments say is what counts.
	lastName string
	lastAt   time.Time
}

// NewProxyRoll reads a PROXY_ROLL value.
func NewProxyRoll(mode string) (*ProxyRoll, error) {
	switch mode {
	case RollNone, RollOne, RollAll:
		return &ProxyRoll{mode: mode, asked: map[string]time.Time{}, said: map[string]bool{}}, nil
	}
	return nil, fmt.Errorf("PROXY_ROLL is %q; want %q (existing proxies keep their pod template), %q (one proxy at a time, each only after the last is healthy) or %q (every proxy at once)",
		mode, RollNone, RollOne, RollAll)
}

// Mode is the PROXY_ROLL value in force. A nil roll is "all".
func (g *ProxyRoll) Mode() string {
	if g == nil {
		return RollAll
	}
	return g.mode
}

// once reports whether what is being said for the first time. A nil roll
// remembers nothing, so everything is.
func (g *ProxyRoll) once(what string) bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.said[what] {
		return false
	}
	g.said[what] = true
	return true
}

// turn registers that the proxy called name wants its template replaced,
// and reports whether it is first in line: the settling time is over, no
// proxy with an earlier name is waiting, and no other proxy has been given
// its turn and not yet been rolled. ahead names what it waits for. A proxy
// given its turn holds it (rolling) until rolled, forget or giveUp.
//
// repair is for the proxy the roll stopped at: it does not wait for proxies
// that come first by name, since they are waiting for it to be healthy.
func (g *ProxyRoll) turn(name string, now time.Time, repair bool) (ok bool, ahead string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.first.IsZero() {
		g.first = now
	}
	g.asked[name] = now
	names := make([]string, 0, len(g.asked))
	for n, at := range g.asked {
		if now.Sub(at) >= rollAskFor {
			delete(g.asked, n)
			if g.rolling == n {
				// Silent this long, it is not being rolled any more.
				g.rolling = ""
			}
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	if now.Sub(g.first) < rollSettle {
		return false, "every proxy to be looked at once, so that they are taken in order of name"
	}
	if g.rolling != "" && g.rolling != name {
		return false, "proxy " + g.rolling + ", which is being rolled now"
	}
	if names[0] != name && !repair {
		return false, "proxy " + names[0] + ", which comes first by name"
	}
	g.rolling = name
	return true, ""
}

// giveUp ends the turn of the proxy called name without a roll: it was
// found not to go after all, or its Deployment could not be written. It
// keeps its place in line.
func (g *ProxyRoll) giveUp(name string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rolling == name {
		g.rolling = ""
	}
}

// forget takes a proxy out of line.
func (g *ProxyRoll) forget(name string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.asked, name)
	if g.rolling == name {
		g.rolling = ""
	}
}

// rolled records that the proxy called name was rolled at the time written
// into its AnnRolledAt, and takes it out of line.
func (g *ProxyRoll) rolled(name, at string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.asked, name)
	if g.rolling == name {
		g.rolling = ""
	}
	if t, err := time.Parse(time.RFC3339, at); err == nil {
		g.lastName, g.lastAt = name, t
	}
}

func (g *ProxyRoll) remembered() (string, time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastName, g.lastAt
}

// lastRolled is the proxy Deployment whose template was replaced most
// recently, going by AnnRolledAt, or nil when none records a roll.
func lastRolled(ctx context.Context, c client.Client, cfg Config) (*appsv1.Deployment, time.Time, error) {
	var list appsv1.DeploymentList
	if err := c.List(ctx, &list, client.InNamespace(cfg.Namespace), client.MatchingLabels{LabelManaged: managedBy}); err != nil {
		return nil, time.Time{}, fmt.Errorf("listing proxies to find the one rolled last: %w", err)
	}
	var last *appsv1.Deployment
	var lastAt time.Time
	for i := range list.Items {
		at, err := time.Parse(time.RFC3339, list.Items[i].Annotations[AnnRolledAt])
		if err != nil {
			continue
		}
		if last == nil || at.After(lastAt) || (at.Equal(lastAt) && list.Items[i].Name > last.Name) {
			last, lastAt = &list.Items[i], at
		}
	}
	return last, lastAt, nil
}

// unwell is why a rolled proxy cannot be shown to be healthy, and what a
// person can do about it.
type unwell struct {
	why, advice string
}

// Advice for a proxy that is unwell. Most often it is the proxy itself; but
// when its node cannot even be found, its pod may be fine and looking at it
// would tell a person nothing.
const (
	lookAtThePod   = "look at its pod, and at its node in headscale"
	recordTheKeyID = "its pod may well be fine: its health cannot be shown while its node cannot be found. Have its key id recorded (re-enrol it by hand, docs/DESIGN.md \"Enrolling a proxy afresh by hand\"), or set PROXY_ROLL=all to roll without the health check"
)

// proxyUnwell says why a rolled proxy cannot be shown to be healthy, or a
// zero unwell when it is: its Deployment has an available pod on the
// template it now specifies, and the node that joined with its recorded key
// is online. Anything that cannot be checked counts as unwell; the next
// proxy is not risked on a guess.
func proxyUnwell(ctx context.Context, c client.Client, hs headscale.API, cfg Config, dep *appsv1.Deployment) (unwell, error) {
	st := dep.Status
	switch {
	case st.ObservedGeneration < dep.Generation:
		return unwell{"its Deployment has not yet acted on the new template", lookAtThePod}, nil
	case st.UpdatedReplicas < 1 || st.Replicas != st.UpdatedReplicas:
		return unwell{"its pod on the new template has not replaced the old one", lookAtThePod}, nil
	case st.AvailableReplicas < 1:
		return unwell{"its Deployment reports no available pod", lookAtThePod}, nil
	}
	var secret corev1.Secret
	name := proxySpec{name: dep.Name}.authKeySecretName()
	if err := c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: name}, &secret); err != nil {
		if client.IgnoreNotFound(err) == nil {
			return unwell{"its auth-key Secret is gone, so its node cannot be found", recordTheKeyID}, nil
		}
		return unwell{}, fmt.Errorf("reading %s to find the rolled proxy's node: %w", name, err)
	}
	keyID := secret.Labels[LabelKeyID]
	if keyID == "" {
		return unwell{"its auth-key Secret records no key id, so its node cannot be found", recordTheKeyID}, nil
	}
	n, err := hs.FindNodeByKeyID(ctx, keyID)
	if err != nil {
		return unwell{}, fmt.Errorf("looking for the rolled proxy's node (key %s): %w", keyID, err)
	}
	switch {
	case n == nil:
		return unwell{"no headscale node has joined with its recorded key", lookAtThePod}, nil
	case !n.Online:
		return unwell{fmt.Sprintf("its headscale node (id %s) is not online", n.ID), lookAtThePod}, nil
	}
	return unwell{}, nil
}

// lastRoll is the proxy rolled last and when, going by the Deployments and by
// what this process remembers, whichever is later, or nil when none was.
// seen is false while the Deployment as read is from before that roll:
// nothing about its health can be told from it yet.
func lastRoll(ctx context.Context, c client.Client, cfg Config) (last *appsv1.Deployment, at time.Time, seen bool, err error) {
	last, at, err = lastRolled(ctx, c, cfg)
	if err != nil {
		return nil, time.Time{}, true, err
	}
	name, mine := cfg.Roll.remembered()
	if mine.IsZero() || (last != nil && !mine.After(at)) {
		return last, at, true, nil
	}
	// This process rolled a proxy more recently than the Deployments as read
	// say. That proxy is the one to wait for, read afresh by name.
	var dep appsv1.Deployment
	err = c.Get(ctx, client.ObjectKey{Namespace: cfg.Namespace, Name: name}, &dep)
	switch {
	case err == nil:
		return &dep, mine, dep.Annotations[AnnRolledAt] == mine.UTC().Format(time.RFC3339), nil
	case client.IgnoreNotFound(err) != nil:
		return nil, time.Time{}, true, fmt.Errorf("reading the proxy rolled last, %s: %w", name, err)
	}
	// A proxy rolled and then removed has no health to wait for; what the
	// Deployments say stands.
	return last, at, true, nil
}

// isRepair reports whether the proxy called name is the one the roll stopped
// at: rolled last, and not healthy within the time it had. A further change
// to its template is most likely what mends it, and it is the one proxy that
// is already broken, so it is not held behind its own health. It is asked
// only about a proxy with a change pending, so a proxy that stays broken with
// nothing new to give it is not restarted.
func isRepair(ctx context.Context, c client.Client, hs headscale.API, cfg Config, name string, now time.Time) (bool, error) {
	last, at, seen, err := lastRoll(ctx, c, cfg)
	if err != nil {
		return false, err
	}
	if last == nil || !seen || last.Name != name || now.Sub(at) < rollHealthyWithin {
		return false, nil
	}
	sick, err := proxyUnwell(ctx, c, hs, cfg, last)
	return sick.why != "", err
}

// mayRoll reports whether the existing proxy called name may have its pod
// template and serve configuration replaced now. When it may not, wait says whether to ask again
// soon (PROXY_ROLL=one) or not at all (none).
//
// keyID is the key id the proxy's auth-key Secret records. Under
// PROXY_ROLL=one a proxy without one is never rolled: once rolled, its
// health could not be shown, since its node is found by that id, and the
// roll would stop at it for good. It keeps the template and serve config it
// has, is said once, and does not take a place in line.
func mayRoll(ctx context.Context, c client.Client, hs headscale.API, cfg Config, name, keyID string, rec record.EventRecorder, parent runtime.Object) (ok, wait bool, err error) {
	g := cfg.Roll
	l := log.FromContext(ctx).WithValues("proxy", name)
	switch g.Mode() {
	case RollAll:
		return true, false, nil
	case RollNone:
		if g.once("none/" + name) {
			l.Info("the proxy's pod template or serve config differs from what this operator builds, and PROXY_ROLL=none leaves existing proxies as they are; it keeps the template and serve config it has, is not restarted and forwards where it did. Set PROXY_ROLL=one to bring proxies up to date one at a time")
		}
		return false, false, nil
	}

	if keyID == "" {
		g.forget(name)
		if g.once("unrecorded/" + name) {
			spec := proxySpec{name: name}
			l.Info("the proxy's pod template or serve config is out of date, but it is not rolled: its auth-key Secret records no key id, so its node could not be found once it restarted and its health could not be shown. It keeps the template and serve config it has, forwards where it did, and the other proxies are rolled without it. To bring it up to date, have its key id recorded: "+reenrolByHand(spec)+"; or set PROXY_ROLL=all to roll every proxy without the health check",
				"secret", spec.authKeySecretName())
		}
		return false, false, nil
	}

	now := cfg.now()
	repair, err := isRepair(ctx, c, hs, cfg, name, now)
	if err != nil {
		return false, true, err
	}
	first, ahead := g.turn(name, now, repair)
	if !first {
		if g.once("ahead/" + name + "/" + ahead) {
			l.Info("the proxy's pod template or serve config is out of date; it is waiting its turn to be rolled (PROXY_ROLL=one)", "waitingFor", ahead)
		}
		return false, true, nil
	}
	// It holds the turn from here. Declined below, it lets go of it at once,
	// so that the line is not held by a proxy that is not being rolled; let
	// go, it holds it until upsertDeployment has written the roll.
	defer func() {
		if !ok {
			g.giveUp(name)
		}
	}()

	last, lastAt, seen, err := lastRoll(ctx, c, cfg)
	if err != nil {
		return false, true, err
	}
	if !seen {
		if g.once("unseen/" + last.Name + "/" + lastAt.String()) {
			l.Info("the proxy's pod template or serve config is out of date; waiting for the proxy rolled before it, whose roll the cache does not show yet (PROXY_ROLL=one)", "rolledProxy", last.Name)
		}
		return false, true, nil
	}
	if last == nil {
		return !repair, repair, nil
	}
	since := now.Sub(lastAt)
	sick, err := proxyUnwell(ctx, c, hs, cfg, last)
	if err != nil {
		return false, true, err
	}
	if repair {
		// Decided before the turn was taken, so decided again now: another
		// proxy may have been rolled, or this one become healthy, meanwhile.
		// Then it has no business being ahead of the line, and asks again.
		if last.Name != name || sick.why == "" || since < rollHealthyWithin {
			return false, true, nil
		}
		l.Info("the roll stopped at this proxy, and what it should run has changed since: it is given that now, ahead of the proxies waiting for it to be healthy", "wasUnwell", sick.why)
		return true, false, nil
	}
	rolledAt := lastAt.UTC().Format(time.RFC3339)
	switch {
	case sick.why != "" && since >= rollHealthyWithin:
		// Stopped. Said once in the log for the proxy that is unwell, and
		// once on each parent that is left waiting behind it.
		if g.once("stopped/" + last.Name + "/" + rolledAt) {
			l.Error(fmt.Errorf("proxy %s is not healthy %s after its pod template was replaced: %s", last.Name, since.Round(time.Second), sick.why),
				"the roll of pod templates has stopped. No other proxy is given the new template until this one is healthy, and it is not rolled back; "+sick.advice+". PROXY_ROLL=none leaves the remaining proxies on the template they have",
				"rolledProxy", last.Name, "rolledAt", rolledAt)
		}
		if rec != nil && parent != nil && g.once("stopped-event/"+name+"/"+last.Name+"/"+rolledAt) {
			rec.Eventf(parent, corev1.EventTypeWarning, ReasonRollStopped,
				"The proxy %s/%s was not given the operator's current pod template: the roll stopped at proxy %s, replaced at %s and still not healthy (%s). This proxy keeps running as it was. Nothing is rolled back; the roll goes on once %s is healthy.",
				cfg.Namespace, name, last.Name, rolledAt, sick.why, last.Name)
		}
		return false, true, nil
	case sick.why != "":
		if g.once("unwell/" + name + "/" + last.Name + "/" + rolledAt) {
			l.Info("the proxy's pod template or serve config is out of date; waiting for the proxy rolled before it to be healthy (PROXY_ROLL=one)",
				"rolledProxy", last.Name, "rolledAt", rolledAt, "notYet", sick.why)
		}
		return false, true, nil
	case since < rollInterval:
		if g.once("interval/" + name + "/" + last.Name + "/" + rolledAt) {
			l.Info("the proxy's pod template or serve config is out of date; the proxy rolled before it is healthy, and this one follows once ten minutes have passed since (PROXY_ROLL=one)",
				"rolledProxy", last.Name, "rolledAt", rolledAt)
		}
		return false, true, nil
	}
	return true, false, nil
}
