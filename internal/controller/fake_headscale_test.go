package controller

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/eltorr/headscale-service-operator/internal/headscale"
)

// fakeHeadscale is an in-memory headscale.API for controller tests. It keeps
// nodes in a slice so tests can stage the collisions that matter on a real
// tailnet -- two nodes sharing a name, a node headscale renamed with a suffix
// -- and records every delete so a test can assert exactly which node went.
//
// Unlike the real Client, DeleteNode here does not swallow a 404: the
// controllers must keep the "already gone is success" rule themselves rather
// than rely on whichever implementation sits behind the interface.
type fakeHeadscale struct {
	nodes []headscale.Node
	// devices are nodes that are on the tailnet and no business of the
	// operator's: untagged, and nobody's proxy. Listings show them too.
	devices []headscale.Node
	keys    []headscale.PreAuthKey
	// expired is the key ids passed to ExpirePreAuthKey, in order.
	expired []string
	// deleted is the ids passed to DeleteNode, in order, successful or not.
	deleted []string
	// tagged is every SetTags call, in order, as "<node id>=<tags>".
	tagged []string
	// rejectKey makes every call fail the way headscale answers an expired
	// or revoked API key, with this status (401 or 403). Zero accepts.
	rejectKey int
	// deleteErr, when set, is returned by DeleteNode without removing anything.
	deleteErr error
	// expireErr, when set, is returned by ExpirePreAuthKey, which then
	// expires nothing.
	expireErr error
	// listErr, when set, fails every call that reads nodes.
	listErr error
	// keyListErr, when set, fails FindPreAuthKey.
	keyListErr error
	nextKey    int
	// clock is the control plane's idea of now; nil is the wall clock.
	clock func() time.Time
	// keyLists counts FindPreAuthKey calls, each of which costs a listing of
	// every key on the real control plane, and nodeLookups the calls that
	// read nodes, so a test can assert what a reconcile cost.
	keyLists, nodeLookups int
	// nodeLists counts ListNodes calls: the whole tailnet's nodes, which a
	// reconcile reads only to find the node of a proxy with no recorded key id.
	nodeLists int
	// listView, when set, is what a listing of nodes shows of the nodes
	// there are: a response that came back empty, or in a shape that drops
	// each node's pre-auth key. GetNode is not a listing and still answers
	// from the nodes themselves.
	listView func([]headscale.Node) []headscale.Node
	// nodeGets counts GetNode calls.
	nodeGets int
	// getErr, when set, fails GetNode.
	getErr error
	// onNodeList runs at the start of ListNodes, for the same purpose as
	// onKeyList.
	onNodeList func()
	// onKeyList runs at the start of FindPreAuthKey, to stage something
	// happening between a reconcile's two reads.
	onKeyList func()
}

func (f *fakeHeadscale) now() time.Time {
	if f.clock != nil {
		return f.clock()
	}
	return time.Now()
}

var _ headscale.API = (*fakeHeadscale)(nil)

// auth is what headscale does before anything else: refuse a bad key.
func (f *fakeHeadscale) auth() error {
	if f.rejectKey == 0 {
		return nil
	}
	return &headscale.APIError{Status: f.rejectKey, Method: "GET", Path: "/api/v1", Message: "Unauthorized"}
}

func (f *fakeHeadscale) Health(context.Context) error { return f.auth() }

func (f *fakeHeadscale) CreatePreAuthKey(_ context.Context, user string, tags []string, ttl time.Duration) (*headscale.PreAuthKey, error) {
	if err := f.auth(); err != nil {
		return nil, err
	}
	f.nextKey++
	k := headscale.PreAuthKey{
		ID:         strconv.Itoa(100 + f.nextKey),
		Key:        fmt.Sprintf("hskey-auth-fake-%d", f.nextKey),
		User:       headscale.User{Name: user},
		ACLTags:    tags,
		Expiration: f.now().Add(ttl),
	}
	f.keys = append(f.keys, k)
	return &k, nil
}

// ExpirePreAuthKey takes what headscale 0.29 takes: the key's id. A key
// string, whole or masked, names no key here and is refused, so a caller
// that passes one fails its test instead of passing it by accident.
func (f *fakeHeadscale) ExpirePreAuthKey(_ context.Context, id string) error {
	if err := f.auth(); err != nil {
		return err
	}
	if f.expireErr != nil {
		return f.expireErr
	}
	f.expired = append(f.expired, id)
	if _, err := strconv.ParseUint(id, 10, 64); err != nil {
		return &headscale.APIError{Status: 400, Method: "POST", Path: "/api/v1/preauthkey/expire",
			Message: "invalid value for uint64 field id"}
	}
	for i := range f.keys {
		if f.keys[i].ID == id {
			f.keys[i].Expiration = f.now()
		}
	}
	return nil
}

// FindPreAuthKey answers from every key there is, whoever it belongs to,
// and without the key string: the real listing masks it and the client
// drops the mask.
func (f *fakeHeadscale) FindPreAuthKey(_ context.Context, id string) (*headscale.PreAuthKey, error) {
	if err := f.auth(); err != nil {
		return nil, err
	}
	f.keyLists++
	if f.onKeyList != nil {
		f.onKeyList()
	}
	if f.keyListErr != nil {
		return nil, f.keyListErr
	}
	for i := range f.keys {
		if f.keys[i].ID == id {
			k := f.keys[i]
			k.Key = ""
			return &k, nil
		}
	}
	return nil, nil
}

func (f *fakeHeadscale) ListNodes(context.Context) ([]headscale.Node, error) {
	if err := f.auth(); err != nil {
		return nil, err
	}
	f.nodeLists++
	if f.onNodeList != nil {
		f.onNodeList()
	}
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.listed(), nil
}

// listed is the nodes as a listing shows them.
func (f *fakeHeadscale) listed() []headscale.Node {
	nodes := append([]headscale.Node(nil), f.nodes...)
	nodes = append(nodes, f.devices...)
	if f.listView != nil {
		nodes = f.listView(nodes)
	}
	return nodes
}

func (f *fakeHeadscale) GetNode(_ context.Context, id string) (*headscale.Node, error) {
	if err := f.auth(); err != nil {
		return nil, err
	}
	f.nodeGets++
	if f.getErr != nil {
		return nil, f.getErr
	}
	if f.listErr != nil {
		return nil, f.listErr
	}
	for i := range f.nodes {
		if f.nodes[i].ID == id {
			n := f.nodes[i]
			return &n, nil
		}
	}
	return nil, &headscale.APIError{Status: 404, Method: "GET", Path: "/api/v1/node/" + id}
}

func (f *fakeHeadscale) FindNodeByKeyID(_ context.Context, keyID string) (*headscale.Node, error) {
	if err := f.auth(); err != nil {
		return nil, err
	}
	f.nodeLookups++
	if keyID == "" {
		return nil, nil
	}
	if f.listErr != nil {
		return nil, f.listErr
	}
	// The real client answers this from a listing, so it sees what one shows.
	for _, n := range f.listed() {
		if n.KeyID() == keyID {
			return &n, nil
		}
	}
	return nil, nil
}

func (f *fakeHeadscale) FindNodeByName(_ context.Context, name string) (*headscale.Node, error) {
	if err := f.auth(); err != nil {
		return nil, err
	}
	if f.listErr != nil {
		return nil, f.listErr
	}
	for i := range f.nodes {
		if f.nodes[i].GivenName == name || f.nodes[i].Name == name {
			n := f.nodes[i]
			return &n, nil
		}
	}
	return nil, nil
}

func (f *fakeHeadscale) DeleteNode(_ context.Context, id string) error {
	if err := f.auth(); err != nil {
		return err
	}
	f.deleted = append(f.deleted, id)
	if f.deleteErr != nil {
		return f.deleteErr
	}
	for i := range f.nodes {
		if f.nodes[i].ID == id {
			f.nodes = append(f.nodes[:i], f.nodes[i+1:]...)
			return nil
		}
	}
	return &headscale.APIError{Status: 404, Method: "DELETE", Path: "/api/v1/node/" + id}
}

func (f *fakeHeadscale) SetTags(_ context.Context, id string, tags []string) error {
	if err := f.auth(); err != nil {
		return err
	}
	f.tagged = append(f.tagged, id+"="+strings.Join(tags, ","))
	for i := range f.nodes {
		if f.nodes[i].ID == id {
			f.nodes[i].Tags = tags
			return nil
		}
	}
	return &headscale.APIError{Status: 404, Method: "POST", Path: "/api/v1/node/" + id + "/tags"}
}

// hasNode reports whether a node with the given id is still registered.
func (f *fakeHeadscale) hasNode(id string) bool {
	for i := range f.nodes {
		if f.nodes[i].ID == id {
			return true
		}
	}
	return false
}
