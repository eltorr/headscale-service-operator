package headscale

import (
	"context"
	"os"
	"testing"
	"time"
)

// These run against a live headscale when HEADSCALE_URL and HEADSCALE_APIKEY
// are set, and skip otherwise so `go test ./...` stays green in CI without a
// control plane.
//
// They exist because the failure mode they catch is silent: a wrong JSON tag
// decodes into a zero value rather than an error, so the operator would see an
// empty node list and cheerfully reap nothing -- or everything.
func liveClient(t *testing.T) *Client {
	t.Helper()
	url, key := os.Getenv("HEADSCALE_URL"), os.Getenv("HEADSCALE_APIKEY")
	if url == "" || key == "" {
		t.Skip("HEADSCALE_URL/HEADSCALE_APIKEY unset; skipping live API test")
	}
	return New(url, key)
}

func TestHealth(t *testing.T) {
	c := liveClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := c.Health(ctx); err != nil {
		t.Fatalf("health: %v", err)
	}
}

func TestListNodesDecodes(t *testing.T) {
	c := liveClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	nodes, err := c.ListNodes(ctx)
	if err != nil {
		t.Fatalf("list nodes: %v", err)
	}
	if len(nodes) == 0 {
		t.Fatal("no nodes returned; expected at least the service proxies")
	}
	// A populated list with empty fields is the signature of a wrong JSON tag,
	// which is exactly what this test is for.
	for _, n := range nodes {
		if n.ID == "" {
			t.Errorf("node has empty ID: %+v", n)
		}
		if n.Name == "" && n.GivenName == "" {
			t.Errorf("node %s has no name at all: %+v", n.ID, n)
		}
		if len(n.IPAddresses) == 0 {
			t.Errorf("node %s has no addresses: %+v", n.GivenName, n)
		}
	}
	t.Logf("decoded %d nodes", len(nodes))
}

func TestFindNodeByName(t *testing.T) {
	c := liveClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	n, err := c.FindNodeByName(ctx, "gitlab")
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if n == nil {
		t.Skip("no node named 'gitlab' present; nothing to assert")
	}
	if len(n.IPAddresses) == 0 {
		t.Errorf("found node but it decoded without addresses: %+v", n)
	}
	// The proxy joined with a tag:svc key, so an empty tag list here means the
	// field name is wrong -- the bug this whole test file exists to catch.
	if !n.HasTag("tag:svc") {
		t.Errorf("expected tag:svc on the proxy node, got %v", n.Tags)
	}
	t.Logf("gitlab -> %v tags=%v", n.IPAddresses, n.Tags)
}

func TestNotFoundIsNotAnError(t *testing.T) {
	c := liveClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Deleting something that does not exist is the desired end state, so it
	// must not surface as an error the finalizer would retry forever on.
	if err := c.DeleteNode(ctx, "999999"); err != nil {
		t.Fatalf("delete of absent node should be nil, got: %v", err)
	}
}
