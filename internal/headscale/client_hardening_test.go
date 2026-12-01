package headscale

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A node id is a number. One that is not must never reach the path: some ids
// come from an annotation whoever edits the parent can write, and
// "../apikey?x=" would name another resource, with the API key on the request.
func TestANodeIDThatIsNotANumberIsNeverSent(t *testing.T) {
	f, c := newFake(t)
	ctx := context.Background()
	for _, id := range []string{"", "../apikey?x=", "7/../../user", "7?force=true", "7#", " 7", "7 ", "-7", "0x7", "seven", "７"} {
		if _, err := c.GetNode(ctx, id); err == nil {
			t.Errorf("GetNode(%q) was sent", id)
		}
		if err := c.DeleteNode(ctx, id); err == nil {
			t.Errorf("DeleteNode(%q) was sent", id)
		}
		if err := c.SetTags(ctx, id, []string{"tag:svc"}); err == nil {
			t.Errorf("SetTags(%q) was sent", id)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("%d requests reached headscale: %+v", len(f.calls), f.calls)
	}

	f.on("GET", "/api/v1/node/7", 200, `{"node":{"id":"7","name":"nas"}}`)
	if n, err := c.GetNode(ctx, "7"); err != nil || n.ID != "7" {
		t.Errorf("GetNode(7) = %+v, %v", n, err)
	}
}

// An answer is read up to a limit and no further.
func TestAnEndlessAnswerIsNotReadToTheEnd(t *testing.T) {
	var sent atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = io.WriteString(w, `{"nodes":[`)
		chunk := strings.Repeat(`{"id":"1","name":"`+strings.Repeat("a", 1000)+`"},`, 1000)
		for sent.Load() < 4*maxResponseBytes {
			n, err := io.WriteString(w, chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}))
	// Close waits for the handler, so what it sent is settled after it.
	_, err := New(srv.URL, "test-key").ListNodes(context.Background())
	srv.Close()
	if err == nil {
		t.Error("an answer four times the limit was read to its end and accepted")
	}
	if got := sent.Load(); got >= 4*maxResponseBytes {
		t.Errorf("the whole %d bytes were taken; want the read to stop near %d", got, maxResponseBytes)
	}
}

// The key is not taken along to wherever an answer points.
func TestARedirectIsNotFollowed(t *testing.T) {
	asked := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked++ }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	if _, err := New(srv.URL, "test-key").ListNodes(context.Background()); err == nil || asked != 0 {
		t.Errorf("followed: %v, asked %d times", err, asked)
	}
}
