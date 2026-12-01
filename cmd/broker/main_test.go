package main

import "testing"

// The key goes nowhere that could be pointed elsewhere.
func TestCheckURL(t *testing.T) {
	for _, good := range []string{"http://127.0.0.1:8080", "http://[::1]:8080/", "https://127.0.0.1:8443"} {
		if err := checkURL(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{"", "https://headscale.example.com", "https://headscale.headscale.svc:443", "http://headscale.headscale.svc:8080", "http://localhost:8080", "http://10.0.0.1", "http://127.0.0.1.evil.com", "ftp://127.0.0.1",
		"127.0.0.1:8080", "https://", "https://u:p@h", "https://h/path", "https://h?x", "HTTP://headscale", "http://0.0.0.0:8080"} {
		if err := checkURL(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
