package controller

import "testing"

// A port is read into sixteen bits: nothing that is not a port number gets
// through, and nothing larger is cut down into one.
func TestParsePort(t *testing.T) {
	for in, want := range map[string]int32{"1": 1, "22": 22, "443": 443, "0443": 443, "65535": 65535} {
		if got, ok := ParsePort(in); !ok || got != want {
			t.Errorf("ParsePort(%q) = %d, %v; want %d", in, got, ok, want)
		}
	}
	for _, in := range []string{
		"", "0", "-1", "+443", "65536", "70000", "4294967739", "18446744073709551616",
		"443 ", " 443", "44a", "0x1bb", "4.43", "https",
	} {
		if got, ok := ParsePort(in); ok || got != 0 {
			t.Errorf("ParsePort(%q) = %d, %v; want it refused", in, got, ok)
		}
	}
	if parsePort("65536") != 0 || parsePort("8080") != 8080 {
		t.Error("parsePort no longer agrees with ParsePort")
	}
}

// 4294967739 is 443 once cut down to 32 bits, which is what an egress target
// or a VM's ports annotation must never be read as.
func TestAPortTooLargeIsNotAnotherPort(t *testing.T) {
	if _, _, err := parseEgressTarget("nas:4294967739"); err == nil {
		t.Error("an egress target with a port beyond 65535 was accepted")
	}
	if _, err := vmPorts(map[string]string{AnnPorts: "4294967739"}); err == nil {
		t.Error("a VM ports annotation beyond 65535 was accepted")
	}
	ports, err := vmPorts(map[string]string{AnnPorts: "8080,443"})
	if err != nil || len(ports) != 3 || ports[0].Port != 22 || ports[1].Port != 443 || ports[2].Port != 8080 || ports[2].Name != "port-8080" {
		t.Errorf("vmPorts(8080,443) = %v, %v; want 22, 443 and 8080", ports, err)
	}
}
