package cti

import (
	"slices"
	"testing"
)

func TestSampleStringsFromRealFiles(t *testing.T) {
	got := extractStrings([]byte("os.dirEntry.Info unicode.In EVIL.EXAMPLE-C2.COM evil-c2.net:443 6.0.0.0 45.77.1.9 45.77.1.10,45.77.1.11 (see https://go.dev/issue/66821): https://a-c2.com/x(1).php\x00"))
	if want := []string{"a-c2.com", "evil-c2.net", "evil.example-c2.com", "go.dev"}; !slices.Equal(got.Domains, want) {
		t.Errorf("domains %q", got.Domains)
	}
	if !slices.Equal(got.IPs, []string{"45.77.1.10", "45.77.1.11", "45.77.1.9"}) {
		t.Errorf("addresses %q", got.IPs)
	}
	if want := []string{"https://a-c2.com/x(1).php", "https://go.dev/issue/66821"}; !slices.Equal(got.URLs, want) {
		t.Errorf("URLs %q", got.URLs)
	}
	list := []probe{{Kind: KindDomain, Value: "github.com", Host: "github.com"}, {Kind: KindDomain, Value: "evil-c2.net", Host: "evil-c2.net"}}
	onePerHost(list, "x")
	for _, p := range list {
		if (p.Host == "") != (p.Value == "github.com") {
			t.Errorf("%+v", p)
		}
	}
	f := []Finding{{ID: "1", Techniques: []string{"T1499.002"}}}
	if x := UncheckedTechniques("T1499.002とt1498.001", f); !slices.Equal(x, []string{"T1498.001"}) {
		t.Errorf("techniques %q", x)
	}
}
