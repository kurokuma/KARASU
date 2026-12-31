package cti

import "testing"

func TestOnePerHost(t *testing.T) {
	list := []probe{{Kind: KindURL, Value: "https://h.example/a", Host: "h.example"}, {Kind: KindURL, Value: "https://h.example/t", Host: "h.example"},
		{Kind: KindDomain, Value: "h.example", Host: "h.example"}, {Kind: KindURL, Value: "https://i.example/a", Host: "i.example"}}
	onePerHost(list, "https://h.example/t")
	got := map[string]bool{}
	for _, a := range list {
		got[a.Value] = a.Host != ""
	}
	if len(got) != 4 || !got["https://h.example/t"] || got["https://h.example/a"] || !got["h.example"] || !got["https://i.example/a"] {
		t.Errorf("%v", got)
	}
}
