package cti

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var huntNow = time.Date(2026, 12, 30, 21, 0, 0, 0, time.UTC)

func huntURL(value, tags string, ago time.Duration) HuntItem {
	t, _ := Normalize(value)
	_, host := t.Host()
	return HuntItem{Feed: "urlhaus", Kind: KindURL, Value: value, Host: host, Name: tags, Detail: "malware_download / online", At: huntNow.Add(-ago), Known: huntNow.Add(-ago)}
}

func huntIOC(host, name, detail string, ago time.Duration) HuntItem {
	return HuntItem{Feed: "threatfox", Kind: KindIP, Value: host, Host: host, Name: name, Detail: host + ":443 / " + detail, At: huntNow.Add(-ago), Known: huntNow.Add(-ago)}
}

func codes(list []HuntNote) []string {
	out := []string{}
	for _, n := range list {
		out = append(out, n.Code)
	}
	return out
}

func picked(r HuntResult) []string {
	out := []string{}
	for _, p := range r.Picks {
		out = append(out, p.Host)
	}
	return out
}

func TestHuntPicks(t *testing.T) {
	items := []HuntItem{
		// One host with files for three systems that is also a C2.
		huntURL("http://5.6.7.8/a/setup.exe", "exe", time.Hour), huntURL("http://5.6.7.8/a/bot.arm7", "elf", time.Hour),
		huntURL("http://5.6.7.8/app.apk", "", time.Hour), huntIOC("5.6.7.8", "AsyncRAT", "botnet_cc / confidence=100 / AsyncRAT", time.Hour),
		// Strangers share this one, however much is on it.
		huntURL("https://raw.githubusercontent.com/x/y/a.js", "js", time.Hour), huntURL("https://raw.githubusercontent.com/x/y/a.exe", "exe", time.Hour), huntURL("https://raw.githubusercontent.com/x/y/a.apk", "apk", time.Hour),
		huntURL("http://192.168.1.1/a.exe", "exe", time.Hour),
		huntURL("https://shop.example.co.jp/wp/x.zip", "zip", time.Hour),
		// Not yet known at the time, and too old.
		{Feed: "urlhaus", Kind: KindURL, Value: "http://9.9.9.9/x.sh", Host: "9.9.9.9", At: huntNow.Add(-time.Hour), Known: huntNow.Add(time.Hour)},
		huntURL("http://9.9.9.10/x.sh", "", 8*24*time.Hour),
	}
	for i := range 30 { // a common botnet: the same two files everywhere
		items = append(items, huntURL(fmt.Sprintf("http://20.0.0.%d/i", i+1), "Mozi", time.Hour), huntURL(fmt.Sprintf("http://20.0.0.%d/bin.sh", i+1), "Mozi", time.Hour))
	}
	r := Hunt(items, HuntKnown{}, huntNow)
	if got := picked(r); len(got) < 2 || got[0] != "5.6.7.8" || !slices.Contains(got, "shop.example.co.jp") {
		t.Fatalf("picks: %v", got)
	}
	for _, p := range r.Picks {
		if strings.HasPrefix(p.Host, "20.0.0.") || strings.HasPrefix(p.Host, "9.9.9.") || p.Host == "raw.githubusercontent.com" {
			t.Error("picked", p.Host)
		}
		if len(p.Reasons) == 0 || len(p.Against) == 0 || len(p.Ask) == 0 || p.Question == "" {
			t.Errorf("%s says too little: %+v", p.Host, p)
		}
	}
	a := r.Picks[0]
	if !slices.Equal(a.Types, []string{"windows", "linux", "android"}) || !slices.Equal(a.Labels, []string{"AsyncRAT"}) || !a.C2 || a.Files != 3 || a.Certainty != "high" ||
		!slices.Contains(codes(a.Reasons), "mixed") || !slices.Contains(codes(a.Reasons), "both_roles") {
		t.Errorf("host: %+v", a)
	}
	sum := 0
	for _, n := range a.Reasons {
		sum += n.Points
	}
	if sum != a.Priority {
		t.Errorf("priority %d, reasons add up to %d", a.Priority, sum)
	}
	if r.Left["shared_host"] != 1 || r.Left["reserved"] != 1 {
		t.Errorf("left: %v", r.Left)
	}
	if again := Hunt(items, HuntKnown{}, huntNow); toJSON(again) != toJSON(r) {
		t.Error("the same data gave another answer")
	}

	// A case or an earlier pick takes a host off the list, until it changes.
	r = Hunt(items, HuntKnown{Targets: map[string]string{"shop.example.co.jp": "c1"}, Past: map[string][]HuntHost{"5.6.7.8": {a}}}, huntNow)
	if got := picked(r); slices.Contains(got, "5.6.7.8") || slices.Contains(got, "shop.example.co.jp") {
		t.Errorf("picked again: %v", got)
	}
	before := a
	before.C2, before.Labels = false, nil
	r = Hunt(items, HuntKnown{Past: map[string][]HuntHost{"5.6.7.8": {before}}}, huntNow)
	if got := picked(r); len(got) == 0 || got[0] != "5.6.7.8" || !slices.Contains(codes(r.Picks[0].Reasons), "changed") {
		t.Errorf("a new role was missed: %v", got)
	}
}

func TestHuntGroups(t *testing.T) {
	items := []HuntItem{}
	for _, h := range []string{"a.bad.example", "b.bad.example", "c.bad.example"} { // one registered domain
		items = append(items, huntURL("http://"+h+"/"+h[:1]+".exe", "", time.Hour), huntURL("http://"+h+"/"+h[:1]+".apk", "", time.Hour))
	}
	for i := range 3 { // two of three names in common
		items = append(items, huntURL(fmt.Sprintf("http://31.0.0.%d/kit.exe", i+1), "", time.Hour), huntURL(fmt.Sprintf("http://31.0.0.%d/kit.sh", i+1), "", time.Hour),
			huntURL(fmt.Sprintf("http://31.0.0.%d/kit%d.txt", i+1, i), "", time.Hour))
	}
	r := Hunt(items, HuntKnown{}, huntNow)
	if len(r.Picks) != 2 || r.Left["same_make"] != 4 {
		t.Fatalf("picks %v, left %v", picked(r), r.Left)
	}
	i := slices.IndexFunc(r.Themes, func(x Theme) bool { return x.Code == "cluster" })
	if i < 0 || r.Themes[i].N != 3 {
		t.Errorf("themes: %+v", r.Themes)
	}
}

func TestHuntThemes(t *testing.T) {
	items := []HuntItem{}
	for i := range 6 {
		items = append(items, huntIOC(fmt.Sprintf("40.0.0.%d", i+1), "NewRAT", "botnet_cc / confidence=100", time.Hour),
			huntIOC(fmt.Sprintf("41.0.0.%d", i+1), "OldRAT", "botnet_cc / confidence=100", time.Duration(i*24+1)*time.Hour),
			huntURL(fmt.Sprintf("http://42.0.0.%d/x", i+1), "FreshFeed", time.Hour))
	}
	seen := huntNow.Add(-time.Hour)
	k := HuntKnown{Labels: map[string][]string{"oldrat": {"c1"}}, KEV: []FeedItem{{Kind: KindCVE, Value: "CVE-2026-1", Name: "Vendor Product", Seen: &seen}}}
	got := map[string]Theme{}
	for _, x := range Hunt(items, k, huntNow).Themes {
		got[x.Code+" "+x.Text] = x
		if len(x.Against) == 0 || len(x.Ask) == 0 {
			t.Errorf("theme says too little: %+v", x)
		}
	}
	if x := got["surge NewRAT"]; x.N != 6 || x.Before != 0 {
		t.Errorf("surge: %+v", got)
	}
	if x := got["past_family OldRAT"]; len(x.Cases) != 1 {
		t.Errorf("past: %+v", got)
	}
	if _, ok := got["surge FreshFeed"]; ok { // the feed itself began an hour ago
		t.Error("the start of a feed was taken for a rise")
	}
	if got["kev CVE-2026-1 Vendor Product"].N != 1 {
		t.Errorf("kev: %+v", got)
	}
}

func TestParseOpenDir(t *testing.T) {
	for name, c := range map[string]struct {
		raw       string
		n, issues int
	}{
		"lines": {"# list\nhxxp://1[.]2[.]3[.]4:8000/tools/\r\n5.6.7.8\nnot a url\nhxxp://1[.]2[.]3[.]4:8000/tools/\n", 2, 1},
		"csv":   {"\xEF\xBB\xBFname,url,seen\n\"見積書\",http://1.2.3.4/a.exe,2026-12-01\nx,http://1.2.3.4/b,tomorrow\n", 1, 1},
		"jsonl": {`{"url":"http://1.2.3.4/a","seen":"2026-12-01T00:00:00Z"}` + "\n{bad\n", 1, 1},
		"json":  {`[{"url":"http://1.2.3.4/a"},{"host":"5.6.7.8"}]`, 2, 0},
	} {
		items, issues, err := ParseOpenDir([]byte(c.raw))
		if err != nil || len(items) != c.n || len(issues) != c.issues {
			t.Errorf("%s: %d items %v %v", name, len(items), issues, err)
		}
	}
	if _, _, err := ParseOpenDir([]byte("nothing here")); err == nil {
		t.Error("a list without a URL was taken")
	}
}

func TestHuntDay(t *testing.T) {
	jst := time.FixedZone("JST", 9*3600)
	for in, want := range map[time.Time]time.Time{
		time.Date(2026, 12, 31, 5, 59, 0, 0, jst): time.Date(2026, 12, 30, 6, 0, 0, 0, jst),
		time.Date(2026, 12, 31, 6, 0, 0, 0, jst):  time.Date(2026, 12, 31, 6, 0, 0, 0, jst),
		time.Date(2027, 1, 1, 3, 0, 0, 0, jst):    time.Date(2026, 12, 31, 6, 0, 0, 0, jst),
	} {
		if got := HuntDay(in); !got.Equal(want) {
			t.Errorf("%v: %v", in, got)
		}
	}
}

func TestDraftPlaybook(t *testing.T) {
	d := Detail{Case: Case{Status: StatusComplete, Round: 1, ConcludedRound: 1, Target: Target{Kind: KindIP, Value: "5.6.7.8"}, Conclusion: "秘密の結論", Calls: 7, SpentSeconds: 300},
		Runs: []Run{{ID: "a", Round: 1, Source: "internetdb", Query: "5.6.7.8", Status: "success"}, {ID: "b", Round: 1, Source: "rdap", Query: "5.6.7.8", Status: "failed"},
			{ID: "p", Round: 1, Source: SourceStatic, Query: strings.Repeat("a", 64), Status: "success", Private: true, Facts: []Fact{{Value: "secret.example"}}},
			{ID: "q", Round: 1, Source: Measurement, Name: "社内.csv", Query: "5.6.7.8", Status: "success", Private: true, Imported: true}},
		Findings:   []Finding{{ID: "f", State: "supported", Statement: "非公開の主張", Support: []Ref{{"p", 1}}, Techniques: []string{"T1055"}}},
		Techniques: map[string]Technique{"T1055": {ID: "T1055", Name: "Process Injection"}}}
	if _, _, err := DraftPlaybook(d); err == nil {
		t.Error("a case without a sourced conclusion gave a draft")
	}
	d.ConcludeRefs = []Ref{{"a", 1}}
	_, text, err := DraftPlaybook(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"5.6.7.8", "秘密", "secret.example", "非公開の主張", "社内", "T1055"} {
		if strings.Contains(text, bad) {
			t.Errorf("the draft gives away %q:\n%s", bad, text)
		}
	}
	for _, want := range []string{"1. ", "InternetDB", "検体の静的解析", "RDAP", "非公開の証拠があり"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q:\n%s", want, text)
		}
	}
}
