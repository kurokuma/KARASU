package cti

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/html"
)

// KindPage is a trait of a saved web page or script that stays the same when a
// kit is copied to another host. Values look like "dom:<hash>".
const KindPage = "page_feature"

type SampleFeature struct {
	Kind   string `json:"kind"` // dom | script | style | analytics | telegram_bot
	Value  string `json:"value"`
	Detail string `json:"detail,omitempty"`
}

const (
	minPageTags  = 20 // a shorter skeleton is shared by unrelated pages
	minPageBlock = 200
	maxFeatures  = 300
)

var (
	pageStart   = regexp.MustCompile(`(?i)^\s*(?:<\?xml[^>]*>\s*)?(?:<!--[\s\S]*?-->\s*)*<(?:!doctype\s+html|html|head|body)\b`)
	analyticsID = regexp.MustCompile(`\b(?:UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{8,12}|GTM-[A-Z0-9]{5,9}|AW-\d{8,12})\b`)
	// The part before the colon names the bot; the rest is its password.
	telegramBot = regexp.MustCompile(`\b(\d{8,10}):[A-Za-z0-9_-]{35}\b`)
)

func looksLikePage(name string, b []byte) string {
	head := bytes.TrimPrefix(b[:min(len(b), 4096)], []byte("\uFEFF"))
	low := strings.ToLower(name)
	switch {
	case pageStart.Match(head):
		return "HTML"
	case bytes.IndexByte(head, 0) >= 0:
		return ""
	case strings.HasSuffix(low, ".html") || strings.HasSuffix(low, ".htm"):
		return "HTML"
	case strings.HasSuffix(low, ".js") || strings.HasSuffix(low, ".mjs"):
		return "JS"
	}
	return ""
}

// squeeze removes white space, so that reformatting does not change the hash.
func squeeze(b []byte) []byte {
	return bytes.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, bytes.ToValidUTF8(b, nil))
}

func (rep *SampleReport) feature(kind, value, detail string) {
	f := SampleFeature{kind, value, clean(detail)}
	if len(rep.Features) < maxFeatures && !slices.ContainsFunc(rep.Features, func(x SampleFeature) bool { return x.Kind == kind && x.Value == value }) {
		rep.Features = append(rep.Features, f)
	}
}

func (rep *SampleReport) block(kind string, b []byte) {
	if b = squeeze(b); len(b) >= minPageBlock {
		rep.feature(kind, Hash(b), fmt.Sprintf("size=%d", len(b)))
	}
}

func (rep *SampleReport) script(b []byte) {
	rep.block("script", b)
	rep.ids(b)
}

func (rep *SampleReport) ids(b []byte) {
	for _, id := range analyticsID.FindAll(b, 50) {
		rep.feature("analytics", string(id), "")
	}
	for _, m := range telegramBot.FindAllSubmatch(b, 50) {
		rep.feature("telegram_bot", string(m[1]), "")
	}
}

// page reads a page without loading or running anything it names.
func (rep *SampleReport) page(b []byte) error {
	z := html.NewTokenizer(bytes.NewReader(b))
	z.SetMaxBuf(MaxSample)
	var tags, forms []string
	var title string
	hosts, inside, password := map[string]bool{}, "", false
	for {
		switch z.Next() {
		case html.ErrorToken:
			if len(tags) == 0 {
				return errors.New("invalid_header")
			}
			rep.ids(b)
			rep.Metadata = map[string]any{"title": title, "forms": forms, "password_field": password, "tags": len(tags)}
			list := []string{}
			for h := range hosts {
				list = append(list, h)
			}
			slices.Sort(list)
			rep.Metadata["script_hosts"] = list[:min(len(list), 100)]
			if len(tags) >= minPageTags {
				rep.feature("dom", Hash([]byte(strings.Join(tags, " "))), fmt.Sprintf("tags=%d", len(tags)))
			}
			return nil
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			attr := func(key string) string {
				for _, a := range t.Attr {
					if a.Key == key {
						return strings.TrimSpace(clean(a.Val))
					}
				}
				return ""
			}
			tag := t.Data
			switch tag {
			case "input":
				kind := strings.ToLower(attr("type"))
				password = password || kind == "password"
				tag += "[" + kind + "]"
			case "form":
				if len(forms) < 50 {
					forms = append(forms, strings.ToUpper(attr("method"))+" "+attr("action"))
				}
			case "script":
				if u, err := Normalize(attr("src")); err == nil && u.Kind == KindURL {
					if _, host := u.Host(); host != "" {
						hosts[host] = true
					}
				}
			}
			tags = append(tags, tag)
			inside = ""
			if t.Type == html.StartTagToken {
				inside = t.Data
			}
		case html.EndTagToken:
			inside = ""
		case html.TextToken:
			raw := z.Text()
			switch inside {
			case "title":
				title = strings.TrimSpace(clean(strings.ToValidUTF8(string(raw[:min(len(raw), 500)]), "")))
			case "script":
				rep.block("script", raw)
			case "style":
				rep.block("style", raw)
			}
		}
	}
}
