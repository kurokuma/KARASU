package cti

import (
	"bytes"
	"debug/elf"
	"debug/pe"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf16"
)

// DraftRule is a YARA rule made from one sample, before it was tried.
type DraftRule struct {
	Name string
	Hash string
	Body string
	// Exact says that only the very same file can match.
	Exact bool
}

// ordinary are hosts that good programs name too: certificate authorities, XML
// name spaces, update servers.
var ordinary = []string{"microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "w3.org", "xmlsoap.org", "openxmlformats.org", "adobe.com", "apache.org", "gnu.org",
	"digicert.com", "verisign.com", "symantec.com", "symcb.com", "symcd.com", "thawte.com", "globalsign.com", "globalsign.net", "sectigo.com", "comodoca.com", "usertrust.com", "entrust.net", "godaddy.com", "letsencrypt.org", "lencr.org",
	"google.com", "googleapis.com", "android.com", "github.com", "mozilla.org", "openssl.org", "python.org", "golang.org", "go.dev", "ziglang.org", "rust-lang.org", "example.com", "apple.com"}

func isOrdinary(value string) bool {
	host := value
	if u, err := url.Parse(value); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	return slices.ContainsFunc(ordinary, func(s string) bool { return host == s || strings.HasSuffix(host, "."+s) })
}

func wideBytes(s string) []byte {
	out := []byte{}
	for _, c := range utf16.Encode([]rune(s)) {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}

// quoteYARA writes a text string, or "" for text that is no good as one.
func quoteYARA(s string) string {
	if len(s) < 6 || len(s) > 200 || strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) {
		return ""
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// codeSections are the conditions that find the program's own code in another file.
func codeSections(b []byte) (module string, out []string) {
	defer func() {
		if recover() != nil { // a broken file only loses this part
			module, out = "", nil
		}
	}()
	add := func(offset, size uint64, list, start, length string) {
		data, err := cut(b, offset, size)
		if err != nil || size < 4096 || entropy(data) < 3 || len(out) >= 4 { // padding is shared by many files
			return
		}
		out = append(out, fmt.Sprintf(`for any s in %s : (s.%s == %d and hash.sha256(s.%s, s.%s) == "%s")`, list, length, size, start, length, Hash(data)))
	}
	if f, err := pe.NewFile(bytes.NewReader(b)); err == nil {
		defer f.Close()
		for _, s := range f.Sections {
			if s.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE != 0 {
				add(uint64(s.Offset), uint64(s.Size), "pe.sections", "raw_data_offset", "raw_data_size")
			}
		}
		return "pe", out
	}
	if f, err := elf.NewFile(bytes.NewReader(b)); err == nil {
		defer f.Close()
		for _, s := range f.Sections {
			if s.Type == elf.SHT_PROGBITS && s.Flags&elf.SHF_EXECINSTR != 0 {
				add(s.Offset, s.FileSize, "elf.sections", "offset", "size")
			}
		}
		return "elf", out
	}
	return "", nil
}

// DraftYARA makes a rule from what the analysis found in the file itself.
// A text goes in only when it stands in the file as it is.
func DraftYARA(caseID string, raw []byte, imphash string) DraftRule {
	rep := InspectSample("", raw)
	r := DraftRule{Hash: rep.SHA256, Name: "ARTEX_draft_" + rep.SHA256[:16]}
	settings, texts := []string{}, []string{}
	take := func(list *[]string, v string) {
		q := quoteYARA(v)
		if q == "" || isOrdinary(v) || len(*list) >= 15 || slices.Contains(settings, q) || slices.Contains(texts, q) || !bytes.Contains(raw, []byte(v)) && !bytes.Contains(raw, wideBytes(v)) {
			return
		}
		inside := q[1 : len(q)-1] // a host inside a URL that is already there adds nothing
		if slices.ContainsFunc(slices.Concat(settings, texts), func(s string) bool { return strings.Contains(s, inside) }) {
			return
		}
		*list = append(*list, q)
	}
	families := []string{}
	for _, c := range rep.Configs {
		families = append(families, c.Family)
		for _, x := range c.Items {
			if x.Kind == KindURL || x.Key == "c2" || x.Key == "pipe_name" {
				take(&settings, x.Value)
			}
		}
	}
	if rep.Format != "APK" && rep.Format != "ZIP" && rep.Format != "PCAP" {
		for _, v := range slices.Concat(rep.Strings.URLs, rep.Strings.IPs, rep.Strings.Domains) {
			take(&texts, v)
		}
	}
	if len(texts) < 3 { // one or two texts alone are too weak
		texts = nil
	}
	module, code := codeSections(raw)

	cond := []string{fmt.Sprintf(`hash.sha256(0, filesize) == "%s"`, rep.SHA256)}
	cond = append(cond, code...)
	kind := map[string]string{"pe": "uint16(0) == 0x5A4D and ", "elf": "uint32(0) == 0x464C457F and "}[module]
	size := fmt.Sprintf("filesize < %dKB and ", len(raw)*2/1024+1)
	if len(settings) > 0 {
		cond = append(cond, "("+kind+size+"any of ($c*))")
	}
	if len(texts) > 0 {
		cond = append(cond, fmt.Sprintf("(%s%s%d of ($s*))", kind, size, (len(texts)*2+2)/3))
	}
	if module == "pe" && len(imphash) == 32 && imphash != dotnetImphash && len(settings)+len(texts) > 0 {
		cond = append(cond, fmt.Sprintf(`(pe.imphash() == "%s" and any of them)`, imphash))
	}
	r.Exact = len(cond) == 1

	var b strings.Builder
	fmt.Fprintf(&b, "rule %s\n{\n    meta:\n        description = \"Automatic draft from one sample. Not tested on clean files.\"\n        author = \"ARTEX CTI\"\n        sample = \"%s\"\n        investigation = \"%s\"\n", r.Name, rep.SHA256, caseID)
	if q := quoteYARA(strings.Join(families, ", ")); q != "" {
		fmt.Fprintf(&b, "        family = %s\n", q)
	}
	if len(settings)+len(texts) > 0 {
		b.WriteString("    strings:\n")
		for i, s := range settings {
			fmt.Fprintf(&b, "        $c%d = %s ascii wide\n", i+1, s)
		}
		for i, s := range texts {
			fmt.Fprintf(&b, "        $s%d = %s ascii wide\n", i+1, s)
		}
	}
	fmt.Fprintf(&b, "    condition:\n        %s\n}\n", strings.Join(cond, "\n        or "))
	r.Body = b.String()
	return r
}

// YARAFile joins the drafts. The modules are always imported: YARA allows an
// import that no rule uses.
func YARAFile(list []DraftRule, note string) []byte {
	var b strings.Builder
	for _, line := range strings.Split(note, "\n") {
		b.WriteString("// " + line + "\n")
	}
	b.WriteString("import \"hash\"\nimport \"pe\"\nimport \"elf\"\n")
	for _, r := range list {
		b.WriteString("\n" + r.Body)
	}
	return []byte(b.String())
}

// ImphashOf is the import hash that YARA computed for a sample of the case.
func ImphashOf(runs []Run, sample string) string {
	for _, r := range runs {
		if r.Source == SourceYARA && r.Query == sample && r.Valid {
			for _, f := range r.Facts {
				if f.Kind == KindImphash {
					return f.Value
				}
			}
		}
	}
	return ""
}
