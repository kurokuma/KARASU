package cti

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

const MaxSample = 32 << 20

// SampleReport is the result of static inspection. The file is only read from
// memory: it is never run and never written to disk.
type SampleReport struct {
	Version  int             `json:"version"`
	SHA256   string          `json:"sha256"`
	Name     string          `json:"name"`
	Size     int             `json:"size"`
	Status   string          `json:"status"` // ok | unknown
	Reason   string          `json:"reason,omitempty"`
	Format   string          `json:"format"`
	Entropy  float64         `json:"entropy"`
	Metadata map[string]any  `json:"metadata,omitempty"`
	Sections []SampleSection `json:"sections,omitempty"`
	Imports  []string        `json:"imports,omitempty"`
	TLSH     string          `json:"tlsh,omitempty"`
	Configs  []SampleConfig  `json:"configs,omitempty"`
	Features []SampleFeature `json:"features,omitempty"`
	Strings  SampleStrings   `json:"strings"`
}

type SampleSection struct {
	Name    string  `json:"name"`
	Size    uint64  `json:"size"`
	SHA256  string  `json:"sha256"`
	Entropy float64 `json:"entropy"`
}

type SampleStrings struct {
	URLs    []string `json:"urls"`
	IPs     []string `json:"ips"`
	Domains []string `json:"domains"`
}

func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var n [256]int
	for _, c := range b {
		n[c]++
	}
	e := 0.0
	for _, c := range n {
		if c > 0 {
			p := float64(c) / float64(len(b))
			e -= p * math.Log2(p)
		}
	}
	return math.Round(e*100) / 100
}

// InspectSample reads headers, sections, imports and strings of PE, ELF, APK
// and PCAP files, and the traits of saved web pages and scripts. An unsupported or broken file is "unknown", never "clean".
func InspectSample(name string, b []byte) (rep SampleReport) {
	sum := sha256.Sum256(b)
	rep = SampleReport{Version: 2, SHA256: hex.EncodeToString(sum[:]), Name: name, Size: len(b), Status: "ok", Entropy: entropy(b)}
	guard := func(f func() error) { // a broken file must not end the case
		defer func() {
			if recover() != nil {
				rep.Status, rep.Reason = "unknown", "parser_error"
			}
		}()
		if err := f(); err != nil {
			rep.Status, rep.Reason = "unknown", err.Error()
		}
	}
	guard(func() error { return rep.inspect(b) })
	guard(func() error { rep.TLSH = tlshOf(b); return nil })
	guard(func() error { rep.Configs = extractConfigs(b); return nil })
	rep.Strings = extractStrings(b)
	return rep
}

func (rep *SampleReport) inspect(b []byte) error {
	switch {
	case bytes.HasPrefix(b, []byte("MZ")):
		rep.Format = "PE"
		return rep.pe(b)
	case bytes.HasPrefix(b, []byte("\x7fELF")):
		rep.Format = "ELF"
		return rep.elf(b)
	case bytes.HasPrefix(b, []byte("PK\x03\x04")):
		rep.Format = "ZIP"
		return rep.zip(b)
	case len(b) >= 24 && slices.Contains([]uint32{0xa1b2c3d4, 0xa1b23c4d, 0xd4c3b2a1, 0x4d3cb2a1}, binary.BigEndian.Uint32(b)):
		rep.Format = "PCAP"
		return rep.pcap(b)
	}
	switch looksLikePage(rep.Name, b) {
	case "HTML":
		rep.Format = "HTML"
		return rep.page(b)
	case "JS":
		rep.Format = "JS"
		rep.script(b)
		return nil
	}
	return errors.New("unsupported_format")
}

func (rep *SampleReport) section(name string, size uint64, data []byte) {
	sum := sha256.Sum256(data)
	rep.Sections = append(rep.Sections, SampleSection{Name: clean(strings.ToValidUTF8(name, "?")), Size: size, SHA256: hex.EncodeToString(sum[:]), Entropy: entropy(data)})
}

func cut(b []byte, off, size uint64) ([]byte, error) {
	if off > uint64(len(b)) || size > uint64(len(b))-off {
		return nil, errors.New("section_bounds")
	}
	return b[off : off+size], nil
}

func (rep *SampleReport) pe(b []byte) error {
	f, err := pe.NewFile(bytes.NewReader(b))
	if err != nil {
		return errors.New("invalid_header")
	}
	defer f.Close()
	stamp := time.Unix(int64(f.TimeDateStamp), 0).UTC()
	rep.Metadata = map[string]any{"machine": fmt.Sprintf("0x%x", f.Machine), "characteristics": f.Characteristics,
		"timestamp": stamp.Format(time.RFC3339), "dll": f.Characteristics&pe.IMAGE_FILE_DLL != 0}
	var dirs []pe.DataDirectory
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		rep.Metadata["subsystem"], dirs = h.Subsystem, h.DataDirectory[:]
	case *pe.OptionalHeader64:
		rep.Metadata["subsystem"], dirs = h.Subsystem, h.DataDirectory[:]
	}
	if len(dirs) > pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR {
		rep.Metadata["signature_present"] = dirs[pe.IMAGE_DIRECTORY_ENTRY_SECURITY].Size > 0
		rep.Metadata["dotnet"] = dirs[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size > 0
	}
	for _, s := range f.Sections {
		data, err := cut(b, uint64(s.Offset), uint64(s.Size))
		if err != nil {
			return err
		}
		rep.section(s.Name, uint64(s.Size), data)
	}
	if list, err := f.ImportedSymbols(); err == nil {
		rep.imports(list)
	}
	return nil
}

func (rep *SampleReport) imports(list []string) {
	for i, s := range list {
		list[i] = clean(strings.ToValidUTF8(s, "?"))
	}
	sort.Strings(list)
	list = slices.Compact(list)
	rep.Imports = list[:min(len(list), maxImports)]
}

func (rep *SampleReport) elf(b []byte) error {
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		return errors.New("invalid_header")
	}
	defer f.Close()
	rep.Metadata = map[string]any{"machine": f.Machine.String(), "class": f.Class.String(), "type": f.Type.String()}
	for _, s := range f.Sections {
		if s.Type == elf.SHT_NOBITS || s.Type == elf.SHT_NULL {
			continue
		}
		data, err := cut(b, s.Offset, s.FileSize)
		if err != nil {
			return err
		}
		rep.section(s.Name, s.FileSize, data)
	}
	if libs, err := f.ImportedLibraries(); err == nil {
		rep.Metadata["libraries"] = libs
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		list := make([]string, len(syms))
		for i, s := range syms {
			list[i] = s.Name
		}
		rep.imports(list)
	}
	return nil
}

var permission = regexp.MustCompile(`android\.permission\.[A-Z_0-9]+`)

func (rep *SampleReport) zip(b []byte) error {
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(z.File) > 20000 {
		return errors.New("invalid_archive")
	}
	var manifest *zip.File
	files := map[string][]string{}
	for _, f := range z.File {
		name := clean(strings.ToValidUTF8(f.Name, "?"))
		switch {
		case f.Name == "AndroidManifest.xml":
			manifest = f
		case strings.HasSuffix(name, ".dex"):
			files["dex"] = append(files["dex"], name)
		case strings.HasSuffix(name, ".so"):
			files["native"] = append(files["native"], name)
		case strings.HasPrefix(name, "META-INF/") && (strings.HasSuffix(name, ".RSA") || strings.HasSuffix(name, ".DSA") || strings.HasSuffix(name, ".EC")):
			files["signature_entries"] = append(files["signature_entries"], name)
		case strings.HasPrefix(name, "res/values-"):
			files["locales"] = append(files["locales"], strings.TrimPrefix(strings.Split(name, "/")[1], "values-"))
		}
	}
	if manifest == nil {
		return errors.New("unsupported_archive")
	}
	rep.Format = "APK"
	r, err := manifest.Open()
	if err != nil {
		return errors.New("invalid_manifest")
	}
	defer r.Close()
	xml, err := io.ReadAll(io.LimitReader(r, 2<<20+1))
	if err != nil || len(xml) > 2<<20 {
		return errors.New("invalid_manifest")
	}
	sum := sha256.Sum256(xml)
	perms := permission.FindAllString(string(xml)+"\n"+wide(xml, 0)+"\n"+wide(xml, 1), -1)
	sort.Strings(perms)
	rep.Metadata = map[string]any{"files": len(z.File), "permissions": slices.Compact(perms), "manifest_sha256": hex.EncodeToString(sum[:])}
	for k, v := range files {
		sort.Strings(v)
		v = slices.Compact(v)
		rep.Metadata[k] = v[:min(len(v), 256)]
	}
	return nil
}

func (rep *SampleReport) pcap(b []byte) error {
	var order binary.ByteOrder = binary.BigEndian
	if b[0] == 0xd4 || b[0] == 0x4d {
		order = binary.LittleEndian
	}
	if order.Uint16(b[4:]) != 2 || order.Uint16(b[6:]) != 4 {
		return errors.New("invalid_header")
	}
	snap, packets, total := order.Uint32(b[16:]), 0, 0
	for pos := 24; pos < len(b); packets++ {
		if len(b)-pos < 16 {
			return errors.New("truncated")
		}
		size, original := order.Uint32(b[pos+8:]), order.Uint32(b[pos+12:])
		if size > original || size > snap || int64(size) > int64(len(b)-pos-16) {
			return errors.New("invalid_length")
		}
		pos += 16 + int(size)
		total += int(size)
	}
	rep.Metadata = map[string]any{"link_type": order.Uint32(b[20:]), "packets": packets, "captured_bytes": total}
	return nil
}

func wide(b []byte, off int) string {
	if len(b) <= off {
		return ""
	}
	b = b[off:]
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

var (
	urlText    = regexp.MustCompile(`https?://[A-Za-z0-9.\-]{4,253}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]{0,512})?`)
	ipText     = regexp.MustCompile(`(?:^|[^0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?:[^0-9.]|$)`)
	domainText = regexp.MustCompile(`(?i)(?:^|[^a-z0-9.\-_/@])((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.){1,5}(?:com|net|org|info|biz|xyz|top|site|online|club|shop|ru|cn|jp|kr|io|cc|tk|pw|su|in|me|live|icu|vip|onion))(?:[^a-z0-9.\-_]|$)`)
	printable  = regexp.MustCompile(`[\x20-\x7e]{6,}`)
	printWide  = regexp.MustCompile(`(?:[\x20-\x7e]\x00){6,}`)
)

const (
	maxIndicators = 500
	maxImports    = 2000
)

// findEach returns the first group of every match. The character after a value
// may also be the one before the next, as in a list.
func findEach(re *regexp.Regexp, s string) (out []string) {
	for {
		m := re.FindStringSubmatchIndex(s)
		if m == nil {
			return out
		}
		out = append(out, s[m[2]:m[3]])
		s = s[m[3]:]
	}
}

// endOfURL cuts text that only follows an address, as in "(see https://x/y):".
func endOfURL(u string) string {
	if i := strings.IndexByte(u, ')'); i >= 0 && !strings.Contains(u[:i], "(") {
		u = u[:i]
	}
	return strings.TrimRight(u, ".,;:!'")
}

// extractStrings finds network indicators in ASCII and UTF-16 text. That a
// string exists says nothing about whether the program ever contacts it.
func extractStrings(b []byte) SampleStrings {
	urls, ips, domains := map[string]bool{}, map[string]bool{}, map[string]bool{}
	scan := func(s string) {
		for _, u := range urlText.FindAllString(s, -1) {
			u = endOfURL(u)
			if t, err := Normalize(u); err == nil {
				urls[t.Value] = true
				if kind, host := t.Host(); kind == KindIP && PublicIP(host) {
					ips[host] = true
				} else if kind == KindDomain {
					domains[host] = true
				}
			}
		}
		for _, v := range findEach(ipText, s) {
			if PublicIP(v) && !strings.HasSuffix(v, ".0") { // a network or a version number
				ips[v] = true
			}
		}
		for _, v := range findEach(domainText, s) {
			if last := v[strings.LastIndexByte(v, '.')+1:]; last != strings.ToLower(last) && v != strings.ToUpper(v) {
				continue // a name in the program, such as os.dirEntry.Info
			}
			if t, err := Normalize(v); err == nil && t.Kind == KindDomain {
				domains[t.Value] = true
			}
		}
	}
	for _, s := range printable.FindAll(b, -1) {
		scan(string(s))
	}
	for _, s := range printWide.FindAll(b, -1) {
		scan(strings.ReplaceAll(string(s), "\x00", ""))
	}
	list := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for s := range m {
			out = append(out, s)
		}
		sort.Strings(out)
		return out[:min(len(out), maxIndicators)]
	}
	return SampleStrings{URLs: list(urls), IPs: list(ips), Domains: list(domains)}
}

// SampleRun turns a report into a run, so samples share evidence, references
// and cross-case matching with everything else.
func SampleRun(rep SampleReport) (Run, []byte) {
	raw, _ := json.Marshal(rep)
	r := Run{ID: NewID(), Source: SourceStatic, Query: rep.SHA256, Name: rep.Name, Hash: Hash(raw), Status: "success", Private: true, Valid: true, Collected: time.Now().UTC()}
	if rep.Status != "ok" {
		r.Status, r.Reason = "partial", rep.Reason
	}
	r.fact(1, KindSHA256, rep.SHA256, "sample", nil, rep.Name)
	r.fact(1, "attribute", rep.Format, "sample_format", nil, rep.SHA256)
	keys := make([]string, 0, len(rep.Metadata))
	for k := range rep.Metadata {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b, _ := json.Marshal(rep.Metadata[k])
		v := string(b)
		if s, ok := rep.Metadata[k].(string); ok {
			v = s
		}
		if v == "" || v == "null" || v == "[]" {
			continue
		}
		r.fact(1, "attribute", v, "sample_"+k, nil, rep.SHA256)
	}
	line := 1
	r.similarity(1, KindTLSH, rep.TLSH, "sample_tlsh", rep.SHA256)
	for _, c := range rep.Configs {
		line++
		r.fact(line, "malware", c.Family, "config_extractor", nil, "設定ブロックの構造が一致。派生版や改変版も同じ構造を使う。"+c.Method)
		for _, x := range c.Items {
			line++
			value := x.Value
			if x.Kind == KindConfig { // the same number means something only within a family
				value = c.Family + " " + x.Key + "=" + value
			}
			r.fact(line, x.Kind, value, "config_"+x.Key, nil, c.Family)
		}
	}
	for _, f := range rep.Features {
		line++
		r.fact(line, KindPage, f.Kind+":"+f.Value, "page_"+f.Kind, nil, f.Detail)
	}
	for _, s := range rep.Sections {
		line++
		r.fact(line, "section_hash", s.SHA256, "section", nil, fmt.Sprintf("%s size=%d entropy=%.2f", s.Name, s.Size, s.Entropy))
	}
	for _, g := range []struct {
		kind   string
		values []string
	}{{KindURL, rep.Strings.URLs}, {KindIP, rep.Strings.IPs}, {KindDomain, rep.Strings.Domains}} {
		for _, v := range g.values {
			line++
			r.fact(line, g.kind, v, "sample_string", nil, rep.SHA256)
		}
	}
	return r, raw
}
