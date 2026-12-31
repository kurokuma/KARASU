package cti

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // the format under test
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

func hasFact(r Run, kind, value, relation string) bool {
	return slices.ContainsFunc(r.Facts, func(f Fact) bool { return f.Kind == kind && f.Value == value && f.Relation == relation })
}

func TestTLSH(t *testing.T) {
	var text []byte
	for i := range 400 {
		text = fmt.Appendf(text, "line %d of a file %x\n", i, sha256.Sum256([]byte{byte(i), byte(i >> 8)}))
	}
	// Computed with py-tlsh 5.0.0, the reference implementation.
	const want = "T171E2042CBDC42AC5F917159B7792899262A3420F859150F8FF1B22723E53E52B8F94FC"
	if got := tlshOf(text); got != want {
		t.Fatalf("digest %s, want %s", got, want)
	}
	for _, b := range [][]byte{nil, text[:49], bytes.Repeat([]byte("a"), 4000), bytes.Repeat([]byte("ab"), 4000)} {
		if got := tlshOf(b); got != "" {
			t.Fatalf("digest of %d uniform bytes: %s", len(b), got)
		}
	}
	other := append(slices.Clone(text), "one more line"...)
	runs := []Run{inspected("a", text), inspected("b", other), inspected("c", bytes.Repeat([]byte("completely different \x00\x01\xff"), 90))}
	if p := similarFiles(runs); len(p) != 1 || p[0].Distance > 20 {
		t.Fatalf("pairs: %+v", p)
	}
	if parseTLSH("T1zz") != nil || parseTLSH(strings.Repeat("z", 70)) != nil {
		t.Fatal("a broken digest was accepted")
	}
}

func inspected(name string, b []byte) Run { r, _ := SampleRun(InspectSample(name, b)); return r }

func TestBeaconConfig(t *testing.T) {
	var c []byte
	put := func(id, kind uint16, v []byte) {
		c = binary.BigEndian.AppendUint16(c, id)
		c = binary.BigEndian.AppendUint16(c, kind)
		c = append(binary.BigEndian.AppendUint16(c, uint16(len(v))), v...)
	}
	short := func(id, v uint16) { put(id, 1, binary.BigEndian.AppendUint16(nil, v)) }
	long := func(id uint16, v uint32) { put(id, 2, binary.BigEndian.AppendUint32(nil, v)) }
	str := func(id uint16, s string, n int) { put(id, 3, append([]byte(s), make([]byte, n-len(s))...)) }
	short(1, 8)
	short(2, 443)
	long(3, 60000)
	long(4, 1048576)
	short(5, 10)
	str(7, strings.Repeat("K", 162), 256)
	str(8, "c2.example.com,/load,192.168.1.5,/x", 256)
	str(9, "Mozilla/5.0", 128)
	long(37, 305419896)
	c = append(c, make([]byte, 40)...)
	for _, key := range []byte{0x2e, 0x69, 0x00, 0xa7} { // custom keys too
		b := bytes.Repeat([]byte("\x90padding"), 50)
		for _, x := range c {
			b = append(b, x^key)
		}
		r := inspected("beacon", b)
		for _, w := range [][3]string{{"malware", "Cobalt Strike", "config_extractor"}, {KindDomain, "c2.example.com", "config_c2"},
			{KindURL, "https://c2.example.com:443/load", "config_c2_url"}, {"attribute", "192.168.1.5", "config_c2"},
			{KindConfig, "Cobalt Strike watermark=305419896", "config_watermark"}, {"attribute", "60000", "config_sleep_ms"}} {
			if !hasFact(r, w[0], w[1], w[2]) {
				t.Fatalf("key %#x: no %v in %+v", key, w, r.Facts)
			}
		}
		if hasFact(r, KindIP, "192.168.1.5", "config_c2") {
			t.Fatal("a private address can relate cases")
		}
		// Every truncation must end quietly.
		for i := 0; i < len(b); i += 7 {
			extractConfigs(b[:i])
		}
	}
	if got := extractConfigs(make([]byte, 1<<20)); got != nil {
		t.Fatalf("zeros gave %+v", got)
	}
}

// dotnetFile builds the metadata header and #US heap that the reader looks for.
func dotnetFile(list []string) []byte {
	heap := []byte{0}
	for _, s := range list {
		u := utf16.Encode([]rune(s))
		n := 2*len(u) + 1
		if n < 0x80 {
			heap = append(heap, byte(n))
		} else {
			heap = append(heap, 0x80|byte(n>>8), byte(n))
		}
		for _, x := range u {
			heap = binary.LittleEndian.AppendUint16(heap, x)
		}
		heap = append(heap, 0)
	}
	b := []byte("BSJB\x01\x00\x01\x00\x00\x00\x00\x00\x0c\x00\x00\x00v4.0.30319\x00\x00\x00\x00\x02\x00")
	b = append(b, "\x00\x00\x00\x00\x00\x00\x00\x00#~\x00\x00"...)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(b)+12))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(heap)))
	return append(append([]byte("noise BSJB "), append(b, "#US\x00"...)...), heap...)
}

func TestDotnetConfig(t *testing.T) {
	const secret = "0123456789abcdefghijABCDEFGHIJ-_"
	for _, s := range ratSalts {
		d, _ := pbkdf2.Key(sha1.New, secret, []byte(s.salt), 50000, 96)
		seal := func(v string) string {
			n := aes.BlockSize - len(v)%aes.BlockSize
			p := append([]byte(v), bytes.Repeat([]byte{byte(n)}, n)...)
			iv := sha256.Sum256([]byte(v))
			block, _ := aes.NewCipher(d[:32])
			cipher.NewCBCEncrypter(block, iv[:16]).CryptBlocks(p, p)
			raw := append(slices.Clone(iv[:16]), p...)
			m := hmac.New(sha256.New, d[32:])
			m.Write(raw)
			return base64.StdEncoding.EncodeToString(append(m.Sum(nil), raw...))
		}
		cert := base64.StdEncoding.EncodeToString(append([]byte{0x30, 0x82, 4, 0}, make([]byte, 400)...))
		list := []string{"ordinary text", base64.StdEncoding.EncodeToString([]byte(secret)), seal("6606,7707"), seal("evil.example.com,8.8.8.8,10.0.0.2"),
			seal("0.5.7B"), seal("AsyncMutex_6SI8OkPnk"), seal("false"), seal(cert)}
		r := inspected("rat", dotnetFile(list))
		for _, w := range [][3]string{{"malware", s.family, "config_extractor"}, {"attribute", "6606,7707", "config_port"}, {KindDomain, "evil.example.com", "config_c2"},
			{KindIP, "8.8.8.8", "config_c2"}, {"attribute", "10.0.0.2", "config_c2"}, {"attribute", "0.5.7B", "config_value"}, {KindConfig, s.family + " identifier=AsyncMutex_6SI8OkPnk", "config_identifier"}} {
			if !hasFact(r, w[0], w[1], w[2]) {
				t.Fatalf("%s: no %v in %+v", s.family, w, r.Facts)
			}
		}
		if !slices.ContainsFunc(r.Facts, func(f Fact) bool { return f.Relation == "config_certificate_sha256" }) {
			t.Fatal("no certificate hash")
		}
		list[1] = base64.StdEncoding.EncodeToString([]byte("another key of the same length!!"))
		if got := extractConfigs(dotnetFile(list)); got != nil {
			t.Fatalf("a wrong key gave %+v", got)
		}
	}
}

func TestTechniques(t *testing.T) {
	ref := []Ref{{NewID(), 1}}
	if got, err := checkTechniques([]string{"t1055.012", "T1055", "T1055"}, ref); err != nil || !slices.Equal(got, []string{"T1055", "T1055.012"}) {
		t.Fatalf("techniques: %v %v", got, err)
	}
	for _, x := range [][]string{{"T9999"}, {"process injection"}, {"T1055", "x"}} {
		if _, err := checkTechniques(x, ref); err == nil {
			t.Fatalf("%v was accepted", x)
		}
	}
	if _, err := checkTechniques([]string{"T1055"}, nil); err == nil {
		t.Fatal("a technique without evidence was accepted")
	}
}

func TestYARARun(t *testing.T) {
	rep := YARAReport{SHA256: strings.Repeat("a", 64), Ruleset: strings.Repeat("b", 64), Imphash: dotnetImphash}
	rep.Matches = []YARAMatch{{Rule: "Inject", Meta: map[string]any{"mitre_att": "T1055, T9999", "description": "d", "hash": "T1003"}}}
	r, _ := YARARun(rep, "x")
	if !hasFact(r, "attribute", "Inject", "yara_match") || !hasFact(r, "attribute", "T1055", "yara_attack") || hasFact(r, "attribute", "T9999", "yara_attack") ||
		hasFact(r, "attribute", "T1003", "yara_attack") || hasFact(r, KindImphash, dotnetImphash, "sample_imphash") {
		t.Fatalf("facts: %+v", r.Facts)
	}
	if x, ok := YARADone([]Run{r}, rep.SHA256, rep.Ruleset); !ok || x.ID != r.ID {
		t.Fatal("the run was not recognised")
	}
}
