package cti

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // the malware's own key derivation
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// SampleConfig is a configuration block found in a file by its structure. It
// says what the program was built with, not that it ever used it.
type SampleConfig struct {
	Family string       `json:"family"`
	Method string       `json:"method"`
	Items  []ConfigItem `json:"items"`
}

type ConfigItem struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Kind  string `json:"kind"` // the fact kind: ip, domain, url, config or attribute
}

const (
	maxConfigs     = 8
	maxConfigItems = 200
)

func (c *SampleConfig) add(kind, key, value string) {
	value = strings.TrimSpace(strings.ToValidUTF8(clean(value), "?"))
	it := ConfigItem{key, value, kind}
	if value != "" && len(value) <= 2048 && len(c.Items) < maxConfigItems && !slices.Contains(c.Items, it) {
		c.Items = append(c.Items, it)
	}
}

// host adds a server. A private address stays an attribute: it says nothing
// about the internet and must not relate two cases.
func (c *SampleConfig) host(key, value string) bool {
	t, err := Normalize(value)
	if err != nil || t.Kind != KindIP && t.Kind != KindDomain {
		return false
	}
	if t.Kind == KindIP && !PublicIP(t.Value) {
		t.Kind = "attribute"
	}
	c.add(t.Kind, key, t.Value)
	return true
}

func extractConfigs(b []byte) []SampleConfig {
	return append(beaconConfigs(b), dotnetConfig(b)...)
}

// beaconConfigs finds Cobalt Strike Beacon settings: a list of
// (id, type, length, value) records, big-endian, hidden with a one-byte XOR.
// The first three records are always the same, which gives the key away.
func beaconConfigs(b []byte) (out []SampleConfig) {
	fixed := map[int]byte{0: 0, 1: 1, 2: 0, 3: 1, 4: 0, 5: 2, 8: 0, 9: 2, 10: 0, 11: 1, 12: 0, 13: 2, 16: 0, 17: 3, 18: 0, 19: 2, 20: 0, 21: 4}
	order := []int{1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 16, 17, 18, 19, 20, 21}
next:
	for i := 0; i+24 <= len(b) && len(out) < maxConfigs; i++ {
		key := b[i]
		for _, at := range order {
			if b[i+at] != key^fixed[at] {
				continue next
			}
		}
		block := slices.Clone(b[i:min(len(b), i+4096)])
		for j := range block {
			block[j] ^= key
		}
		c := parseBeacon(block)
		if c.Items != nil && !slices.ContainsFunc(out, func(x SampleConfig) bool { return slices.Equal(x.Items, c.Items) }) {
			c.Method = fmt.Sprintf("offset=%d xor=0x%02x", i, key)
			out = append(out, c)
		}
	}
	return out
}

var beaconText = map[uint16]string{9: "user_agent", 10: "post_uri", 15: "pipe_name", 26: "get_verb", 27: "post_verb", 29: "spawn_x86", 30: "spawn_x64", 54: "host_header"}

func parseBeacon(b []byte) SampleConfig {
	c := SampleConfig{Family: "Cobalt Strike"}
	number, blob := map[uint16]uint32{}, map[uint16][]byte{}
	for len(b) >= 6 {
		id, kind, size := binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:]), int(binary.BigEndian.Uint16(b[4:]))
		if id == 0 || id > 255 || size > len(b)-6 {
			break
		}
		v := b[6 : 6+size]
		b = b[6+size:]
		switch {
		case kind == 1 && size == 2:
			number[id] = uint32(binary.BigEndian.Uint16(v))
		case kind == 2 && size == 4:
			number[id] = binary.BigEndian.Uint32(v)
		case kind == 3:
			blob[id] = v
		default:
			return SampleConfig{}
		}
	}
	str := func(id uint16) string { s, _, _ := bytes.Cut(blob[id], []byte{0}); return string(s) }
	port := number[2]
	if len(number)+len(blob) < 6 || port > 65535 {
		return SampleConfig{}
	}
	types := map[uint32]string{0: "HTTP", 1: "Hybrid HTTP DNS", 2: "SMB", 4: "TCP", 8: "HTTPS", 16: "Bind TCP"}
	kind, ok := types[number[1]]
	if !ok {
		kind = fmt.Sprintf("0x%x", number[1])
	}
	c.add("attribute", "beacon_type", kind)
	c.add("attribute", "port", strconv.Itoa(int(port)))
	c.add("attribute", "sleep_ms", strconv.Itoa(int(number[3])))
	c.add("attribute", "jitter", strconv.Itoa(int(number[5])))
	scheme := map[string]string{"HTTP": "http", "HTTPS": "https"}[kind]
	part := strings.Split(str(8), ",") // host,/path,host,/path
	for i := 0; i < len(part); i += 2 {
		if !c.host("c2", part[i]) || scheme == "" || i+1 >= len(part) || !strings.HasPrefix(part[i+1], "/") {
			continue
		}
		// Only a public server makes an indicator that can relate two cases.
		if a, err := netip.ParseAddr(part[i]); err != nil || PublicIP(a.String()) {
			c.add(KindURL, "c2_url", scheme+"://"+net.JoinHostPort(part[i], strconv.Itoa(int(port)))+part[i+1])
		}
	}
	for _, id := range []uint16{9, 10, 15, 26, 27, 29, 30, 54} {
		c.add("attribute", beaconText[id], str(id))
	}
	if n := number[40]; n > 0 {
		c.add("attribute", "kill_date", strconv.Itoa(int(n)))
	}
	if n := number[37]; n > 0 { // 0 is what cracked copies carry
		c.add(KindConfig, "watermark", strconv.FormatUint(uint64(n), 10))
	}
	if k := bytes.TrimRight(blob[7], "\x00"); len(k) > 64 {
		c.add(KindConfig, "public_key_sha256", Hash(k))
	}
	return c
}

// The settings of AsyncRAT and its descendants: each value is
// base64(HMAC-SHA256 | IV | AES-256-CBC), the keys come from PBKDF2 with a salt
// fixed in the source. A correct HMAC proves the key, so nothing is guessed.
var ratSalts = []struct{ family, salt string }{
	{"AsyncRAT", "\xbf\xeb\x1e\x56\xfb\xcd\x97\x3b\xb2\x19\x02\x24\x30\xa5\x78\x43\x00\x3d\x56\x44\xd2\x1e\x62\xb9\xd4\xf1\x80\xe7\xe6\xc3\x39\x41"},
	{"DcRat", "DcRatByqwqdanchun"},
	{"VenomRAT", "VenomRATByVenom"},
}

func ratOpen(key, auth, raw []byte) (string, bool) {
	if len(raw) < 64 || (len(raw)-48)%aes.BlockSize != 0 {
		return "", false
	}
	mac := hmac.New(sha256.New, auth)
	mac.Write(raw[32:])
	if !hmac.Equal(mac.Sum(nil), raw[:32]) {
		return "", false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", false
	}
	out := make([]byte, len(raw)-48)
	cipher.NewCBCDecrypter(block, raw[32:48]).CryptBlocks(out, raw[48:])
	n := int(out[len(out)-1])
	if n == 0 || n > aes.BlockSize || !utf8.Valid(out[:len(out)-n]) {
		return "", false
	}
	return string(out[:len(out)-n]), true
}

func dotnetConfig(b []byte) []SampleConfig {
	var secret [][]byte
	var keys []string
	for _, s := range userStrings(b) {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			continue
		}
		if len(raw) >= 16 && len(raw) <= 64 && len(keys) < 8 && !bytes.ContainsFunc(raw, func(c rune) bool { return c < ' ' || c > '~' }) {
			keys = append(keys, string(raw))
		} else if len(raw) >= 64 && len(raw)%aes.BlockSize == 0 && len(secret) < 200 {
			secret = append(secret, raw)
		}
	}
	if len(secret) < 3 {
		return nil
	}
	for _, k := range keys {
		for _, s := range ratSalts {
			d, err := pbkdf2.Key(sha1.New, k, []byte(s.salt), 50000, 96)
			if err != nil {
				continue
			}
			c := SampleConfig{Family: s.family, Method: "AES-256-CBC, HMAC verified"}
			opened := 0
			for _, raw := range secret {
				if v, ok := ratOpen(d[:32], d[32:], raw); ok {
					opened++
					c.ratValue(v)
				}
			}
			if opened >= 3 {
				return []SampleConfig{c}
			}
		}
	}
	return nil
}

var (
	portList = regexp.MustCompile(`^[0-9]{1,5}(?:,[0-9]{1,5})*$`)
	topLevel = regexp.MustCompile(`(?i)\.(?:[a-z]{2,63}|xn--[a-z0-9\-]+)$`)
	mutex    = regexp.MustCompile(`(?i)mutex|^[A-Za-z0-9_\-]{12,64}$`)
)

// ratValue sorts a value by its own form. Field names are usually renamed by an
// obfuscator, so they are not relied on.
func (c *SampleConfig) ratValue(v string) {
	v = strings.TrimSpace(v)
	switch {
	case v == "" || strings.EqualFold(v, "true") || strings.EqualFold(v, "false") || strings.EqualFold(v, "null"):
		return
	case portList.MatchString(v):
		c.add("attribute", "port", v)
		return
	case strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://"):
		c.add(KindURL, "url", v)
		return
	}
	if raw, err := base64.StdEncoding.DecodeString(v); err == nil && len(raw) >= 128 {
		if bytes.HasPrefix(raw, []byte{0x30, 0x82}) { // DER: the server's certificate
			c.add(KindConfig, "certificate_sha256", Hash(raw))
		}
		return // otherwise a signature over the key
	}
	list, hosts := strings.Split(v, ","), true
	for _, h := range list {
		_, err := netip.ParseAddr(strings.TrimSpace(h))
		hosts = hosts && (err == nil || topLevel.MatchString(strings.TrimSpace(h)))
	}
	if hosts {
		for _, h := range list {
			hosts = c.host("c2", h) && hosts
		}
		if hosts {
			return
		}
	}
	if mutex.MatchString(v) {
		c.add(KindConfig, "identifier", v)
		return
	}
	c.add("attribute", "value", v)
}

// userStrings reads the #US heap of a .NET file: the string literals of the
// program. It looks for the metadata header instead of following the PE tables,
// which malware often damages.
func userStrings(b []byte) (out []string) {
	for from := 0; from < len(b); {
		i := bytes.Index(b[from:], []byte("BSJB"))
		if i < 0 {
			return out
		}
		root := b[from+i:]
		from += i + 4
		if len(root) < 20 {
			return out
		}
		at := uint64(16) + uint64(binary.LittleEndian.Uint32(root[12:]))
		if at > 272 || at+4 > uint64(len(root)) {
			continue
		}
		pos := int(at) + 4
		for range min(int(binary.LittleEndian.Uint16(root[at+2:])), 16) {
			if pos+8 > len(root) {
				break
			}
			offset, size := uint64(binary.LittleEndian.Uint32(root[pos:])), uint64(binary.LittleEndian.Uint32(root[pos+4:]))
			name, _, ok := bytes.Cut(root[pos+8:min(len(root), pos+40)], []byte{0})
			if !ok {
				break
			}
			pos += 8 + (len(name)/4+1)*4
			if string(name) != "#US" {
				continue
			}
			if heap, err := cut(root, offset, size); err == nil {
				out = append(out, heapStrings(heap)...)
			}
		}
	}
	return out
}

func heapStrings(h []byte) (out []string) {
	for pos := 1; pos < len(h) && len(out) < 20000; {
		n, head := int(h[pos]), 1
		switch {
		case n&0x80 == 0:
		case n&0xc0 == 0x80 && pos+1 < len(h):
			n, head = (n&0x3f)<<8|int(h[pos+1]), 2
		case n&0xe0 == 0xc0 && pos+3 < len(h):
			n, head = (n&0x1f)<<24|int(h[pos+1])<<16|int(h[pos+2])<<8|int(h[pos+3]), 4
		default:
			return out
		}
		pos += head
		if n > len(h)-pos {
			return out
		}
		if n > 2 {
			out = append(out, wide(h[pos:pos+n-1], 0))
		}
		pos += n
	}
	return out
}
