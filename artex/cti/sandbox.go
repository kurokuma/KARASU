package cti

import (
	"fmt"
	"net/netip"
	"strings"
)

// Reports of a sandbox that ran a file elsewhere. KARASU never runs one.
const (
	SourceSandbox = "sandbox_report"
	sandboxList   = 300 // entries kept of each kind
)

// parseSandbox reads report.json of CAPE or Cuckoo. SandboxFile then says which
// file the report is about.
func (r *Run) parseSandbox(raw []byte) error {
	v, err := decodeJSON(raw)
	if err != nil {
		return err
	}
	m, _ := v.(record)
	file := strings.ToLower(text(dig(m, "target", "file", "sha256")))
	if !hex64.MatchString(file) || m["info"] == nil {
		return ErrInvalid
	}
	r.Query = file
	started, _ := parseTime("shodan", strings.Replace(text(dig(m, "info", "started")), " ", "T", 1))
	line := 1
	r.fact(line, KindSHA256, file, "sandbox_sample", started, text(dig(m, "target", "file", "name")))
	for _, k := range []string{"version", "package", "duration", "timeout"} {
		r.fact(line, "attribute", text(dig(m, "info", k)), "sandbox_"+k, started, file)
	}
	r.fact(line, "attribute", firstText(m, []string{"info", "machine", "label"}, []string{"info", "machine", "name"}), "sandbox_machine", started, file)
	next := func(kind, value, relation, detail string) {
		line++
		r.fact(line, kind, Mask(value), relation, started, Mask(detail))
	}
	each := func(v any, relation string, f func(any)) {
		list, _ := v.([]any)
		for i, x := range list {
			if i == sandboxList {
				r.Status = "partial"
				next("attribute", fmt.Sprintf("%s: %d/%d", relation, sandboxList, len(list)), "incomplete_list", "件数が多いため、残りは原本だけにある")
				return
			}
			f(x)
		}
	}
	const noise = "サンドボックス内での通信。OSや解析環境が出した通信も混ざる"
	network := m["network"]
	each(dig(network, "domains"), "sandbox_dns", func(x any) {
		if d, ok := x.(record); ok {
			next(KindDomain, text(d["domain"]), "sandbox_dns", strings.TrimSpace(text(d["ip"])+" "+noise))
		}
	})
	each(dig(network, "hosts"), "sandbox_host", func(x any) {
		ip, detail := text(x), noise
		if h, ok := x.(record); ok {
			ip = text(h["ip"])
			detail = strings.TrimSpace(strings.Join([]string{text(h["hostname"]), text(h["country_name"]), noise}, " "))
		}
		if a, err := netip.ParseAddr(ip); err == nil && PublicIP(a.String()) {
			next(KindIP, ip, "sandbox_host", detail)
		}
	})
	each(dig(network, "http"), "sandbox_http", func(x any) {
		if h, ok := x.(record); ok {
			next(KindURL, text(h["uri"]), "sandbox_http", strings.TrimSpace(text(h["method"])+" "+text(h["user-agent"])+" "+noise))
		}
	})
	each(m["signatures"], "sandbox_signature", func(x any) {
		if s, ok := x.(record); ok {
			next("attribute", text(s["name"]), "sandbox_signature", strings.TrimSpace("severity="+text(s["severity"])+" "+text(s["description"])))
		}
	})
	seen := map[string]bool{}
	each(m["ttps"], "sandbox_attack", func(x any) {
		t, _ := x.(record)
		for _, id := range append(texts(t["ttps"]), text(t["ttp"])) {
			if k, ok := FindTechnique(id); ok && !seen[k.ID] {
				seen[k.ID] = true
				next("attribute", k.ID, "sandbox_attack", k.Name+" · サンドボックスのシグネチャが付けた分類: "+text(t["signature"]))
			}
		}
	})
	r.processes(dig(m, "behavior", "processtree"), next, 0, new(int))
	for _, k := range []string{"executed_commands", "mutexes", "write_files", "write_keys", "created_services"} {
		each(dig(m, "behavior", "summary", k), "sandbox_"+k, func(x any) { next("attribute", text(x), "sandbox_"+k, file) })
	}
	configs := dig(m, "CAPE", "configs")
	if configs == nil {
		configs = m["configs"]
	}
	each(configs, "sandbox_config", func(x any) {
		if c, ok := x.(record); ok {
			for family := range c {
				if !strings.HasPrefix(family, "_") {
					next("attribute", family, "sandbox_family", "サンドボックスの設定抽出が付けた種類名。値は原本にある")
				}
			}
		}
	})
	if len(r.Facts) < 2 {
		return ErrInvalid
	}
	return nil
}

func (r *Run) processes(v any, next func(kind, value, relation, detail string), depth int, n *int) {
	list, _ := v.([]any)
	for _, x := range list {
		p, ok := x.(record)
		if !ok || depth > 20 {
			continue
		}
		if *n++; *n > sandboxList {
			r.Status = "partial"
			return
		}
		command := firstText(p, []string{"environ", "CommandLine"}, []string{"command_line"}, []string{"module_path"})
		next("attribute", text(p["name"]), "sandbox_process", fmt.Sprintf("pid=%s parent=%s depth=%d %s", text(p["pid"]), firstText(p, []string{"parent_id"}, []string{"ppid"}), depth, command))
		r.processes(p["children"], next, depth+1, n)
	}
}

// AboutSample reports whether a sandbox report is about a file of the case.
func AboutSample(r Run, t Target, samples []Sample) bool {
	return t.Kind == KindSHA256 && t.Value == r.Query || containsSample(samples, r.Query)
}

func containsSample(samples []Sample, sha string) bool {
	for _, x := range samples {
		if x.Hash == sha {
			return true
		}
	}
	return false
}
