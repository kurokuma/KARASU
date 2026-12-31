"""Match one file against YARA rules. Run by the server as a separate, limited
process: it reads everything from standard input and writes JSON to standard
output. The file is never written to disk and never run."""

import json
import sys

try:
    import resource

    gib = 1 << 30
    for name, value in (("RLIMIT_AS", 3 * gib), ("RLIMIT_CPU", 280), ("RLIMIT_FSIZE", 0), ("RLIMIT_CORE", 0)):
        limit = getattr(resource, name)
        hard = resource.getrlimit(limit)[1]
        if hard != resource.RLIM_INFINITY:
            value = min(value, hard)
        resource.setrlimit(limit, (value, value))
except ImportError:  # not a Unix system
    pass

import yara

MAX_MATCHES, MAX_STRINGS = 500, 20


def short(value, size=300):
    return value[:size] if isinstance(value, str) else value


def describe(name, match):
    strings, total = [], 0
    for item in match.strings:
        for hit in item.instances:
            total += 1
            if len(strings) < MAX_STRINGS:
                strings.append({"id": item.identifier, "offset": hit.offset, "length": hit.matched_length, "data": bytes(hit.matched_data[:48]).hex()})
    return {
        "file": name,
        "rule": match.rule,
        "tags": [short(t) for t in match.tags[:20]],
        "meta": {short(str(k)): short(v) for k, v in list(match.meta.items())[:30]},
        "strings": strings,
        "string_count": total,
    }


def imphash(data):
    """pe.imphash() of YARA agrees with pefile, ordinals included."""
    found = []
    rules = yara.compile(source='import "pe" import "console" rule r { condition: pe.is_pe and console.log(pe.imphash()) }')
    rules.match(data=data, timeout=30, console_callback=found.append)
    return found[0] if found else ""


def main():
    head = json.loads(sys.stdin.buffer.readline())
    data = sys.stdin.buffer.read()
    out = {"yara": yara.YARA_VERSION, "files": [], "matches": [], "truncated": False}
    if head.get("scan"):
        try:
            out["imphash"] = imphash(data)
        except yara.Error as e:
            out["imphash_error"] = short(str(e))
    for item in head["rules"]:
        info = {"name": item["name"], "rules": 0}
        out["files"].append(info)
        try:
            # includes=False: a rule file must not read files of the server.
            rules = yara.compile(source=item["body"], includes=False)
            info["rules"] = sum(1 for _ in rules)
            if not head.get("scan"):
                continue
            for match in rules.match(data=data, timeout=60):
                if len(out["matches"]) >= MAX_MATCHES:
                    out["truncated"] = True
                    break
                out["matches"].append(describe(item["name"], match))
        except (yara.Error, UnicodeError, MemoryError) as e:
            info["error"] = short(str(e) or type(e).__name__)
    json.dump(out, sys.stdout)


main()
