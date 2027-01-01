import { ApiError, apiFetch, errorMessage } from "@/lib/api-fetch";

export interface Budget {
  minutes: number;
  calls: number;
  depth: number;
  turns: number;
  loops: number;
}

export interface Lead {
  id: string;
  author?: string;
  round: number;
  loop: number;
  question: string;
  why: string;
  values: string[];
  status: string;
  answer?: string;
  refs: Ref[];
  from?: string[];
  basis?: Ref[];
  runs?: string[];
  note?: string;
}

export interface AssetHit {
  match: string;
  type: string;
  asset: string;
  company?: string;
  feed: string;
  kind: string;
  value: string;
  name?: string;
  detail?: string;
  first: string;
  present: boolean;
}

export interface AssetCase {
  case: string;
  question: string;
  value: string;
  relation: string;
  detail: string;
  at: string;
}

export interface CtiCase {
  id: string;
  parent?: string;
  branch?: string;
  question: string;
  target: { kind: string; raw: string; value: string; unicode?: string };
  status: string;
  stage: string;
  reason: string;
  sources: string[];
  window: number;
  budget: Budget;
  analyze: boolean;
  share_private: boolean;
  fetch_sample?: boolean;
  playbook?: string;
  schedule: string;
  due_at?: string;
  round: number;
  calls: number;
  spent_seconds: number;
  last_change?: string;
  conclusion?: string;
  concluded_round?: number;
  concluded_at?: string;
  conclusion_refs?: Ref[];
  agent_error?: string;
  keep?: boolean;
  leads?: Lead[];
  trial?: string;
  trials?: { id: string; at: string; until: string; status: string; conclusion?: string; refs?: Ref[] }[];
  created: string;
  updated: string;
}

export interface Ref {
  run: string;
  line: number;
}

export interface Fact {
  line: number;
  kind: string;
  value: string;
  relation: string;
  observed?: string;
  detail?: string;
}

export interface Observation {
  line: number;
  ip: string;
  transport: string;
  port: number;
  observed?: string;
  result: string;
  service?: string;
  certificate?: string;
  host?: string;
  original?: string;
  translation_ja?: string;
}

export interface Run {
  id: string;
  source: string;
  query: string;
  name?: string;
  hash: string;
  status: string;
  reason?: string;
  round: number;
  imported: boolean;
  private: boolean;
  valid: boolean;
  collected: string;
  created: string;
  coverage: { scope?: string; completion?: string; site?: string; gaps?: string };
  errors?: { line: number; code: string }[];
  rows?: Observation[];
  facts?: Fact[];
  row_count: number;
  fact_count: number;
}

export interface Diff {
  ip: string;
  transport: string;
  port: number;
  state: string;
  delta_hours?: number;
  hits: (Observation & { run: string; source: string })[];
}

export interface Finding {
  id: string;
  previous?: string;
  statement: string;
  alternative: string;
  state: string;
  confidence: string;
  rationale: string;
  open: string;
  japan: boolean;
  author: string;
  support: Ref[];
  against: Ref[];
  techniques?: string[];
  trial?: string;
  created: string;
}

export interface Technique {
  id: string;
  name: string;
  tactics: string[];
  url: string;
  description?: string;
}

export interface RuleFiles {
  available: boolean;
  checking: string;
  check_failed: string;
  files: {
    id: string;
    name: string;
    rules: number;
    size: number;
    enabled: boolean;
    created: string;
    clean?: {
      at: string;
      files: number;
      listed: number;
      truncated: boolean;
      formats: Record<string, number>;
      matches: { rule: string; count: number; examples: string[] }[];
      errors?: string[];
    };
  }[];
}

interface SampleSide {
  sha256: string;
  name: string;
  size: number;
  format: string;
  status: string;
  reason?: string;
}

export interface SampleDiff {
  a: SampleSide;
  b: SampleSide;
  status: string;
  reasons?: string[];
  distance?: number;
  same: Record<string, number>;
  changes: { group: string; name: string; state: string; a?: string; b?: string }[];
  skipped?: string[];
  cut?: string[];
}

export interface Approval {
  id: string;
  name: string;
  assets: string[];
  ports: string;
  from: string;
  until: string;
  approver: string;
  note?: string;
  revoked_at?: string;
  revoked_by?: string;
}

export interface ObserveRequest {
  id: string;
  approval: string;
  approval_name: string;
  asset: string;
  ports: string;
  requester: string;
  status: string;
  detail?: string;
  created: string;
}

export interface Retention {
  days: number;
  asked: number;
  choices: number[];
  due: { id: string; question: string; updated: string }[];
}

export interface Notify {
  channel: number;
  channels: { id: number; name: string; kind: string }[];
  enabled: boolean;
  link: boolean;
}

export interface Metrics {
  cases: number;
  refs: number;
  resolved: number;
  linked: number;
  unlinked: number;
  analyzed: number;
  tokens: number | null;
  lookups: number | null;
  seconds: number | null;
  reviewed: number;
  hours: number | null;
}

export interface Feed {
  key: string;
  name: string;
  home: string;
  current: boolean;
  enabled: boolean;
  needs_key: boolean;
  hours: number;
  ready: boolean;
  due: string;
  tried?: string;
  done?: string;
  status: string;
  note?: string;
  items: number;
  present: number;
}

export interface FeedMatch {
  feed: string;
  match: string;
  kind: string;
  value: string;
  name?: string;
  detail?: string;
  seen?: string;
  first: string;
  last: string;
  present: boolean;
  total: number;
}

export interface SearchResult {
  kind: string;
  value: string;
  cases: {
    id: string;
    question: string;
    target: string;
    status: string;
    updated: string;
    total: number;
    places: {
      where: string;
      kind?: string;
      value: string;
      relation?: string;
      source?: string;
      run?: string;
      line?: number;
      detail?: string;
      distance?: number;
      seen?: string;
    }[];
  }[];
  feeds: FeedMatch[];
  more: boolean;
}

export interface FeedNews {
  case: string;
  question: string;
  kind: string;
  value: string;
  feed: string;
  name?: string;
  listed: string;
  first: string;
}

export interface HuntNote {
  code: string;
  n?: number;
  text?: string;
  points?: number;
}

export interface HuntHost {
  host: string;
  kind: string;
  question?: string;
  files: number;
  types: string[];
  labels: string[];
  tags: string[];
  feeds: string[];
  c2: boolean;
  entries: number;
  older: number;
  first: string;
  last: string;
  examples: string[];
  alike: number;
  like: string[];
  cases: string[];
  priority: number;
  certainty: string;
  japan: boolean;
  reasons: HuntNote[];
  against: HuntNote[];
  ask: HuntNote[];
  left?: string;
}

export interface Theme {
  code: string;
  text?: string;
  n: number;
  before: number;
  hosts: string[];
  cases: string[];
  feeds: string[];
  japan: number;
  against: HuntNote[];
  ask: HuntNote[];
}

export interface Hunt {
  daily: boolean;
  auto: number;
  imported: number;
  runs: {
    id: string;
    trigger: string;
    at: string;
    entries: number;
    hosts: number;
    picks: HuntHost[];
    runners: HuntHost[];
    left: Record<string, number>;
    themes: Theme[];
    decisions: { host: string; decision: string; reviewer: string; reason?: string; case?: string; created: string }[];
  }[];
}

interface HuntScore {
  picks: number;
  adopted: number;
  confirmed: number;
  hours: number;
}

export interface HuntReplay {
  basis: string;
  days: { at: string; entries: number; picks: string[] }[];
  rules: HuntScore;
  newest: HuntScore;
  cut: boolean;
}

export interface Playbook {
  id: string;
  previous?: string;
  case: string;
  kind: string;
  status: string;
  title: string;
  body: string;
  author: string;
  created: string;
}

export interface CaseDetail extends CtiCase {
  runs: Run[];
  diffs: Diff[];
  diff_total: number;
  findings: Finding[];
  samples: { id: string; hash: string; name: string; size: number; status: string; reason?: string; created: string }[];
  related: {
    id: string;
    question: string;
    target: string;
    decision?: string;
    shared: { kind: string; value: string; cases: number; distance?: number; first?: string; last?: string }[];
  }[];
  similar: { a: string; b: string; distance: number }[];
  techniques: Record<string, Technique>;
  reviews: { id: string; other: string; decision: string; reviewer: string; reason: string; created: string }[];
  audit: { action: string; detail?: string; created: string }[];
  conversations: { id: number; phase: string; created: string }[];
  observe: ObserveRequest[];
  trial_findings: Finding[];
  gaps: string[];
  tokens: number;
}

export interface CtiSettings {
  sources: {
    key: string;
    name: string;
    kinds: string[];
    ports: boolean;
    optional: boolean;
    needs_key: boolean;
    configured: boolean;
    plans: boolean;
    key_from: string;
    plan: "free" | "paid";
    quotas: { period: "hour" | "day" | "month"; limit: number; used: number }[];
  }[];
  censys_organization: string;
  source_url: string;
  ghidra: boolean;
  analyzer: "isolated" | "local" | "down";
  capa: boolean;
  sample_fetch: boolean;
  llm: boolean;
  default_budget: Budget;
}

async function send(path: string, init?: RequestInit): Promise<Response> {
  const r = await apiFetch(`/cti${path}`, init);
  if (!r.ok) throw new ApiError(await errorMessage(r, `${r.status}`), r.status);
  return r;
}

async function json<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const form = body instanceof FormData;
  const text = body === undefined ? undefined : JSON.stringify(body);
  const r = await send(path, {
    method,
    body: form ? body : text,
    headers: form || body === undefined ? undefined : { "Content-Type": "application/json" },
  });
  return (await r.json()) as T;
}

const at = (id: string, rest = "") => `/cases/${encodeURIComponent(id)}${rest}`;

export const cti = {
  settings: () => json<CtiSettings>("/settings"),
  saveSettings: (v: { keys?: Record<string, string>; plans?: Record<string, string>; censys_organization?: string }) =>
    json<CtiSettings>("/settings", "PUT", v),
  rules: () => json<RuleFiles>("/yara"),
  addRules: (f: FormData) => json("/yara", "POST", f),
  enableRules: (id: string, enabled: boolean) => json(`/yara/${encodeURIComponent(id)}`, "PATCH", { enabled }),
  deleteRules: (id: string) => json(`/yara/${encodeURIComponent(id)}`, "DELETE"),
  checkRules: (id: string) => json(`/yara/${encodeURIComponent(id)}/check`, "POST"),
  compare: (a: string, b: string) => json<SampleDiff>(`/samples/compare?a=${a}&b=${b}`),
  metrics: () => json<Metrics>("/metrics"),
  retention: (days?: number) => json<Retention>(`/retention${days === undefined ? "" : `?days=${days}`}`),
  setRetention: (days: number) => json<Retention>("/retention", "PUT", { days }),
  notify: () => json<Notify>("/notify"),
  setNotify: (channel: number) => json<Notify>("/notify", "PUT", { channel }),
  approvals: () => json<{ observer: boolean; approvals: Approval[] }>("/approvals"),
  addApproval: (v: object) => json<Approval>("/approvals", "POST", v),
  revokeApproval: (id: string, by: string) => json(`/approvals/${encodeURIComponent(id)}/revoke`, "POST", { by }),
  feeds: () => json<{ feeds: Feed[] }>("/feeds").then((v) => v.feeds),
  feedNews: () => json<{ news: FeedNews[] }>("/feeds/news").then((v) => v.news),
  enableFeed: (key: string, enabled: boolean) => json(`/feeds/${encodeURIComponent(key)}`, "PATCH", { enabled }),
  refreshFeed: (key: string) => json(`/feeds/${encodeURIComponent(key)}/refresh`, "POST"),
  assets: () => json<{ registered: number; hits: AssetHit[]; cases: AssetCase[] }>("/assets"),
  search: (q: string) => json<SearchResult>(`/search?q=${encodeURIComponent(q)}`),
  hunt: () => json<Hunt>("/hunt"),
  setHunt: (v: { daily?: boolean; auto?: number }) => json<Hunt>("/hunt", "PUT", v),
  runHunt: () => json("/hunt/run", "POST"),
  decideHunt: (id: string, v: object) => json(`/hunt/${encodeURIComponent(id)}/decisions`, "POST", v),
  importHunt: (file: File) => {
    const f = new FormData();
    f.set("file", file);
    return json<{ items: number; error_count: number }>("/hunt/imports", "POST", f);
  },
  replayHunt: (days: number, basis: string) => json<HuntReplay>(`/hunt/replay?days=${days}&basis=${basis}`),
  playbooks: () => json<{ playbooks: Playbook[] }>("/playbooks").then((v) => v.playbooks),
  savePlaybook: (id: string, v: object) => json<Playbook>(`/playbooks/${encodeURIComponent(id)}`, "POST", v),
  draftPlaybook: (id: string) => json<Playbook>(at(id, "/playbook"), "POST"),
  attack: (q: string) =>
    json<{ techniques: Technique[] }>(`/attack?q=${encodeURIComponent(q)}`).then((v) => v.techniques),
  cases: () => json<{ cases: CtiCase[] }>("/cases").then((v) => v.cases),
  create: (v: object, sample?: File | null) => {
    if (!sample) return json<CtiCase>("/cases", "POST", v);
    const f = new FormData();
    f.set("case", JSON.stringify(v));
    f.set("file", sample);
    return json<CtiCase>("/cases", "POST", f);
  },
  get: (id: string) => json<CaseDetail>(at(id)),
  remove: (id: string) => json<{ left: string[] }>(at(id), "DELETE"),
  trial: (id: string) => json<CtiCase>(at(id, "/trial"), "POST"),
  observe: (id: string, v: object) => json<ObserveRequest>(at(id, "/observe"), "POST", v),
  patch: (id: string, v: object) => json<CtiCase>(at(id), "PATCH", v),
  act: (id: string, action: string) => json<CtiCase>(at(id, "/action"), "POST", { action }),
  importFile: (id: string, f: FormData) =>
    json<{
      added: boolean;
      observations: number;
      facts: number;
      error_count: number;
      errors: { line: number; code: string }[] | null;
    }>(at(id, "/imports"), "POST", f),
  sample: (id: string, f: FormData) => json<{ added: boolean }>(at(id, "/samples"), "POST", f),
  finding: (id: string, v: object) => json<Finding>(at(id, "/findings"), "POST", v),
  askLead: (id: string, v: object) => json<Lead>(at(id, "/leads"), "POST", v),
  patchLead: (id: string, lead: string, v: object) => json(at(id, `/leads/${lead}`), "PATCH", v),
  review: (id: string, v: object) => json(at(id, "/reviews"), "POST", v),
  run: (id: string, run: string, offset: number) =>
    json<{ run: Run; row_count: number; fact_count: number; page: number }>(at(id, `/runs/${run}?offset=${offset}`)),
  replay: (id: string, run: string) =>
    json<{ rule: string; at: string; window: number; evidence: string[]; diffs: Diff[] }>(
      at(id, `/runs/${run}/replay`),
    ),
  report: (id: string, query: string) => send(at(id, `/report?${query}`)).then((r) => r.text()),
  download: async (id: string, path: string) => {
    const r = await send(at(id, path));
    const name = /filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") ?? "")?.[1] ?? "download";
    const url = URL.createObjectURL(await r.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  },
};
