import { locale, type TVars } from "@/i18n";

import en from "./en.json";

// The threat-intelligence pages are written in Japanese first: the Japanese
// text is the key and en.json holds the English shown to every other locale.
// scripts/check-i18n.mjs checks that each literal tc() key has an entry.
const dict = en as Record<string, string>;

export const lang = locale === "ja" ? "ja" : "en";

export function tc(key: string, vars?: TVars): string {
  const s = lang === "ja" ? key : (dict[key] ?? key);
  return vars ? s.replace(/\{(\w+)\}/g, (m, name: string) => (name in vars ? String(vars[name]) : m)) : s;
}

const LABELS: Record<string, string> = {
  queued: tc("待機中"),
  running: tc("実行中"),
  stopped: tc("停止中"),
  complete: tc("完了"),
  partial: tc("一部未完了"),
  failed: tc("失敗"),
  cancelled: tc("取消済み"),
  success: tc("成功"),
  collect: tc("情報源を照会"),
  samples: tc("検体を解析"),
  pivot: tc("関連IPを照会"),
  feeds: tc("手元のフィードと照合"),
  analyze: tc("Agentが分析"),
  verify: tc("Agentが検証"),
  resolved: tc("予定した処理を完了"),
  time_budget: tc("時間の上限に到達"),
  call_budget: tc("照会回数の上限に到達"),
  sources_incomplete: tc("情報源の一部が失敗または未実施"),
  sample_incomplete: tc("検体解析が一部未完了"),
  agent_failed: tc("分析Agentが完了しなかった"),
  agent_skipped: tc("LLM未設定のため分析なし"),
  no_conclusion: tc("今回の結論が保存されなかった"),
  error: tc("内部エラー"),
  unmeasured: tc("未測定"),
  no_response: tc("今回は応答なし"),
  time_unknown: tc("観測時刻不明"),
  incomplete: tc("外部照合が未完了"),
  measurement_only: tc("実測のみ"),
  changed: tc("属性差分"),
  match: tc("一致"),
  outside: tc("時刻差あり"),
  pending: tc("未検証"),
  supported: tc("支持"),
  refuted: tc("反証"),
  held: tc("保留"),
  low: tc("低"),
  medium: tc("中"),
  high: tc("高"),
  no_record: tc("該当記録なし"),
  auth: tc("認証失敗"),
  forbidden: tc("契約範囲外または拒否"),
  rate_limit: tc("API制限"),
  quota: tc("無料枠の上限に到達"),
  unavailable: tc("情報源が応答不可"),
  network: tc("通信失敗"),
  format: tc("応答形式が不正"),
  too_large: tc("応答が大きすぎる"),
  ghidra_failed: tc("Ghidra解析に失敗"),
  ghidra_not_configured: tc("Ghidra未接続（静的解析のみ）"),
  approved_measurement_import: tc("許可済み実測"),
  sample_static: tc("検体の静的解析"),
  sample_download: tc("検体の取得"),
  not_supported: tc("情報源が対応していない値"),
  sample_not_found: tc("MalwareBazaarに検体がない"),
  archive: tc("検体の書庫を開けない"),
  isolation_required: tc("隔離した解析環境がない"),
  analyzer_unavailable: tc("隔離した解析環境が応答しない（次の調査で再試行）"),
  sample_ghidra: tc("Ghidra解析"),
  sample_yara: tc("YARA照合"),
  local_feeds: tc("手元のフィードとの照合"),
  feed_match: tc("フィードに掲載"),
  feed_same_host: tc("同じホストのURLが掲載"),
  feed_network: tc("掲載された範囲に含まれる"),
  exact: tc("値が一致"),
  host: tc("ホストが一致"),
  cidr: tc("IPの範囲"),
  range: tc("範囲に含まれる"),
  text: tc("語句"),
  case: tc("案件"),
  finding: tc("仮説"),
  sample: tc("検体"),
  fact: tc("証拠"),
  observation: tc("観測"),
  cve: "CVE",
  certificate_sha1: tc("証明書（SHA-1）"),
  http_404: tc("ファイルが見つからない"),
  feodo: "Feodo Tracker",
  sslbl: "SSLBL",
  kev: "CISA KEV",
  spamhaus_drop: "Spamhaus DROP",
  tor_exit: tc("Torの出口"),
  jpcert_phishing: "JPCERT/CC",
  yara_not_available: tc("YARAを使えない環境のため未照合"),
  yara_failed: tc("YARA照合に失敗"),
  yara_rule_error: tc("一部のYARAルールで照合に失敗"),
  yara_incomplete: tc("YARA照合が一部未完了"),
  unsupported_format: tc("対応していない形式"),
  unsupported_archive: tc("対応していない形式"),
  invalid_header: tc("ファイルの構造を読めない"),
  section_bounds: tc("ファイルの構造を読めない"),
  parser_error: tc("ファイルの構造を読めない"),
  invalid_archive: tc("ファイルの構造を読めない"),
  invalid_manifest: tc("ファイルの構造を読めない"),
  invalid_length: tc("ファイルの構造を読めない"),
  truncated: tc("ファイルの構造を読めない"),
  malware: tc("マルウェア名"),
  tlsh: tc("似たファイル（TLSH）"),
  imphash: tc("インポート表のハッシュ（imphash）"),
  config: tc("検体の設定値"),
  internetdb: "Shodan InternetDB",
  urlscan: "urlscan.io",
  urlhaus: "URLhaus",
  malwarebazaar: "MalwareBazaar",
  yaraify: "YARAify",
  shodan: "Shodan",
  censys: "Censys",
  virustotal: "VirusTotal",
  threatfox: "ThreatFox",
  rdap: "RDAP",
  crtsh: "crt.sh",
  agent: tc("分析Agent"),
  verifier: tc("検証Agent"),
  link: tc("関連あり"),
  unlink: tc("関連なし"),
  ip: "IP",
  domain: tc("ドメイン"),
  url: "URL",
  sha256: "SHA-256",
  certificate: tc("証明書"),
  section_hash: tc("セクションのハッシュ"),
  attribute: tc("属性"),
};

export function label(key: string): string {
  return LABELS[key] ?? key;
}

// What an operator without a contract needs to know about each source.
const NOTES: Record<string, string> = {
  internetdb: tc("開放ポートとホスト名。週1回更新、非商用は無料"),
  urlscan: tc("公開済みスキャン結果の検索だけ。直近30日分"),
  threatfox: tc("マルウェアのIOC。無料キー"),
  urlhaus: tc("マルウェア配布URL。無料キー"),
  malwarebazaar: tc("検体の分類とYARA。無料キー"),
  yaraify: tc("検体のYARA照合と展開結果。無料キー"),
  virustotal: tc("検出結果と関連。無料枠は非商用"),
  censys: tc("ポートと証明書。無料枠は対象だけを照会"),
  shodan: tc("ポートとバナー"),
  rdap: tc("登録情報"),
  crtsh: tc("証明書の発行履歴"),
};

export function note(source: string): string {
  return NOTES[source] ?? "";
}

const FEED_NOTES: Record<string, string> = {
  threatfox: tc("マルウェアのIOC。直近7日分から蓄積"),
  urlhaus: tc("マルウェア配布URL。新着最大1000件ずつ"),
  malwarebazaar: tc("検体のハッシュと分類。直近1時間分ずつ"),
  feodo: tc("ボットネットのC2サーバー"),
  sslbl: tc("C2サーバーの証明書"),
  kev: tc("悪用が確認された脆弱性"),
  spamhaus_drop: tc("乗っ取りや悪用目的のIP範囲"),
  tor_exit: tc("Torの出口。悪性の証拠ではない"),
  jpcert_phishing: tc("日本向けを中心としたフィッシングURL。利用条件の明記がないため初期状態は無効"),
};

export function feedNote(key: string): string {
  return FEED_NOTES[key] ?? "";
}

export const PERIODS = { hour: tc("今の1時間"), day: tc("今日"), month: tc("今月") };
