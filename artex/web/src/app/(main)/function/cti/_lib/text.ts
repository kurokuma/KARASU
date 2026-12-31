import { locale, type TVars } from "@/i18n";

import type { HuntNote } from "./api";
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
  sample_capa: tc("capaの機能判定"),
  sandbox_report: tc("サンドボックスの報告書（CAPE・Cuckoo）"),
  capa_not_available: tc("capaを使えない環境のため未実施"),
  capa_failed: tc("capaの解析に失敗"),
  capa_timeout: tc("capaの解析が時間切れ"),
  page_feature: tc("ページの特徴"),
  trial_analyze: tc("Agentが再分析"),
  trial_verify: tc("Agentが再検証"),
  sent: tc("依頼済み"),
  sending: tc("送信中"),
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
  opendir: tc("取り込んだOpenDir一覧"),
  auto: tc("自動"),
  operator: tc("案件の作成者"),
  type_windows: "Windows",
  type_linux: "Linux",
  type_android: "Android",
  type_macos: "macOS",
  type_script: tc("スクリプト"),
  type_document: tc("文書"),
  type_archive: tc("書庫"),
  decision_adopt: tc("採用"),
  decision_skip: tc("見送り"),
  decision_hold: tc("保留"),
  left_shared_host: tc("多数の人が使う共有サービス"),
  left_reserved: tc("公開されていないIP"),
  left_known_case: tc("調査済みまたは調査中"),
  left_picked_before: tc("以前の候補から変化なし"),
  left_low: tc("優先度が基準未満"),
  left_same_make: tc("似た構成のホストを選定済み"),
  left_same_family: tc("同じ分類を2件選定済み"),
  left_rank: tc("上位5件に入らない"),
  playbook_draft: tc("下書き"),
  playbook_reviewed: tc("レビュー済み"),
  playbook_retired: tc("使用停止"),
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

// Why a host or a theme is proposed, what speaks against it and what to ask.
const HUNT_NOTES: Record<string, (v: { n: number; text: string }) => string> = {
  mixed: (v) => tc("{n}種類の環境向けのファイルが混在", v),
  files: (v) => tc("異なるファイルが{n}個", v),
  families: (v) => tc("掲載元が付けた名前が{n}種類ある", v),
  unnamed: () => tc("既報に分類名がない"),
  new: () => tc("48時間以内に初めて掲載"),
  crowd: (v) => tc("同じ構成のホストがほかに{n}件ある量産型", v),
  alike: (v) => tc("似た構成のホストがほかに{n}件", v),
  rare: () => tc("似た構成のホストがほかにない"),
  japan_phishing: () => tc("JPCERT/CCのフィッシングURL一覧に掲載"),
  japan_domain: () => tc(".jpドメイン"),
  japan_name: () => tc("ホスト名に日本の組織のドメインに似せた部分がある"),
  case_value: (v) => tc("過去の案件{n}件の証拠に同じ値がある", v),
  case_family: (v) => tc("過去の案件と同じ分類（{text}）", v),
  drop: () => tc("Spamhaus DROPの範囲内（優先度には加えない）"),
  changed: () => tc("以前の候補から、役割、分類、ファイルの種類のいずれかが増えた"),
  both_roles: () => tc("ファイルの配布とC2の両方で掲載"),
  tor: () => tc("Torの出口なので、利用者とサーバーの運用者は別の可能性がある"),
  ip_reuse: () => tc("IPは再割当てされるので、掲載時と今の利用者が違う可能性がある"),
  maybe_compromised: () => tc("正規のサイトが乗っ取られて置き場にされた可能性がある"),
  shared_hosting: () => tc("共有ホスティングの別の利用者による可能性がある"),
  dual_use: (v) => tc("{text}は許可を得た検査でも使われる", v),
  one_entry: () => tc("掲載が1件だけで、裏付けがない"),
  same_publisher: () => tc("複数の掲載元はどれもabuse.chの運営で、独立した裏付けではない"),
  low_confidence: (v) => tc("投稿者が付けた確度が{n}と低い", v),
  theme_reporting: () => tc("攻撃の増加ではなく、投稿や検出方法の変化を見ている可能性がある"),
  theme_japan_victims: () => tc("乗っ取られた日本のサイトの可能性があり、日本が標的とは限らない"),
  theme_same_name: () => tc("分類名が同じでも、別の攻撃者が使っている可能性がある"),
  theme_kit: () => tc("市販や公開のツールを使う、無関係な複数の攻撃者の可能性がある"),
  theme_kev_scope: () => tc("過去の案件や自組織との関係は確認していない"),
};

const HUNT_ASKS: Record<string, string> = {
  japan: tc("日本の組織や利用者が標的なのか、乗っ取られた側なのか"),
  both_roles: tc("配布とC2の両方に載っている理由と、運用者が同じか"),
  mixed: tc("複数の環境向けのファイルを置く目的と、想定される標的"),
  unnamed: tc("分類名のないファイルや通信が何か"),
  case: tc("過去の案件との共通点が、実際の関連を示すか"),
  alike: tc("似た構成のホストが同じ運用者のものか"),
  role: tc("このホストの役割と、関連するインフラ"),
  theme_japan: tc("日本に関係する掲載に、共通する手口や配布元があるか"),
  theme_past: tc("過去の案件と設定、証明書、配布元が共通するか"),
  theme_surge: tc("増加は1つの攻撃活動によるものか、多数の利用者によるものか"),
  theme_cluster: tc("置かれているファイルは何で、運用者は1者か"),
  theme_kev: tc("悪用した攻撃の配布元やC2が、手元のフィードにあるか"),
};

export function huntNote(n: HuntNote): string {
  const note = HUNT_NOTES[n.code];
  return note ? note({ n: n.n ?? 0, text: n.text ?? "" }) : n.code;
}

export function huntAsk(n: HuntNote): string {
  return HUNT_ASKS[n.code] ?? n.code;
}
