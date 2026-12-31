"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";

import { type CtiSettings, cti, type HuntHost, type HuntNote, type HuntReplay, type Theme } from "../_lib/api";
import { huntAsk, huntNote, label, tc } from "../_lib/text";
import { type CaseStart, Check, NewCase } from "./new-case";
import { LoadError, Nothing, Time, useAction } from "./shared";

export function HuntPanel({ settings, open }: { settings: CtiSettings; open: (id: string) => void }) {
  const q = useQuery({ queryKey: ["cti", "hunt"], queryFn: cti.hunt, refetchInterval: 60_000 });
  const { busy, run } = useAction();
  const [start, setStart] = React.useState<CaseStart | null>(null);
  if (q.error) return <LoadError error={q.error} />;
  if (!q.data) return <Nothing>{tc("読み込み中")}</Nothing>;
  const { runs, daily, auto } = q.data;
  const [now, ...older] = runs;
  const decided = (id: string, host: string) =>
    runs.some((r) => r.id === id && r.decisions.some((d) => d.host === host && d.decision !== "hold"));
  // Picks of earlier runs that nobody has decided on. The newest run wins.
  const seen = new Set(now?.picks.map((p) => p.host));
  const waiting = older.flatMap((r) =>
    r.picks
      .filter((p) => !decided(r.id, p.host) && !seen.has(p.host) && seen.add(p.host))
      .map((p) => ({ run: r.id, at: r.at, pick: p })),
  );
  const choose = (hunt: string, p: HuntHost) =>
    setStart({ question: p.question ?? "", target: p.host, hunt, hunt_host: p.host });
  const last = (id: string, host: string) => runs.find((r) => r.id === id)?.decisions.findLast((d) => d.host === host);

  return (
    <div className="space-y-4">
      <Card>
        <CardContent className="flex flex-wrap items-center gap-x-6 gap-y-3 text-sm">
          <div className="mr-auto max-w-2xl text-muted-foreground">
            {tc(
              "取り込んだ公開フィードと過去の案件から、次に調べる候補を最大5件選びます。規則だけで選び、LLMも外部への照会も使いません。",
            )}
          </div>
          <Check
            checked={daily}
            disabled={busy}
            onChange={(v) => void run(() => cti.setHunt({ daily: v }), tc("保存しました"))}
          >
            {tc("毎朝6時（日本時間）に選ぶ")}
          </Check>
          <span className="flex items-center gap-2">
            {tc("自動で調査を始める件数")}
            <NativeSelect
              size="sm"
              aria-label={tc("自動で調査を始める件数")}
              value={String(auto)}
              disabled={busy || !daily}
              onChange={(e) => {
                const n = Number(e.target.value);
                void run(() => cti.setHunt({ auto: n }), tc("保存しました"));
              }}
            >
              {[0, 1, 2, 3, 4, 5].map((n) => (
                <NativeSelectOption key={n} value={String(n)}>
                  {n === 0 ? tc("始めない") : tc("上位{n}件", { n })}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </span>
          <Button size="sm" disabled={busy} onClick={() => void run(cti.runHunt, tc("候補を選び直しました"))}>
            {tc("今すぐ選ぶ")}
          </Button>
          {auto > 0 && (
            <p className="w-full text-xs">
              {tc("自動で始めた案件は、Agentの分析にLLMのトークンを使います。件数は毎朝の選定だけに適用します。")}
            </p>
          )}
        </CardContent>
      </Card>

      {!now && <Nothing>{tc("まだ選定していません")}</Nothing>}
      {now && (
        <>
          <p className="text-muted-foreground text-sm">
            <Time value={now.at} /> · {tc("{entries}件の掲載を{hosts}ホストにまとめて選定", counts(now))}
          </p>
          {now.picks.length === 0 && <Nothing>{tc("基準に達した新しい候補はありません")}</Nothing>}
          {now.picks.map((p, i) => (
            <Pick
              key={`${now.id} ${p.host}`}
              rank={i + 1}
              pick={p}
              hunt={now.id}
              decision={last(now.id, p.host)}
              adopt={() => choose(now.id, p)}
              open={open}
            />
          ))}
          <Themes list={now.themes} open={open} start={setStart} />
          {waiting.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle>
                  {tc("以前の候補で判断していないもの")} ({waiting.length})
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {waiting.map((w) => (
                  <Pick
                    key={`${w.run} ${w.pick.host}`}
                    pick={w.pick}
                    hunt={w.run}
                    decision={last(w.run, w.pick.host)}
                    adopt={() => choose(w.run, w.pick)}
                    open={open}
                  />
                ))}
              </CardContent>
            </Card>
          )}
          <Card>
            <CardHeader>
              <CardTitle>{tc("選ばなかったもの")}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3 text-sm">
              <div className="flex flex-wrap gap-2">
                {Object.entries(now.left).map(([code, n]) => (
                  <Badge key={code} variant="outline">
                    {label(`left_${code}`)}: {n}
                  </Badge>
                ))}
              </div>
              <details>
                <summary className="cursor-pointer">{tc("優先度が高い順に{n}件", { n: now.runners.length })}</summary>
                <div className="mt-2 space-y-1">
                  {now.runners.map((h) => (
                    <div key={h.host} className="flex flex-wrap items-baseline gap-x-3">
                      <span className="w-8 text-right tabular-nums">{h.priority}</span>
                      <span className="break-all font-mono text-xs">{h.host}</span>
                      <span className="text-muted-foreground text-xs">{h.labels.join(", ")}</span>
                      <span className="ml-auto text-xs">{label(`left_${h.left}`)}</span>
                    </div>
                  ))}
                </div>
              </details>
            </CardContent>
          </Card>
        </>
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        <ImportCard total={q.data.imported} />
        <ReplayCard />
      </div>
      {start && (
        <NewCase
          settings={settings}
          start={start}
          onClose={() => setStart(null)}
          onCreated={(c) => {
            setStart(null);
            open(c.id);
          }}
        />
      )}
    </div>
  );
}

const counts = (r: { entries: number; hosts: number }) => ({
  entries: r.entries.toLocaleString(),
  hosts: r.hosts.toLocaleString(),
});

function Notes({
  title,
  list,
  points,
  words = huntNote,
}: {
  title: string;
  list: HuntNote[];
  points?: boolean;
  words?: (n: HuntNote) => string;
}) {
  if (list.length === 0) return null;
  return (
    <div>
      <div className="mb-1 text-muted-foreground text-xs">{title}</div>
      <ul className="list-disc space-y-0.5 pl-5">
        {list.map((n) => (
          <li key={`${n.code} ${n.text ?? ""}`}>
            {words(n)}
            {points && n.points ? (
              <span className="ml-1 text-muted-foreground text-xs tabular-nums">
                {n.points > 0 ? `+${n.points}` : n.points}
              </span>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

function CaseLinks({ ids, open }: { ids: string[]; open: (id: string) => void }) {
  return ids.map((id, i) => (
    <Button key={id} size="xs" variant="outline" onClick={() => open(id)}>
      {tc("過去案件{n}", { n: i + 1 })}
    </Button>
  ));
}

function Pick({
  rank,
  pick: p,
  hunt,
  decision,
  adopt,
  open,
}: {
  rank?: number;
  pick: HuntHost;
  hunt: string;
  decision?: { decision: string; reviewer: string; reason?: string; case?: string };
  adopt: () => void;
  open: (id: string) => void;
}) {
  const { busy, run } = useAction();
  const [asking, setAsking] = React.useState(false);
  const [reviewer, setReviewer] = React.useState("");
  const [reason, setReason] = React.useState("");
  const decide = (d: string) =>
    run(() => cti.decideHunt(hunt, { host: p.host, decision: d, reviewer, reason }), tc("保存しました")).then(
      (ok) => ok && setAsking(false),
    );
  const final = decision && decision.decision !== "hold";
  return (
    <Card>
      <CardContent className="space-y-3 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          {rank && <span className="font-semibold text-lg tabular-nums">{rank}</span>}
          <span className="break-all font-mono">{p.host}</span>
          <Badge>
            {tc("優先度")} {p.priority}
          </Badge>
          <Badge variant="secondary">
            {tc("悪性の確からしさ")}: {label(p.certainty)}
          </Badge>
          {p.japan && <Badge variant="outline">{tc("日本に関係")}</Badge>}
          <span className="ml-auto flex gap-2">
            {decision && (
              <span className="self-center text-muted-foreground text-xs">
                {label(`decision_${decision.decision}`)} · {label(decision.reviewer)} {decision.reason}
              </span>
            )}
            {decision?.case && (
              <Button size="sm" variant="outline" onClick={() => open(decision.case ?? "")}>
                {tc("案件を開く")}
              </Button>
            )}
            {!final && (
              <>
                <Button size="sm" onClick={adopt}>
                  {tc("この候補を調べる")}
                </Button>
                <Button size="sm" variant="outline" onClick={() => setAsking(!asking)}>
                  {tc("見送る・保留する")}
                </Button>
              </>
            )}
          </span>
        </div>
        {asking && (
          <div className="flex flex-wrap gap-2">
            <Input
              className="w-40"
              aria-label={tc("判断した人")}
              placeholder={tc("判断した人")}
              value={reviewer}
              maxLength={100}
              onChange={(e) => setReviewer(e.target.value)}
            />
            <Input
              className="min-w-60 flex-1"
              aria-label={tc("理由")}
              placeholder={tc("理由")}
              value={reason}
              maxLength={1000}
              onChange={(e) => setReason(e.target.value)}
            />
            {["skip", "hold"].map((d) => (
              <Button
                key={d}
                variant="outline"
                disabled={busy || !reviewer.trim() || !reason.trim()}
                onClick={() => void decide(d)}
              >
                {label(`decision_${d}`)}
              </Button>
            ))}
          </div>
        )}
        <div className="grid gap-3 md:grid-cols-3">
          <Notes title={tc("選んだ理由")} list={p.reasons} points />
          <Notes title={tc("反証・別の説明")} list={p.against} />
          <Notes title={tc("調べて解消したい問い")} list={p.ask} words={huntAsk} />
        </div>
        <div className="space-y-1 text-xs">
          <div>
            {tc("既報")}: {p.feeds.map(label).join(", ")} ·{" "}
            {p.labels.length > 0 ? p.labels.join(", ") : tc("分類名なし")} ·{" "}
            {tc("7日以内{n}件、それ以前{old}件", { n: p.entries, old: p.older })}
            {p.tags.length > 0 && ` · ${tc("タグ")}: ${p.tags.join(", ")}`}
          </div>
          <div>
            {tc("掲載")}: <Time value={p.first} /> – <Time value={p.last} />
            {p.types.length > 0 && ` · ${p.types.map((t) => label(`type_${t}`)).join(", ")}`}
          </div>
          {p.like.length > 0 && (
            <div className="break-all">
              {tc("似た構成のホスト")} ({p.alike}): <span className="font-mono">{p.like.join(", ")}</span>
            </div>
          )}
          <div className="break-all font-mono text-muted-foreground">
            {p.examples.map((x) => (
              <div key={x}>{x.replace(/^http/, "hxxp")}</div>
            ))}
          </div>
          <CaseLinks ids={p.cases} open={open} />
        </div>
      </CardContent>
    </Card>
  );
}

function themeTitle(t: Theme): string {
  const v = { name: t.text ?? "", n: t.n, before: t.before };
  switch (t.code) {
    case "surge":
      return tc("{name}の新しいホストが48時間で{n}件（それ以前の水準は{before}件）", v);
    case "cluster":
      return tc("分類名のない{n}ホストが同じ構成のファイルを配布（{name}）", v);
    case "japan":
      return tc("日本に関係する掲載が7日間で{n}ホスト", v);
    case "past_family":
      return tc("過去の案件で扱った{name}の新しいホストが48時間で{n}件", v);
    case "kev":
      return tc("悪用が確認された脆弱性が7日間で{n}件追加（{name}）", v);
  }
  return t.code;
}

function Themes({ list, open, start }: { list: Theme[]; open: (id: string) => void; start: (s: CaseStart) => void }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("調査テーマの候補")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        {list.length === 0 && <Nothing>{tc("目立った傾向はありません")}</Nothing>}
        {list.map((t) => {
          const title = themeTitle(t);
          return (
            <div key={`${t.code} ${t.text}`} className="space-y-2 rounded-md border p-3">
              <div className="font-medium">{title}</div>
              <div className="grid gap-3 md:grid-cols-2">
                <Notes title={tc("次に検証すべき問い")} list={t.ask} words={huntAsk} />
                <Notes title={tc("反証・別の説明")} list={t.against} />
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-muted-foreground">
                  {tc("既報")}: {t.feeds.map(label).join(", ")} ·{" "}
                  {t.cases.length > 0 ? tc("過去案件{n}件", { n: t.cases.length }) : tc("過去案件なし")} ·{" "}
                  {t.japan > 0 ? tc("日本に関係{n}件", { n: t.japan }) : tc("日本に関係する証拠なし")}
                </span>
                {t.hosts.map((h) => (
                  <Button
                    key={h}
                    size="xs"
                    variant="outline"
                    className="font-mono"
                    title={tc("このホストを起点に調べる")}
                    onClick={() =>
                      start({
                        target: h,
                        question: `${title}。${t.ask.map(huntAsk).join("、")}`,
                      })
                    }
                  >
                    {h}
                  </Button>
                ))}
                <CaseLinks ids={t.cases.slice(0, 5)} open={open} />
              </div>
            </div>
          );
        })}
        <p className="text-muted-foreground text-xs">
          {tc(
            "既報は、取り込んだフィードと過去の案件の範囲だけです。ここにないことは、公開されていないことを意味しません。",
          )}
        </p>
      </CardContent>
    </Card>
  );
}

function ImportCard({ total }: { total: number }) {
  const { busy, run } = useAction();
  const [file, setFile] = React.useState<File | null>(null);
  const [result, setResult] = React.useState("");
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("OpenDir一覧の取込")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          {tc(
            "取得済みの公開ディレクトリの一覧を、選定の材料に加えます。1行1URL、url列のあるCSV、JSON、JSON Linesに対応します。URLには接続しません。",
          )}
        </p>
        <Input type="file" aria-label={tc("一覧のファイル")} onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        <Button
          size="sm"
          disabled={busy || !file}
          onClick={() =>
            void run(async () => {
              if (!file) return;
              const r = await cti.importHunt(file);
              setResult(tc("{n}件を取り込み、{bad}行を読めませんでした", { n: r.items, bad: r.error_count }));
            })
          }
        >
          {tc("取り込む")}
        </Button>
        <p className="text-xs">
          {result} {tc("保存済み{n}件", { n: total })}
        </p>
      </CardContent>
    </Card>
  );
}

function ReplayCard() {
  const { busy, run } = useAction();
  const [basis, setBasis] = React.useState("import");
  const [r, setResult] = React.useState<HuntReplay | null>(null);
  const share = (n: number, of: number) => (of ? `${n} / ${of} (${Math.round((100 * n) / of)}%)` : "—");
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("選定の評価")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          {tc(
            "過去14日を1日ずつ再生し、その時点で手元になかった情報を除いて選び直します。新しい順に5件選んだ場合と比べます。",
          )}
        </p>
        <div className="flex flex-wrap gap-2">
          <NativeSelect
            size="sm"
            aria-label={tc("手元にあったとみなす時刻")}
            value={basis}
            onChange={(e) => setBasis(e.target.value)}
          >
            <NativeSelectOption value="import">{tc("取り込んだ時刻で判定（正確）")}</NativeSelectOption>
            <NativeSelectOption value="seen">{tc("配布元の掲載時刻で判定（推定）")}</NativeSelectOption>
          </NativeSelect>
          <Button
            size="sm"
            variant="outline"
            disabled={busy}
            onClick={() => void run(async () => setResult(await cti.replayHunt(14, basis)))}
          >
            {tc("評価する")}
          </Button>
        </div>
        {r && r.days.length === 0 && (
          <p>{tc("この条件で再生できる日がありません。取込を始めた翌日から評価できます。")}</p>
        )}
        {r && r.days.length > 0 && (
          <table className="w-full text-left text-xs">
            <thead>
              <tr>
                <th className="py-1">{tc("{n}日分", { n: r.days.length })}</th>
                <th>{tc("この規則")}</th>
                <th>{tc("新しい順")}</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td className="py-1">{tc("案件になった割合")}</td>
                <td>{share(r.rules.adopted, r.rules.picks)}</td>
                <td>{share(r.newest.adopted, r.newest.picks)}</td>
              </tr>
              <tr>
                <td className="py-1">{tc("後から別の掲載や分類名が付いた割合")}</td>
                <td>{share(r.rules.confirmed, r.rules.picks)}</td>
                <td>{share(r.newest.confirmed, r.newest.picks)}</td>
              </tr>
              <tr>
                <td className="py-1">{tc("最初の掲載から候補になるまで（中央値）")}</td>
                <td>{tc("{n}時間", { n: Math.round(r.rules.hours) })}</td>
                <td>{tc("{n}時間", { n: Math.round(r.newest.hours) })}</td>
              </tr>
            </tbody>
          </table>
        )}
        {r?.cut && (
          <p className="text-muted-foreground text-xs">{tc("掲載が多いため、古い一部を除いて計算しました。")}</p>
        )}
      </CardContent>
    </Card>
  );
}
