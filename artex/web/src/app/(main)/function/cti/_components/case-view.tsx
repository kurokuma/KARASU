"use client";

import * as React from "react";

import Link from "next/link";

import { useQuery } from "@tanstack/react-query";
import { ArrowLeftIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

import { type CaseDetail, type CtiSettings, cti } from "../_lib/api";
import { label, tc } from "../_lib/text";
import { Diffs } from "./diffs";
import { Evidence, EvidenceDialog } from "./evidence";
import { Findings } from "./findings";
import { Graph } from "./graph";
import { LeadsCard } from "./leads";
import { Check, isSha256, NewCase, ScheduleOptions } from "./new-case";
import { Report } from "./report";
import { LoadError, Nothing, Refs, State, Time, useAction, ZoneSelect } from "./shared";
import { TrialsCard } from "./upkeep";

export function CaseView({
  id,
  settings,
  tab,
  setTab,
  open,
  back,
}: {
  id: string;
  settings: CtiSettings;
  tab: string;
  setTab: (v: string) => void;
  open: (id: string) => void;
  back: () => void;
}) {
  const query = useQuery({
    queryKey: ["cti", "case", id],
    queryFn: () => cti.get(id),
    refetchInterval: (q) => (["queued", "running"].includes(q.state.data?.status ?? "") ? 4000 : 30_000),
  });
  const [shown, setShown] = React.useState<{ run: string; line?: number } | null>(null);
  const [branching, setBranching] = React.useState(false);
  const { busy, run } = useAction();
  const d = query.data;
  const order = React.useMemo(() => new Map((d?.runs ?? []).map((r, i) => [r.id, i + 1])), [d?.runs]);

  const header = (
    <Button variant="ghost" size="sm" className="mb-2 -ml-2" onClick={back}>
      <ArrowLeftIcon />
      {tc("調査案件")}
    </Button>
  );
  if (query.error && !d) {
    return (
      <>
        {header}
        <LoadError error={query.error} />
      </>
    );
  }
  if (!d) return <Nothing>{tc("読み込み中")}</Nothing>;

  const evidence = (runId: string, line?: number) => setShown({ run: runId, line });
  const act = (action: string, title: string, when: string[]) =>
    when.includes(d.status) && (
      <Button variant="outline" size="sm" disabled={busy} onClick={() => void run(() => cti.act(id, action))}>
        {title}
      </Button>
    );
  const spent = d.reason !== "time_budget" && d.spent_seconds < d.budget.minutes * 60;
  const tabs: [string, string, React.ReactNode][] = [
    [
      "summary",
      tc("概要"),
      <Summary key="s" d={d} settings={settings} order={order} evidence={evidence} open={open} />,
    ],
    ["diffs", tc("観測差分"), <Diffs key="d" d={d} order={order} open={evidence} />],
    ["graph", tc("関連図"), <Graph key="g" d={d} order={order} evidence={evidence} open={open} />],
    ["evidence", tc("証拠一覧"), <Evidence key="e" d={d} order={order} open={evidence} />],
    ["findings", tc("仮説と反証"), <Findings key="f" d={d} order={order} open={evidence} />],
    ["report", tc("報告書"), <Report key="r" d={d} open={evidence} />],
  ];
  return (
    <>
      {header}
      <div className="mb-4 flex flex-wrap items-start gap-2">
        <div className="mr-auto min-w-0">
          <h1 className="font-semibold text-xl">{d.question}</h1>
          <p className="break-all font-mono text-muted-foreground text-sm">{d.target.raw}</p>
        </div>
        <ZoneSelect />
        {act("stop", tc("停止"), ["queued", "running"])}
        {spent && act("resume", tc("続きから再開"), ["stopped", "partial", "failed"])}
        {act("rerun", tc("もう一度調査"), ["stopped", "partial", "failed", "complete"])}
        <Button variant="outline" size="sm" onClick={() => setBranching(true)}>
          {tc("分岐して調査")}
        </Button>
        {act("cancel", tc("取消"), ["queued", "running", "stopped"])}
        {!["queued", "running"].includes(d.status) && (
          <Button
            variant="outline"
            size="sm"
            disabled={busy}
            onClick={() => {
              if (window.confirm(tc("この案件の証拠、検体、仮説、会話を削除します。元に戻せません。続けますか？")))
                void run(() => cti.remove(id), tc("案件を削除しました")).then((ok) => ok && back());
            }}
          >
            {tc("削除")}
          </Button>
        )}
      </div>
      <Tabs value={tab} onValueChange={(v) => setTab(String(v))}>
        <TabsList className="max-w-full justify-start overflow-x-auto overflow-y-hidden">
          {tabs.map(([key, title]) => (
            <TabsTrigger key={key} value={key}>
              {title}
            </TabsTrigger>
          ))}
        </TabsList>
        {tabs.map(([key, , view]) => (
          <TabsContent key={key} value={key} className="mt-4">
            {tab === key && view}
          </TabsContent>
        ))}
      </Tabs>
      {shown && (
        <EvidenceDialog caseId={id} run={shown.run} line={shown.line} order={order} onClose={() => setShown(null)} />
      )}
      {branching && (
        <NewCase
          settings={settings}
          parent={d}
          onClose={() => setBranching(false)}
          onCreated={(c) => {
            setBranching(false);
            open(c.id);
          }}
        />
      )}
    </>
  );
}

function Summary({
  d,
  settings,
  order,
  evidence,
  open,
}: {
  d: CaseDetail;
  settings: CtiSettings;
  order: Map<string, number>;
  evidence: (run: string, line?: number) => void;
  open: (id: string) => void;
}) {
  const { busy, run } = useAction();
  const facts: [string, React.ReactNode][] = [
    [tc("状態"), <State key="s" value={d.status} />],
    [d.stage ? tc("工程") : tc("終了理由"), label(d.stage || d.reason) || "—"],
    [tc("調査回"), d.round],
    [tc("外部照会"), `${d.calls} / ${d.budget.calls}`],
    [tc("使用時間"), tc("{used}分 / {total}分", { used: Math.ceil(d.spent_seconds / 60), total: d.budget.minutes })],
    [tc("使用トークン"), d.tokens.toLocaleString()],
    [tc("情報源"), d.sources.map(label).join(", ")],
    [tc("最終変化"), d.last_change ? <Time key="c" value={d.last_change} /> : "—"],
    [tc("次回の再調査"), d.due_at ? <Time key="n" value={d.due_at} /> : "—"],
  ];
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle>{tc("結論")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-sm">
          {d.conclusion ? (
            <>
              <p className="whitespace-pre-wrap">{d.conclusion}</p>
              <Refs refs={d.conclusion_refs ?? []} order={order} open={evidence} />
              <p className="text-muted-foreground text-xs">
                {d.concluded_round === d.round
                  ? tc("Agentが作成した案です。採用前に証拠を確認してください。")
                  : tc("以前の調査回の結論です。最新の証拠は反映していません。")}
              </p>
            </>
          ) : (
            <p className="text-muted-foreground">{tc("結論はまだありません")}</p>
          )}
          {d.agent_error && (
            <p className="break-all text-destructive">
              {tc("Agentのエラー")}: {d.agent_error}
            </p>
          )}
          {d.gaps.length > 0 && (
            <p>
              {tc("確認できていない情報源")}: {d.gaps.map(label).join(", ")}
            </p>
          )}
        </CardContent>
      </Card>
      <LeadsCard d={d} order={order} open={evidence} />
      <TrialsCard d={d} llm={settings.llm} order={order} open={evidence} />
      <Card>
        <CardHeader>
          <CardTitle>{tc("進行状況")}</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
            {facts.map(([k, v]) => (
              <React.Fragment key={k}>
                <dt className="text-muted-foreground">{k}</dt>
                <dd>{v}</dd>
              </React.Fragment>
            ))}
          </dl>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{tc("案件の設定")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <Check
            checked={d.analyze}
            disabled={busy}
            onChange={(v) => void run(() => cti.patch(d.id, { analyze: v }), tc("次回の調査から反映します"))}
          >
            {tc("Agentに分析と検証をさせる")}
          </Check>
          <Check
            checked={d.share_private}
            disabled={busy}
            onChange={(v) => void run(() => cti.patch(d.id, { share_private: v }), tc("保存しました"))}
          >
            {tc("取り込んだファイルと検体の解析結果をLLMに渡し、そこにあった値を情報源へ照会してよい")}
          </Check>
          <Check
            checked={d.keep ?? false}
            disabled={busy}
            onChange={(v) => void run(() => cti.patch(d.id, { keep: v }), tc("保存しました"))}
          >
            {tc("保存期間を過ぎても残す")}
          </Check>
          {isSha256(d.target.value) && (
            <Check
              checked={d.fetch_sample ?? false}
              disabled={busy || !settings.sample_fetch}
              onChange={(v) => void run(() => cti.patch(d.id, { fetch_sample: v }), tc("次回の調査から反映します"))}
            >
              {tc("MalwareBazaarから検体を取得し、隔離環境で解析する")}
            </Check>
          )}
          <div className="flex items-center gap-2">
            {tc("追跡調査の回数")}
            <NativeSelect
              size="sm"
              aria-label={tc("追跡調査の回数")}
              value={d.budget.loops}
              disabled={busy || !d.analyze}
              onChange={(e) => {
                const loops = Number(e.target.value);
                void run(() => cti.patch(d.id, { loops }), tc("次回の調査から反映します"));
              }}
            >
              {[0, 1, 2, 3, 4, 5].map((n) => (
                <NativeSelectOption key={n} value={n}>
                  {n === 0 ? tc("行わない") : n}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <div className="flex items-center gap-2">
            {tc("定期再調査")}
            <NativeSelect
              size="sm"
              aria-label={tc("定期再調査")}
              value={d.schedule}
              disabled={busy || d.status === "cancelled"}
              onChange={(e) => {
                const schedule = e.target.value;
                void run(() => cti.patch(d.id, { schedule }), tc("保存しました"));
              }}
            >
              <ScheduleOptions />
            </NativeSelect>
          </div>
          {d.status === "complete" && d.concluded_round === d.round && (
            <Button
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() =>
                void run(() => cti.draftPlaybook(d.id), tc("手順書案を作りました。手順書の画面で確認してください。"))
              }
            >
              {tc("手順書案を作る")}
            </Button>
          )}
          {d.parent && (
            <Button variant="outline" size="sm" onClick={() => open(d.parent ?? "")}>
              {tc("分岐元の案件を開く")}
            </Button>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{tc("Agentの会話")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-1 text-sm">
          {d.conversations.length === 0 && <p className="text-muted-foreground">{tc("なし")}</p>}
          {d.conversations.map((c) => (
            <div key={c.id} className="flex justify-between gap-2">
              <Link className="underline" href={`/chat?c=${c.id}`}>
                {label(c.phase.startsWith("work:") ? "work" : c.phase)} #{c.id}
              </Link>
              <Time value={c.created} />
            </div>
          ))}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{tc("操作履歴")}</CardTitle>
        </CardHeader>
        <CardContent className="max-h-72 space-y-1 overflow-y-auto text-xs">
          {d.audit.map((a, i) => (
            <div key={`${a.created}-${i}`} className="flex justify-between gap-3">
              <span className="min-w-0 break-all">
                {a.action} {label(a.detail ?? "")}
              </span>
              <Time value={a.created} />
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
