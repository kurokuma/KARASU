"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";

import { type CaseDetail, cti } from "../_lib/api";
import { tc } from "../_lib/text";
import { Field, LoadError, Refs, State, Time, useAction } from "./shared";

export function RetentionCard() {
  const [picked, setPicked] = React.useState<number | null>(null);
  const q = useQuery({
    queryKey: ["cti", "retention", picked],
    queryFn: () => cti.retention(picked ?? undefined),
    placeholderData: (v) => v,
  });
  const { busy, run } = useAction();
  const days = picked ?? q.data?.days ?? 0;
  const fresh = q.data?.asked === days;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("案件の保存期間")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {q.error && <LoadError error={q.error} />}
        <Field
          title={tc("最後の更新からの日数")}
          hint={tc(
            "過ぎた案件を、証拠、検体、会話ごと削除します。定期再調査中の案件と「残す」を付けた案件は消しません。",
          )}
        >
          <NativeSelect value={String(days)} disabled={!q.data} onChange={(e) => setPicked(Number(e.target.value))}>
            <NativeSelectOption value="0">{tc("消さない")}</NativeSelectOption>
            {q.data?.choices.map((n) => (
              <NativeSelectOption key={n} value={String(n)}>
                {tc("{n}日", { n })}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </Field>
        {days > 0 && fresh && q.data && (
          <div className="space-y-1">
            <p>{tc("今の時点で対象になる案件は{n}件です。", { n: q.data.due.length })}</p>
            <ul className="max-h-48 list-disc space-y-1 overflow-y-auto pl-5 text-xs">
              {q.data.due.map((c) => (
                <li key={c.id}>
                  {c.question} (<Time value={c.updated} />)
                </li>
              ))}
            </ul>
          </div>
        )}
        <Button
          disabled={busy || !fresh || days === q.data?.days}
          onClick={() => {
            if (
              days === 0 ||
              window.confirm(
                tc("{n}件が1時間以内に削除され、元に戻せません。続けますか？", { n: q.data?.due.length ?? 0 }),
              )
            )
              void run(() => cti.setRetention(days), tc("保存しました")).then(() => setPicked(null));
          }}
        >
          {tc("保存")}
        </Button>
      </CardContent>
    </Card>
  );
}

export function NotifyCard() {
  const q = useQuery({ queryKey: ["cti", "notify"], queryFn: cti.notify });
  const { busy, run } = useAction();
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("変化の通知")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {q.error && <LoadError error={q.error} />}
        <Field
          title={tc("送り先（ARTEX本体の通知チャネル）")}
          hint={tc(
            "再調査で結果が変わったときと、APIキーの認証に失敗したときに1通送ります。案件の調査内容、情報源の名前、リンクだけを送り、IOCや証拠は送りません。",
          )}
        >
          <NativeSelect
            value={String(q.data?.channel ?? 0)}
            disabled={busy || !q.data}
            onChange={(e) => {
              const id = Number(e.target.value);
              void run(() => cti.setNotify(id), tc("保存しました"));
            }}
          >
            <NativeSelectOption value="0">{tc("通知しない")}</NativeSelectOption>
            {q.data?.channels.map((c) => (
              <NativeSelectOption key={c.id} value={String(c.id)}>
                {c.name} ({c.kind})
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </Field>
        {q.data?.channels.length === 0 && (
          <p>{tc("有効な通知チャネルがありません。ARTEX本体の通知設定で追加します。")}</p>
        )}
        {q.data && !q.data.enabled && (
          <p className="text-destructive">{tc("ARTEX本体の通知が無効のため、送られません。")}</p>
        )}
        {q.data?.channel !== 0 && q.data && !q.data.link && (
          <p className="text-muted-foreground">{tc("ARTEX本体の公開URLが未設定のため、リンクは付きません。")}</p>
        )}
      </CardContent>
    </Card>
  );
}

export function MetricsCard() {
  const q = useQuery({ queryKey: ["cti", "metrics"], queryFn: cti.metrics });
  const m = q.data;
  if (q.error) return <LoadError error={q.error} />;
  if (!m) return null;
  const share = (n: number, all: number) =>
    all === 0 ? tc("データなし") : `${((100 * n) / all).toFixed(1)}% (${n}/${all})`;
  const num = (v: number | null, digits = 0) =>
    v === null ? tc("データなし") : v.toLocaleString(undefined, { maximumFractionDigits: digits });
  const rows: [string, string, string][] = [
    [
      tc("証拠をたどれる割合"),
      share(m.resolved, m.refs),
      tc("今の仮説と結論が引用した行のうち、改変のない原本でたどれるもの"),
    ],
    [
      tc("誤った関連付けの割合"),
      share(m.unlinked, m.linked + m.unlinked),
      tc("人が判断した案件の組のうち「関連なし」"),
    ],
    [tc("1案件のトークン"), num(m.tokens), tc("Agentが分析した{n}件の中央値", { n: m.analyzed })],
    [tc("1案件の外部照会"), num(m.lookups), tc("全調査回の合計の中央値")],
    [
      tc("1回の調査時間"),
      m.seconds === null ? tc("データなし") : tc("{n}分", { n: num(m.seconds / 60, 1) }),
      tc("最後の調査回の中央値"),
    ],
    [
      tc("人の判断までの時間"),
      m.hours === null ? tc("データなし") : tc("{n}時間", { n: num(m.hours, 1) }),
      tc("調査の完了から最初の判断まで、{n}件の中央値。作業にかかった時間ではない", { n: m.reviewed }),
    ],
  ];
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("評価指標")}</CardTitle>
      </CardHeader>
      <CardContent className="grid gap-4 text-sm sm:grid-cols-2 lg:grid-cols-3">
        {rows.map(([title, value, hint]) => (
          <div key={title}>
            <div className="text-muted-foreground">{title}</div>
            <div className="font-semibold text-lg tabular-nums">{value}</div>
            <div className="text-muted-foreground text-xs">{hint}</div>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

export function TrialsCard({
  d,
  llm,
  order,
  open,
}: {
  d: CaseDetail;
  llm: boolean;
  order: Map<string, number>;
  open: (run: string, line?: number) => void;
}) {
  const { busy, run } = useAction();
  const trials = d.trials ?? [];
  if (!d.conclusion && trials.length === 0) return null;
  const idle = !["queued", "running", "cancelled"].includes(d.status);
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <CardTitle>{tc("分析の再現")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          {tc(
            "結論を出した時点の証拠だけで、もう一度Agentに分析させて結論を比べます。以前の結論と仮説は見せず、外部照会もしません。この案件の結論は変わりません。LLMのトークンを使います。",
          )}
        </p>
        {trials.map((t) => {
          const found = d.trial_findings.filter((f) => f.trial === t.id);
          return (
            <div key={t.id} className="space-y-2 rounded-md border p-2">
              <div className="flex flex-wrap items-center gap-2">
                <Time value={t.at} />
                <State value={d.trial === t.id ? d.status : t.status} />
              </div>
              {t.conclusion && (
                <>
                  <p className="whitespace-pre-wrap">{t.conclusion}</p>
                  <Refs refs={t.refs ?? []} order={order} open={open} />
                </>
              )}
              {found
                .filter((f) => !found.some((x) => x.previous === f.id))
                .map((f) => (
                  <div key={f.id} className="flex items-start gap-2 text-xs">
                    <State value={f.state} />
                    <span>{f.statement}</span>
                  </div>
                ))}
            </div>
          );
        })}
        <Button
          variant="outline"
          size="sm"
          disabled={busy || !llm || !idle || !d.conclusion}
          onClick={() => void run(() => cti.trial(d.id), tc("再分析を始めます"))}
        >
          {tc("もう一度分析して比べる")}
        </Button>
      </CardContent>
    </Card>
  );
}
