"use client";

import { useQuery } from "@tanstack/react-query";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

import { cti } from "../_lib/api";
import { feedNote, label, tc } from "../_lib/text";
import { Check } from "./new-case";
import { LoadError, Time, useAction } from "./shared";

export function FeedsCard() {
  const q = useQuery({ queryKey: ["cti", "feeds"], queryFn: cti.feeds, refetchInterval: 5000 });
  const { busy, run } = useAction();
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <CardTitle>{tc("公開フィードの定期取込")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          {tc(
            "無料の一覧を定期的に丸ごと取り込み、案件の値とこのサーバーの中で照合します。調べている値は配布元へ送りません。",
          )}
        </p>
        {q.error && <LoadError error={q.error} />}
        {q.data?.map((f) => (
          <div key={f.key} className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border p-2">
            <Check
              checked={f.enabled}
              disabled={busy || f.needs_key}
              onChange={(v) => void run(() => cti.enableFeed(f.key, v), tc("保存しました"))}
            >
              {f.name}
            </Check>
            <span className="text-muted-foreground text-xs">
              {feedNote(f.key)} · {tc("{n}時間ごと", { n: f.hours })} ·{" "}
              <a className="underline" href={f.home} target="_blank" rel="noreferrer">
                {tc("配布元")}
              </a>
            </span>
            <span className="ml-auto text-xs">
              {f.needs_key && tc("abuse.chの無料キーを設定すると使えます")}
              {!f.needs_key && f.enabled && !f.tried && tc("取込待ち")}
              {f.tried && f.status !== "ok" && (
                <span className="mr-2 text-destructive">
                  {tc("取込失敗")}: {label(f.status)}
                </span>
              )}
              {f.done && (
                <span className="tabular-nums">
                  {f.current && f.items !== f.present
                    ? tc("{n}件（ほかに掲載終了{old}件）", { n: f.present, old: f.items - f.present })
                    : tc("{n}件", { n: f.items })}{" "}
                  · <Time value={f.done} />
                </span>
              )}
            </span>
            <Button
              size="xs"
              variant="outline"
              disabled={busy || !f.ready}
              title={f.enabled && !f.ready ? tc("配布元が求める間隔を空けるため、まだ取り込めません") : undefined}
              onClick={() => void run(() => cti.refreshFeed(f.key), tc("取込を開始しました"))}
            >
              {tc("今すぐ取込")}
            </Button>
            {f.note && <div className="w-full text-muted-foreground text-xs">{f.note}</div>}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

export function NewsCard({ open }: { open: (id: string) => void }) {
  const q = useQuery({ queryKey: ["cti", "news"], queryFn: cti.feedNews, staleTime: 60_000 });
  if (!q.data?.length) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("案件の値が新しくフィードに載りました（7日以内）")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-2 text-sm">
        {q.data.map((n) => (
          <div key={`${n.case} ${n.kind} ${n.value} ${n.feed}`} className="flex flex-wrap items-baseline gap-x-3">
            <span className="break-all font-mono text-xs">{n.value}</span>
            <span>
              {label(n.feed)} {n.name}
            </span>
            {n.listed !== n.value && (
              <span className="break-all text-muted-foreground text-xs">
                {tc("同じホストのURLが掲載")}: {n.listed}
              </span>
            )}
            <button type="button" className="ml-auto text-left underline" onClick={() => open(n.case)}>
              {n.question}
            </button>
            <Time value={n.first} />
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
