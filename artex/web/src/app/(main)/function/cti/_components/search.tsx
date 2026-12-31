"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

import { cti } from "../_lib/api";
import { label, tc } from "../_lib/text";
import { LoadError, Nothing, State, Time } from "./shared";

export function SearchPanel({ open }: { open: (id: string) => void }) {
  const [text, setText] = React.useState("");
  const [asked, setAsked] = React.useState("");
  const q = useQuery({
    queryKey: ["cti", "search", asked],
    queryFn: () => cti.search(asked),
    enabled: asked !== "",
    retry: false,
  });
  const r = q.data;
  return (
    <div className="space-y-4">
      <Card>
        <CardContent className="space-y-2">
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (asked === text.trim()) void q.refetch();
              setAsked(text.trim());
            }}
          >
            <Input
              aria-label={tc("探す値")}
              placeholder={tc("IP、CIDR、ドメイン、URL、ハッシュ、TLSH、CVE、語句")}
              value={text}
              maxLength={500}
              onChange={(e) => setText(e.target.value)}
            />
            <Button type="submit" disabled={q.isFetching || text.trim().length < 2}>
              {tc("検索")}
            </Button>
          </form>
          <p className="text-muted-foreground text-xs">
            {tc("すべての案件の証拠、仮説、結論と、取り込んだ公開フィードを探します。外部へは照会しません。")}
          </p>
        </CardContent>
      </Card>
      {q.error && <LoadError error={q.error} />}
      {q.isFetching && !r && <Nothing>{tc("読み込み中")}</Nothing>}
      {r && (
        <>
          <p className="text-sm">
            {label(r.kind)}: <span className="break-all font-mono text-xs">{r.value}</span>
            {r.more && <span className="ml-3 text-muted-foreground">{tc("件数が多いため一部だけ表示しています")}</span>}
          </p>
          <Card>
            <CardHeader>
              <CardTitle>
                {tc("公開フィード")} ({r.feeds.length})
              </CardTitle>
            </CardHeader>
            <CardContent>
              {r.feeds.length === 0 && <Nothing>{tc("該当記録なし")}</Nothing>}
              {r.feeds.length > 0 && (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{tc("フィード")}</TableHead>
                      <TableHead>{tc("値")}</TableHead>
                      <TableHead>{tc("内容")}</TableHead>
                      <TableHead>{tc("最後の確認")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {r.feeds.map((m) => (
                      <TableRow key={`${m.feed} ${m.match} ${m.kind} ${m.value} ${m.name}`}>
                        <TableCell>
                          {label(m.feed)}
                          <div className="text-muted-foreground text-xs">{label(m.match)}</div>
                        </TableCell>
                        <TableCell className="max-w-80 break-all whitespace-normal font-mono text-xs">
                          {m.value}
                        </TableCell>
                        <TableCell className="max-w-96 break-words whitespace-normal">
                          {m.name}
                          <div className="text-muted-foreground text-xs">
                            {m.detail}
                            {m.total > 1 && ` ${tc("同じ種類の一致 {n}件", { n: m.total })}`}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Time value={m.last} />
                          {!m.present && (
                            <div className="text-muted-foreground text-xs">{tc("最新の取込分にはなし")}</div>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>
                {tc("調査案件")} ({r.cases.length})
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              {r.cases.length === 0 && <Nothing>{tc("該当する案件はありません")}</Nothing>}
              {r.cases.map((c) => (
                <div key={c.id} className="space-y-1 rounded-md border p-3 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    <button type="button" className="text-left underline" onClick={() => open(c.id)}>
                      {c.question}
                    </button>
                    <State value={c.status} />
                    <span className="break-all font-mono text-muted-foreground text-xs">{c.target}</span>
                    <span className="ml-auto text-xs">
                      <Time value={c.updated} />
                    </span>
                  </div>
                  {c.places.map((p) => (
                    <div
                      key={`${p.where} ${p.run} ${p.line} ${p.relation} ${p.value}`}
                      className="flex flex-wrap items-baseline gap-2 text-xs"
                    >
                      <Badge variant="outline">{label(p.where)}</Badge>
                      {p.source && <span>{label(p.source)}</span>}
                      {p.relation && <span className="text-muted-foreground">{label(p.relation)}</span>}
                      <span className="break-all font-mono">{p.value}</span>
                      {p.distance !== undefined && <span>{tc("距離{n}", { n: p.distance })}</span>}
                      {p.detail && <span className="line-clamp-2 break-all text-muted-foreground">{p.detail}</span>}
                    </div>
                  ))}
                  {c.total > c.places.length && (
                    <p className="text-muted-foreground text-xs">{tc("ほか{n}件", { n: c.total - c.places.length })}</p>
                  )}
                </div>
              ))}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
