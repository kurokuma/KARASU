"use client";

import Link from "next/link";

import { useQuery } from "@tanstack/react-query";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

import { cti } from "../_lib/api";
import { label, tc } from "../_lib/text";
import { LoadError, Nothing, Time } from "./shared";

// AssetsPanel is the other direction of a case: the operator's own assets,
// looked for in the public feeds and in the evidence of the cases.
export function AssetsPanel({ open }: { open: (id: string) => void }) {
  const q = useQuery({ queryKey: ["cti", "assets"], queryFn: cti.assets, staleTime: 60_000 });
  if (q.error) return <LoadError error={q.error} />;
  if (!q.data) return <Nothing>{tc("読み込み中")}</Nothing>;
  const { registered, hits, cases } = q.data;
  if (registered === 0) {
    return (
      <Nothing>
        {tc("照合できる資産がありません。")}{" "}
        <Link className="underline" href="/function/assets">
          {tc("資産の画面で登録してください")}
        </Link>
      </Nothing>
    );
  }
  return (
    <div className="space-y-4">
      <p className="text-muted-foreground text-sm">
        {tc(
          "ARTEXに登録済みの資産{n}件を、取込済みの公開フィードと案件の証拠に照らします。このサーバーの中だけで照合し、案件の値を資産に加えることはありません。",
          { n: registered },
        )}
      </p>
      <Card>
        <CardHeader>
          <CardTitle>{tc("公開フィードに載っている資産")}</CardTitle>
        </CardHeader>
        <CardContent>
          {hits.length === 0 ? (
            <Nothing>{tc("一致はありません。安全であることの証明ではありません。")}</Nothing>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{tc("資産")}</TableHead>
                  <TableHead>{tc("一致のしかた")}</TableHead>
                  <TableHead>{tc("掲載された値")}</TableHead>
                  <TableHead>{tc("フィード")}</TableHead>
                  <TableHead>{tc("最初の取込")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {hits.map((h) => (
                  <TableRow key={`${h.feed} ${h.kind} ${h.value}`}>
                    <TableCell className="max-w-60 break-all whitespace-normal font-mono text-xs">
                      {h.asset}
                      {h.company && <div className="font-sans text-muted-foreground">{h.company}</div>}
                    </TableCell>
                    <TableCell className="whitespace-normal">{label(`asset_hit_${h.match}`)}</TableCell>
                    <TableCell className="max-w-72 break-all whitespace-normal font-mono text-xs">{h.value}</TableCell>
                    <TableCell className="whitespace-normal">
                      {label(h.feed)} {h.name}
                      {!h.present && (
                        <Badge variant="outline" className="ml-2">
                          {tc("掲載終了")}
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell>
                      <Time value={h.first} />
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
          <CardTitle>{tc("案件の証拠に出てきた資産")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-sm">
          {cases.length === 0 && <Nothing>{tc("一致はありません")}</Nothing>}
          {cases.map((c) => (
            <div
              key={`${c.case} ${c.relation} ${c.value} ${c.detail}`}
              className="flex flex-wrap items-baseline gap-x-3 gap-y-1 rounded-md border p-2"
            >
              <span className="break-all font-mono text-xs">{c.value}</span>
              <span className="min-w-0 break-words">{c.detail}</span>
              <button type="button" className="ml-auto text-left underline" onClick={() => open(c.case)}>
                {c.question}
              </button>
              <Time value={c.at} />
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
