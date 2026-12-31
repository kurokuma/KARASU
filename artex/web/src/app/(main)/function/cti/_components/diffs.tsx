"use client";

import * as React from "react";

import { TablePagination } from "@/components/table-pagination";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

import type { CaseDetail, Diff } from "../_lib/api";
import { label, tc } from "../_lib/text";
import { Nothing, type OpenEvidence, Refs, State, Time } from "./shared";

export function DiffTable({ rows, order, open }: { rows: Diff[]; order: Map<string, number>; open: OpenEvidence }) {
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>IP</TableHead>
          <TableHead>{tc("ポート")}</TableHead>
          <TableHead>{tc("判定")}</TableHead>
          <TableHead>{tc("各情報源の観測")}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((x) => (
          <TableRow key={`${x.ip}/${x.transport}/${x.port}`} className="align-top">
            <TableCell className="font-mono text-xs">{x.ip}</TableCell>
            <TableCell className="font-mono text-xs">
              {x.transport.toUpperCase() || "?"}/{x.port}
            </TableCell>
            <TableCell>
              <State value={x.state} />
              {x.delta_hours !== undefined && (
                <div className="mt-1 text-muted-foreground text-xs">
                  {tc("時刻差 {hours}時間", { hours: x.delta_hours.toFixed(1) })}
                </div>
              )}
            </TableCell>
            <TableCell className="space-y-1 whitespace-normal text-xs">
              {x.hits.map((h) => (
                <div key={`${h.run}:${h.line}`} className="flex flex-wrap items-center gap-2">
                  <span>{label(h.source)}</span>
                  <Time value={h.observed} />
                  <span className="break-all">{[h.service, h.host].filter(Boolean).join(" · ")}</span>
                  <Refs refs={[h]} order={order} open={open} />
                </div>
              ))}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

export function Diffs({ d, order, open }: { d: CaseDetail; order: Map<string, number>; open: OpenEvidence }) {
  const [search, setSearch] = React.useState("");
  const [state, setState] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [size, setSize] = React.useState(20);
  const find = search.trim().toLowerCase();
  const rows = d.diffs.filter(
    (x) =>
      (!state || x.state === state) &&
      (!find ||
        [x.ip, String(x.port), ...x.hits.flatMap((h) => [h.service ?? "", h.host ?? ""])].some((v) =>
          v.toLowerCase().includes(find),
        )),
  );
  const states = [...new Set(d.diffs.map((x) => x.state))];
  return (
    <Card>
      <CardContent className="space-y-3">
        <p className="text-muted-foreground text-sm">
          {tc(
            "許可済みの実測と外部情報源の記録を、IP・ポートごとに比べます。未測定は「開いていない」を意味しません。ポートの「?」は、TCPかUDPかを情報源が示していないことを表します。",
          )}
        </p>
        <div className="flex flex-wrap gap-2">
          <Input
            className="max-w-xs"
            aria-label={tc("絞り込み")}
            placeholder={tc("IP、ポート、サービスで絞り込み")}
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
          />
          <NativeSelect
            aria-label={tc("判定")}
            value={state}
            onChange={(e) => {
              setState(e.target.value);
              setPage(1);
            }}
          >
            <NativeSelectOption value="">{tc("すべての判定")}</NativeSelectOption>
            {states.map((s) => (
              <NativeSelectOption key={s} value={s}>
                {label(s)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </div>
        {d.diff_total > d.diffs.length && (
          <p className="text-sm">
            {tc("{total}件のうち先頭{shown}件を表示。全件はJSON出力で確認できます。", {
              total: d.diff_total,
              shown: d.diffs.length,
            })}
          </p>
        )}
        {rows.length === 0 ? (
          <Nothing>{tc("該当する観測はありません")}</Nothing>
        ) : (
          <>
            <DiffTable rows={rows.slice((page - 1) * size, page * size)} order={order} open={open} />
            <TablePagination
              page={page}
              pageSize={size}
              total={rows.length}
              onPageChange={setPage}
              onPageSizeChange={(n) => {
                setSize(n);
                setPage(1);
              }}
            />
          </>
        )}
      </CardContent>
    </Card>
  );
}
