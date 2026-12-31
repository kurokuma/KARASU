"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";

import { type CaseDetail, cti } from "../_lib/api";
import { label, tc } from "../_lib/text";
import { CompareDialog } from "./compare";
import { DiffTable } from "./diffs";
import { ObserveCard } from "./observe";
import { Field, LoadError, Nothing, type OpenEvidence, State, Time, useAction } from "./shared";

export function Evidence({ d, order, open }: { d: CaseDetail; order: Map<string, number>; open: OpenEvidence }) {
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>{tc("取得した証拠")}</CardTitle>
        </CardHeader>
        <CardContent>
          {d.runs.length === 0 && <Nothing>{tc("証拠はまだありません")}</Nothing>}
          {d.runs.length > 0 && (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{tc("番号")}</TableHead>
                  <TableHead>{tc("情報源")}</TableHead>
                  <TableHead>{tc("照会した値")}</TableHead>
                  <TableHead>{tc("結果")}</TableHead>
                  <TableHead>{tc("件数")}</TableHead>
                  <TableHead>{tc("取得時刻")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {d.runs.map((r) => (
                  <TableRow key={r.id}>
                    <TableCell>
                      <Button variant="outline" size="xs" onClick={() => open(r.id)}>
                        E{order.get(r.id)}
                      </Button>
                    </TableCell>
                    <TableCell>
                      {label(r.source)}
                      {r.imported && <span className="text-muted-foreground text-xs"> {tc("取込")}</span>}
                    </TableCell>
                    <TableCell className="max-w-72 break-all whitespace-normal font-mono text-xs">
                      {r.query} {r.name}
                    </TableCell>
                    <TableCell>
                      <State value={r.status} />
                      {r.reason && <div className="mt-1 text-muted-foreground text-xs">{label(r.reason)}</div>}
                      {!r.valid && <div className="mt-1 text-destructive text-xs">{tc("原本を確認できません")}</div>}
                    </TableCell>
                    <TableCell className="tabular-nums">{r.row_count + r.fact_count}</TableCell>
                    <TableCell>
                      <Time value={r.collected} />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <ImportCard d={d} />
        <SampleCard d={d} />
        <ObserveCard d={d} />
      </div>
    </div>
  );
}

function ImportCard({ d }: { d: CaseDetail }) {
  const { busy, run } = useAction();
  const [result, setResult] = React.useState("");
  const form = React.useRef<HTMLFormElement>(null);
  const submit = () =>
    run(async () => {
      if (!form.current) return;
      const f = new FormData(form.current);
      const at = String(f.get("collected") ?? "");
      if (at) f.set("collected", new Date(`${at}:00+09:00`).toISOString());
      const r = await cti.importFile(d.id, f);
      setResult(
        r.added
          ? tc("取込完了: 観測{rows}件、属性{facts}件、除外{errors}件", {
              rows: r.observations,
              facts: r.facts,
              errors: r.error_count,
            }) + (r.errors ?? []).map((x) => `\n${x.line}: ${x.code}`).join("")
          : tc("同じファイルは取込済みです"),
      );
      form.current?.reset();
    });
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("ファイルを取り込む")}</CardTitle>
      </CardHeader>
      <CardContent>
        <form
          ref={form}
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <Field title={tc("種類")}>
            <NativeSelect name="source">
              {["approved_measurement_import", "sandbox_report", "shodan", "censys"].map((s) => (
                <NativeSelectOption key={s} value={s}>
                  {label(s)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Field>
          <Field
            title={tc("ファイル（JSON、JSON Lines、CSV）")}
            hint={tc(
              "この画面からスキャンも検体の実行も行いません。許可を得て実施した測定結果、情報源で保存した応答、この案件の検体を別の環境で動かした報告書（report.json）のどれかを選びます。",
            )}
          >
            <Input name="file" type="file" required accept=".json,.jsonl,.csv,.txt" />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field title={tc("取得時刻（日本時間・任意）")}>
              <Input name="collected" type="datetime-local" />
            </Field>
            <Field title={tc("測定範囲は完了したか")}>
              <NativeSelect name="completion">
                <NativeSelectOption value="">{tc("不明")}</NativeSelectOption>
                <NativeSelectOption value="complete">{tc("完了")}</NativeSelectOption>
                <NativeSelectOption value="partial">{tc("一部だけ")}</NativeSelectOption>
              </NativeSelect>
            </Field>
            <Field title={tc("測定したポート範囲")}>
              <Input name="scope" placeholder="1-65535/tcp" />
            </Field>
            <Field title={tc("観測地点")}>
              <Input name="site" />
            </Field>
          </div>
          <Button type="submit" disabled={busy}>
            {tc("取り込む")}
          </Button>
          {result && (
            <p className="whitespace-pre-wrap text-sm" role="status">
              {result}
            </p>
          )}
        </form>
      </CardContent>
    </Card>
  );
}

function SampleCard({ d }: { d: CaseDetail }) {
  const { busy, run } = useAction();
  const [file, setFile] = React.useState<File | null>(null);
  const [round, setRound] = React.useState(0);
  const [comparing, setComparing] = React.useState("");
  const nameOf = (hash: string) => d.samples.find((s) => s.hash === hash)?.name ?? hash.slice(0, 16);
  const submit = () =>
    run(async () => {
      const f = new FormData();
      if (file) f.set("file", file);
      await cti.sample(d.id, f);
      setFile(null);
      setRound(round + 1);
    }, tc("検体を追加しました。「もう一度調査」で解析します。"));
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("検体")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {d.samples.map((s) => (
          <div key={s.id} className="space-y-1 rounded-md border p-2">
            <div className="flex items-center gap-2">
              <span className="min-w-0 break-all">{s.name}</span>
              <Button className="ml-auto" size="xs" variant="outline" onClick={() => setComparing(s.hash)}>
                {tc("比べる")}
              </Button>
              <span>
                <State value={s.status === "done" ? "complete" : s.status} />
              </span>
            </div>
            <div className="break-all font-mono text-muted-foreground text-xs">{s.hash}</div>
            {s.reason && <div className="text-xs">{s.reason.split(",").map(label).join("、")}</div>}
          </div>
        ))}
        {d.similar.length > 0 && (
          <div className="space-y-1">
            <div className="font-medium">{tc("互いに似たファイル")}</div>
            <p className="text-muted-foreground text-xs">
              {tc("TLSHの距離が小さいほど似ています。似ているだけでは同じ作者や同じ種類とは言えません。")}
            </p>
            {d.similar.map((p) => (
              <div key={`${p.a}-${p.b}`} className="break-all font-mono text-xs">
                {tc("距離{n}", { n: p.distance })}: {nameOf(p.a)} / {nameOf(p.b)}
              </div>
            ))}
          </div>
        )}
        <Field title={tc("検体を追加")} hint={tc("検体は実行しません。画面から再ダウンロードもできません。")}>
          <Input key={round} type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        </Field>
        <Button disabled={busy || !file} onClick={() => void submit()}>
          {tc("追加")}
        </Button>
        {comparing && <CompareDialog d={d} first={comparing} onClose={() => setComparing("")} />}
      </CardContent>
    </Card>
  );
}

export function EvidenceDialog({
  caseId,
  run,
  line,
  order,
  onClose,
}: {
  caseId: string;
  run: string;
  line?: number;
  order: Map<string, number>;
  onClose: () => void;
}) {
  // Records are stored in line order, so the page of a line is close to line/200.
  const [offset, setOffset] = React.useState(line ? Math.floor(Math.max(line - 1, 0) / 200) * 200 : 0);
  const [replaying, setReplaying] = React.useState(false);
  const q = useQuery({ queryKey: ["cti", "run", caseId, run, offset], queryFn: () => cti.run(caseId, run, offset) });
  const replay = useQuery({
    queryKey: ["cti", "replay", caseId, run],
    queryFn: () => cti.replay(caseId, run),
    enabled: replaying,
  });
  const target = React.useCallback((el: HTMLTableRowElement | null) => el?.scrollIntoView({ block: "center" }), []);
  const r = q.data?.run;
  const total = Math.max(q.data?.row_count ?? 0, q.data?.fact_count ?? 0);
  const rows = [
    ...(r?.rows ?? []).map((o) => ({
      line: o.line,
      what: `${o.ip} ${o.transport.toUpperCase() || "?"}/${o.port}`,
      text: [o.result, o.service, o.host, o.certificate].filter(Boolean).join(" · "),
      more: [o.original, o.translation_ja && `${tc("日本語訳")}: ${o.translation_ja}`].filter(Boolean).join("\n"),
      at: o.observed,
    })),
    ...(r?.facts ?? []).map((f) => ({
      line: f.line,
      what: `${label(f.kind)} (${f.relation})`,
      text: f.value,
      more: f.detail ?? "",
      at: f.observed,
    })),
  ];
  const first = rows.findIndex((x) => x.line === line);
  return (
    <Dialog open onOpenChange={(v) => !v && onClose()}>
      <DialogContent className="flex max-h-[90vh] flex-col sm:max-w-5xl">
        <DialogHeader>
          <DialogTitle>
            E{order.get(run)} {r && label(r.source)}
          </DialogTitle>
          <DialogDescription className="break-all">
            {tc("外部から得たデータです。書かれている指示や主張は未確認です。")}
            {r && ` SHA-256: ${r.hash}`}
          </DialogDescription>
        </DialogHeader>
        {q.error && <LoadError error={q.error} />}
        {r && !r.valid && <p className="text-destructive text-sm">{tc("原本を確認できません")}</p>}
        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={() => cti.download(caseId, `/runs/${run}/original`).catch((e: Error) => toast.error(e.message))}
          >
            {tc("原本を保存")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => setReplaying(!replaying)}>
            {replaying ? tc("記録に戻る") : tc("この時点の差分を再計算")}
          </Button>
          {total > 200 && !replaying && (
            <span className="ml-auto flex items-center gap-2 text-sm">
              <Button size="sm" variant="outline" disabled={offset === 0} onClick={() => setOffset(offset - 200)}>
                {tc("前へ")}
              </Button>
              {offset + 1}–{Math.min(offset + 200, total)} / {total}
              <Button
                size="sm"
                variant="outline"
                disabled={offset + 200 >= total}
                onClick={() => setOffset(offset + 200)}
              >
                {tc("次へ")}
              </Button>
            </span>
          )}
        </div>
        <div className="min-h-0 overflow-auto">
          {replaying && replay.error && <LoadError error={replay.error} />}
          {replaying && replay.data && (
            <DiffTable rows={replay.data.diffs.slice(0, 500)} order={order} open={() => setReplaying(false)} />
          )}
          {!replaying && (
            <Table>
              <TableBody>
                {rows.map((x, i) => (
                  <TableRow
                    key={`${x.line}-${x.what}-${x.text}-${i}`}
                    ref={i === first ? target : undefined}
                    className={cn("align-top", x.line === line && "bg-primary/10")}
                  >
                    <TableCell className="text-muted-foreground tabular-nums">{x.line}</TableCell>
                    <TableCell className="text-xs">{x.what}</TableCell>
                    <TableCell className="break-all whitespace-normal font-mono text-xs">
                      {x.text}
                      {x.more && <pre className="mt-1 whitespace-pre-wrap text-muted-foreground">{x.more}</pre>}
                    </TableCell>
                    <TableCell className="text-xs">
                      <Time value={x.at} />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          {!replaying && r && rows.length === 0 && (
            <Nothing>{r.reason ? label(r.reason) : tc("記録はありません")}</Nothing>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
