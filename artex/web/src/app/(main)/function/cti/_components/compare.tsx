"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableRow } from "@/components/ui/table";

import { type CaseDetail, cti, type SampleDiff } from "../_lib/api";
import { label, tc } from "../_lib/text";
import { Field, LoadError, Nothing } from "./shared";

const GROUPS: Record<string, string> = {
  property: tc("ファイルの性質"),
  metadata: tc("ヘッダの情報"),
  section: tc("セクション"),
  import: tc("インポート"),
  config: tc("検体の設定値"),
  feature: tc("ページの特徴"),
  string: tc("URL・IP・ドメイン"),
  capability: tc("capaの機能"),
  yara: tc("YARA照合"),
};

const STATES: Record<string, string> = { added: tc("追加"), removed: tc("なくなった"), changed: tc("変更") };
const PAGE = 100;

function Group({ name, d }: { name: string; d: SampleDiff }) {
  const [shown, setShown] = React.useState(PAGE);
  const rows = d.changes.filter((c) => c.group === name);
  return (
    <section className="space-y-1">
      <h3 className="font-medium text-sm">
        {GROUPS[name] ?? name}
        <span className="ml-2 font-normal text-muted-foreground text-xs">
          {tc("違い{n}件、同じ{m}件", { n: rows.length, m: d.same[name] ?? 0 })}
        </span>
      </h3>
      <Table>
        <TableBody>
          {rows.slice(0, shown).map((c) => (
            <TableRow key={c.name} className="align-top">
              <TableCell className="w-24 text-xs">{STATES[c.state] ?? c.state}</TableCell>
              <TableCell className="break-all whitespace-normal font-mono text-xs">{c.name}</TableCell>
              <TableCell className="break-all whitespace-normal font-mono text-xs">
                {c.a && <div>A: {c.a}</div>}
                {c.b && <div>B: {c.b}</div>}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {rows.length > shown && (
        <Button size="sm" variant="outline" onClick={() => setShown(shown + PAGE)}>
          {tc("さらに表示")}
        </Button>
      )}
    </section>
  );
}

function Result({ d }: { d: SampleDiff }) {
  const names = Object.keys(GROUPS).filter((g) => d.same[g] || d.changes.some((c) => c.group === g));
  const list = (v: string[]) => v.map((g) => GROUPS[g] ?? g).join("、");
  return (
    <div className="space-y-4 text-sm">
      <div className="grid gap-2 sm:grid-cols-2">
        {([d.a, d.b] as const).map((s, i) => (
          <div key={i === 0 ? "a" : "b"} className="rounded-md border p-2">
            <div className="break-all">
              {i === 0 ? "A" : "B"}: {s.name}
            </div>
            <div className="break-all font-mono text-muted-foreground text-xs">{s.sha256}</div>
          </div>
        ))}
      </div>
      <p>
        {d.distance === undefined
          ? tc("TLSHの距離は計算できません")
          : tc("TLSHの距離は{n}（小さいほど似ている。同じ作者や種類の証拠ではない）", { n: d.distance })}
      </p>
      {d.status !== "ok" && (
        <p className="text-destructive">
          {tc("最後まで読めなかったファイルがあるため、構造の違いは不明です。")}{" "}
          {[...new Set(d.reasons ?? [])].map(label).join("、")}
        </p>
      )}
      {d.cut && (
        <p className="text-destructive">
          {tc("上限で切った一覧があるため、追加や消失とは限りません")}: {list(d.cut)}
        </p>
      )}
      {d.skipped && (
        <p className="text-muted-foreground">
          {tc("片方にしか結果がないか、使ったルールが違うため比べていません")}: {list(d.skipped)}
        </p>
      )}
      {names.map((g) => (
        <Group key={g} name={g} d={d} />
      ))}
    </div>
  );
}

export function CompareDialog({ d, first, onClose }: { d: CaseDetail; first: string; onClose: () => void }) {
  const others = d.samples.filter((s) => s.hash !== first);
  const [other, setOther] = React.useState(others[0]?.hash ?? "");
  const [typed, setTyped] = React.useState("");
  const b = typed.trim().toLowerCase() || other;
  const ready = /^[0-9a-f]{64}$/.test(b) && b !== first;
  const q = useQuery({
    queryKey: ["cti", "compare", first, b],
    queryFn: () => cti.compare(first, b),
    enabled: ready,
    retry: false,
  });
  return (
    <Dialog open onOpenChange={(v) => !v && onClose()}>
      <DialogContent className="flex max-h-[90vh] flex-col sm:max-w-5xl">
        <DialogHeader>
          <DialogTitle>{tc("検体を比べる")}</DialogTitle>
          <DialogDescription>
            {tc("保存済みの解析結果だけを比べます。検体は開きません。まだ解析していない検体は比べられません。")}
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3 sm:grid-cols-2">
          {others.length > 0 && (
            <Field title={tc("この案件の検体")}>
              <NativeSelect value={other} onChange={(e) => setOther(e.target.value)}>
                {others.map((s) => (
                  <NativeSelectOption key={s.id} value={s.hash}>
                    {s.name} ({s.hash.slice(0, 12)})
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
          )}
          <Field title={tc("別の案件の検体（SHA-256）")}>
            <Input value={typed} onChange={(e) => setTyped(e.target.value)} />
          </Field>
        </div>
        <div className="min-h-0 overflow-auto">
          {!ready && <Nothing>{tc("比べる検体を選んでください")}</Nothing>}
          {ready && q.isLoading && <Nothing>{tc("読み込み中")}</Nothing>}
          {ready && q.error && <LoadError error={q.error} />}
          {ready && q.data && <Result d={q.data} />}
        </div>
      </DialogContent>
    </Dialog>
  );
}
