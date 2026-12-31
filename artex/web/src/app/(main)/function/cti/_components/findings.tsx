"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";

import { type CaseDetail, cti, type Finding, type Ref, type Technique } from "../_lib/api";
import { label, tc } from "../_lib/text";
import { Check } from "./new-case";
import { Field, Nothing, type OpenEvidence, Refs, State, Time, useAction } from "./shared";

export function Findings({ d, order, open }: { d: CaseDetail; order: Map<string, number>; open: OpenEvidence }) {
  const [editing, setEditing] = React.useState<{ base?: Finding } | null>(null);
  const byId = new Map(d.findings.map((f) => [f.id, f]));
  const replaced = new Set(d.findings.map((f) => f.previous));
  const history = (f: Finding) => {
    const out: Finding[] = [];
    for (let p = byId.get(f.previous ?? ""); p; p = byId.get(p.previous ?? "")) out.push(p);
    return out;
  };
  const section = (japan: boolean) => {
    const list = d.findings.filter((f) => f.japan === japan && !replaced.has(f.id));
    if (list.length === 0)
      return <Nothing>{japan ? tc("判断できる証拠がありません") : tc("仮説はまだありません")}</Nothing>;
    return list.map((f) => (
      <article key={f.id} className="space-y-2 rounded-md border p-3 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <State value={f.state} />
          {f.confidence && (
            <Badge variant="outline">
              {tc("確からしさ")}: {label(f.confidence)}
            </Badge>
          )}
          <span className="text-muted-foreground text-xs">
            {label(f.author)} · <Time value={f.created} />
          </span>
          <Button className="ml-auto" size="sm" variant="outline" onClick={() => setEditing({ base: f })}>
            {tc("評価を更新")}
          </Button>
        </div>
        <p className="whitespace-pre-wrap font-medium">{f.statement}</p>
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
          {(
            [
              [tc("支持する証拠"), <Refs key="s" refs={f.support} order={order} open={open} />],
              [tc("矛盾する証拠"), <Refs key="a" refs={f.against} order={order} open={open} />],
              [tc("ATT&CK"), <Techniques key="t" ids={f.techniques} d={d} />],
              [tc("理由"), f.rationale],
              [tc("別の説明"), f.alternative],
              [tc("未確認"), f.open],
            ] as [string, React.ReactNode][]
          )
            .filter(([k, v]) => v && (k !== tc("ATT&CK") || f.techniques?.length))
            .map(([k, v]) => (
              <React.Fragment key={k}>
                <dt className="text-muted-foreground">{k}</dt>
                <dd className="whitespace-pre-wrap">{v}</dd>
              </React.Fragment>
            ))}
        </dl>
        {history(f).length > 0 && (
          <details className="text-xs">
            <summary className="cursor-pointer">{tc("以前の評価")}</summary>
            {history(f).map((p) => (
              <p key={p.id} className="mt-1">
                {label(p.state)} · {label(p.author)} · {p.rationale}
              </p>
            ))}
          </details>
        )}
      </article>
    ));
  };
  return (
    <div className="space-y-4">
      <Button onClick={() => setEditing({})}>{tc("仮説を追加")}</Button>
      <Card>
        <CardHeader>
          <CardTitle>{tc("仮説と反証")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">{section(false)}</CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{tc("日本への影響")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-muted-foreground text-sm">
            {tc("日本語が使われているだけでは標的とは判断しません。支持・反証の判断は人が行います。")}
          </p>
          {section(true)}
        </CardContent>
      </Card>
      {editing && <Editor d={d} base={editing.base} order={order} onClose={() => setEditing(null)} />}
    </div>
  );
}

function Techniques({ ids, d }: { ids?: string[]; d: CaseDetail }) {
  return (
    <span className="flex flex-wrap gap-x-3 gap-y-1">
      {(ids ?? []).map((id) => {
        const t = d.techniques[id];
        return (
          <a key={id} className="underline" href={t?.url} target="_blank" rel="noreferrer">
            {id} {t?.name}
          </a>
        );
      })}
    </span>
  );
}

function TechniqueField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const [q, setQ] = React.useState("");
  const [found, setFound] = React.useState<Technique[] | null>(null);
  const { busy, run } = useAction();
  const search = () => void run(async () => setFound(await cti.attack(q)));
  return (
    <Field title={tc("ATT&CKの技術ID")} hint={tc("支持する証拠がある場合だけ付けられます。例: T1055 T1071.001")}>
      <Input value={value} onChange={(e) => onChange(e.target.value)} />
      <div className="mt-2 flex gap-2">
        <Input
          aria-label={tc("ATT&CKを探す")}
          placeholder={tc("ATT&CKを探す（英語。例: process injection）")}
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.nativeEvent.isComposing) {
              e.preventDefault();
              search();
            }
          }}
        />
        <Button type="button" variant="outline" disabled={busy || !q.trim()} onClick={search}>
          {tc("探す")}
        </Button>
      </div>
      {found && (
        <div className="mt-2 max-h-48 space-y-1 overflow-y-auto text-xs">
          {found.length === 0 && tc("見つかりません")}
          {found.map((t) => (
            <button
              key={t.id}
              type="button"
              className="block w-full rounded border p-2 text-left hover:bg-muted"
              onClick={() => onChange(`${value} ${t.id}`.trim())}
            >
              <span className="font-medium">
                {t.id} {t.name}
              </span>{" "}
              ({t.tactics.join(", ")})<div className="text-muted-foreground">{t.description}</div>
            </button>
          ))}
        </div>
      )}
    </Field>
  );
}

const refText = (refs: Ref[], order: Map<string, number>) =>
  refs.map((r) => `E${order.get(r.run) ?? "?"}:${r.line}`).join(" ");

function Editor({
  d,
  base,
  order,
  onClose,
}: {
  d: CaseDetail;
  base?: Finding;
  order: Map<string, number>;
  onClose: () => void;
}) {
  const [f, setF] = React.useState({
    statement: base?.statement ?? "",
    rationale: base?.rationale ?? "",
    alternative: base?.alternative ?? "",
    open: base?.open ?? "",
    state: base?.state ?? "pending",
    confidence: base?.confidence ?? "low",
    japan: base?.japan ?? false,
    reviewer: "",
  });
  const [support, setSupport] = React.useState(refText(base?.support ?? [], order));
  const [against, setAgainst] = React.useState(refText(base?.against ?? [], order));
  const [techniques, setTechniques] = React.useState((base?.techniques ?? []).join(" "));
  const { busy, run } = useAction();
  const parse = (text: string): Ref[] =>
    text
      .normalize("NFKC")
      .split(/[\s,、]+/)
      .filter(Boolean)
      .map((x) => {
        const m = /^E(\d+):(\d+)$/i.exec(x);
        const source = m && d.runs[Number(m[1]) - 1];
        if (!m || !source) throw new Error(tc("証拠の書き方を確認してください: {value}", { value: x }));
        return { run: source.id, line: Number(m[2]) };
      });
  const ids = techniques
    .normalize("NFKC")
    .split(/[\s,、]+/)
    .filter(Boolean);
  const submit = async () => {
    const ok = await run(
      async () =>
        cti.finding(d.id, {
          ...f,
          support: parse(support),
          against: parse(against),
          techniques: ids,
          ...(base && { previous: base.id }),
        }),
      tc("保存しました"),
    );
    if (ok) onClose();
  };
  const area = (key: "statement" | "rationale" | "alternative" | "open", title: string) => (
    <Field title={title}>
      <Textarea value={f[key]} maxLength={4000} onChange={(e) => setF({ ...f, [key]: e.target.value })} />
    </Field>
  );
  const needs =
    (f.state === "supported" && !support.trim()) ||
    (f.state === "refuted" && !against.trim()) ||
    (ids.length > 0 && !support.trim());
  return (
    <Dialog open onOpenChange={(v) => !v && !busy && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{base ? tc("評価を更新") : tc("仮説を追加")}</DialogTitle>
        </DialogHeader>
        <div className="space-y-3">
          {area("statement", tc("主張"))}
          <div className="grid grid-cols-2 gap-3">
            <Field title={tc("評価")}>
              <NativeSelect value={f.state} onChange={(e) => setF({ ...f, state: e.target.value })}>
                {["pending", "supported", "refuted", "held"].map((s) => (
                  <NativeSelectOption key={s} value={s}>
                    {label(s)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
            <Field title={tc("確からしさ")}>
              <NativeSelect value={f.confidence} onChange={(e) => setF({ ...f, confidence: e.target.value })}>
                {["low", "medium", "high"].map((s) => (
                  <NativeSelectOption key={s} value={s}>
                    {label(s)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
            <Field title={tc("支持する証拠")} hint={tc("証拠番号と行番号。例: E1:3 E2:10")}>
              <Input value={support} onChange={(e) => setSupport(e.target.value)} />
            </Field>
            <Field title={tc("矛盾する証拠")}>
              <Input value={against} onChange={(e) => setAgainst(e.target.value)} />
            </Field>
          </div>
          <TechniqueField value={techniques} onChange={setTechniques} />
          {area("rationale", tc("理由"))}
          {area("alternative", tc("別の説明"))}
          {area("open", tc("未確認"))}
          <Check checked={f.japan} disabled={base?.japan} onChange={(v) => setF({ ...f, japan: v })}>
            {tc("日本への影響に関する主張")}
          </Check>
          <Field title={tc("確認者")}>
            <Input value={f.reviewer} maxLength={80} onChange={(e) => setF({ ...f, reviewer: e.target.value })} />
          </Field>
        </div>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {tc("閉じる")}
          </Button>
          <Button disabled={busy || needs || !f.statement.trim() || !f.reviewer.trim()} onClick={() => void submit()}>
            {tc("保存")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
