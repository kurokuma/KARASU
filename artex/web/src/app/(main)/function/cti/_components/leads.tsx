"use client";

import * as React from "react";

import { UserIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

import { type CaseDetail, cti, type Lead } from "../_lib/api";
import { tc } from "../_lib/text";
import { Field, type OpenEvidence, Refs, State, useAction } from "./shared";

// The questions of this round in the order of the report, which numbers them
// the same way, and those that a person added and that still wait.
function leadsOf(d: CaseDetail) {
  const all = d.leads ?? [];
  const round = all.filter((l) => l.round === d.round);
  return {
    round,
    waiting: all.filter((l) => l.status === "waiting"),
    number: new Map(round.map((l, i) => [l.id, i + 1])),
  };
}

function LeadBody({
  l,
  number,
  order,
  open,
}: {
  l: Lead;
  number: Map<string, number>;
  order: Map<string, number>;
  open: OpenEvidence;
}) {
  const from = (l.from ?? []).filter((id) => number.has(id)).map((id) => `Q${number.get(id)}`);
  return (
    <>
      <div className="flex flex-wrap items-start gap-2">
        <span className="mr-auto min-w-0 break-words font-medium">
          {number.has(l.id) && `Q${number.get(l.id)} `}
          {l.question}
        </span>
        {l.author === "person" && <Badge variant="outline">{tc("人が追加")}</Badge>}
        {l.loop > 0 && <span className="text-muted-foreground text-xs">{tc("{n}回目", { n: l.loop })}</span>}
        <State value={l.status} />
      </div>
      {l.why && (
        <p className="break-words text-muted-foreground text-xs">
          {tc("理由")}: {l.why}
        </p>
      )}
      {from.length > 0 && (
        <p className="text-muted-foreground text-xs">
          {tc("もとの確認事項")}: {from.join(", ")}
        </p>
      )}
      {(l.basis ?? []).length > 0 && (
        <div className="flex flex-wrap items-center gap-1 text-muted-foreground text-xs">
          {tc("問いのもとになった証拠")}: <Refs refs={l.basis ?? []} order={order} open={open} />
        </div>
      )}
      {l.values.length > 0 && <p className="break-all font-mono text-xs">{l.values.join(", ")}</p>}
      {l.status === "rejected" && (
        <p className="break-words">
          {tc("却下の理由")}: {l.note}
        </p>
      )}
      {l.answer && (
        <p
          className={
            l.status === "rejected"
              ? "whitespace-pre-wrap break-words text-muted-foreground line-through"
              : "whitespace-pre-wrap break-words"
          }
        >
          {l.answer}
        </p>
      )}
      {l.status === "unanswered" && !l.answer && (
        <p className="text-muted-foreground">
          {tc("答えは保存されていません。時間切れか、Agentが途中で終えています。")}
        </p>
      )}
      {l.refs.length > 0 && <Refs refs={l.refs} order={order} open={open} />}
    </>
  );
}

// When a new question is taken up depends on how far the case is.
function when(d: CaseDetail): string {
  if (!d.analyze) return tc("Agentの分析が無効なので、有効にするまで調べません。");
  if (d.status === "queued" || (d.status === "running" && !["analyze", "verify"].includes(d.stage)))
    return tc("実行中の調査の、次の追跡調査で調べます。時間が足りなければ、次の調査に回ります。");
  return tc("次の調査で調べます。すぐに調べるには「もう一度調査」を押してください。LLMの費用がかかります。");
}

function LeadForm({ d, edit, replaces, close }: { d: CaseDetail; edit?: Lead; replaces?: Lead; close: () => void }) {
  const old = edit ?? replaces;
  const [question, setQuestion] = React.useState(old?.question ?? "");
  const [why, setWhy] = React.useState(old?.why ?? "");
  const [values, setValues] = React.useState((old?.values ?? []).join("\n"));
  const { busy, run } = useAction();
  const save = async () => {
    const v = { question, why, values: values.split(/[\s,、]+/).filter(Boolean) };
    const ok = await run(
      () => (edit ? cti.patchLead(d.id, edit.id, v) : cti.askLead(d.id, { ...v, replaces: replaces?.id ?? "" })),
      tc("確認事項を保存しました"),
    );
    if (ok) close();
  };
  return (
    <div className="space-y-3 rounded-md border border-dashed p-3">
      <Field title={tc("確認したいこと")}>
        <Textarea value={question} rows={2} maxLength={1000} onChange={(e) => setQuestion(e.target.value)} />
      </Field>
      <Field title={tc("理由（任意）")}>
        <Input value={why} maxLength={300} onChange={(e) => setWhy(e.target.value)} />
      </Field>
      <Field
        title={tc("調べ始める値（任意）")}
        hint={tc(
          "IP、ドメイン、URL、SHA-256を空白か改行で区切って10件まで。ここに入れた値は、証拠に現れていなくても、選んだ情報源へ照会できるようになります。",
        )}
      >
        <Textarea
          className="font-mono text-xs"
          value={values}
          rows={2}
          maxLength={4000}
          onChange={(e) => setValues(e.target.value)}
        />
      </Field>
      <p className="text-muted-foreground text-xs">{when(d)}</p>
      <div className="flex gap-2">
        <Button size="sm" disabled={busy || !question.trim()} onClick={() => void save()}>
          {tc("保存")}
        </Button>
        <Button size="sm" variant="outline" onClick={close}>
          {tc("閉じる")}
        </Button>
      </div>
    </div>
  );
}

function RejectForm({ d, l, close }: { d: CaseDetail; l: Lead; close: () => void }) {
  const [note, setNote] = React.useState("");
  const { busy, run } = useAction();
  return (
    <div className="flex flex-wrap gap-2">
      <Input
        className="max-w-sm"
        aria-label={tc("却下の理由")}
        placeholder={tc("却下の理由")}
        value={note}
        maxLength={500}
        onChange={(e) => setNote(e.target.value)}
      />
      <Button
        size="sm"
        variant="outline"
        disabled={busy || !note.trim()}
        onClick={() =>
          void run(
            () => cti.patchLead(d.id, l.id, { reject: true, note }),
            tc("却下しました。保存済みの結論には、次の調査から反映します。"),
          ).then((ok) => ok && close())
        }
      >
        {tc("却下する")}
      </Button>
      <Button size="sm" variant="ghost" onClick={close}>
        {tc("閉じる")}
      </Button>
    </div>
  );
}

// LeadsCard shows what was asked in this round and what came of it. A person
// can ask as well, ask better, or set a question aside.
export function LeadsCard({ d, order, open }: { d: CaseDetail; order: Map<string, number>; open: OpenEvidence }) {
  const { round, waiting, number } = leadsOf(d);
  const [form, setForm] = React.useState<{ id: string; kind: "add" | "edit" | "again" | "reject" } | null>(null);
  const { busy, run } = useAction();
  const close = () => setForm(null);
  if (round.length + waiting.length === 0 && (!d.analyze || d.status === "cancelled")) return null;
  const button = (l: Lead, kind: "edit" | "again" | "reject", title: string) => (
    <Button size="xs" variant="ghost" onClick={() => setForm({ id: l.id, kind })}>
      {title}
    </Button>
  );
  return (
    <Card className="lg:col-span-2">
      <CardHeader className="flex flex-wrap items-center justify-between gap-2">
        <CardTitle>{tc("追跡調査")}</CardTitle>
        {d.status !== "cancelled" && (
          <Button size="sm" variant="outline" onClick={() => setForm({ id: "", kind: "add" })}>
            {tc("確認事項を追加")}
          </Button>
        )}
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground text-xs">
          {tc("計画役のAgentか人が立てた確認事項と、作業役のAgentの回答です。採用前に証拠を確認してください。")}
        </p>
        {form?.kind === "add" && <LeadForm d={d} close={close} />}
        {[...waiting, ...round].map((l) => {
          const mine = form?.id === l.id ? form.kind : "";
          if (mine === "edit") return <LeadForm key={l.id} d={d} edit={l} close={close} />;
          return (
            <div key={l.id} className="space-y-1 rounded-md border p-3">
              <LeadBody l={l} number={number} order={order} open={open} />
              {d.status !== "cancelled" && mine === "" && (
                <div className="flex flex-wrap gap-1">
                  {l.status === "waiting" ? (
                    <>
                      {button(l, "edit", tc("編集"))}
                      <Button
                        size="xs"
                        variant="ghost"
                        disabled={busy}
                        onClick={() =>
                          void run(() => cti.patchLead(d.id, l.id, { reject: true }), tc("確認事項を取り消しました"))
                        }
                      >
                        {tc("取り消す")}
                      </Button>
                    </>
                  ) : (
                    <>
                      {button(l, "again", tc("修正して聞き直す"))}
                      {l.status !== "rejected" && button(l, "reject", tc("却下"))}
                    </>
                  )}
                </div>
              )}
              {mine === "again" && <LeadForm d={d} replaces={l} close={close} />}
              {mine === "reject" && <RejectForm d={d} l={l} close={close} />}
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}

const W = 190;
const H = 76;
const GAP_X = 50;
const GAP_Y = 18;
const TOP = 28;
const EDGE: Record<string, string> = {
  answered: "border-l-[#009e73]",
  unanswered: "border-l-[#e69f00]",
  open: "border-l-[#0072b2]",
  rejected: "border-l-[#d55e00] opacity-60",
};

interface Box {
  id: string;
  x: number;
  y: number;
  title: string;
  text: string;
  tone: string;
  person?: boolean;
}

// LeadGraph is the exploration graph of the case: which answer led to which
// question, and which of them the conclusion shares evidence with.
export function LeadGraph({ d, order, open }: { d: CaseDetail; order: Map<string, number>; open: OpenEvidence }) {
  const [selected, setSelected] = React.useState("");
  const { round, waiting, number } = leadsOf(d);
  const leads = [...round, ...waiting];
  if (leads.length === 0) return null;
  const concluded = Boolean(d.conclusion) && d.concluded_round === d.round;
  const loops = [...new Set(round.map((l) => l.loop))].sort((a, b) => a - b);
  const last = [
    ...(concluded ? [{ id: "end", title: tc("結論"), text: d.conclusion ?? "", tone: "" }] : []),
    ...waiting.map(box),
  ];
  const columns: { title: string; boxes: Omit<Box, "x" | "y">[] }[] = [
    { title: tc("目的"), boxes: [{ id: "target", title: d.target.value, text: d.question, tone: "" }] },
    ...loops.map((n) => ({ title: tc("{n}回目", { n }), boxes: round.filter((l) => l.loop === n).map(box) })),
    ...(last.length > 0 ? [{ title: concluded ? tc("結論") : tc("調査待ち"), boxes: last }] : []),
  ];
  function box(l: Lead) {
    const n = number.get(l.id);
    return {
      id: l.id,
      title: n ? `Q${n}` : tc("調査待ち"),
      text: l.question,
      tone: EDGE[l.status] ?? "",
      person: l.author === "person",
    };
  }
  const height = TOP + Math.max(...columns.map((c) => c.boxes.length)) * (H + GAP_Y);
  const boxes = new Map<string, Box>();
  columns.forEach((c, i) => {
    const top = TOP + (height - TOP - c.boxes.length * (H + GAP_Y)) / 2;
    c.boxes.forEach((b, j) => {
      boxes.set(b.id, { ...b, x: i * (W + GAP_X), y: top + j * (H + GAP_Y) });
    });
  });
  const width = columns.length * (W + GAP_X) - GAP_X;
  const cited = new Set((d.conclusion_refs ?? []).map((r) => r.run));
  const lines: [string, string, boolean][] = [];
  for (const l of leads) {
    const from = (l.from ?? []).filter((id) => boxes.has(id));
    for (const id of from.length > 0 ? from : ["target"]) lines.push([id, l.id, false]);
    if (concluded && l.status === "answered" && l.refs.some((r) => cited.has(r.run))) lines.push([l.id, "end", true]);
  }
  const current = leads.find((l) => l.id === selected);
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("探索の流れ")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground text-xs">
          {tc(
            "実線は、どの答えから次の確認事項が生まれたかを示します。点線は、結論が同じ証拠を引用していることを示し、答えが正しいことの証明ではありません。",
          )}
        </p>
        <div className="overflow-x-auto pb-2">
          <div className="relative" style={{ width, height }}>
            <svg width={width} height={height} className="absolute inset-0" aria-hidden="true">
              {lines.map(([a, b, dashed]) => {
                const p = boxes.get(a);
                const q = boxes.get(b);
                if (!p || !q) return null;
                const hot = selected !== "" && (a === selected || b === selected);
                const [x1, y1, x2, y2] = [p.x + W, p.y + H / 2, q.x, q.y + H / 2];
                return (
                  <path
                    key={`${a} ${b}`}
                    d={`M${x1} ${y1} C${x1 + GAP_X / 2} ${y1} ${x2 - GAP_X / 2} ${y2} ${x2} ${y2}`}
                    fill="none"
                    strokeWidth={hot ? 2.5 : 1.5}
                    strokeDasharray={dashed ? "5 4" : undefined}
                    className={hot ? "stroke-foreground" : "stroke-muted-foreground/60"}
                  />
                );
              })}
            </svg>
            {columns.map((c, i) => (
              <div
                key={c.title}
                className="absolute top-0 text-center text-muted-foreground text-xs"
                style={{ left: i * (W + GAP_X), width: W }}
              >
                {c.title}
              </div>
            ))}
            {[...boxes.values()].map((b) => (
              <button
                key={b.id}
                type="button"
                aria-pressed={b.id === selected}
                title={b.text}
                onClick={() => setSelected(b.id === selected ? "" : b.id)}
                style={{ left: b.x, top: b.y, width: W, height: H }}
                className={`absolute overflow-hidden rounded-md border border-l-4 bg-card p-2 text-left text-xs outline-none focus-visible:ring-2 focus-visible:ring-ring ${b.tone} ${b.id === selected ? "ring-2 ring-foreground" : ""}`}
              >
                <span className="flex items-center gap-1 font-medium">
                  <span className="truncate">{b.title}</span>
                  {b.person && <UserIcon className="size-3 shrink-0" aria-label={tc("人が追加")} />}
                </span>
                <span className="line-clamp-2 break-words text-muted-foreground">{b.text}</span>
              </button>
            ))}
          </div>
        </div>
        <div className="flex flex-wrap gap-3 text-xs">
          {(
            [
              ["#009e73", tc("回答あり")],
              ["#e69f00", tc("判明せず")],
              ["#0072b2", tc("調査中")],
              ["#d55e00", tc("却下")],
            ] as const
          ).map(([color, title]) => (
            <span key={color} className="flex items-center gap-1">
              <span className="size-2.5 rounded-sm" style={{ background: color }} />
              {title}
            </span>
          ))}
        </div>
        {current && (
          <div className="space-y-1 rounded-md border p-3">
            <LeadBody l={current} number={number} order={order} open={open} />
            {(current.runs ?? []).length > 0 && (
              <p className="text-muted-foreground text-xs">
                {tc("この確認事項のために集めた証拠")}:{" "}
                {(current.runs ?? [])
                  .filter((r) => order.has(r))
                  .map((r) => `E${order.get(r)}`)
                  .join(", ")}
              </p>
            )}
          </div>
        )}
        {selected === "end" && <p className="whitespace-pre-wrap rounded-md border p-3">{d.conclusion}</p>}
        {selected === "target" && <p className="whitespace-pre-wrap rounded-md border p-3">{d.question}</p>}
      </CardContent>
    </Card>
  );
}
