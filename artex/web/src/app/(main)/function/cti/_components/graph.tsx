"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";

import { type CaseDetail, cti, type Ref } from "../_lib/api";
import { label, tc } from "../_lib/text";
import { LeadGraph } from "./leads";
import { Nothing, type OpenEvidence, Refs, State, useAction } from "./shared";

interface Node {
  kind: string;
  value: string;
  relations: Set<string>;
  refs: Ref[];
  cases: number;
}

// Fixed colors: some theme presets have a gray chart palette.
const COLOR: Record<string, string> = {
  ip: "#0072b2",
  domain: "#e69f00",
  url: "#cc79a7",
  certificate: "#009e73",
  sha256: "#d55e00",
};
const LIMIT = 40;

export function Graph({
  d,
  order,
  evidence,
  open,
}: {
  d: CaseDetail;
  order: Map<string, number>;
  evidence: OpenEvidence;
  open: (id: string) => void;
}) {
  const [kind, setKind] = React.useState("");
  const [search, setSearch] = React.useState("");
  const [selected, setSelected] = React.useState("");
  const nodes = React.useMemo(() => {
    const shared = new Map(d.related.flatMap((r) => r.shared.map((s) => [`${s.kind}:${s.value}`, s.cases])));
    const m = new Map<string, Node>();
    for (const r of d.runs) {
      if (!r.valid) continue;
      for (const f of r.facts ?? []) {
        const key = `${f.kind}:${f.value}`;
        if (f.kind === "attribute" || f.value === d.target.value) continue;
        const n = m.get(key) ?? {
          kind: f.kind,
          value: f.value,
          relations: new Set<string>(),
          refs: [],
          cases: shared.get(key) ?? 1,
        };
        n.relations.add(f.relation);
        if (n.refs.length < 12 && !n.refs.some((x) => x.run === r.id && x.line === f.line)) {
          n.refs.push({ run: r.id, line: f.line });
        }
        m.set(key, n);
      }
    }
    return [...m].sort(([, a], [, b]) => b.cases - a.cases || b.refs.length - a.refs.length);
  }, [d.runs, d.related, d.target.value]);
  const find = search.trim().toLowerCase();
  const matching = nodes.filter(([, n]) => (!kind || n.kind === kind) && n.value.toLowerCase().includes(find));
  const shown = matching.slice(0, LIMIT);
  const current = nodes.find(([key]) => key === selected)?.[1];
  const place = (i: number) => {
    const inner = shown.length > 16 && i % 2 === 1;
    const angle = (i / shown.length) * 2 * Math.PI - Math.PI / 2;
    return { x: 450 + Math.cos(angle) * (inner ? 190 : 310), y: 270 + Math.sin(angle) * (inner ? 130 : 225) };
  };
  const short = (v: string) => (v.length > 24 ? `${v.slice(0, 12)}…${v.slice(-8)}` : v);
  return (
    <div className="space-y-4">
      <LeadGraph d={d} order={order} open={evidence} />
      <Card>
        <CardHeader>
          <CardTitle>{tc("証拠に現れた値の関連")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect aria-label={tc("種類")} value={kind} onChange={(e) => setKind(e.target.value)}>
              <NativeSelectOption value="">{tc("すべての種類")}</NativeSelectOption>
              {[...new Set(nodes.map(([, n]) => n.kind))].map((k) => (
                <NativeSelectOption key={k} value={k}>
                  {label(k)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            <Input
              className="max-w-xs"
              aria-label={tc("値で絞り込み")}
              placeholder={tc("値で絞り込み")}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <span className="text-muted-foreground text-sm">
              {tc("{total}件中{shown}件を表示", { total: matching.length, shown: shown.length })}
            </span>
          </div>
          {shown.length === 0 ? (
            <Nothing>{tc("関連する値はまだありません")}</Nothing>
          ) : (
            <div className="overflow-x-auto">
              <svg viewBox="0 0 900 540" className="w-full min-w-160">
                <title>{tc("関連図")}</title>
                {shown.map(([key], i) => {
                  const p = place(i);
                  return <line key={key} x1={450} y1={270} x2={p.x} y2={p.y} className="stroke-border" />;
                })}
                {shown.map(([key, n], i) => {
                  const p = place(i);
                  return (
                    // biome-ignore lint/a11y/useSemanticElements: SVG has no button element
                    <g
                      key={key}
                      role="button"
                      tabIndex={0}
                      aria-label={`${label(n.kind)} ${n.value}`}
                      className="cursor-pointer outline-none focus-visible:[&>circle]:stroke-ring"
                      onClick={() => setSelected(key)}
                      onKeyDown={(e) => {
                        if (e.key !== "Enter" && e.key !== " ") return;
                        e.preventDefault();
                        setSelected(key);
                      }}
                    >
                      <title>{n.value}</title>
                      <circle
                        cx={p.x}
                        cy={p.y}
                        r={n.cases > 1 ? 11 : 8}
                        style={{ fill: COLOR[n.kind] ?? "var(--muted-foreground)" }}
                        className={key === selected ? "stroke-[4] stroke-foreground" : "stroke-[4] stroke-transparent"}
                      />
                      <text x={p.x} y={p.y + 23} textAnchor="middle" className="fill-foreground text-[11px]">
                        {short(n.value)}
                      </text>
                    </g>
                  );
                })}
                <circle cx={450} cy={270} r={16} className="fill-foreground" />
                <text x={450} y={302} textAnchor="middle" className="fill-foreground font-semibold text-[12px]">
                  {short(d.target.unicode ?? d.target.value)}
                </text>
              </svg>
            </div>
          )}
          <div className="flex flex-wrap gap-3 text-xs">
            {Object.entries(COLOR).map(([k, c]) => (
              <span key={k} className="flex items-center gap-1">
                <span className="size-2.5 rounded-full" style={{ background: c }} />
                {label(k)}
              </span>
            ))}
          </div>
          {current && (
            <div className="space-y-1 rounded-md border p-3 text-sm">
              <div className="break-all font-mono">{current.value}</div>
              <div className="text-muted-foreground">
                {label(current.kind)} · {[...current.relations].join(", ")} ·{" "}
                {tc("{count}案件に出現", { count: current.cases })}
              </div>
              <Refs refs={current.refs} order={order} open={evidence} />
            </div>
          )}
        </CardContent>
      </Card>
      <Related d={d} open={open} />
    </div>
  );
}

function Related({ d, open }: { d: CaseDetail; open: (id: string) => void }) {
  const [reviewer, setReviewer] = React.useState("");
  const [reasons, setReasons] = React.useState<Record<string, string>>({});
  const { busy, run } = useAction();
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("同じ値を持つ別の案件")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          {tc("値の一致だけで同じ攻撃者や同じ案件とは判断しません。関連の有無は人が決めます。")}
        </p>
        {d.related.length === 0 && <Nothing>{tc("該当する案件はありません")}</Nothing>}
        {d.related.length > 0 && (
          <Input
            className="max-w-xs"
            aria-label={tc("確認者")}
            placeholder={tc("確認者")}
            value={reviewer}
            maxLength={80}
            onChange={(e) => setReviewer(e.target.value)}
          />
        )}
        {d.related.map((r) => {
          const reason = reasons[r.id] ?? "";
          const decide = (decision: string) =>
            run(async () => {
              await cti.review(d.id, { other: r.id, decision, reviewer, reason });
              setReasons({ ...reasons, [r.id]: "" });
            }, tc("保存しました"));
          return (
            <div key={r.id} className="space-y-2 rounded-md border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <button type="button" className="text-left underline" onClick={() => open(r.id)}>
                  {r.question}
                </button>
                <span className="break-all font-mono text-muted-foreground text-xs">{r.target}</span>
                {r.decision && <State value={r.decision} />}
              </div>
              <ul className="space-y-0.5 text-xs">
                {r.shared.map((s) => (
                  <li key={`${s.kind}:${s.value}`} className="break-all">
                    {label(s.kind)}: <span className="font-mono">{s.value}</span>{" "}
                    <span className="text-muted-foreground">
                      {s.distance
                        ? tc("似たファイル。距離{n}（小さいほど似ている）", { n: s.distance })
                        : tc("{count}案件に出現", { count: s.cases })}
                    </span>
                  </li>
                ))}
              </ul>
              <div className="flex flex-wrap gap-2">
                <Input
                  className="max-w-sm"
                  aria-label={tc("判断の理由")}
                  placeholder={tc("判断の理由")}
                  value={reason}
                  onChange={(e) => setReasons({ ...reasons, [r.id]: e.target.value })}
                />
                {["link", "unlink"].map((x) => (
                  <Button
                    key={x}
                    size="sm"
                    variant="outline"
                    disabled={busy || !reviewer.trim() || !reason.trim()}
                    onClick={() => void decide(x)}
                  >
                    {label(x)}
                  </Button>
                ))}
              </div>
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}
