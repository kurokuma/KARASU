"use client";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

import type { CaseDetail } from "../_lib/api";
import { tc } from "../_lib/text";
import { type OpenEvidence, Refs, State } from "./shared";

// LeadsCard shows what the planner asked in this round and what came of it.
export function LeadsCard({ d, order, open }: { d: CaseDetail; order: Map<string, number>; open: OpenEvidence }) {
  const leads = (d.leads ?? []).filter((l) => l.round === d.round);
  if (leads.length === 0) return null;
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <CardTitle>{tc("追跡調査")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground text-xs">
          {tc("計画役のAgentが立てた確認事項と、作業役のAgentの回答です。採用前に証拠を確認してください。")}
        </p>
        {leads.map((l) => (
          <div key={l.id} className="space-y-1 rounded-md border p-3">
            <div className="flex flex-wrap items-start gap-2">
              <span className="mr-auto min-w-0 break-words font-medium">{l.question}</span>
              <span className="text-muted-foreground text-xs">{tc("{n}回目", { n: l.loop })}</span>
              <State value={l.status} />
            </div>
            <p className="break-words text-muted-foreground text-xs">
              {tc("理由")}: {l.why}
            </p>
            {l.values.length > 0 && <p className="break-all font-mono text-xs">{l.values.join(", ")}</p>}
            {l.answer && <p className="whitespace-pre-wrap break-words">{l.answer}</p>}
            {l.refs.length > 0 && <Refs refs={l.refs} order={order} open={open} />}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
