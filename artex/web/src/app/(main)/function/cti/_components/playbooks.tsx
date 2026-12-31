"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

import { cti, type Playbook } from "../_lib/api";
import { label, tc } from "../_lib/text";
import { Field, LoadError, Nothing, Time, useAction } from "./shared";

export function PlaybookPanel({ open }: { open: (id: string) => void }) {
  const q = useQuery({ queryKey: ["cti", "playbooks"], queryFn: cti.playbooks });
  if (q.error) return <LoadError error={q.error} />;
  if (!q.data) return <Nothing>{tc("読み込み中")}</Nothing>;
  return (
    <div className="space-y-4">
      <p className="text-muted-foreground text-sm">
        {tc(
          "完了した案件の「手順書案を作る」から作成します。レビュー済みの版だけを、新しい案件でAgentの参考にできます。変更は新しい版として残ります。",
        )}
      </p>
      {q.data.length === 0 && <Nothing>{tc("手順書はまだありません")}</Nothing>}
      {q.data.map((p) => (
        <Entry key={p.id} p={p} open={open} />
      ))}
    </div>
  );
}

function Entry({ p, open }: { p: Playbook; open: (id: string) => void }) {
  const { busy, run } = useAction();
  const [editing, setEditing] = React.useState(false);
  const [title, setTitle] = React.useState(p.title);
  const [body, setBody] = React.useState(p.body);
  const [reviewer, setReviewer] = React.useState("");
  const save = (status: string) =>
    run(() => cti.savePlaybook(p.id, { status, title, body, reviewer }), tc("保存しました"));
  return (
    <Card>
      <CardContent className="space-y-3 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium">{p.title}</span>
          <Badge variant={p.status === "reviewed" ? "default" : "outline"}>{label(`playbook_${p.status}`)}</Badge>
          <span className="text-muted-foreground text-xs">
            {label(p.kind)} · {label(p.author)} · <Time value={p.created} />
          </span>
          <span className="ml-auto flex gap-2">
            <Button size="sm" variant="outline" onClick={() => open(p.case)}>
              {tc("元の案件を開く")}
            </Button>
            <Button size="sm" variant="outline" onClick={() => setEditing(!editing)}>
              {editing ? tc("閉じる") : tc("確認・編集")}
            </Button>
          </span>
        </div>
        {editing && (
          <>
            <Field title={tc("名前")}>
              <Input value={title} maxLength={150} onChange={(e) => setTitle(e.target.value)} />
            </Field>
            <Field title={tc("内容")} hint={tc("レビュー済みにすると、選んだ案件のAgentにそのまま渡ります。")}>
              <Textarea
                className="min-h-80 font-mono text-xs"
                value={body}
                maxLength={5000}
                onChange={(e) => setBody(e.target.value)}
              />
            </Field>
            <div className="flex flex-wrap items-end gap-2">
              <Input
                className="w-48"
                aria-label={tc("レビューした人")}
                placeholder={tc("レビューした人")}
                value={reviewer}
                maxLength={100}
                onChange={(e) => setReviewer(e.target.value)}
              />
              <Button disabled={busy || !reviewer.trim()} onClick={() => void save("reviewed")}>
                {tc("レビュー済みにする")}
              </Button>
              <Button variant="outline" disabled={busy || !reviewer.trim()} onClick={() => void save("draft")}>
                {tc("下書きのまま保存")}
              </Button>
              <Button variant="outline" disabled={busy || !reviewer.trim()} onClick={() => void save("retired")}>
                {tc("使用をやめる")}
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
