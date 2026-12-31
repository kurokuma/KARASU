"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { ApiError } from "@/lib/api-fetch";

import { type Approval, type CaseDetail, cti } from "../_lib/api";
import { label, tc } from "../_lib/text";
import { Field, LoadError, State, Time, useAction } from "./shared";

const tokyo = (v: FormDataEntryValue | null) => new Date(`${String(v)}:00+09:00`).toISOString();

function stateOf(a: Approval): string {
  if (a.revoked_at) return tc("失効");
  const now = Date.now();
  if (now < Date.parse(a.from)) return tc("開始前");
  return now < Date.parse(a.until) ? tc("有効") : tc("期限切れ");
}

export function ApprovalsCard() {
  const q = useQuery({ queryKey: ["cti", "approvals"], queryFn: cti.approvals });
  const { busy, run } = useAction();
  const form = React.useRef<HTMLFormElement>(null);
  const [by, setBy] = React.useState("");
  const add = () =>
    run(async () => {
      if (!form.current) return;
      const f = new FormData(form.current);
      await cti.addApproval({
        name: f.get("name"),
        approver: f.get("approver"),
        note: f.get("note"),
        ports: f.get("ports"),
        assets: String(f.get("assets"))
          .split(/[\s,]+/)
          .filter(Boolean),
        from: tokyo(f.get("from")),
        until: tokyo(f.get("until")),
      });
      form.current?.reset();
    }, tc("保存しました"));
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("観測の許可")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          {tc(
            "自分で管理する観測基盤へ依頼を送るための許可です。ARTEXは対象へ接続しません。許可した資産、ポート、期間の中だけを、人の操作で依頼できます。",
          )}
        </p>
        {q.error && <LoadError error={q.error} />}
        {q.data && !q.data.observer && (
          <p>{tc("観測基盤は未接続です。サーバーの環境変数ARTEX_CTI_OBSERVER_URLで接続します。")}</p>
        )}
        {q.data?.approvals.map((a) => (
          <div key={a.id} className="space-y-1 rounded-md border p-2">
            <div className="flex flex-wrap gap-2">
              <span className="font-medium">{a.name}</span>
              <span>{stateOf(a)}</span>
              {!a.revoked_at && (
                <Button
                  className="ml-auto"
                  size="sm"
                  variant="outline"
                  disabled={busy || !by.trim()}
                  onClick={() => void run(() => cti.revokeApproval(a.id, by), tc("失効させました"))}
                >
                  {tc("失効させる")}
                </Button>
              )}
            </div>
            <div className="break-all font-mono text-xs">
              {a.assets.join(", ")} · {a.ports}
            </div>
            <div className="text-muted-foreground text-xs">
              {tc("承認者")}: {a.approver} · <Time value={a.from} /> – <Time value={a.until} />
              {a.revoked_by && ` · ${tc("失効させた人")}: ${a.revoked_by}`}
            </div>
            {a.note && <div className="text-xs">{a.note}</div>}
          </div>
        ))}
        {q.data?.approvals.some((a) => !a.revoked_at) && (
          <Field title={tc("失効させる人の名前")}>
            <Input value={by} onChange={(e) => setBy(e.target.value)} />
          </Field>
        )}
        <form
          ref={form}
          className="space-y-3 border-t pt-3"
          onSubmit={(e) => {
            e.preventDefault();
            void add();
          }}
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <Field title={tc("許可の名前")}>
              <Input name="name" required />
            </Field>
            <Field title={tc("承認者")}>
              <Input name="approver" required />
            </Field>
            <Field title={tc("開始（日本時間）")}>
              <Input name="from" type="datetime-local" required />
            </Field>
            <Field title={tc("終了（日本時間）")}>
              <Input name="until" type="datetime-local" required />
            </Field>
          </div>
          <Field
            title={tc("資産")}
            hint={tc("IP、範囲（192.0.2.0/24）、ドメイン、*.example.com（その下の名前）。1行に1つ。")}
          >
            <Textarea name="assets" required rows={3} />
          </Field>
          <Field title={tc("ポート範囲")}>
            <Input name="ports" required placeholder="80,443,8000-8100/tcp" />
          </Field>
          <Field title={tc("根拠（契約番号など）")}>
            <Input name="note" />
          </Field>
          <Button type="submit" disabled={busy}>
            {tc("許可を追加")}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

const REFUSED: Record<string, string> = {
  not_approved: tc("許可した資産に含まれないため、送りませんでした"),
  ports_not_approved: tc("許可したポートに含まれないため、送りませんでした"),
  approval_not_valid_now: tc("許可の期間外のため、送りませんでした"),
  approval_revoked: tc("許可が失効しているため、送りませんでした"),
  asset_not_in_case: tc("この案件の対象にも証拠にもない資産のため、送りませんでした"),
};

export function ObserveCard({ d }: { d: CaseDetail }) {
  const q = useQuery({ queryKey: ["cti", "approvals"], queryFn: cti.approvals });
  const { busy, run } = useAction();
  const [approval, setApproval] = React.useState("");
  const [asset, setAsset] = React.useState(["ip", "domain"].includes(d.target.kind) ? d.target.value : "");
  const [ports, setPorts] = React.useState("");
  const [requester, setRequester] = React.useState("");
  const usable = (q.data?.approvals ?? []).filter((a) => !a.revoked_at && Date.parse(a.until) > Date.now());
  const chosen = usable.find((a) => a.id === approval) ?? usable[0];
  if (!q.data?.observer && d.observe.length === 0) return null;
  const send = () =>
    run(async () => {
      try {
        const r = await cti.observe(d.id, { approval: chosen?.id, asset, ports: ports || chosen?.ports, requester });
        if (r.status !== "sent") throw new Error(`${tc("観測基盤が受け付けませんでした")}: ${r.detail ?? ""}`);
      } catch (e) {
        throw e instanceof ApiError && REFUSED[e.message] ? new Error(REFUSED[e.message]) : e;
      }
    }, tc("観測を依頼しました。結果はファイルで取り込みます。"));
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("観測の依頼")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {d.observe.map((o) => (
          <div key={o.id} className="space-y-1 rounded-md border p-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="break-all font-mono text-xs">
                {o.asset} · {o.ports}
              </span>
              <State value={o.status} />
              <span className="ml-auto text-xs">
                <Time value={o.created} />
              </span>
            </div>
            <div className="break-all text-muted-foreground text-xs">
              {o.requester} · {o.approval_name} {o.detail}
            </div>
          </div>
        ))}
        {q.data?.observer && usable.length === 0 && <p>{tc("有効な許可がありません。設定の画面で追加します。")}</p>}
        {q.data?.observer && chosen && (
          <>
            <Field title={tc("使う許可")} hint={`${chosen.assets.join(", ")} · ${chosen.ports}`}>
              <NativeSelect value={chosen.id} onChange={(e) => setApproval(e.target.value)}>
                {usable.map((a) => (
                  <NativeSelectOption key={a.id} value={a.id}>
                    {a.name}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
            <Field title={tc("資産")}>
              <Input value={asset} onChange={(e) => setAsset(e.target.value)} />
            </Field>
            <Field title={tc("ポート範囲")}>
              <Input value={ports} placeholder={chosen.ports} onChange={(e) => setPorts(e.target.value)} />
            </Field>
            <Field title={tc("依頼者の名前")}>
              <Input value={requester} onChange={(e) => setRequester(e.target.value)} />
            </Field>
            <Button
              disabled={busy || !asset.trim() || !requester.trim()}
              onClick={() => {
                if (
                  window.confirm(
                    tc("{asset}（{ports}）の観測を依頼しますか？", { asset, ports: ports || chosen.ports }),
                  )
                )
                  void send();
              }}
            >
              {tc("観測を依頼")}
            </Button>
          </>
        )}
        {d.observe.length > 0 && (
          <p className="text-muted-foreground text-xs">
            {tc("状態は依頼を渡せたかどうかだけです。観測の結果ではありません。")}{" "}
            {label("approved_measurement_import")}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
