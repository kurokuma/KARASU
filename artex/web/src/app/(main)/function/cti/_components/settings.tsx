"use client";

import * as React from "react";

import Link from "next/link";

import { useQuery } from "@tanstack/react-query";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";

import { type CtiSettings, cti } from "../_lib/api";
import { note, PERIODS, tc } from "../_lib/text";
import { FeedsCard } from "./feeds";
import { Check } from "./new-case";
import { Field, LoadError, useAction } from "./shared";

function Quotas({ source }: { source: CtiSettings["sources"][number] }) {
  return source.quotas.map((q) => (
    <span key={q.period} className="ml-2 whitespace-nowrap">
      {PERIODS[q.period]} {q.used}/{q.limit}
    </span>
  ));
}

function RulesCard() {
  const q = useQuery({ queryKey: ["cti", "yara"], queryFn: cti.rules });
  const { busy, run } = useAction();
  const [file, setFile] = React.useState<File | null>(null);
  const [round, setRound] = React.useState(0);
  const add = () =>
    run(async () => {
      const f = new FormData();
      if (file) f.set("file", file);
      await cti.addRules(f);
      setFile(null);
      setRound(round + 1);
    }, tc("ルールを保存しました。各案件の「もう一度調査」で照合します。"));
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tc("YARAルール")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          {tc("検体をこのサーバーの中だけで照合します。検体もルールも外部へ送りません。ルールは付属していません。")}
        </p>
        {q.error && <LoadError error={q.error} />}
        {q.data && !q.data.available && (
          <p className="text-destructive">
            {tc("このサーバーではYARAを使えません。Dockerイメージで動かすか、ARTEX_YARA_PYTHONを設定してください。")}
          </p>
        )}
        {q.data?.files.map((f) => (
          <div key={f.id} className="flex flex-wrap items-center gap-2 rounded-md border p-2">
            <Check
              checked={f.enabled}
              disabled={busy}
              onChange={(v) => void run(() => cti.enableRules(f.id, v), tc("保存しました"))}
            >
              <span className="break-all">{f.name}</span>
            </Check>
            <span className="text-muted-foreground text-xs">
              {tc("{n}ルール", { n: f.rules })} · {Math.ceil(f.size / 1024)} KB
            </span>
            <Button
              className="ml-auto"
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() => {
                if (window.confirm(tc("{name}を削除しますか？", { name: f.name })))
                  void run(() => cti.deleteRules(f.id), tc("削除しました"));
              }}
            >
              {tc("削除")}
            </Button>
          </div>
        ))}
        <Field
          title={tc("ルールファイルを追加")}
          hint={tc("16MBまで。同じ名前のファイルは置き換わります。読み込めないルールは保存しません。")}
        >
          <Input
            key={round}
            type="file"
            accept=".yar,.yara,.txt"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          />
        </Field>
        <Button disabled={busy || !file || !q.data?.available} onClick={() => void add()}>
          {tc("追加")}
        </Button>
      </CardContent>
    </Card>
  );
}

const analyzers = {
  isolated: tc("隔離済み（ネットワークなし）"),
  down: tc("応答なし（検体は待機）"),
  local: tc("隔離なし"),
};

export function SettingsPanel({ settings }: { settings: CtiSettings }) {
  const [keys, setKeys] = React.useState<Record<string, string>>({});
  const [org, setOrg] = React.useState(settings.censys_organization);
  const { busy, run } = useAction();
  const save = (v: Parameters<typeof cti.saveSettings>[0]) =>
    run(async () => {
      await cti.saveSettings(v);
      setKeys({});
    }, tc("保存しました"));
  const state = (ok: boolean) => (
    <Badge variant={ok ? "default" : "outline"}>{ok ? tc("設定済み") : tc("未設定")}</Badge>
  );
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>{tc("情報源のAPIキー")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className="text-muted-foreground text-sm">
            {tc("キーは暗号化してサーバーに保存し、画面、ログ、報告書、LLMには出しません。")}
          </p>
          {settings.sources
            .filter((s) => s.needs_key && !s.key_from)
            .map((s) => (
              <div key={s.key} className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2 text-sm">
                  <span className="font-medium">
                    {[s, ...settings.sources.filter((x) => x.key_from === s.key)].map((x) => x.name).join(" / ")}
                  </span>
                  {state(s.configured)}
                  {s.plans && s.configured && (
                    <NativeSelect
                      aria-label={`${s.name} ${tc("契約")}`}
                      className="ml-auto"
                      size="sm"
                      disabled={busy}
                      value={s.plan}
                      onChange={(e) => void save({ plans: { [s.key]: e.target.value } })}
                    >
                      <NativeSelectOption value="free">{tc("無料枠")}</NativeSelectOption>
                      <NativeSelectOption value="paid">{tc("有償契約")}</NativeSelectOption>
                    </NativeSelect>
                  )}
                </div>
                <div className="flex gap-2">
                  <Input
                    type="password"
                    autoComplete="new-password"
                    aria-label={`${s.name} API key`}
                    placeholder={s.configured ? tc("変更する場合だけ入力") : tc("APIキー")}
                    value={keys[s.key] ?? ""}
                    onChange={(e) => setKeys({ ...keys, [s.key]: e.target.value })}
                  />
                  <Button
                    disabled={busy || !keys[s.key]?.trim()}
                    onClick={() => void save({ keys: { [s.key]: keys[s.key] } })}
                  >
                    {tc("保存")}
                  </Button>
                  {s.configured && (
                    <Button variant="outline" disabled={busy} onClick={() => void save({ keys: { [s.key]: "" } })}>
                      {tc("削除")}
                    </Button>
                  )}
                </div>
                <p className="text-muted-foreground text-xs">
                  {s.key === "threatfox" ? tc("abuse.chの無料キー1つで4つとも使えます。") : note(s.key)}
                  <Quotas source={s} />
                </p>
              </div>
            ))}
          <div className="space-y-1.5 text-sm">
            <div className="font-medium">{tc("キー不要")}</div>
            {settings.sources
              .filter((s) => !s.needs_key)
              .map((s) => (
                <div key={s.key}>
                  {s.name}
                  <span className="ml-2 text-muted-foreground text-xs">
                    {note(s.key)}
                    <Quotas source={s} />
                  </span>
                </div>
              ))}
          </div>
          <Field
            title={tc("Censysの組織ID")}
            hint={tc("有料の組織契約で使う場合に入力します。秘密情報ではありません。")}
          >
            <div className="flex gap-2">
              <Input value={org} onChange={(e) => setOrg(e.target.value)} />
              <Button
                disabled={busy || org === settings.censys_organization}
                onClick={() => void save({ censys_organization: org })}
              >
                {tc("保存")}
              </Button>
            </div>
          </Field>
        </CardContent>
      </Card>
      <RulesCard />
      <FeedsCard />
      <Card>
        <CardHeader>
          <CardTitle>{tc("ARTEX本体の機能")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <div className="flex items-center gap-2">
            LLM {state(settings.llm)}
            <Link className="ml-auto underline" href="/system/llm">
              {tc("LLM設定を開く")}
            </Link>
          </div>
          <div className="flex items-center gap-2">
            {tc("分析Agent")}
            <Link className="ml-auto underline" href="/system/agents">
              {tc("Agent設定を開く")}
            </Link>
          </div>
          <div className="flex items-center gap-2">
            {tc("検体の解析環境")}
            <span className={settings.analyzer === "isolated" ? "" : "text-destructive"}>
              {analyzers[settings.analyzer]}
            </span>
          </div>
          <div className="flex items-center gap-2">
            Ghidra {state(settings.ghidra)}
            <span className="ml-auto text-muted-foreground">{tc("サーバーの環境変数で接続します")}</span>
          </div>
          <p className="text-muted-foreground">
            {tc("分析Agentが使えるのは案件専用のツールだけです。シェル、ブラウザ、自由なHTTP通信は使えません。")}
          </p>
          <p className="text-muted-foreground">
            {tc("このソフトはARTEXを改変したものです（AGPL-3.0）。")}{" "}
            {settings.source_url ? (
              <a className="underline" href={settings.source_url} target="_blank" rel="noreferrer">
                {tc("改変後のソースコード")}
              </a>
            ) : (
              tc("ほかの人にネットワーク経由で使わせる前に、ARTEX_SOURCE_URLへソースの公開先を設定してください。")
            )}
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
