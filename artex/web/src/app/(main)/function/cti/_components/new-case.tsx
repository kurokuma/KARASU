"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";

import { type CtiCase, type CtiSettings, cti } from "../_lib/api";
import { note, tc } from "../_lib/text";
import { Field, useAction } from "./shared";

export function Check({
  checked,
  onChange,
  children,
  disabled,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  children: React.ReactNode;
  disabled?: boolean;
}) {
  return (
    <Label className="flex items-start gap-2 font-normal leading-snug">
      <Checkbox checked={checked} disabled={disabled} onCheckedChange={(v) => onChange(v === true)} />
      <span>{children}</span>
    </Label>
  );
}

// CaseStart fills the form from a candidate or a theme.
export interface CaseStart {
  question: string;
  target: string;
  hunt?: string;
  hunt_host?: string;
}

export function NewCase({
  settings,
  parent,
  start,
  onClose,
  onCreated,
}: {
  settings: CtiSettings;
  parent?: CtiCase;
  start?: CaseStart;
  onClose: () => void;
  onCreated: (c: CtiCase) => void;
}) {
  const [mode, setMode] = React.useState<"target" | "sample">("target");
  const first = { question: "", target: parent?.target.raw ?? "", ...start };
  const [question, setQuestion] = React.useState(first.question);
  const [target, setTarget] = React.useState(first.target);
  const [playbook, setPlaybook] = React.useState("");
  const playbooks = useQuery({ queryKey: ["cti", "playbooks"], queryFn: cti.playbooks }).data?.filter(
    (p) => p.status === "reviewed",
  );
  const [branch, setBranch] = React.useState("");
  const [sample, setSample] = React.useState<File | null>(null);
  const [sources, setSources] = React.useState(() =>
    settings.sources.filter((s) => !s.needs_key || s.configured).map((s) => s.key),
  );
  const [analyze, setAnalyze] = React.useState(settings.llm);
  const [share, setShare] = React.useState(false);
  const [fetchSample, setFetchSample] = React.useState(false);
  const [schedule, setSchedule] = React.useState("off");
  const [budget, setBudget] = React.useState(settings.default_budget);
  const [windowHours, setWindowHours] = React.useState(24);
  const { busy, run } = useAction();

  const fetchable = mode === "target" && isSha256(target);
  const ready =
    question.trim() && sources.length > 0 && (mode === "sample" ? sample : target.trim()) && (!parent || branch.trim());

  const submit = () =>
    run(async () => {
      const body = {
        question,
        sources,
        analyze,
        share_private: share,
        fetch_sample: fetchable && fetchSample,
        schedule,
        budget,
        window: windowHours,
        ...(mode === "target" ? { target } : {}),
        ...(analyze && playbook ? { playbook } : {}),
        ...(start?.hunt && target.trim() === start.target ? { hunt: start.hunt, hunt_host: start.hunt_host } : {}),
        ...(parent ? { parent: parent.id, branch } : {}),
      };
      onCreated(await cti.create(body, mode === "sample" ? sample : null));
    });

  const limits: [keyof typeof budget, string, number, number][] = [
    ["minutes", tc("時間（分）"), 1, 1440],
    ["calls", tc("外部照会の回数"), 0, 10000],
    ["depth", tc("関連をたどる深さ"), 0, 5],
    ["turns", tc("Agentの手数"), 1, 200],
    ["loops", tc("追跡調査の回数（0で行わない）"), 0, 5],
  ];

  return (
    <Dialog open onOpenChange={(v) => !v && !busy && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{parent ? tc("分岐して調査") : tc("新しい調査案件")}</DialogTitle>
          <DialogDescription>
            {tc("作成すると、情報収集から検体解析、分析、検証、報告まで自動で進みます。")}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <Field title={tc("調べたいこと")}>
            <Textarea
              value={question}
              maxLength={4000}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder={tc("例: このサーバーの役割と、関連するインフラを確認したい")}
            />
          </Field>
          {parent && (
            <Field title={tc("分岐の理由")}>
              <Input value={branch} maxLength={1000} onChange={(e) => setBranch(e.target.value)} />
            </Field>
          )}
          <Field title={tc("入力の種類")}>
            <NativeSelect value={mode} onChange={(e) => setMode(e.target.value as "target" | "sample")}>
              <NativeSelectOption value="target">{tc("IP・ドメイン・URL・SHA-256")}</NativeSelectOption>
              <NativeSelectOption value="sample">{tc("検体ファイル")}</NativeSelectOption>
            </NativeSelect>
          </Field>
          {mode === "target" ? (
            <Field title={tc("対象")} hint={tc("URLには接続しません。ホスト名だけを情報源に照会します。")}>
              <Input value={target} maxLength={4000} onChange={(e) => setTarget(e.target.value)} spellCheck={false} />
            </Field>
          ) : (
            <Field
              title={tc("検体ファイル")}
              hint={tc(
                "PE、ELF、APK、PCAPに対応（32MBまで）。検体は実行しません。ハッシュ値は選んだ情報源に照会します。",
              )}
            >
              <Input type="file" onChange={(e) => setSample(e.target.files?.[0] ?? null)} />
            </Field>
          )}
          {fetchable && (
            <Check
              checked={fetchSample}
              disabled={!settings.sample_fetch}
              onChange={(v) => {
                setFetchSample(v);
                if (v) setShare(true); // shown below, and can be turned off again
              }}
            >
              {tc("MalwareBazaarから検体を取得し、隔離環境で解析する")}
              <span className="ml-2 text-muted-foreground text-xs">
                {settings.sample_fetch
                  ? tc("検体は実行せず、このPCのファイルとしても保存しません")
                  : tc("abuse.chのAPIキーと、隔離した解析環境が必要です")}
              </span>
            </Check>
          )}
          <fieldset className="space-y-2">
            <legend className="mb-2 font-medium text-sm">{tc("情報源")}</legend>
            {settings.sources.map((s) => (
              <Check
                key={s.key}
                checked={sources.includes(s.key)}
                disabled={s.needs_key && !s.configured}
                onChange={(v) => setSources(v ? [...sources, s.key] : sources.filter((x) => x !== s.key))}
              >
                {s.name}
                <span className="ml-2 text-muted-foreground text-xs">{note(s.key)}</span>
                {s.needs_key && !s.configured && (
                  <span className="ml-2 text-muted-foreground text-xs">{tc("APIキー未設定")}</span>
                )}
              </Check>
            ))}
          </fieldset>
          <fieldset className="space-y-2">
            <legend className="mb-2 font-medium text-sm">{tc("分析")}</legend>
            <Check checked={analyze} disabled={!settings.llm} onChange={setAnalyze}>
              {tc("Agentに分析と検証をさせる")}
              {!settings.llm && (
                <span className="ml-2 text-muted-foreground text-xs">{tc("使えるLLM設定がありません")}</span>
              )}
            </Check>
            {analyze && budget.loops > 0 && (
              <p className="text-muted-foreground text-xs">
                {tc(
                  "分析の前に、計画役が確認事項を最大3件立て、作業役が並行して調べます。これを最大{n}回繰り返すので、LLMの費用は増えます。回数は「上限と比較条件」で変えられます。",
                  { n: budget.loops },
                )}
              </p>
            )}
            {analyze && playbooks && playbooks.length > 0 && (
              <Field title={tc("参考にする手順書")}>
                <NativeSelect value={playbook} onChange={(e) => setPlaybook(e.target.value)}>
                  <NativeSelectOption value="">{tc("使わない")}</NativeSelectOption>
                  {playbooks.map((p) => (
                    <NativeSelectOption key={p.id} value={p.id}>
                      {p.title}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </Field>
            )}
            <Check checked={share} onChange={setShare}>
              {tc("取り込んだファイルと検体の解析結果をLLMに渡し、そこにあった値を情報源へ照会してよい")}
            </Check>
          </fieldset>
          <Field title={tc("定期再調査")}>
            <NativeSelect value={schedule} onChange={(e) => setSchedule(e.target.value)}>
              <ScheduleOptions />
            </NativeSelect>
          </Field>
          <details>
            <summary className="cursor-pointer text-sm">{tc("上限と比較条件")}</summary>
            <div className="mt-3 grid grid-cols-2 gap-3">
              {limits.map(([key, title, min, max]) => (
                <Field key={key} title={title}>
                  <Input
                    type="number"
                    min={min}
                    max={max}
                    value={budget[key]}
                    onChange={(e) => setBudget({ ...budget, [key]: Number(e.target.value) })}
                  />
                </Field>
              ))}
              <Field title={tc("同時期とみなす時間差（時間）")}>
                <Input
                  type="number"
                  min={1}
                  max={8760}
                  value={windowHours}
                  onChange={(e) => setWindowHours(Number(e.target.value))}
                />
              </Field>
            </div>
          </details>
        </div>
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            {tc("閉じる")}
          </Button>
          <Button disabled={busy || !ready} onClick={() => void submit()}>
            {tc("調査を開始")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export const isSha256 = (v: string) => /^[0-9a-f]{64}$/i.test(v.trim());

export function ScheduleOptions() {
  return (
    <>
      <NativeSelectOption value="off">{tc("しない")}</NativeSelectOption>
      <NativeSelectOption value="24h">{tc("毎日")}</NativeSelectOption>
      <NativeSelectOption value="7d">{tc("7日ごと")}</NativeSelectOption>
      <NativeSelectOption value="30d">{tc("30日ごと")}</NativeSelectOption>
    </>
  );
}
