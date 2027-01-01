"use client";

import * as React from "react";

import { PlusIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

import type { CtiCase, CtiSettings } from "../_lib/api";
import { label, tc } from "../_lib/text";
import { AssetsPanel } from "./assets";
import { NewsCard } from "./feeds";
import { HuntPanel } from "./hunt";
import { NewCase } from "./new-case";
import { PlaybookPanel } from "./playbooks";
import { SearchPanel } from "./search";
import { SettingsPanel } from "./settings";
import { Nothing, State, Time, ZoneSelect } from "./shared";
import { MetricsCard } from "./upkeep";

export function CaseTable({ cases, open }: { cases: CtiCase[]; open: (id: string) => void }) {
  if (cases.length === 0) return <Nothing>{tc("該当する案件はありません")}</Nothing>;
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{tc("調査内容")}</TableHead>
          <TableHead>{tc("対象")}</TableHead>
          <TableHead>{tc("状態")}</TableHead>
          <TableHead>{tc("最終変化")}</TableHead>
          <TableHead>{tc("次回")}</TableHead>
          <TableHead>{tc("更新")}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {cases.map((c) => (
          <TableRow key={c.id}>
            <TableCell className="max-w-80 whitespace-normal">
              <button type="button" className="text-left underline-offset-2 hover:underline" onClick={() => open(c.id)}>
                {c.question}
              </button>
              {c.branch && (
                <div className="text-muted-foreground text-xs">
                  {tc("分岐")}: {c.branch}
                </div>
              )}
            </TableCell>
            <TableCell className="max-w-60 break-all whitespace-normal font-mono text-xs">
              {c.target.unicode ?? c.target.value}
            </TableCell>
            <TableCell>
              <State value={c.status} />
              <div className="mt-1 text-muted-foreground text-xs">{label(c.stage || c.reason)}</div>
            </TableCell>
            <TableCell>{c.last_change ? <Time value={c.last_change} /> : "—"}</TableCell>
            <TableCell>{c.due_at ? <Time value={c.due_at} /> : "—"}</TableCell>
            <TableCell>
              <Time value={c.updated} />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

export function Home({
  cases,
  settings,
  tab,
  setTab,
  open,
}: {
  cases: CtiCase[];
  settings: CtiSettings;
  tab: string;
  setTab: (v: string) => void;
  open: (id: string) => void;
}) {
  const [creating, setCreating] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const find = search.trim().toLowerCase();
  const shown = cases.filter((c) =>
    [c.question, c.target.raw, c.target.value, c.target.unicode ?? ""].some((v) => v.toLowerCase().includes(find)),
  );
  const count = (...status: string[]) => cases.filter((c) => status.includes(c.status)).length;
  const week = Date.now() - 7 * 86_400_000;
  const changed = cases.filter((c) => c.last_change && Date.parse(c.last_change) > week);
  const missing = settings.sources.filter((s) => s.key === "threatfox" && !s.configured);
  const tiles: [string, number][] = [
    [tc("実行中・待機中"), count("running", "queued")],
    [tc("要確認（未完了・失敗・停止）"), count("partial", "failed", "stopped")],
    [tc("7日以内に変化"), changed.length],
    [tc("定期再調査"), cases.filter((c) => c.due_at).length],
  ];
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="mr-auto">
          <h1 className="font-semibold text-xl">{tc("脅威インテリジェンス")}</h1>
          <p className="text-muted-foreground text-sm">
            {tc("情報収集、関連付け、検体解析、検証、報告までを案件ごとに自動で行います")}
          </p>
        </div>
        <ZoneSelect />
        <Button onClick={() => setCreating(true)}>
          <PlusIcon />
          {tc("新しい調査案件")}
        </Button>
      </div>
      <Tabs value={tab} onValueChange={(v) => setTab(String(v))}>
        <TabsList className="max-w-full justify-start overflow-x-auto overflow-y-hidden">
          <TabsTrigger value="overview">{tc("ダッシュボード")}</TabsTrigger>
          <TabsTrigger value="cases">{tc("調査案件")}</TabsTrigger>
          <TabsTrigger value="hunt">{tc("調査候補")}</TabsTrigger>
          <TabsTrigger value="assets">{tc("自分の資産")}</TabsTrigger>
          <TabsTrigger value="playbooks">{tc("手順書")}</TabsTrigger>
          <TabsTrigger value="search">{tc("横断検索")}</TabsTrigger>
          <TabsTrigger value="settings">{tc("設定")}</TabsTrigger>
        </TabsList>
        <TabsContent value="overview" className="mt-4 space-y-4">
          {(missing.length > 0 || !settings.llm) && (
            <Card>
              <CardContent className="flex flex-wrap items-center gap-3 text-sm">
                <span className="mr-auto">
                  {!settings.llm && <span className="mr-3">{tc("使えるLLM設定がありません")}</span>}
                  {missing.length > 0 && `${tc("APIキー未設定")}: ${missing.map((s) => s.name).join(", ")}`}
                </span>
                <Button size="sm" variant="outline" onClick={() => setTab("settings")}>
                  {tc("設定を開く")}
                </Button>
              </CardContent>
            </Card>
          )}
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            {tiles.map(([title, n]) => (
              <Card key={title}>
                <CardContent>
                  <div className="text-muted-foreground text-sm">{title}</div>
                  <div className="font-semibold text-2xl tabular-nums">{n}</div>
                </CardContent>
              </Card>
            ))}
          </div>
          <NewsCard open={open} />
          <Card>
            <CardHeader>
              <CardTitle>{tc("最近更新した案件")}</CardTitle>
            </CardHeader>
            <CardContent>
              <CaseTable cases={cases.slice(0, 8)} open={open} />
            </CardContent>
          </Card>
          <MetricsCard />
        </TabsContent>
        <TabsContent value="cases" className="mt-4">
          <Card>
            <CardContent className="space-y-3">
              <Input
                className="max-w-sm"
                aria-label={tc("案件を検索")}
                placeholder={tc("案件を検索")}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <CaseTable cases={shown} open={open} />
            </CardContent>
          </Card>
        </TabsContent>
        <TabsContent value="hunt" className="mt-4">
          {tab === "hunt" && <HuntPanel settings={settings} open={open} />}
        </TabsContent>
        <TabsContent value="assets" className="mt-4">
          {tab === "assets" && <AssetsPanel open={open} />}
        </TabsContent>
        <TabsContent value="playbooks" className="mt-4">
          {tab === "playbooks" && <PlaybookPanel open={open} />}
        </TabsContent>
        <TabsContent value="search" className="mt-4">
          <SearchPanel open={open} />
        </TabsContent>
        <TabsContent value="settings" className="mt-4">
          <SettingsPanel settings={settings} />
        </TabsContent>
      </Tabs>
      {creating && (
        <NewCase
          settings={settings}
          onClose={() => setCreating(false)}
          onCreated={(c) => {
            setCreating(false);
            open(c.id);
          }}
        />
      )}
    </>
  );
}
