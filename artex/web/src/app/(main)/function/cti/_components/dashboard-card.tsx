"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, RadarIcon } from "lucide-react";

import { Card } from "@/components/ui/card";
import { setVisibleInterval } from "@/lib/polling";

import { type CtiCase, cti } from "../_lib/api";
import { label, tc } from "../_lib/text";
import { State, Time, ZoneProvider } from "./shared";

const page = (id: string, tab: string) => `/function/cti/?id=${encodeURIComponent(id)}&tab=${tab}`;
// Cases of an older version have a conclusion without its time.
const at = (c: CtiCase) => (c.concluded_at ? Date.parse(c.concluded_at) : 0);
const rank: Record<string, number> = { running: 0, queued: 1 };

/** The threat-intelligence cases on the dashboard of ARTEX. */
export function CtiDashboardCard() {
  const [cases, setCases] = React.useState<CtiCase[] | null>(null);
  const [failed, setFailed] = React.useState(false);
  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const list = await cti.cases();
        if (!alive) return;
        setCases(list);
        setFailed(false);
      } catch {
        if (alive) setFailed(true);
      }
    };
    void load();
    const stop = setVisibleInterval(load, 15000);
    return () => {
      alive = false;
      stop();
    };
  }, []);

  const all = cases ?? [];
  const count = (...status: string[]) => all.filter((c) => status.includes(c.status)).length;
  const active = all
    .filter((c) => c.status in rank)
    .sort((a, b) => rank[a.status] - rank[b.status])
    .slice(0, 5);
  const concluded = all
    .filter((c) => c.conclusion)
    .sort((a, b) => at(b) - at(a) || Date.parse(b.updated) - Date.parse(a.updated))
    .slice(0, 3);
  const counts: [string, number][] = [
    [tc("実行中・待機中"), count("running", "queued")],
    [tc("要確認（未完了・失敗・停止）"), count("partial", "failed", "stopped")],
  ];

  return (
    <ZoneProvider>
      <Card className="p-4">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
          <div className="mr-auto flex items-center gap-1.5 font-semibold">
            <RadarIcon className="size-3.5 text-muted-foreground" />
            {tc("脅威インテリジェンス")}
          </div>
          {cases &&
            counts.map(([title, n]) => (
              <span key={title} className="text-muted-foreground">
                {title} <span className="font-semibold text-foreground tabular-nums">{n}</span>
              </span>
            ))}
          <Link
            href="/function/cti/?tab=cases"
            className="flex items-center gap-0.5 text-muted-foreground hover:text-foreground"
          >
            {tc("すべての案件")} <ArrowUpRightIcon className="size-3" />
          </Link>
        </div>
        {failed && <p className="text-destructive text-xs">{tc("脅威インテリジェンスの状態を取得できません")}</p>}
        {cases && (
          <div className="grid grid-cols-1 gap-4 text-xs lg:grid-cols-2">
            <div className="min-w-0 space-y-2">
              <div className="text-muted-foreground">{tc("調査中の案件")}</div>
              {active.length === 0 && <div className="text-muted-foreground">{tc("調査中の案件はありません")}</div>}
              {active.map((c) => (
                <Link key={c.id} href={page(c.id, "summary")} className="flex items-center gap-2 hover:underline">
                  <State value={c.status} />
                  <span className="min-w-0 truncate">{c.question}</span>
                  <span className="ml-auto shrink-0 text-muted-foreground">{c.stage && label(c.stage)}</span>
                </Link>
              ))}
            </div>
            <div className="min-w-0 space-y-2">
              <div className="text-muted-foreground">{tc("新しい結論")}</div>
              {concluded.length === 0 && <div className="text-muted-foreground">{tc("結論はまだありません")}</div>}
              {concluded.map((c) => (
                <Link key={c.id} href={page(c.id, "summary")} className="block hover:underline">
                  <div className="flex items-center gap-2">
                    <span className="min-w-0 truncate font-medium">{c.question}</span>
                    <span className="ml-auto shrink-0 text-muted-foreground">
                      <Time value={c.concluded_at} />
                    </span>
                  </div>
                  <p className="line-clamp-2 break-words text-muted-foreground">{c.conclusion}</p>
                </Link>
              ))}
            </div>
          </div>
        )}
      </Card>
    </ZoneProvider>
  );
}
