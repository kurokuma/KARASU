"use client";

import * as React from "react";

import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { intlLocale } from "@/i18n";
import { ApiError } from "@/lib/api-fetch";

import type { Ref } from "../_lib/api";
import { label, tc } from "../_lib/text";

export type Zone = "Asia/Tokyo" | "UTC";
const ZONE_KEY = "artex.cti.zone";

const ZoneContext = React.createContext<[Zone, (z: Zone) => void]>(["Asia/Tokyo", () => undefined]);

export function ZoneProvider({ children }: { children: React.ReactNode }) {
  const [zone, set] = React.useState<Zone>("Asia/Tokyo");
  React.useEffect(() => {
    if (window.localStorage.getItem(ZONE_KEY) === "UTC") set("UTC");
  }, []);
  const change = React.useCallback((z: Zone) => {
    window.localStorage.setItem(ZONE_KEY, z);
    set(z);
  }, []);
  const value = React.useMemo<[Zone, (z: Zone) => void]>(() => [zone, change], [zone, change]);
  return <ZoneContext.Provider value={value}>{children}</ZoneContext.Provider>;
}

export const useZone = () => React.useContext(ZoneContext);

export function ZoneSelect() {
  const [zone, setZone] = useZone();
  return (
    <NativeSelect size="sm" aria-label={tc("表示時刻")} value={zone} onChange={(e) => setZone(e.target.value as Zone)}>
      <NativeSelectOption value="Asia/Tokyo">{tc("日本時間")}</NativeSelectOption>
      <NativeSelectOption value="UTC">UTC</NativeSelectOption>
    </NativeSelect>
  );
}

export function Time({ value }: { value?: string }) {
  const [zone] = useZone();
  if (!value || value.startsWith("0001-")) return <span className="text-muted-foreground">{tc("時刻不明")}</span>;
  const text = new Date(value).toLocaleString(intlLocale, { timeZone: zone, hour12: false });
  return (
    <time dateTime={value} title={value} className="whitespace-nowrap">
      {text}
    </time>
  );
}

const TONE: Record<string, "default" | "secondary" | "destructive" | "outline"> = {
  running: "default",
  failed: "destructive",
  refuted: "destructive",
  changed: "destructive",
  supported: "default",
  partial: "outline",
  incomplete: "outline",
};

export function State({ value }: { value: string }) {
  return <Badge variant={TONE[value] ?? "secondary"}>{label(value)}</Badge>;
}

export function Field({ title, hint, children }: { title: string; hint?: string; children: React.ReactNode }) {
  return (
    <Label className="flex flex-col items-stretch gap-1.5">
      <span>{title}</span>
      {children}
      {hint && <span className="font-normal text-muted-foreground text-xs">{hint}</span>}
    </Label>
  );
}

function reason(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 400) return tc("入力内容を確認してください");
    if (e.status === 404) return tc("見つかりません");
    if (e.status === 409) return tc("現在の状態では実行できません");
    if (e.status === 422 && e.message.includes("too long"))
      return tc("時間がかかりすぎたため中止しました。長い語句で絞ってください");
    if (e.status === 413) return tc("ファイルが大きすぎます");
  }
  return e instanceof Error ? e.message : String(e);
}

// useAction runs one write at a time, reports the result and refreshes.
export function useAction() {
  const client = useQueryClient();
  const [busy, setBusy] = React.useState(false);
  const run = async (work: () => Promise<unknown>, done?: string): Promise<boolean> => {
    setBusy(true);
    try {
      await work();
      if (done) toast.success(done);
      return true;
    } catch (e) {
      toast.error(reason(e));
      return false;
    } finally {
      setBusy(false);
      void client.invalidateQueries({ queryKey: ["cti"] });
    }
  };
  return { busy, run };
}

export function LoadError({ error }: { error: unknown }) {
  return <p className="py-8 text-center text-destructive text-sm">{reason(error)}</p>;
}

export function Nothing({ children }: { children: React.ReactNode }) {
  return <p className="py-8 text-center text-muted-foreground text-sm">{children}</p>;
}

export type OpenEvidence = (run: string, line?: number) => void;

export function Refs({ refs, order, open }: { refs: Ref[]; order: Map<string, number>; open: OpenEvidence }) {
  if (refs.length === 0) return <span className="text-muted-foreground">{tc("なし")}</span>;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {refs.map((r) => (
        <Button
          key={`${r.run}:${r.line}`}
          variant="outline"
          size="xs"
          disabled={!order.has(r.run)}
          onClick={() => open(r.run, r.line)}
        >
          {order.has(r.run) ? `E${order.get(r.run)}:${r.line}` : tc("証拠なし")}
        </Button>
      ))}
    </span>
  );
}
