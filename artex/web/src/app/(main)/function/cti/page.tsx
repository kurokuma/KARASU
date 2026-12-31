"use client";

import * as React from "react";

import { useSearchParams } from "next/navigation";

import { useQuery } from "@tanstack/react-query";

import { updateQuery } from "@/lib/navigation";

import { CaseView } from "./_components/case-view";
import { Home } from "./_components/home";
import { LoadError, Nothing, ZoneProvider } from "./_components/shared";
import { cti } from "./_lib/api";
import { tc } from "./_lib/text";

function Page() {
  const params = useSearchParams();
  const id = params.get("id");
  const settings = useQuery({ queryKey: ["cti", "settings"], queryFn: cti.settings });
  const cases = useQuery({ queryKey: ["cti", "cases"], queryFn: cti.cases, refetchInterval: 5000, enabled: !id });
  const open = (next: string) => updateQuery({ id: next, tab: null });
  const setTab = (tab: string) => updateQuery({ tab }, "replace");

  if (settings.error) return <LoadError error={settings.error} />;
  if (!settings.data) return <Nothing>{tc("読み込み中")}</Nothing>;
  if (id) {
    return (
      <CaseView
        key={id}
        id={id}
        settings={settings.data}
        tab={params.get("tab") ?? "summary"}
        setTab={setTab}
        open={open}
        back={() => updateQuery({ id: null, tab: "cases" })}
      />
    );
  }
  if (cases.error && !cases.data) return <LoadError error={cases.error} />;
  if (!cases.data) return <Nothing>{tc("読み込み中")}</Nothing>;
  return (
    <Home
      cases={cases.data}
      settings={settings.data}
      tab={params.get("tab") ?? "overview"}
      setTab={setTab}
      open={open}
    />
  );
}

export default function ThreatIntelligencePage() {
  return (
    <div className="p-4 md:p-6">
      <ZoneProvider>
        <React.Suspense>
          <Page />
        </React.Suspense>
      </ZoneProvider>
    </div>
  );
}
