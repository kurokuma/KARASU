"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";
import ReactMarkdown from "react-markdown";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";

import { type CaseDetail, cti } from "../_lib/api";
import { lang, tc } from "../_lib/text";
import { Check } from "./new-case";
import { LoadError, Nothing, type OpenEvidence, useZone } from "./shared";

export function Report({ d, open }: { d: CaseDetail; open: OpenEvidence }) {
  const [shared, setShared] = React.useState(false);
  const [hidden, setHidden] = React.useState(false);
  const [tlp, setTlp] = React.useState("amber");
  const [zone] = useZone();
  const query = new URLSearchParams({ format: "md", lang, tz: zone, shared: shared ? "1" : "0" }).toString();
  const q = useQuery({
    queryKey: ["cti", "report", d.id, query, d.updated],
    queryFn: () => cti.report(d.id, query),
    placeholderData: (v) => v,
  });
  const save = (format: string) =>
    cti
      .download(d.id, `/report?${query.replace("format=md", `format=${format}`)}`)
      .catch((e: Error) => toast.error(e.message));
  const share = (format: string) =>
    cti
      .download(d.id, `/report?${new URLSearchParams({ format, lang, tlp, private: hidden ? "1" : "0" })}`)
      .catch((e: Error) =>
        toast.error(e.message.includes("nothing_to_export") ? tc("この形式で書き出せる値がありません") : e.message),
      );
  return (
    <Card>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void save("md")}>
            {tc("Markdownを保存")}
          </Button>
          <Button variant="outline" size="sm" disabled={shared} onClick={() => void save("csv")}>
            {tc("IOCのCSVを保存")}
          </Button>
          <Button variant="outline" size="sm" disabled={shared} onClick={() => void save("json")}>
            {tc("証拠のJSONを保存")}
          </Button>
          <Check checked={shared} onChange={setShared}>
            {tc("共有用（IOCと本文を伏せる）")}
          </Check>
        </div>
        <div className="space-y-2 rounded-md border p-3 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{tc("ほかのツール用")}</span>
            <Button variant="outline" size="sm" onClick={() => void share("stix")}>
              STIX 2.1
            </Button>
            <NativeSelect size="sm" aria-label="TLP" value={tlp} onChange={(e) => setTlp(e.target.value)}>
              {["clear", "green", "amber", "red"].map((v) => (
                <NativeSelectOption key={v} value={v}>
                  {`TLP:${v.toUpperCase()}`}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            <Button variant="outline" size="sm" onClick={() => void share("sigma")}>
              {tc("Sigmaルール案")}
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={!hidden || d.samples.length === 0}
              onClick={() => void share("yara")}
            >
              {tc("YARAルール案")}
            </Button>
            <Check checked={hidden} onChange={setHidden}>
              {tc("取り込んだファイルと検体の結果も含める")}
            </Check>
          </div>
          <p className="text-muted-foreground text-xs">
            {tc(
              "検知の対象にするのは、情報源が悪性として挙げた値と、マルウェアの設定にあった通信先だけです。ルールは案なので、使う前に誤検知を確認してください。YARAルール案は検体から作ります。",
            )}
          </p>
        </div>
        {q.error && <LoadError error={q.error} />}
        {!q.data && !q.error && <Nothing>{tc("読み込み中")}</Nothing>}
        {q.data && (
          <div className="space-y-2 break-words text-sm [&_h1]:font-semibold [&_h1]:text-lg [&_h2]:mt-5 [&_h2]:border-b [&_h2]:pb-1 [&_h2]:font-semibold [&_ul]:list-disc [&_ul]:space-y-1 [&_ul]:pl-5">
            <ReactMarkdown
              skipHtml
              components={{
                img: () => null,
                a: ({ children }) => {
                  const m = /^E(\d+):(\d+)$/.exec(String(children));
                  const run = m && d.runs[Number(m[1]) - 1];
                  if (!m || !run) return <span>{children}</span>;
                  return (
                    <button type="button" className="text-primary underline" onClick={() => open(run.id, Number(m[2]))}>
                      {children}
                    </button>
                  );
                },
              }}
            >
              {q.data}
            </ReactMarkdown>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
