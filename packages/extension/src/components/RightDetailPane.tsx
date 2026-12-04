import { useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import { generateTestStub, type ListenerAnalysisResult } from '@postprobe/core';
import { SeverityBadge } from './SeverityBadge';

interface RightDetailPaneProps {
  selectedListener: ListenerAnalysisResult | null;
}

export function RightDetailPane({ selectedListener }: RightDetailPaneProps) {
  const [tab, setTab] = useState<'findings' | 'schema' | 'remediation'>('findings');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyText = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const downloadTestStub = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const findings = selectedListener?.findings ?? [];

  return (
    <aside className="w-96 shrink-0 border-l border-zinc-800 bg-zinc-950 flex flex-col overflow-hidden">
      <div className="px-2 py-1.5 border-b border-zinc-800 flex items-center gap-1 bg-zinc-900/30">
        {(['findings', 'schema', 'remediation'] as const).map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`px-2.5 py-1 rounded text-xs font-medium capitalize ${
              tab === t ? 'bg-zinc-800 text-zinc-50' : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            {t === 'findings' ? `Findings (${findings.length})` : t === 'schema' ? 'Message Schema' : 'Remediation'}
          </button>
        ))}
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-3 text-xs">
        {!selectedListener ? (
          <div className="text-zinc-500 text-center py-8">No listener selected.</div>
        ) : tab === 'findings' ? (
          findings.length === 0 ? (
            <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 p-3 text-emerald-300">
              No origin or dataflow vulnerabilities detected on this handler.
            </div>
          ) : (
            findings.map((f, idx) => (
              <div
                key={`${f.ruleId}-${idx}`}
                className="rounded-md border border-zinc-800 bg-zinc-900/50 p-3 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-zinc-100">{f.ruleId}</span>
                  <div className="flex items-center gap-1.5">
                    <span className="text-[10px] text-zinc-400">{f.cwe}</span>
                    <SeverityBadge severity={f.severity} />
                  </div>
                </div>
                <div className="font-medium text-zinc-200">{f.title}</div>
                <p className="text-zinc-400 leading-relaxed">{f.summary}</p>
                {f.evidence.bypassExample && (
                  <div className="rounded bg-zinc-950 border border-zinc-800 p-2">
                    <div className="text-[10px] uppercase tracking-wider text-zinc-500 mb-0.5">
                      Bypass Counterexample
                    </div>
                    <code className="text-[11px] text-red-300 break-all">
                      {f.evidence.bypassExample}
                    </code>
                  </div>
                )}
                {f.sinks.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[10px] uppercase tracking-wider text-zinc-500">
                      Reachable Sinks
                    </div>
                    {f.sinks.map((s, sIdx) => (
                      <div
                        key={sIdx}
                        className="font-mono text-[11px] text-amber-300 bg-zinc-950 border border-zinc-800 rounded px-2 py-1"
                      >
                        [{s.category}] {s.sinkName} (L{s.line}) ← {s.taintedFrom.join(', ')}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))
          )
        ) : tab === 'schema' ? (
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-zinc-300 font-medium">TypeScript Interface</span>
              <button
                onClick={() => void copyText('ts', selectedListener.schema.typescriptInterface)}
                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-[11px]"
              >
                {copiedKey === 'ts' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                Copy TS
              </button>
            </div>
            <pre className="rounded-md border border-zinc-800 bg-zinc-900/60 p-2.5 font-mono text-[11px] text-emerald-300 overflow-x-auto">
              {selectedListener.schema.typescriptInterface}
            </pre>
            <div className="text-[11px] text-zinc-400">
              Requires JSON.parse:{' '}
              <span className="font-mono text-zinc-200">
                {String(selectedListener.schema.requiresJsonParse)}
              </span>
            </div>
            {selectedListener.schema.branches.length > 0 && (
              <div>
                <div className="text-[11px] text-zinc-400 mb-1">Discriminated Branches:</div>
                <div className="flex flex-wrap gap-1">
                  {selectedListener.schema.branches.map((b) => (
                    <span
                      key={b}
                      className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 font-mono text-[10px] text-zinc-300"
                    >
                      {b}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        ) : findings.length === 0 ? (
          <div className="text-zinc-500">No remediation needed for this listener.</div>
        ) : (
          <div className="space-y-3">
            {findings.map((f, idx) => {
              const stub = generateTestStub(f);
              return (
                <div
                  key={`${f.ruleId}-rem-${idx}`}
                  className="rounded-md border border-zinc-800 bg-zinc-900/50 p-3 space-y-2"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-zinc-100">{f.ruleId} Patch</span>
                    <div className="flex items-center gap-1">
                      <button
                        onClick={() => void copyText(`fix-${idx}`, f.remediation.patchedCode)}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-zinc-800 hover:bg-zinc-700 text-[11px]"
                      >
                        {copiedKey === `fix-${idx}` ? (
                          <Check className="w-3 h-3 text-emerald-400" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        Copy Patch
                      </button>
                      <button
                        onClick={() =>
                          downloadTestStub(`${f.ruleId.toLowerCase()}.regression.test.ts`, stub)
                        }
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 hover:bg-emerald-500/25 text-[11px]"
                      >
                        <Download className="w-3 h-3" /> Vitest Stub
                      </button>
                    </div>
                  </div>
                  <p className="text-zinc-400">{f.remediation.explanation}</p>
                  <pre className="rounded bg-zinc-950 border border-zinc-800 p-2 font-mono text-[11px] text-zinc-200 overflow-x-auto">
                    {f.remediation.patchedCode}
                  </pre>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </aside>
  );
}
