import type { CodeAnnotation, ListenerAnalysisResult, OutgoingAnalysisResult } from '@postprobe/core';
import { SeverityBadge } from './SeverityBadge';

interface CodeViewerProps {
  activeTab: 'listeners' | 'outgoing';
  onTabChange: (tab: 'listeners' | 'outgoing') => void;
  selectedListener: ListenerAnalysisResult | null;
  outgoing: OutgoingAnalysisResult[];
}

const LINE_STYLE: Record<CodeAnnotation['kind'], string> = {
  'origin-safe': 'bg-emerald-500/10 border-l-2 border-emerald-500',
  'origin-unsafe': 'bg-red-500/15 border-l-2 border-red-500',
  taint: 'bg-amber-500/10 border-l-2 border-amber-400',
  sink: 'bg-rose-500/15 border-l-2 border-rose-500',
};

const TAG_STYLE: Record<CodeAnnotation['kind'], string> = {
  'origin-safe': 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30',
  'origin-unsafe': 'text-red-400 bg-red-500/10 border-red-500/30',
  taint: 'text-amber-300 bg-amber-500/10 border-amber-500/30',
  sink: 'text-rose-400 bg-rose-500/10 border-rose-500/30',
};

export function CodeViewer({
  activeTab,
  onTabChange,
  selectedListener,
  outgoing,
}: CodeViewerProps) {
  const sourceLines = (selectedListener?.listener?.sourceCode ?? '').split('\n');
  const lineOffset = selectedListener?.listener?.line
    ? Math.max(0, selectedListener.listener.line - 1)
    : 0;

  const annotationsByLocalLine = new Map<number, CodeAnnotation[]>();
  for (const ann of selectedListener?.annotations ?? []) {
    const localLine = Math.max(1, ann.line - lineOffset);
    const list = annotationsByLocalLine.get(localLine) ?? [];
    list.push(ann);
    annotationsByLocalLine.set(localLine, list);
  }

  return (
    <main className="flex-1 min-w-0 bg-zinc-950 flex flex-col overflow-hidden">
      <div className="px-3 py-1.5 border-b border-zinc-800 flex items-center justify-between bg-zinc-900/30">
        <div className="flex items-center gap-1">
          <button
            onClick={() => onTabChange('listeners')}
            className={`px-2.5 py-1 rounded text-xs font-medium ${
              activeTab === 'listeners'
                ? 'bg-zinc-800 text-zinc-50'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            AST-Annotated Listener
          </button>
          <button
            onClick={() => onTabChange('outgoing')}
            className={`px-2.5 py-1 rounded text-xs font-medium ${
              activeTab === 'outgoing'
                ? 'bg-zinc-800 text-zinc-50'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            Outgoing postMessage ({outgoing.length})
          </button>
        </div>

        {activeTab === 'listeners' && selectedListener?.listener && (
          <div className="flex items-center gap-1.5">
            {selectedListener.listener.isBoundRecovered && (
              <span className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                Bound-recovered
              </span>
            )}
            {selectedListener.listener.unwrappedFrom && (
              <span className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-purple-500/15 text-purple-300 border border-purple-500/30">
                Unwrapped from {selectedListener.listener.unwrappedFrom}
              </span>
            )}
            {selectedListener.helperResolved && (
              <span className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                Helper Resolved
              </span>
            )}
          </div>
        )}
      </div>

      {activeTab === 'listeners' ? (
        selectedListener?.listener ? (
          <div className="flex-1 overflow-auto p-3">
            <div className="mb-2 text-[11px] font-mono text-zinc-400 flex items-center justify-between">
              <span className="truncate">
                {selectedListener.listener.scriptUrl ?? selectedListener.listener.frameUrl}
              </span>
              {selectedListener.listener.line !== undefined && (
                <span className="shrink-0">
                  L{selectedListener.listener.line}:{selectedListener.listener.column ?? 0}
                </span>
              )}
            </div>

            {selectedListener.unparseable && (
              <div className="mb-3 rounded border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
                Unparseable handler ({selectedListener.unparseable}). Raw source displayed below.
              </div>
            )}

            <div className="rounded-md border border-zinc-800 bg-zinc-900/40 overflow-x-auto font-mono text-xs leading-5">
              {sourceLines.map((lineText, idx) => {
                const lineNum = idx + 1;
                const rawAnns = annotationsByLocalLine.get(lineNum) ?? [];
                const anns = rawAnns.filter(
                  (a, pos) => rawAnns.findIndex((x) => x.kind === a.kind && x.label === a.label) === pos
                );
                const primary =
                  anns.find((a) => a.kind === 'origin-unsafe') ??
                  anns.find((a) => a.kind === 'sink') ??
                  anns.find((a) => a.kind === 'origin-safe') ??
                  anns[0];
                const rowClass = primary ? LINE_STYLE[primary.kind] : '';

                return (
                  <div key={lineNum} className={`px-2 py-0.5 ${rowClass}`}>
                    <div className="flex items-start">
                      <span className="w-8 shrink-0 select-none text-right pr-3 text-zinc-600">
                        {lineNum}
                      </span>
                      <pre className="flex-1 whitespace-pre-wrap break-words text-zinc-200">{lineText || ' '}</pre>
                    </div>
                    {anns.length > 0 && (
                      <div className="pl-8 flex flex-wrap items-center gap-1 pt-0.5 pb-1">
                        {anns.map((a, aIdx) => (
                          <span
                            key={aIdx}
                            className={`px-1.5 py-0.2 rounded text-[10px] border ${TAG_STYLE[a.kind]}`}
                          >
                            {a.label}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        ) : (
          <div className="flex-1 flex items-center justify-center text-xs text-zinc-500">
            Select a captured listener from the left pane to inspect AST annotations.
          </div>
        )
      ) : (
        <div className="flex-1 overflow-y-auto p-3 space-y-2">
          {outgoing.length === 0 ? (
            <div className="text-xs text-zinc-500 text-center py-8">
              No outgoing wildcard (`*`) `postMessage` calls observed on this tab.
            </div>
          ) : (
            outgoing.map((entry, idx) => (
              <div
                key={entry.message?.id ?? idx}
                className="rounded-md border border-zinc-800 bg-zinc-900/50 p-3 space-y-1.5 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-zinc-200">
                    {entry.message?.sourceOrigin} → targetOrigin: &quot;{entry.message?.targetOrigin}&quot;
                  </span>
                  {entry.findings[0] ? (
                    <SeverityBadge severity={entry.findings[0].severity} />
                  ) : (
                    <span className="text-[10px] text-emerald-400 border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 rounded">
                      BENIGN TELEMETRY
                    </span>
                  )}
                </div>
                <div className="text-[11px] font-mono text-zinc-400">
                  Keys: [{entry.message?.payloadKeys.join(', ') || 'primitive/empty'}]
                </div>
                {entry.message?.matchedPatterns.length ? (
                  <div className="text-[11px] text-orange-300">
                    Sensitive patterns: {entry.message.matchedPatterns.join(', ')}
                  </div>
                ) : null}
              </div>
            ))
          )}
        </div>
      )}
    </main>
  );
}
