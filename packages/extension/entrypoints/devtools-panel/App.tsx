import { useCallback, useEffect, useMemo, useState } from 'react';
import { Download, Radio, RefreshCw, Search, Trash2 } from 'lucide-react';
import { toMarkdownReport, toSarif, type Severity } from '@postprobe/core';
import type { TabSessionState } from '../../src/shared/types';
import { LeftFramePane } from '../../src/components/LeftFramePane';
import { CodeViewer } from '../../src/components/CodeViewer';
import { RightDetailPane } from '../../src/components/RightDetailPane';

function triggerDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function DevToolsPanelApp() {
  const tabId = chrome.devtools.inspectedWindow.tabId;
  const [state, setState] = useState<TabSessionState | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [centerTab, setCenterTab] = useState<'listeners' | 'outgoing'>('listeners');
  const [query, setQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [caidoStatus, setCaidoStatus] = useState<string>('Ready');

  const refresh = useCallback(async () => {
    const res = (await chrome.runtime.sendMessage({
      type: 'POSTPROBE_GET_STATE',
      tabId,
    })) as TabSessionState;
    setState(res);
    setSelectedId((prev) => {
      if (prev && res.listeners.some((l) => l.listener?.id === prev)) return prev;
      return (
        res.listeners.find((l) => !l.noise.isNoise)?.listener?.id ??
        res.listeners[0]?.listener?.id ??
        null
      );
    });
  }, [tabId]);

  useEffect(() => {
    void refresh();
    const timer = setInterval(() => void refresh(), 2000);
    return () => clearInterval(timer);
  }, [refresh]);

  const filteredListeners = useMemo(() => {
    const all = state?.listeners ?? [];
    const q = query.trim().toLowerCase();
    return all.filter((item) => {
      if (severityFilter !== 'all') {
        if (!item.findings.some((f) => f.severity === severityFilter)) return false;
      }
      if (!q) return true;
      const hay = [
        item.listener?.sourceCode ?? '',
        item.listener?.scriptUrl ?? '',
        item.listener?.origin ?? '',
        ...item.findings.map((f) => `${f.ruleId} ${f.title}`),
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [state, query, severityFilter]);

  const selectedListener = useMemo(
    () => filteredListeners.find((l) => l.listener?.id === selectedId) ?? filteredListeners[0] ?? null,
    [filteredListeners, selectedId]
  );

  const allActionableFindings = useMemo(() => {
    return [
      ...(state?.listeners.filter((l) => !l.noise.isNoise).flatMap((l) => l.findings) ?? []),
      ...(state?.outgoing.flatMap((o) => o.findings) ?? []),
    ];
  }, [state]);

  const handleClear = async () => {
    const cleared = (await chrome.runtime.sendMessage({
      type: 'POSTPROBE_CLEAR_TAB',
      tabId,
    })) as TabSessionState;
    setState(cleared);
    setSelectedId(null);
  };

  const handleCaidoSync = async () => {
    setCaidoStatus('Syncing...');
    const res = (await chrome.runtime.sendMessage({
      type: 'POSTPROBE_SYNC_CAIDO',
      tabId,
    })) as { ok: boolean; error?: string };
    setCaidoStatus(res.ok ? 'Synced' : res.error ?? 'Error');
  };

  return (
    <div className="h-screen flex flex-col bg-zinc-950 text-zinc-100 select-none">
      <header className="h-11 px-3 border-b border-zinc-800 bg-zinc-900/50 flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2.5">
          <div className="w-5 h-5 rounded bg-emerald-500/20 border border-emerald-500/40 flex items-center justify-center text-emerald-400 text-xs font-bold">
            P
          </div>
          <span className="font-semibold text-xs tracking-wide text-zinc-100">PostProbe</span>

          <div className="relative ml-2">
            <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter rule, origin, source..."
              className="w-56 pl-7 pr-2 py-1 rounded bg-zinc-950 border border-zinc-800 text-xs text-zinc-200 focus:outline-none focus:border-emerald-500"
            />
          </div>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as 'all' | Severity)}
            className="px-2 py-1 rounded bg-zinc-950 border border-zinc-800 text-xs text-zinc-200 focus:outline-none"
          >
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        <div className="flex items-center gap-1.5 text-xs">
          <button
            onClick={() => void handleCaidoSync()}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-zinc-900 border border-zinc-800 hover:border-zinc-700 text-zinc-200"
            title="Push captured listeners to Caido plugin"
          >
            <Radio className="w-3.5 h-3.5 text-emerald-400" />
            <span>Caido: {caidoStatus}</span>
          </button>

          <button
            onClick={() =>
              triggerDownload(
                'postprobe.sarif',
                JSON.stringify(toSarif(allActionableFindings), null, 2),
                'application/sarif+json'
              )
            }
            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-zinc-900 border border-zinc-800 hover:bg-zinc-800"
          >
            <Download className="w-3 h-3" /> SARIF
          </button>

          <button
            onClick={() =>
              triggerDownload(
                'postprobe-report.md',
                toMarkdownReport(allActionableFindings),
                'text/markdown'
              )
            }
            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-zinc-900 border border-zinc-800 hover:bg-zinc-800"
          >
            <Download className="w-3 h-3" /> MD
          </button>

          <button
            onClick={() =>
              triggerDownload(
                'postprobe-findings.json',
                JSON.stringify(allActionableFindings, null, 2),
                'application/json'
              )
            }
            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-zinc-900 border border-zinc-800 hover:bg-zinc-800"
          >
            <Download className="w-3 h-3" /> JSON
          </button>

          <button
            onClick={() => void refresh()}
            className="p-1.5 rounded hover:bg-zinc-800 text-zinc-400 hover:text-zinc-100"
            title="Refresh"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>

          <button
            onClick={() => void handleClear()}
            className="p-1.5 rounded hover:bg-zinc-800 text-zinc-400 hover:text-red-400"
            title="Clear Tab"
          >
            <Trash2 className="w-3.5 h-3.5" />
          </button>
        </div>
      </header>

      <div className="flex-1 flex min-h-0 overflow-hidden">
        <LeftFramePane
          frames={state?.frames ?? {}}
          listeners={filteredListeners}
          selectedId={selectedListener?.listener?.id ?? null}
          onSelectListener={(id) => {
            setSelectedId(id);
            setCenterTab('listeners');
          }}
        />
        <CodeViewer
          activeTab={centerTab}
          onTabChange={setCenterTab}
          selectedListener={selectedListener}
          outgoing={state?.outgoing ?? []}
        />
        <RightDetailPane selectedListener={selectedListener} />
      </div>
    </div>
  );
}
