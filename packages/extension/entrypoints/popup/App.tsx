import { useEffect, useState } from 'react';
import { ShieldAlert, ShieldCheck, Radio, RefreshCw, Trash2 } from 'lucide-react';
import type { Severity } from '@postprobe/core';
import type { CaidoBridgeConfig, TabSessionState } from '../../src/shared/types';

export function PopupApp() {
  const [tabId, setTabId] = useState<number | null>(null);
  const [state, setState] = useState<TabSessionState | null>(null);
  const [caidoCfg, setCaidoCfg] = useState<CaidoBridgeConfig>({
    enabled: false,
    endpointUrl: 'http://postprobe.caido.local/ingest',
    ingestToken: '',
    domainAllowlist: [],
  });
  const [syncMsg, setSyncMsg] = useState<string>('');

  const loadTabState = async (tid: number) => {
    const res = (await chrome.runtime.sendMessage({
      type: 'POSTPROBE_GET_STATE',
      tabId: tid,
    })) as TabSessionState;
    setState(res);
  };

  useEffect(() => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const activeId = tabs[0]?.id ?? null;
      setTabId(activeId);
      if (activeId !== null) {
        void loadTabState(activeId);
      }
    });
    chrome.runtime.sendMessage({ type: 'POSTPROBE_GET_CAIDO_CONFIG' }, (cfg) => {
      if (cfg) setCaidoCfg(cfg as CaidoBridgeConfig);
    });
  }, []);

  const allFindings = [
    ...(state?.listeners.filter((l) => !l.noise.isNoise).flatMap((l) => l.findings) ?? []),
    ...(state?.outgoing.flatMap((o) => o.findings) ?? []),
  ];

  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of allFindings) counts[f.severity]++;

  const noiseCount = state?.listeners.filter((l) => l.noise.isNoise).length ?? 0;

  const toggleCaido = async (enabled: boolean) => {
    const next = { ...caidoCfg, enabled };
    setCaidoCfg(next);
    await chrome.runtime.sendMessage({ type: 'POSTPROBE_SET_CAIDO_CONFIG', config: next });
  };

  const handleSyncNow = async () => {
    if (tabId === null) return;
    setSyncMsg('Syncing...');
    const res = (await chrome.runtime.sendMessage({
      type: 'POSTPROBE_SYNC_CAIDO',
      tabId,
    })) as { ok: boolean; error?: string };
    setSyncMsg(res.ok ? 'Synced to Caido' : res.error ?? 'Failed');
  };

  const handleClear = async () => {
    if (tabId === null) return;
    const cleared = (await chrome.runtime.sendMessage({
      type: 'POSTPROBE_CLEAR_TAB',
      tabId,
    })) as TabSessionState;
    setState(cleared);
  };

  return (
    <div className="p-3.5 space-y-3 bg-zinc-950 text-zinc-100 text-xs">
      <header className="flex items-center justify-between border-b border-zinc-800 pb-2.5">
        <div className="flex items-center gap-2">
          <div className="w-6 h-6 rounded-md bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400 font-bold">
            P
          </div>
          <div>
            <div className="font-semibold text-sm text-zinc-50 leading-tight">PostProbe</div>
            <div className="text-[11px] text-zinc-400">AST postMessage Auditor</div>
          </div>
        </div>
        <div className="flex items-center gap-1">
          {tabId !== null && (
            <>
              <button
                onClick={() => void loadTabState(tabId)}
                className="p-1.5 rounded hover:bg-zinc-800 text-zinc-400 hover:text-zinc-100"
                title="Refresh"
              >
                <RefreshCw className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={() => void handleClear()}
                className="p-1.5 rounded hover:bg-zinc-800 text-zinc-400 hover:text-red-400"
                title="Clear active tab"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </>
          )}
        </div>
      </header>

      <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-3 space-y-2">
        <div className="flex items-center justify-between">
          <span className="text-zinc-400">Active Tab Summary</span>
          {allFindings.length > 0 ? (
            <span className="inline-flex items-center gap-1 text-red-400 font-medium">
              <ShieldAlert className="w-3.5 h-3.5" /> {allFindings.length} finding(s)
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
              <ShieldCheck className="w-3.5 h-3.5" /> Clean
            </span>
          )}
        </div>

        <div className="grid grid-cols-4 gap-1.5 text-center">
          <div className="rounded bg-red-500/10 border border-red-500/20 py-1">
            <div className="text-red-400 font-semibold">{counts.critical}</div>
            <div className="text-[10px] text-zinc-400">Crit</div>
          </div>
          <div className="rounded bg-orange-500/10 border border-orange-500/20 py-1">
            <div className="text-orange-400 font-semibold">{counts.high}</div>
            <div className="text-[10px] text-zinc-400">High</div>
          </div>
          <div className="rounded bg-amber-500/10 border border-amber-500/20 py-1">
            <div className="text-amber-400 font-semibold">{counts.medium}</div>
            <div className="text-[10px] text-zinc-400">Med</div>
          </div>
          <div className="rounded bg-blue-500/10 border border-blue-500/20 py-1">
            <div className="text-blue-400 font-semibold">{counts.low}</div>
            <div className="text-[10px] text-zinc-400">Low</div>
          </div>
        </div>

        <div className="flex items-center justify-between text-[11px] text-zinc-400 pt-1">
          <span>Listeners: {state?.listeners.length ?? 0}</span>
          <span>Outgoing (*): {state?.outgoing.length ?? 0}</span>
          <span>Noise: {noiseCount}</span>
        </div>
      </div>

      <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-3 space-y-2">
        <div className="flex items-center justify-between">
          <span className="inline-flex items-center gap-1.5 font-medium text-zinc-200">
            <Radio className="w-3.5 h-3.5 text-emerald-400" /> Caido Bridge
          </span>
          <label className="inline-flex items-center gap-1.5 cursor-pointer">
            <input
              type="checkbox"
              checked={caidoCfg.enabled}
              onChange={(e) => void toggleCaido(e.target.checked)}
              className="accent-emerald-500"
            />
            <span className="text-[11px] text-zinc-400">{caidoCfg.enabled ? 'Auto' : 'Off'}</span>
          </label>
        </div>

        <input
          type="text"
          value={caidoCfg.endpointUrl}
          onChange={(e) => setCaidoCfg({ ...caidoCfg, endpointUrl: e.target.value })}
          onBlur={() =>
            void chrome.runtime.sendMessage({
              type: 'POSTPROBE_SET_CAIDO_CONFIG',
              config: caidoCfg,
            })
          }
          placeholder="http://postprobe.caido.local/ingest"
          className="w-full rounded bg-zinc-950 border border-zinc-800 px-2 py-1 text-[11px] font-mono text-zinc-200 focus:outline-none focus:border-emerald-500"
        />

        <input
          type="password"
          value={caidoCfg.ingestToken}
          onChange={(e) => setCaidoCfg({ ...caidoCfg, ingestToken: e.target.value })}
          onBlur={() =>
            void chrome.runtime.sendMessage({
              type: 'POSTPROBE_SET_CAIDO_CONFIG',
              config: caidoCfg,
            })
          }
          placeholder="X-PostProbe-Token (optional)"
          className="w-full rounded bg-zinc-950 border border-zinc-800 px-2 py-1 text-[11px] font-mono text-zinc-200 focus:outline-none focus:border-emerald-500"
        />

        <div className="flex items-center justify-between gap-2">
          <button
            onClick={() => void handleSyncNow()}
            className="px-2.5 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-100 text-[11px] font-medium"
          >
            Sync Now
          </button>
          {syncMsg && <span className="text-[11px] text-zinc-400 truncate">{syncMsg}</span>}
        </div>
      </div>

      <p className="text-[11px] text-zinc-500 text-center">
        Open DevTools → <span className="text-zinc-300 font-medium">PostProbe</span> tab for full AST workbench.
      </p>
    </div>
  );
}
