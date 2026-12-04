import { useState } from 'react';
import { ChevronDown, ChevronRight, Globe, Layers, VolumeX } from 'lucide-react';
import type { HeaderReachability, ListenerAnalysisResult } from '@postprobe/core';
import type { FrameRecord } from '../shared/types';
import { SeverityBadge } from './SeverityBadge';

interface LeftFramePaneProps {
  frames: Record<number, FrameRecord>;
  listeners: ListenerAnalysisResult[];
  selectedId: string | null;
  onSelectListener: (id: string) => void;
}

function ReachabilityPills({ reachability }: { reachability?: HeaderReachability }) {
  if (!reachability) return null;
  const framePill =
    reachability.frameable === 'no'
      ? { label: 'Frame: No', cls: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' }
      : reachability.frameable === 'same-origin'
        ? { label: 'Frame: Same', cls: 'bg-blue-500/10 text-blue-400 border-blue-500/30' }
        : { label: 'Frameable', cls: 'bg-amber-500/10 text-amber-400 border-amber-500/30' };

  const popupPill =
    reachability.popupReachable === 'isolated'
      ? { label: 'COOP Isolated', cls: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' }
      : { label: 'Popup OK', cls: 'bg-orange-500/10 text-orange-400 border-orange-500/30' };

  return (
    <div className="flex flex-wrap gap-1 mt-1">
      <span className={`px-1.5 py-0.5 rounded text-[10px] border ${framePill.cls}`}>
        {framePill.label}
      </span>
      <span className={`px-1.5 py-0.5 rounded text-[10px] border ${popupPill.cls}`}>
        {popupPill.label}
      </span>
    </div>
  );
}

export function LeftFramePane({
  frames,
  listeners,
  selectedId,
  onSelectListener,
}: LeftFramePaneProps) {
  const [noiseExpanded, setNoiseExpanded] = useState(false);

  const actionableListeners = listeners.filter((l) => !l.noise.isNoise);
  const noiseListeners = listeners.filter((l) => l.noise.isNoise);

  const frameIds = Array.from(
    new Set([
      ...Object.keys(frames).map(Number),
      ...actionableListeners.map((l) => l.listener?.frameId ?? 0),
    ])
  ).sort((a, b) => a - b);

  return (
    <aside className="w-72 shrink-0 border-r border-zinc-800 bg-zinc-950 flex flex-col overflow-hidden">
      <div className="px-3 py-2 border-b border-zinc-800 flex items-center justify-between text-xs font-medium text-zinc-300">
        <span className="inline-flex items-center gap-1.5">
          <Layers className="w-3.5 h-3.5 text-zinc-400" /> Frames & Listeners
        </span>
        <span className="text-[11px] text-zinc-500">{actionableListeners.length}</span>
      </div>

      <div className="flex-1 overflow-y-auto p-2 space-y-2">
        {frameIds.length === 0 && (
          <div className="text-xs text-zinc-500 p-3 text-center">
            Waiting for page `message` listeners...
          </div>
        )}

        {frameIds.map((fid) => {
          const frame = frames[fid];
          const frameListeners = actionableListeners.filter(
            (l) => (l.listener?.frameId ?? 0) === fid
          );
          if (!frame && frameListeners.length === 0) return null;

          const label = fid === 0 ? 'top' : `iframe#${fid}`;
          const origin = frame?.origin ?? frameListeners[0]?.listener?.origin ?? 'unknown';

          return (
            <div key={fid} className="rounded-md border border-zinc-800/80 bg-zinc-900/40 p-2">
              <div className="flex items-center gap-1.5 text-xs">
                <Globe className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span className="font-mono font-semibold text-zinc-200">{label}</span>
                <span className="font-mono text-[11px] text-zinc-400 truncate" title={origin}>
                  {origin}
                </span>
              </div>
              <ReachabilityPills reachability={frame?.reachability} />

              <div className="mt-2 space-y-1">
                {frameListeners.length === 0 ? (
                  <div className="text-[11px] text-zinc-500 pl-2">No listeners captured</div>
                ) : (
                  frameListeners.map((item) => {
                    const id = item.listener?.id ?? '';
                    const topFinding = item.findings[0];
                    const active = selectedId === id;
                    return (
                      <button
                        key={id}
                        onClick={() => onSelectListener(id)}
                        className={`w-full text-left px-2 py-1.5 rounded text-xs transition-colors border ${
                          active
                            ? 'bg-zinc-800 border-emerald-500/40 text-zinc-50'
                            : 'bg-zinc-950/60 border-zinc-800/60 text-zinc-300 hover:bg-zinc-900'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1">
                          <span className="font-mono text-[11px] truncate">
                            {item.listener?.registrationType}
                          </span>
                          {topFinding ? (
                            <SeverityBadge severity={topFinding.severity} />
                          ) : (
                            <span className="text-[10px] text-emerald-400 font-medium">SAFE</span>
                          )}
                        </div>
                        <div className="text-[10px] text-zinc-500 truncate mt-0.5 font-mono">
                          {item.listener?.scriptUrl ?? item.listener?.frameUrl}
                        </div>
                      </button>
                    );
                  })
                )}
              </div>
            </div>
          );
        })}
      </div>

      {noiseListeners.length > 0 && (
        <div className="border-t border-zinc-800 bg-zinc-900/50">
          <button
            onClick={() => setNoiseExpanded((v) => !v)}
            className="w-full px-3 py-2 flex items-center justify-between text-xs text-zinc-400 hover:text-zinc-200"
          >
            <span className="inline-flex items-center gap-1.5">
              <VolumeX className="w-3.5 h-3.5" /> Collapse Third-Party Noise ({noiseListeners.length})
            </span>
            {noiseExpanded ? (
              <ChevronDown className="w-3.5 h-3.5" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5" />
            )}
          </button>

          {noiseExpanded && (
            <div className="max-h-40 overflow-y-auto px-2 pb-2 space-y-1">
              {noiseListeners.map((item) => {
                const id = item.listener?.id ?? '';
                return (
                  <button
                    key={id}
                    onClick={() => onSelectListener(id)}
                    className={`w-full text-left px-2 py-1 rounded text-[11px] border ${
                      selectedId === id
                        ? 'bg-zinc-800 border-zinc-600 text-zinc-100'
                        : 'bg-zinc-950 border-zinc-800/60 text-zinc-400 hover:text-zinc-200'
                    }`}
                  >
                    <div className="font-medium">{item.noise.vendor ?? 'Third-Party'}</div>
                    <div className="text-[10px] text-zinc-500 truncate">{item.noise.reason}</div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      )}
    </aside>
  );
}
