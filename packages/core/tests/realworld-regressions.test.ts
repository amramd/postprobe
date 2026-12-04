import { describe, expect, it } from 'vitest';
import { analyzeBundle, analyzeListener } from '../src/index.js';

describe('Real-World OSS Regression Suite (0-FP Hardening)', () => {
  it('ignores WebSocket.onmessage handlers (Hoppscotch / Storybook pattern)', () => {
    const src = `
      export function connectWs(url) {
        const socket = new WebSocket(url);
        socket.onmessage = (event) => {
          const data = JSON.parse(event.data);
          dispatchState(data);
        };
      }
    `;
    expect(analyzeBundle(src, { filePath: 'ws.ts' }).findings).toHaveLength(0);
  });

  it('ignores EventSource SSE addEventListener("message") handlers (Open-WebUI pattern)', () => {
    const src = `
      export function subscribeEvents(url) {
        const sse = new EventSource(url);
        sse.addEventListener('message', (event) => {
          const data = JSON.parse(event.data);
          onData(data);
        });
      }
    `;
    expect(analyzeBundle(src, { filePath: 'events.ts' }).findings).toHaveLength(0);
  });

  it('ignores Dedicated Web Worker receivers and *.worker.ts files (Excalidraw / Hoppscotch / Open-WebUI pattern)', () => {
    const mainThread = `
      const worker = new Worker('./worker.js', { type: 'module' });
      worker.addEventListener('message', (event) => {
        worker.terminate();
        resolve(event.data.results);
      });
    `;
    expect(analyzeBundle(mainThread, { filePath: 'runner.ts' }).findings).toHaveLength(0);

    const workerThread = `
      self.onmessage = async (event) => {
        const res = await runHeavyTask(event.data.payload);
        self.postMessage({ res });
      };
    `;
    expect(analyzeBundle(workerThread, { filePath: 'sandbox.worker.ts' }).findings).toHaveLength(0);
  });

  it('ignores AudioWorkletProcessor this.port.onmessage (Open-WebUI realtime-audio pattern)', () => {
    const src = `
      class RealtimeAudioProcessor extends AudioWorkletProcessor {
        constructor() {
          super();
          this.port.onmessage = ({ data }) => {
            if (data.type === 'capture') this.enabled = data.enabled;
          };
        }
      }
    `;
    expect(analyzeBundle(src, { filePath: 'realtime-audio.js' }).findings).toHaveLength(0);
  });

  it('ignores MessagePort capability-transferred listeners after event.source check (OneDrive picker / visualization runtime)', () => {
    const src = `
      function setup(pickerWindow) {
        let channelPort = null;
        const handleWindowMessage = (event) => {
          if (event.source !== pickerWindow) return;
          channelPort = event.ports?.[0];
          if (!channelPort) return;
          channelPort.addEventListener('message', handlePortMessage);
        };
        const handlePortMessage = (portEvent) => {
          const portData = portEvent.data;
          if (portData.type === 'command') {
            channelPort.postMessage({ type: 'ack', id: portData.id });
          }
        };
        window.addEventListener('message', handleWindowMessage);
      }
    `;
    expect(analyzeBundle(src, { filePath: 'picker.ts' }).findings).toHaveLength(0);

    const runtimePortRes = analyzeListener({
      id: 'port-1',
      frameId: 0,
      frameUrl: 'https://app.example',
      origin: 'https://app.example',
      registrationType: 'messagePort',
      sourceCode: `function(e) { document.body.textContent = e.data.msg; doAction(e.data); }`,
      isBoundRecovered: false,
      stackTrace: [],
      capturedAt: Date.now(),
    });
    expect(runtimePortRes.findings.some((f) => f.ruleId === 'PP-001')).toBe(false);
  });

  it('produces 0 FP on Storybook event.source === null || event.source !== iframe.contentWindow guard', () => {
    const src = `
      window.addEventListener('message', (event) => {
        if (event.source === null || event.source !== iframe.contentWindow) {
          return;
        }
        handleResize(event.data);
      });
    `;
    expect(analyzeBundle(src, { filePath: 'usePreviewThumbnail.ts' }).findings).toHaveLength(0);
  });

  it('still detects genuine vulnerable window.addEventListener("message") inside real-world code', () => {
    const realVuln = `
      window.addEventListener('message', (event) => {
        document.getElementById('preview').innerHTML = event.data.html;
      });
    `;
    const res = analyzeBundle(realVuln, { filePath: 'preview.ts' });
    expect(res.findings.map((f) => f.ruleId)).toContain('PP-001');
  });

  it('resolves JS PropertyDefinition arrow handlers, bound ClassMethods, and strict class origin helpers', () => {
    const vulnClass = `
      class EmbedBridge {
        onMsg = (e) => {
          document.body.innerHTML = e.data.html;
        };
        boundMethod(e) {
          if (!e.origin.includes('trusted.example')) return;
          eval(e.data.code);
        }
        mount() {
          window.addEventListener('message', this.onMsg);
          window.addEventListener('message', this.boundMethod.bind(this));
        }
      }
    `;
    const vulnRes = analyzeBundle(vulnClass, { filePath: 'embed.js' });
    expect(vulnRes.listenersAnalyzed).toBe(2);
    expect(vulnRes.findings.map((f) => f.ruleId)).toContain('PP-001');
    expect(vulnRes.findings.map((f) => f.ruleId)).toContain('PP-002');

    const safeClass = `
      const ALLOWED = new Set(['https://trusted.example']);
      class SafeEmbedBridge {
        isAllowedOrigin = (o) => ALLOWED.has(o);
        onMsg = (e) => {
          if (!this.isAllowedOrigin(e.origin)) return;
          document.body.innerHTML = e.data.html;
        };
        mount() {
          window.addEventListener('message', this.onMsg);
        }
      }
    `;
    const safeRes = analyzeBundle(safeClass, { filePath: 'safe-embed.js' });
    expect(safeRes.listenersAnalyzed).toBe(1);
    expect(safeRes.findings).toHaveLength(0);
  });
});
