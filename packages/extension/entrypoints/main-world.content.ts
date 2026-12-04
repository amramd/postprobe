import { defineContentScript } from 'wxt/utils/define-content-script';

export default defineContentScript({
  matches: ['<all_urls>'],
  runAt: 'document_start',
  world: 'MAIN',
  allFrames: true,
  matchOriginAsFallback: true,
  main() {
    try {
      const g = globalThis as typeof globalThis & { __postprobeHooked__?: boolean };
      if (g.__postprobeHooked__) return;
      g.__postprobeHooked__ = true;

      // Cache native prototypes immediately before patching
      const _addEventListener = EventTarget.prototype.addEventListener;
      const _dispatchEvent = EventTarget.prototype.dispatchEvent;
      const _postMessage =
        typeof window.postMessage === 'function' ? window.postMessage : Window.prototype.postMessage;
      const _bind = Function.prototype.bind;
      const _fnToString = Function.prototype.toString;
      const _WeakMap = WeakMap;
      const _CustomEvent = CustomEvent;
      const _defineProperty = Object.defineProperty;
      const _getOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
      const _ArrayIsArray = Array.isArray;
      const _ObjectKeys = Object.keys;
      const _JSONStringify = JSON.stringify;
      const _Error = Error;

      const boundOriginals = new _WeakMap<(...args: unknown[]) => unknown, (...args: unknown[]) => unknown>();
      const seenListeners = new _WeakMap<object, boolean>();
      let inHook = false;
      let channelName: string | null = null;
      const pendingBuffer: string[] = [];

      const ATTR_NAME = 'data-postprobe-ch';
      const INIT_EVENT = '__postprobe_init__';
      const READY_EVENT = '__postprobe_ready__';

      const SENSITIVE_KEYS = [
        'token',
        'jwt',
        'auth',
        'session',
        'secret',
        'apikey',
        'api_key',
        'access_token',
        'id_token',
        'refresh_token',
        'csrf',
        'cookie',
        'password',
        'credential',
        'bearer',
        'email',
      ];

      const APM_KEYS: Array<[string, string]> = [
        ['__sentry_original__', 'Sentry'],
        ['nr@original', 'NewRelic'],
        ['_dd_original', 'Datadog'],
        ['__zone_symbol__originalDelegate', 'Zone.js'],
        ['_wrapped', 'APM'],
        ['handler', 'jQuery'],
      ];

      const emitSerialized = (json: string): void => {
        if (!channelName) {
          if (pendingBuffer.length < 200) pendingBuffer.push(json);
          return;
        }
        inHook = true;
        try {
          _dispatchEvent.call(document, new _CustomEvent(channelName, { detail: json }));
        } finally {
          inHook = false;
        }
      };

      const acceptChannel = (ch: string): void => {
        if (!ch || channelName === ch) return;
        channelName = ch;
        try {
          if (document.documentElement) {
            document.documentElement.removeAttribute(ATTR_NAME);
          }
        } catch {}
        while (pendingBuffer.length > 0) {
          const next = pendingBuffer.shift();
          if (next) emitSerialized(next);
        }
      };

      // Check if isolated world already placed the randomized channel attribute
      try {
        const existingCh = document.documentElement?.getAttribute(ATTR_NAME);
        if (existingCh) acceptChannel(existingCh);
      } catch {}

      _addEventListener.call(
        document,
        INIT_EVENT,
        ((ev: Event) => {
          const ce = ev as CustomEvent<string>;
          if (typeof ce.detail === 'string' && ce.detail) {
            acceptChannel(ce.detail);
          }
        }) as EventListener,
        false
      );

      // Signal readiness in case isolated world loaded first and missed attribute timing
      try {
        _dispatchEvent.call(document, new _CustomEvent(READY_EVENT));
      } catch {}

      const unwrapFunction = (
        fn: unknown
      ): {
        fn: ((...args: unknown[]) => unknown) | null;
        isBoundRecovered: boolean;
        unwrappedFrom?: string;
      } => {
        let current: unknown = fn;
        if (typeof current !== 'function' && current && typeof current === 'object') {
          const handleFn = (current as { handleEvent?: unknown }).handleEvent;
          if (typeof handleFn === 'function') current = handleFn;
        }
        if (typeof current !== 'function') {
          return { fn: null, isBoundRecovered: false };
        }

        let isBoundRecovered = false;
        let unwrappedFrom: string | undefined;

        for (let depth = 0; depth < 8; depth++) {
          const asFn = current as ((...args: unknown[]) => unknown) & Record<string, unknown>;
          const boundOrig = boundOriginals.get(asFn);
          if (boundOrig && boundOrig !== asFn) {
            current = boundOrig;
            isBoundRecovered = true;
            continue;
          }

          let foundApm = false;
          for (let i = 0; i < APM_KEYS.length; i++) {
            const pair = APM_KEYS[i]!;
            const candidate = asFn[pair[0]];
            if (typeof candidate === 'function' && candidate !== asFn) {
              current = candidate;
              if (!unwrappedFrom) unwrappedFrom = pair[1];
              foundApm = true;
              break;
            }
          }
          if (!foundApm) break;
        }

        return {
          fn: current as (...args: unknown[]) => unknown,
          isBoundRecovered,
          unwrappedFrom,
        };
      };

      const parseStackLocation = (): {
        stackTrace: string[];
        scriptUrl?: string;
        line?: number;
        column?: number;
      } => {
        const raw = new _Error().stack ?? '';
        const lines = raw.split('\n').slice(2, 8).map((l) => l.trim());
        let scriptUrl: string | undefined;
        let line: number | undefined;
        let column: number | undefined;

        for (let i = 0; i < lines.length; i++) {
          const frame = lines[i]!;
          const httpIdx = frame.indexOf('http://');
          const httpsIdx = frame.indexOf('https://');
          const startIdx = httpIdx !== -1 ? httpIdx : httpsIdx;
          if (startIdx === -1) continue;

          let sub = frame.slice(startIdx);
          if (sub.endsWith(')')) sub = sub.slice(0, -1);
          const lastColon = sub.lastIndexOf(':');
          if (lastColon === -1) continue;
          const colNum = Number(sub.slice(lastColon + 1));
          const beforeCol = sub.slice(0, lastColon);
          const secondColon = beforeCol.lastIndexOf(':');
          if (secondColon === -1) continue;
          const lineNum = Number(beforeCol.slice(secondColon + 1));
          const urlPart = beforeCol.slice(0, secondColon);
          if (urlPart && !Number.isNaN(lineNum)) {
            scriptUrl = urlPart;
            line = lineNum;
            column = Number.isNaN(colNum) ? 0 : colNum;
            break;
          }
        }

        return { stackTrace: lines, scriptUrl, line, column };
      };

      let seq = 0;
      const nextId = (prefix: string): string => `${prefix}_${Date.now().toString(36)}_${++seq}`;

      const recordListener = (
        rawListener: unknown,
        registrationType: 'addEventListener' | 'onmessage' | 'messagePort'
      ): void => {
        if (inHook || !rawListener) return;
        try {
          if (typeof rawListener === 'object' || typeof rawListener === 'function') {
            if (seenListeners.has(rawListener as object)) return;
            seenListeners.set(rawListener as object, true);
          }

          const unwrapped = unwrapFunction(rawListener);
          if (!unwrapped.fn) return;

          let sourceCode = '';
          try {
            sourceCode = _fnToString.call(unwrapped.fn);
          } catch {
            sourceCode = 'function () { [native code] }';
          }

          const loc = parseStackLocation();
          const payload = {
            kind: 'listener',
            listener: {
              id: nextId('lst'),
              frameUrl: location.href,
              origin: location.origin,
              registrationType,
              sourceCode,
              isBoundRecovered: unwrapped.isBoundRecovered,
              ...(unwrapped.unwrappedFrom ? { unwrappedFrom: unwrapped.unwrappedFrom } : {}),
              ...(loc.scriptUrl ? { scriptUrl: loc.scriptUrl } : {}),
              ...(loc.line !== undefined ? { line: loc.line } : {}),
              ...(loc.column !== undefined ? { column: loc.column } : {}),
              stackTrace: loc.stackTrace,
              capturedAt: Date.now(),
            },
          };

          emitSerialized(_JSONStringify(payload));
        } catch {}
      };

      const scanSensitivePayload = (
        data: unknown
      ): { payloadKeys: string[]; containsSensitivePattern: boolean; matchedPatterns: string[] } => {
        const keys: string[] = [];
        const matched: string[] = [];

        const checkStr = (s: string): void => {
          const lower = s.toLowerCase();
          for (let i = 0; i < SENSITIVE_KEYS.length; i++) {
            const kw = SENSITIVE_KEYS[i]!;
            if (lower.includes(kw) && !matched.includes(kw)) {
              matched.push(kw);
            }
          }
          if (s.startsWith('eyJ') && s.split('.').length >= 2 && !matched.includes('jwt-value')) {
            matched.push('jwt-value');
          }
        };

        const walk = (val: unknown, depth: number): void => {
          if (depth > 3 || val === null || val === undefined) return;
          if (typeof val === 'string') {
            checkStr(val);
            return;
          }
          if (_ArrayIsArray(val)) {
            for (let i = 0; i < Math.min(val.length, 20); i++) walk(val[i], depth + 1);
            return;
          }
          if (typeof val === 'object') {
            const objKeys = _ObjectKeys(val as Record<string, unknown>);
            for (let i = 0; i < Math.min(objKeys.length, 30); i++) {
              const k = objKeys[i]!;
              if (depth === 0) keys.push(k);
              checkStr(k);
              try {
                walk((val as Record<string, unknown>)[k], depth + 1);
              } catch {}
            }
          }
        };

        walk(data, 0);
        return {
          payloadKeys: keys,
          containsSensitivePattern: matched.length > 0,
          matchedPatterns: matched,
        };
      };

      // 1. Hook Function.prototype.bind using WeakMap recovery
      Function.prototype.bind = function (
        this: (...args: unknown[]) => unknown,
        thisArg: unknown,
        ...args: unknown[]
      ) {
        const bound = _bind.apply(this, [thisArg, ...args] as never);
        try {
          if (typeof this === 'function') {
            const root = boundOriginals.get(this) ?? this;
            boundOriginals.set(bound, root);
          }
        } catch {}
        return bound;
      };

      // 2. Hook EventTarget.prototype.addEventListener
      EventTarget.prototype.addEventListener = function (
        this: EventTarget,
        type: string,
        listener: EventListenerOrEventListenerObject | null,
        options?: boolean | AddEventListenerOptions
      ): void {
        try {
          if (!inHook && type === 'message' && listener) {
            const isPort = typeof MessagePort !== 'undefined' && this instanceof MessagePort;
            recordListener(listener, isPort ? 'messagePort' : 'addEventListener');
          }
        } catch {}
        return _addEventListener.call(this, type, listener, options);
      };

      // 3. Hook window.onmessage setter
      try {
        const winDesc =
          _getOwnPropertyDescriptor(window, 'onmessage') ??
          _getOwnPropertyDescriptor(Window.prototype, 'onmessage');
        if (winDesc && winDesc.configurable !== false) {
          _defineProperty(window, 'onmessage', {
            configurable: true,
            enumerable: true,
            get() {
              return winDesc.get ? winDesc.get.call(window) : undefined;
            },
            set(fn: unknown) {
              try {
                if (typeof fn === 'function') {
                  recordListener(fn, 'onmessage');
                }
              } catch {}
              if (winDesc.set) {
                winDesc.set.call(window, fn);
              }
            },
          });
        }
      } catch {}

      // 4. Hook MessagePort.prototype.onmessage setter
      try {
        if (typeof MessagePort !== 'undefined') {
          const portDesc = _getOwnPropertyDescriptor(MessagePort.prototype, 'onmessage');
          if (portDesc && portDesc.configurable !== false) {
            _defineProperty(MessagePort.prototype, 'onmessage', {
              configurable: true,
              enumerable: true,
              get() {
                return portDesc.get ? portDesc.get.call(this) : undefined;
              },
              set(fn: unknown) {
                try {
                  if (typeof fn === 'function') {
                    recordListener(fn, 'messagePort');
                  }
                } catch {}
                if (portDesc.set) {
                  portDesc.set.call(this, fn);
                }
              },
            });
          }
        }
      } catch {}

      // 5. Hook Window.prototype.postMessage AND own window.postMessage for outgoing "*" inspection
      const wrappedPostMessage = function (this: Window, ...args: unknown[]): void {
        try {
          if (!inHook) {
            const message = args[0];
            const targetOriginOrOptions = args[1];
            const targetOrigin =
              typeof targetOriginOrOptions === 'string'
                ? targetOriginOrOptions
                : targetOriginOrOptions &&
                    typeof targetOriginOrOptions === 'object' &&
                    'targetOrigin' in targetOriginOrOptions &&
                    typeof (targetOriginOrOptions as { targetOrigin?: unknown }).targetOrigin ===
                      'string'
                  ? (targetOriginOrOptions as { targetOrigin: string }).targetOrigin
                  : '/';

            if (targetOrigin === '*') {
              const scan = scanSensitivePayload(message);
              const loc = parseStackLocation();
              emitSerialized(
                _JSONStringify({
                  kind: 'outgoing',
                  outgoing: {
                    id: nextId('out'),
                    frameUrl: location.href,
                    sourceOrigin: location.origin,
                    targetOrigin,
                    payloadKeys: scan.payloadKeys,
                    containsSensitivePattern: scan.containsSensitivePattern,
                    matchedPatterns: scan.matchedPatterns,
                    stackTrace: loc.stackTrace,
                    capturedAt: Date.now(),
                  },
                })
              );
            }
          }
        } catch {}
        return _postMessage.apply(this, args as never);
      };

      try {
        _defineProperty(Window.prototype, 'postMessage', {
          configurable: true,
          writable: true,
          value: wrappedPostMessage,
        });
      } catch {}
      try {
        _defineProperty(window, 'postMessage', {
          configurable: true,
          writable: true,
          value: wrappedPostMessage,
        });
      } catch {}
    } catch {}
  },
});
