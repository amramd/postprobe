import { TraceMap, originalPositionFor, sourceContentFor, type EncodedSourceMap } from '@jridgewell/trace-mapping';

export interface OriginalPosition {
  source: string | null;
  line: number | null;
  column: number | null;
  name: string | null;
  sourceContent: string | null;
}

const DATA_URL_PREFIX = 'sourceMappingURL=data:application/json;';
const BASE64_MARKER = 'base64,';

function decodeUtf8Bytes(bytes: Uint8Array): string {
  const TD = (globalThis as { TextDecoder?: new () => { decode(b: Uint8Array): string } })
    .TextDecoder;
  if (typeof TD === 'function') {
    return new TD().decode(bytes);
  }
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b0 = bytes[i] ?? 0;
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if ((b0 & 0xe0) === 0xc0 && i + 1 < bytes.length) {
      const b1 = bytes[++i] ?? 0;
      out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
    } else if ((b0 & 0xf0) === 0xe0 && i + 2 < bytes.length) {
      const b1 = bytes[++i] ?? 0;
      const b2 = bytes[++i] ?? 0;
      out += String.fromCharCode(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f));
    } else if (i + 3 < bytes.length) {
      const b1 = bytes[++i] ?? 0;
      const b2 = bytes[++i] ?? 0;
      const b3 = bytes[++i] ?? 0;
      const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      out += String.fromCodePoint(cp);
    }
  }
  return out;
}

function decodeBase64Utf8(b64: string): string {
  const atobFn = (globalThis as { atob?: (input: string) => string }).atob;
  if (typeof atobFn === 'function') {
    const binary = atobFn(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return decodeUtf8Bytes(bytes);
  }

  // Pure-JS fallback for runtimes without atob
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';
  const clean = b64.replace(/\s+/g, '');
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 4) {
    const e1 = alphabet.indexOf(clean.charAt(i));
    const e2 = alphabet.indexOf(clean.charAt(i + 1));
    const e3 = alphabet.indexOf(clean.charAt(i + 2));
    const e4 = alphabet.indexOf(clean.charAt(i + 3));
    if (e1 < 0 || e2 < 0) break;
    out.push((e1 << 2) | (e2 >> 4));
    if (e3 !== 64 && e3 >= 0) out.push(((e2 & 15) << 4) | (e3 >> 2));
    if (e4 !== 64 && e4 >= 0) out.push(((e3 & 3) << 6) | e4);
  }
  return decodeUtf8Bytes(new Uint8Array(out));
}

/**
 * Extract an inline base64 source map from the tail of a JS bundle if present.
 */
export function extractInlineSourceMap(bundleSource: string): string | undefined {
  const tailIndex = bundleSource.lastIndexOf(DATA_URL_PREFIX);
  if (tailIndex === -1) return undefined;

  const rest = bundleSource.slice(tailIndex + DATA_URL_PREFIX.length);
  const b64Idx = rest.indexOf(BASE64_MARKER);
  if (b64Idx === -1) return undefined;

  const payloadStart = b64Idx + BASE64_MARKER.length;
  const newlineIdx = rest.indexOf('\n', payloadStart);
  const b64 = (newlineIdx === -1 ? rest.slice(payloadStart) : rest.slice(payloadStart, newlineIdx)).trim();
  if (!b64) return undefined;

  try {
    return decodeBase64Utf8(b64);
  } catch {
    return undefined;
  }
}

/**
 * Extract external `//# sourceMappingURL=<url>` reference if present.
 */
export function extractExternalSourceMapUrl(bundleSource: string): string | undefined {
  const lines = bundleSource.split('\n');
  for (let i = lines.length - 1; i >= Math.max(0, lines.length - 10); i--) {
    const line = lines[i]?.trim() ?? '';
    if (line.startsWith('//# sourceMappingURL=') || line.startsWith('//@ sourceMappingURL=')) {
      const target = line.slice('//# sourceMappingURL='.length).trim();
      if (target && !target.startsWith('data:')) {
        return target;
      }
    }
  }
  return undefined;
}

/**
 * Resolve original source position from a raw JSON string or parsed EncodedSourceMap.
 */
export function resolveOriginalPosition(
  rawSourceMap: string | EncodedSourceMap,
  line: number,
  column: number
): OriginalPosition | undefined {
  try {
    const parsed: EncodedSourceMap =
      typeof rawSourceMap === 'string'
        ? (JSON.parse(rawSourceMap) as EncodedSourceMap)
        : rawSourceMap;
    const tracer = new TraceMap(parsed);
    const pos = originalPositionFor(tracer, { line: Math.max(1, line), column: Math.max(0, column) });
    const content = pos.source ? sourceContentFor(tracer, pos.source) : null;
    return {
      source: pos.source,
      line: pos.line,
      column: pos.column,
      name: pos.name,
      sourceContent: content,
    };
  } catch {
    return undefined;
  }
}
