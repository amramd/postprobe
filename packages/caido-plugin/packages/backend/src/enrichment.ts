import type { SDK } from 'caido:plugin';
import type { Request } from 'caido:utils';
import {
  analyzeListener,
  extractExternalSourceMapUrl,
  extractInlineSourceMap,
  type CapturedListener,
  type ListenerAnalysisResult,
  type RawHttpHeaders,
} from '@postprobe/core';

export interface CachedBundleMatch {
  bundleSource: string;
  sourceMap?: string;
  request?: Request;
}

/**
 * Pure-JS URL normalizer (strips query & hash) safe for Caido's QuickJS runtime.
 */
export function normalizeUrlForMatch(rawUrl: string): string {
  const hashIdx = rawUrl.indexOf('#');
  const withoutHash = hashIdx === -1 ? rawUrl : rawUrl.slice(0, hashIdx);
  const queryIdx = withoutHash.indexOf('?');
  return queryIdx === -1 ? withoutHash : withoutHash.slice(0, queryIdx);
}

function resolveMapUrl(scriptUrl: string, mapRef: string): string {
  if (mapRef.startsWith('http://') || mapRef.startsWith('https://')) {
    return mapRef;
  }
  const cleanBase = normalizeUrlForMatch(scriptUrl);
  const schemeEnd = cleanBase.indexOf('://');
  if (schemeEnd === -1) return mapRef;
  const originEnd = cleanBase.indexOf('/', schemeEnd + 3);
  const origin = originEnd === -1 ? cleanBase : cleanBase.slice(0, originEnd);

  if (mapRef.startsWith('/')) {
    return `${origin}${mapRef}`;
  }
  const lastSlash = cleanBase.lastIndexOf('/');
  const dir = lastSlash > schemeEnd + 2 ? cleanBase.slice(0, lastSlash + 1) : `${origin}/`;
  const cleanRef = mapRef.startsWith('./') ? mapRef.slice(2) : mapRef;
  return `${dir}${cleanRef}`;
}

/**
 * Query Caido's HTTP request history for a cached JS bundle matching `scriptUrl`
 * (and its `.map` source map if present).
 */
export async function findCachedBundleInCaido(
  sdk: SDK,
  scriptUrl: string,
  passivelyCachedBundles?: Map<string, string>
): Promise<CachedBundleMatch | undefined> {
  const targetClean = normalizeUrlForMatch(scriptUrl);
  let bundleSource: string | undefined;
  let matchedRequest: Request | undefined;
  let sourceMap: string | undefined;

  try {
    const conn = await sdk.requests.query().descending('req', 'id').first(200).execute();

    for (const item of conn.items) {
      const reqUrl = item.request.getUrl();
      if (normalizeUrlForMatch(reqUrl) === targetClean) {
        const body = item.response?.getBody()?.toText();
        if (body) {
          bundleSource = body;
          matchedRequest = item.request;
          break;
        }
      }
    }

    if (!bundleSource && passivelyCachedBundles) {
      bundleSource =
        passivelyCachedBundles.get(scriptUrl) ?? passivelyCachedBundles.get(targetClean);
    }

    if (!bundleSource) {
      return undefined;
    }

    sourceMap = extractInlineSourceMap(bundleSource);
    if (!sourceMap) {
      const extMapRef = extractExternalSourceMapUrl(bundleSource);
      const mapUrl = extMapRef ? resolveMapUrl(scriptUrl, extMapRef) : `${targetClean}.map`;
      const mapClean = normalizeUrlForMatch(mapUrl);

      for (const item of conn.items) {
        if (normalizeUrlForMatch(item.request.getUrl()) === mapClean) {
          const mapBody = item.response?.getBody()?.toText();
          if (mapBody) {
            sourceMap = mapBody;
            break;
          }
        }
      }

      if (!sourceMap && passivelyCachedBundles) {
        sourceMap = passivelyCachedBundles.get(mapUrl) ?? passivelyCachedBundles.get(mapClean);
      }
    }

    return {
      bundleSource,
      ...(sourceMap ? { sourceMap } : {}),
      ...(matchedRequest ? { request: matchedRequest } : {}),
    };
  } catch {
    if (passivelyCachedBundles) {
      const fallback =
        passivelyCachedBundles.get(scriptUrl) ?? passivelyCachedBundles.get(targetClean);
      if (fallback) {
        return {
          bundleSource: fallback,
          sourceMap: extractInlineSourceMap(fallback),
        };
      }
    }
    return undefined;
  }
}

export async function findAnchorRequestForUrl(
  sdk: SDK,
  targetUrl: string
): Promise<Request | undefined> {
  const targetClean = normalizeUrlForMatch(targetUrl);
  try {
    const conn = await sdk.requests.query().descending('req', 'id').first(200).execute();
    for (const item of conn.items) {
      const url = item.request.getUrl();
      if (url === targetUrl || normalizeUrlForMatch(url) === targetClean) {
        return item.request;
      }
    }
    return conn.items[0]?.request;
  } catch {
    return undefined;
  }
}

export async function analyzeWithCaidoEnrichment(
  sdk: SDK,
  listener: CapturedListener,
  headers?: RawHttpHeaders,
  passivelyCachedBundles?: Map<string, string>
): Promise<ListenerAnalysisResult> {
  const cached = listener.scriptUrl
    ? await findCachedBundleInCaido(sdk, listener.scriptUrl, passivelyCachedBundles)
    : undefined;

  return analyzeListener(listener, {
    headers,
    frameOrigin: listener.origin,
    bundleSource: cached?.bundleSource,
    sourceMap: cached?.sourceMap,
  });
}
