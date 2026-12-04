import type { HeaderReachability, RawHttpHeaders } from '../types.js';

function parseFrameAncestorsDirective(csp: string): string | undefined {
  const directives = csp.split(';');
  for (const rawDirective of directives) {
    const trimmed = rawDirective.trim();
    if (!trimmed) continue;
    const lower = trimmed.toLowerCase();
    if (lower === 'frame-ancestors' || lower.startsWith('frame-ancestors ')) {
      const value = trimmed.slice('frame-ancestors'.length).trim();
      return value || undefined;
    }
  }
  return undefined;
}

/**
 * Compute framing and popup opener reachability from HTTP security headers.
 */
export function analyzeHeaders(headers?: RawHttpHeaders): HeaderReachability {
  if (!headers) {
    return {
      frameable: 'unknown',
      popupReachable: 'unknown',
      riskMultiplier: 'high',
    };
  }

  const xfo = headers.xFrameOptions?.trim();
  const csp = headers.contentSecurityPolicy?.trim();
  const coop = headers.crossOriginOpenerPolicy?.trim();

  const frameAncestors = csp ? parseFrameAncestorsDirective(csp) : undefined;

  let frameable: HeaderReachability['frameable'] = 'unknown';

  // Per CSP Level 2/3, frame-ancestors overrides X-Frame-Options when present
  if (frameAncestors !== undefined) {
    const tokens = frameAncestors
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);

    if (tokens.includes("'none'") || tokens.length === 0) {
      frameable = 'no';
    } else if (tokens.length === 1 && tokens[0] === "'self'") {
      frameable = 'same-origin';
    } else {
      frameable = 'yes';
    }
  } else if (xfo) {
    const upper = xfo.toUpperCase();
    if (upper === 'DENY') {
      frameable = 'no';
    } else if (upper === 'SAMEORIGIN') {
      frameable = 'same-origin';
    } else if (upper.startsWith('ALLOW-FROM')) {
      frameable = 'yes';
    }
  }

  let popupReachable: HeaderReachability['popupReachable'] = 'unknown';
  if (coop) {
    const lowerCoop = coop.toLowerCase();
    if (lowerCoop.includes('same-origin') && !lowerCoop.includes('same-origin-allow-popups')) {
      popupReachable = 'isolated';
    } else {
      popupReachable = 'yes';
    }
  } else if (headers.xFrameOptions !== undefined || headers.contentSecurityPolicy !== undefined) {
    popupReachable = 'yes';
  }

  let riskMultiplier: HeaderReachability['riskMultiplier'] = 'medium';
  if (frameable === 'yes' || (frameable === 'unknown' && popupReachable !== 'isolated')) {
    riskMultiplier = 'high';
  } else if (frameable === 'no' && popupReachable === 'isolated') {
    riskMultiplier = 'low';
  } else if (frameable === 'same-origin' && popupReachable === 'isolated') {
    riskMultiplier = 'low';
  }

  return {
    ...(xfo ? { xFrameOptions: xfo } : {}),
    ...(frameAncestors !== undefined ? { cspFrameAncestors: frameAncestors } : {}),
    ...(coop ? { coop } : {}),
    frameable,
    popupReachable,
    riskMultiplier,
  };
}
