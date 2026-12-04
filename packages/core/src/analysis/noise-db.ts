import type { NoiseClassification } from '../types.js';

interface NoiseRule {
  vendor: string;
  reason: string;
  urlPatterns: string[];
  sourceSignatures: string[];
}

const KNOWN_NOISE_RULES: NoiseRule[] = [
  {
    vendor: 'Intercom',
    reason: 'Intercom messenger widget cross-frame telemetry',
    urlPatterns: ['widget.intercom.io', 'js.intercomcdn.com'],
    sourceSignatures: ['intercom', 'intercom-frame'],
  },
  {
    vendor: 'Stripe',
    reason: 'Stripe Elements / Checkout iframe messaging',
    urlPatterns: ['js.stripe.com', 'checkout.stripe.com', 'm.stripe.network'],
    sourceSignatures: ['__stripe', 'stripe-elements', 'stripe.com'],
  },
  {
    vendor: 'YouTube Embed',
    reason: 'YouTube IFrame Player API messaging',
    urlPatterns: ['youtube.com/iframe_api', 's.ytimg.com'],
    sourceSignatures: ['yt-player', 'youtube.com', 'onYouTubeIframeAPIReady'],
  },
  {
    vendor: 'Vimeo Embed',
    reason: 'Vimeo Player SDK messaging',
    urlPatterns: ['player.vimeo.com'],
    sourceSignatures: ['vimeo', 'player.vimeo.com'],
  },
  {
    vendor: 'Google reCAPTCHA / GSI',
    reason: 'Google reCAPTCHA or Google Identity Services iframe channel',
    urlPatterns: ['google.com/recaptcha', 'gstatic.com/recaptcha', 'accounts.google.com/gsi'],
    sourceSignatures: ['recaptcha', 'gsi_client', 'g-recaptcha'],
  },
  {
    vendor: 'HubSpot',
    reason: 'HubSpot chat / analytics embed',
    urlPatterns: ['js.hs-scripts.com', 'js.usemessages.com', 'app.hubspot.com'],
    sourceSignatures: ['hubspot', 'hs-conversations'],
  },
  {
    vendor: 'Zendesk',
    reason: 'Zendesk Web Widget messaging',
    urlPatterns: ['static.zdassets.com', 'ekr.zdassets.com'],
    sourceSignatures: ['zendesk', 'zdassets', 'zE('],
  },
  {
    vendor: 'React DevTools',
    reason: 'React Developer Tools browser extension bridge',
    urlPatterns: ['react-devtools'],
    sourceSignatures: ['react-devtools-bridge', 'react-devtools-content-script', '__REACT_DEVTOOLS_GLOBAL_HOOK__'],
  },
  {
    vendor: 'Webpack HMR',
    reason: 'Webpack Hot Module Replacement dev-server channel',
    urlPatterns: ['webpack-dev-server', 'webpack/hot'],
    sourceSignatures: ['webpackHotUpdate', 'webpackOk', 'webpackInvalid'],
  },
  {
    vendor: 'Vite HMR',
    reason: 'Vite dev-server Hot Module Replacement / error overlay',
    urlPatterns: ['@vite/client'],
    sourceSignatures: ['vite:beforeUpdate', 'vite:error', 'vite:ws'],
  },
];

/**
 * Classify known-benign third-party SDK and developer-tooling postMessage listeners.
 */
export function classifyNoise(
  sourceCode: string,
  scriptUrl?: string,
  frameUrl?: string
): NoiseClassification {
  const lowerUrl = `${scriptUrl ?? ''} ${frameUrl ?? ''}`.toLowerCase();
  const lowerSrc = sourceCode.toLowerCase();

  for (const rule of KNOWN_NOISE_RULES) {
    const urlMatch = rule.urlPatterns.some((pat) => lowerUrl.includes(pat.toLowerCase()));
    if (urlMatch) {
      return {
        isNoise: true,
        vendor: rule.vendor,
        reason: rule.reason,
      };
    }
    const sigMatch = rule.sourceSignatures.some((sig) => lowerSrc.includes(sig.toLowerCase()));
    if (sigMatch) {
      return {
        isNoise: true,
        vendor: rule.vendor,
        reason: rule.reason,
      };
    }
  }

  return { isNoise: false };
}
