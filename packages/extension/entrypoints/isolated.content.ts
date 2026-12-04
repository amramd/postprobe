import { defineContentScript } from 'wxt/utils/define-content-script';
import type { ContentToBackgroundMessage, MainToIsolatedPayload } from '../src/shared/types';

export default defineContentScript({
  matches: ['<all_urls>'],
  runAt: 'document_start',
  world: 'ISOLATED',
  allFrames: true,
  matchOriginAsFallback: true,
  main() {
    const channel = `__pp_${crypto.randomUUID()}`;
    const ATTR_NAME = 'data-postprobe-ch';
    const INIT_EVENT = '__postprobe_init__';
    const READY_EVENT = '__postprobe_ready__';

    document.addEventListener(channel, (ev: Event) => {
      const detail = (ev as CustomEvent<string>).detail;
      if (typeof detail !== 'string') return;
      try {
        const parsed = JSON.parse(detail) as MainToIsolatedPayload;
        const msg: ContentToBackgroundMessage =
          parsed.kind === 'listener'
            ? { type: 'POSTPROBE_CAPTURED_LISTENER', listener: parsed.listener }
            : { type: 'POSTPROBE_CAPTURED_OUTGOING', outgoing: parsed.outgoing };
        chrome.runtime.sendMessage(msg).catch(() => {});
      } catch {
        // Ignore malformed bridge messages
      }
    });

    const announceChannel = () => {
      try {
        document.documentElement?.setAttribute(ATTR_NAME, channel);
      } catch {
        // Ignore if documentElement unavailable
      }
      document.dispatchEvent(new CustomEvent(INIT_EVENT, { detail: channel }));
    };

    document.addEventListener(READY_EVENT, announceChannel);
    announceChannel();
  },
});
