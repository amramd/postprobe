<script setup lang="ts">
import { ref } from 'vue';
import type { StoredListenerDTO } from '../types';

const props = defineProps<{
  listener: StoredListenerDTO | null;
}>();

const emit = defineEmits<{
  (e: 'promote', id: string): void;
  (e: 'enrich', id: string): void;
}>();

const copied = ref<string | null>(null);

async function copyText(key: string, text: string) {
  await navigator.clipboard.writeText(text);
  copied.value = key;
  setTimeout(() => {
    copied.value = null;
  }, 1400);
}

function copyPocMarkdown() {
  if (!props.listener) return;
  const lines = [
    `# PostProbe Caido Finding Report`,
    `- **Origin:** \`${props.listener.origin}\``,
    `- **Script:** \`${props.listener.scriptUrl ?? props.listener.frameUrl}\``,
    '',
    ...props.listener.analysis.findings.flatMap((f) => [
      `## [${f.ruleId}] ${f.title} (${f.severity.toUpperCase()})`,
      f.summary,
      f.evidence.bypassExample ? `- Bypass: \`${f.evidence.bypassExample}\`` : '',
      '```ts',
      f.remediation.patchedCode,
      '```',
      '',
    ]),
  ];
  void copyText('poc', lines.join('\n'));
}
</script>

<template>
  <aside v-if="listener" class="pp-drawer">
    <div class="pp-drawer-header">
      <div>
        <div class="pp-mono pp-strong">{{ listener.origin }}</div>
        <div class="pp-muted pp-mono">{{ listener.scriptUrl || listener.frameUrl }}</div>
      </div>
      <div class="pp-actions">
        <button class="pp-btn" @click="copyPocMarkdown">
          {{ copied === 'poc' ? 'Copied PoC!' : 'Copy Markdown PoC' }}
        </button>
        <button class="pp-btn" @click="emit('enrich', listener.id)">Re-Enrich</button>
        <button
          v-if="listener.findingsCount > 0"
          class="pp-btn pp-btn-primary"
          @click="emit('promote', listener.id)"
        >
          Promote to Caido Finding
        </button>
      </div>
    </div>

    <div class="pp-section">
      <div class="pp-section-title">Captured Source</div>
      <pre class="pp-code">{{ listener.sourceCode }}</pre>
    </div>

    <div v-if="listener.analysis.findings.length === 0" class="pp-safe-box">
      No origin validation or dataflow flaws found for this listener.
    </div>

    <div
      v-for="(f, idx) in listener.analysis.findings"
      :key="`${f.ruleId}-${idx}`"
      class="pp-finding-card"
    >
      <div class="pp-finding-head">
        <span class="pp-mono pp-strong">{{ f.ruleId }} — {{ f.title }}</span>
        <span class="pp-muted">{{ f.cwe }} | {{ f.severity.toUpperCase() }}</span>
      </div>
      <p class="pp-text">{{ f.summary }}</p>
      <div v-if="f.evidence.bypassExample" class="pp-bypass">
        Bypass: <code>{{ f.evidence.bypassExample }}</code>
      </div>
      <div class="pp-section-title">Remediation</div>
      <p class="pp-muted">{{ f.remediation.explanation }}</p>
      <div class="pp-patch-wrap">
        <button class="pp-btn" @click="copyText(`patch-${idx}`, f.remediation.patchedCode)">
          {{ copied === `patch-${idx}` ? 'Copied!' : 'Copy Patch' }}
        </button>
      </div>
      <pre class="pp-code">{{ f.remediation.patchedCode }}</pre>
    </div>
  </aside>
</template>
