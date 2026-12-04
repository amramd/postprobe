<script setup lang="ts">
import type { StoredListenerDTO } from '../types';

defineProps<{
  listeners: StoredListenerDTO[];
  selectedId: string | null;
}>();

const emit = defineEmits<{
  (e: 'select', id: string): void;
  (e: 'enrich', id: string): void;
  (e: 'promote', id: string): void;
}>();

function sevClass(sev: string): string {
  switch (sev) {
    case 'critical':
      return 'pp-badge pp-crit';
    case 'high':
      return 'pp-badge pp-high';
    case 'medium':
      return 'pp-badge pp-med';
    case 'low':
      return 'pp-badge pp-low';
    default:
      return 'pp-badge pp-safe';
  }
}
</script>

<template>
  <div class="pp-table-wrap">
    <table class="pp-table">
      <thead>
        <tr>
          <th>Origin / Frame</th>
          <th>Registration</th>
          <th>Status</th>
          <th>Sinks</th>
          <th>Flags</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
        <tr v-if="listeners.length === 0">
          <td colspan="6" class="pp-empty">
            No listeners recorded yet. Sync from the PostProbe browser extension or click Import JSON.
          </td>
        </tr>
        <tr
          v-for="item in listeners"
          :key="item.id"
          :class="{ 'pp-row-active': item.id === selectedId }"
          @click="emit('select', item.id)"
        >
          <td>
            <div class="pp-mono pp-strong">{{ item.origin }}</div>
            <div class="pp-muted pp-mono">{{ item.scriptUrl || item.frameUrl }}</div>
          </td>
          <td class="pp-mono">{{ item.registrationType }}</td>
          <td>
            <span v-if="item.findingsCount > 0" :class="sevClass(item.maxSeverity)">
              {{ item.maxSeverity.toUpperCase() }} ({{ item.findingsCount }})
            </span>
            <span v-else class="pp-badge pp-safe">SAFE</span>
          </td>
          <td class="pp-mono">
            {{
              item.analysis.findings
                .flatMap((f) => f.sinks.map((s) => s.category))
                .filter((v, i, a) => a.indexOf(v) === i)
                .join(', ') || '-'
            }}
          </td>
          <td>
            <span v-if="item.helperResolved" class="pp-pill pp-pill-cyan">Helper Resolved</span>
            <span v-if="item.isBoundRecovered" class="pp-pill pp-pill-indigo">Bound</span>
            <span v-if="item.promoted" class="pp-pill pp-pill-green">Promoted</span>
          </td>
          <td class="pp-actions" @click.stop>
            <button class="pp-btn" @click="emit('enrich', item.id)">Enrich</button>
            <button
              v-if="item.findingsCount > 0"
              class="pp-btn pp-btn-primary"
              @click="emit('promote', item.id)"
            >
              Promote
            </button>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
