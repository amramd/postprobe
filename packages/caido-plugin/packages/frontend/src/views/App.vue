<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import type { FrontendSDK, IngestConfig, StoredListenerDTO } from '../types';
import ListenerTable from '../components/ListenerTable.vue';
import DetailDrawer from '../components/DetailDrawer.vue';
import ImportModal from '../components/ImportModal.vue';

const props = defineProps<{
  caido: FrontendSDK;
}>();

const listeners = ref<StoredListenerDTO[]>([]);
const selectedId = ref<string | null>(null);
const searchQuery = ref('');
const hideNoise = ref(true);
const importOpen = ref(false);
const settingsOpen = ref(false);
const httpqlCopied = ref(false);
const HTTPQL_EXCLUSION_FILTER = 'req.host.ne:"postprobe.caido.local"';
const ingestConfig = ref<IngestConfig>({
  sentinelHost: 'postprobe.caido.local',
  sentinelPath: '/ingest',
  ingestToken: '',
});
const statusText = ref('Ready');

async function copyHttpqlTip() {
  await navigator.clipboard.writeText(HTTPQL_EXCLUSION_FILTER);
  httpqlCopied.value = true;
  setTimeout(() => {
    httpqlCopied.value = false;
  }, 1400);
}

async function loadListeners() {
  const rows = await props.caido.backend.listListeners();
  listeners.value = rows;
  if (!selectedId.value && rows.length > 0) {
    selectedId.value = rows[0]?.id ?? null;
  }
}

async function loadIngestConfig() {
  ingestConfig.value = await props.caido.backend.getIngestConfig();
}

async function saveIngestConfig() {
  ingestConfig.value = await props.caido.backend.setIngestConfig(ingestConfig.value);
  statusText.value = `Sentinel active: http://${ingestConfig.value.sentinelHost}${ingestConfig.value.sentinelPath}`;
  settingsOpen.value = false;
}

onMounted(() => {
  void loadListeners();
  void loadIngestConfig();
});

const filteredListeners = computed(() => {
  const q = searchQuery.value.trim().toLowerCase();
  return listeners.value.filter((item) => {
    if (hideNoise.value && item.isNoise) return false;
    if (!q) return true;
    return (
      item.origin.toLowerCase().includes(q) ||
      item.frameUrl.toLowerCase().includes(q) ||
      (item.scriptUrl ?? '').toLowerCase().includes(q) ||
      item.sourceCode.toLowerCase().includes(q)
    );
  });
});

const selectedListener = computed(
  () => listeners.value.find((l) => l.id === selectedId.value) ?? null
);

async function handleEnrich(id: string) {
  statusText.value = 'Enriching from Caido HTTP cache...';
  await props.caido.backend.enrichListener(id);
  await loadListeners();
  statusText.value = 'Enrichment complete';
}

async function handlePromote(id: string) {
  try {
    const res = await props.caido.backend.promoteFinding(id);
    await loadListeners();
    statusText.value = `Promoted ${res.promotedCount} finding(s) (${res.skippedDuplicates} duplicates skipped)`;
  } catch (err) {
    statusText.value = err instanceof Error ? err.message : 'Promote failed';
  }
}

async function handleClear() {
  await props.caido.backend.clearProject();
  listeners.value = [];
  selectedId.value = null;
  statusText.value = 'Cleared';
}

async function handleImport(jsonText: string) {
  try {
    const parsed = JSON.parse(jsonText) as Record<string, unknown>;
    const payload = Array.isArray(parsed.listeners)
      ? parsed
      : parsed.listener
        ? { listeners: [parsed] }
        : { listeners: [{ listener: parsed }] };
    await props.caido.backend.ingestBatch(payload as never);
    importOpen.value = false;
    await loadListeners();
    statusText.value = 'Imported & enriched';
  } catch (err) {
    statusText.value = err instanceof Error ? err.message : 'Invalid JSON';
  }
}
</script>

<template>
  <div class="pp-root">
    <header class="pp-topbar">
      <div class="pp-title">
        <strong>PostProbe</strong>
        <span class="pp-muted">AST postMessage Auditor &amp; Bundle Enrichment</span>
      </div>
      <div class="pp-toolbar">
        <input
          v-model="searchQuery"
          type="text"
          class="pp-input"
          placeholder="Filter origin, script URL, source..."
        />
        <label class="pp-toggle">
          <input v-model="hideNoise" type="checkbox" />
          Hide 3rd-party noise
        </label>
        <button class="pp-btn" @click="settingsOpen = !settingsOpen">Sentinel Bridge</button>
        <button class="pp-btn" @click="importOpen = true">Import JSON</button>
        <button class="pp-btn" @click="loadListeners">Refresh</button>
        <button class="pp-btn" @click="handleClear">Clear</button>
      </div>
    </header>

    <div v-if="settingsOpen" class="pp-status-bar" style="background: #111113; gap: 8px; flex-wrap: wrap">
      <span>Sentinel Endpoint: <code>http://{{ ingestConfig.sentinelHost }}{{ ingestConfig.sentinelPath }}</code></span>
      <input
        v-model="ingestConfig.sentinelHost"
        type="text"
        class="pp-input"
        style="width: 180px"
        placeholder="postprobe.caido.local"
      />
      <input
        v-model="ingestConfig.ingestToken"
        type="password"
        class="pp-input"
        style="width: 180px"
        placeholder="X-PostProbe-Token (optional)"
      />
      <button class="pp-btn pp-btn-primary" @click="saveIngestConfig">Save Bridge</button>
      <span class="pp-muted" style="margin-left: auto">
        HTTP History Filter: <code>{{ HTTPQL_EXCLUSION_FILTER }}</code>
      </span>
      <button class="pp-btn" @click="copyHttpqlTip">
        {{ httpqlCopied ? 'Copied!' : 'Copy HTTPQL' }}
      </button>
    </div>

    <div class="pp-status-bar">
      <span>Status: {{ statusText }} | Bridge: http://{{ ingestConfig.sentinelHost }}{{ ingestConfig.sentinelPath }}</span>
      <span>Total: {{ listeners.length }}</span>
    </div>

    <div class="pp-body">
      <ListenerTable
        :listeners="filteredListeners"
        :selected-id="selectedId"
        @select="(id) => (selectedId = id)"
        @enrich="handleEnrich"
        @promote="handlePromote"
      />
      <DetailDrawer
        :listener="selectedListener"
        @enrich="handleEnrich"
        @promote="handlePromote"
      />
    </div>

    <ImportModal :open="importOpen" @close="importOpen = false" @submit="handleImport" />
  </div>
</template>

<style scoped>
.pp-root {
  display: flex;
  flex-direction: column;
  height: 100%;
  background: #09090b;
  color: #fafafa;
  font-family: -apple-system, BlinkMacSystemFont, 'Inter', sans-serif;
  font-size: 12px;
}
.pp-topbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 10px 14px;
  border-bottom: 1px solid #27272a;
  background: #111113;
  gap: 12px;
}
.pp-title {
  display: flex;
  align-items: center;
  gap: 10px;
}
.pp-toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
}
.pp-status-bar {
  display: flex;
  justify-content: space-between;
  padding: 5px 14px;
  border-bottom: 1px solid #27272a;
  color: #a1a1aa;
  font-size: 11px;
}
.pp-body {
  display: flex;
  flex: 1;
  min-height: 0;
  overflow: hidden;
}
.pp-input,
.pp-textarea {
  background: #09090b;
  border: 1px solid #27272a;
  color: #fafafa;
  border-radius: 5px;
  padding: 5px 8px;
  font-size: 12px;
}
.pp-input {
  width: 240px;
}
.pp-textarea {
  width: 100%;
  font-family: ui-monospace, monospace;
}
.pp-toggle {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  color: #d4d4d8;
}
:deep(.pp-table-wrap) {
  flex: 1;
  overflow: auto;
}
:deep(.pp-table) {
  width: 100%;
  border-collapse: collapse;
}
:deep(.pp-table th),
:deep(.pp-table td) {
  text-align: left;
  padding: 8px 12px;
  border-bottom: 1px solid #27272a;
  vertical-align: top;
}
:deep(.pp-table th) {
  color: #a1a1aa;
  font-weight: 600;
  background: #111113;
}
:deep(.pp-table tr:hover) {
  background: #18181b;
  cursor: pointer;
}
:deep(.pp-row-active) {
  background: #1c1917;
}
:deep(.pp-drawer) {
  width: 420px;
  border-left: 1px solid #27272a;
  background: #0c0c0e;
  overflow-y: auto;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
:deep(.pp-drawer-header) {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding-bottom: 10px;
  border-bottom: 1px solid #27272a;
}
:deep(.pp-btn) {
  background: #18181b;
  border: 1px solid #3f3f46;
  color: #fafafa;
  border-radius: 5px;
  padding: 4px 9px;
  cursor: pointer;
  font-size: 11px;
}
:deep(.pp-btn:hover) {
  background: #27272a;
}
:deep(.pp-btn-primary) {
  background: #059669;
  border-color: #10b981;
}
:deep(.pp-btn-primary:hover) {
  background: #10b981;
}
:deep(.pp-actions) {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
}
:deep(.pp-mono) {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}
:deep(.pp-strong) {
  font-weight: 600;
  color: #fafafa;
}
:deep(.pp-muted) {
  color: #a1a1aa;
  font-size: 11px;
}
:deep(.pp-code) {
  background: #111113;
  border: 1px solid #27272a;
  border-radius: 5px;
  padding: 8px;
  font-family: ui-monospace, monospace;
  font-size: 11px;
  overflow-x: auto;
  margin: 4px 0 0;
}
:deep(.pp-badge) {
  display: inline-block;
  padding: 2px 6px;
  border-radius: 4px;
  font-size: 10px;
  font-weight: 600;
}
:deep(.pp-crit) {
  background: rgba(239, 68, 68, 0.15);
  color: #f87171;
}
:deep(.pp-high) {
  background: rgba(249, 115, 22, 0.15);
  color: #fb923c;
}
:deep(.pp-med) {
  background: rgba(245, 158, 11, 0.15);
  color: #fbbf24;
}
:deep(.pp-low) {
  background: rgba(59, 130, 246, 0.15);
  color: #60a5fa;
}
:deep(.pp-safe) {
  background: rgba(16, 185, 129, 0.15);
  color: #34d399;
}
:deep(.pp-pill) {
  display: inline-block;
  padding: 1px 5px;
  border-radius: 3px;
  font-size: 10px;
  margin-right: 4px;
}
:deep(.pp-pill-cyan) {
  background: rgba(6, 182, 212, 0.15);
  color: #22d3ee;
}
:deep(.pp-pill-indigo) {
  background: rgba(99, 102, 241, 0.15);
  color: #a5b4fc;
}
:deep(.pp-pill-green) {
  background: rgba(16, 185, 129, 0.15);
  color: #34d399;
}
:deep(.pp-finding-card) {
  border: 1px solid #27272a;
  background: #111113;
  border-radius: 6px;
  padding: 10px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
:deep(.pp-finding-head) {
  display: flex;
  justify-content: space-between;
  gap: 8px;
}
:deep(.pp-bypass) {
  background: #09090b;
  border: 1px solid #27272a;
  padding: 5px 8px;
  border-radius: 4px;
  color: #fca5a5;
}
:deep(.pp-safe-box) {
  border: 1px solid rgba(16, 185, 129, 0.35);
  background: rgba(16, 185, 129, 0.1);
  color: #6ee7b7;
  padding: 10px;
  border-radius: 6px;
}
:deep(.pp-section-title) {
  font-size: 11px;
  font-weight: 600;
  color: #d4d4d8;
}
:deep(.pp-modal-backdrop) {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.7);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 50;
}
:deep(.pp-modal) {
  width: 560px;
  background: #111113;
  border: 1px solid #27272a;
  border-radius: 8px;
  padding: 14px;
}
:deep(.pp-modal-head) {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 8px;
}
:deep(.pp-empty) {
  text-align: center;
  color: #71717a;
  padding: 32px !important;
}
</style>
