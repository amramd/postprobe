<script setup lang="ts">
import { ref } from 'vue';

defineProps<{
  open: boolean;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'submit', jsonText: string): void;
}>();

const payloadText = ref('');
</script>

<template>
  <div v-if="open" class="pp-modal-backdrop" @click.self="emit('close')">
    <div class="pp-modal">
      <div class="pp-modal-head">
        <strong>Import PostProbe Listener JSON</strong>
        <button class="pp-btn" @click="emit('close')">Close</button>
      </div>
      <p class="pp-muted">
        Paste exported JSON from the PostProbe browser extension (<code>{ "listeners": [...] }</code> or a single listener object).
      </p>
      <textarea
        v-model="payloadText"
        rows="10"
        class="pp-textarea"
        placeholder='{"listeners":[{"listener":{"id":"manual-1","frameId":0,"frameUrl":"https://app.example","origin":"https://app.example","registrationType":"addEventListener","sourceCode":"function(e){eval(e.data)}","isBoundRecovered":false,"stackTrace":[],"capturedAt":1700000000000}}]}'
      ></textarea>
      <div class="pp-actions" style="justify-content: flex-end; margin-top: 10px">
        <button class="pp-btn" @click="emit('close')">Cancel</button>
        <button class="pp-btn pp-btn-primary" @click="emit('submit', payloadText)">
          Ingest &amp; Enrich
        </button>
      </div>
    </div>
  </div>
</template>
