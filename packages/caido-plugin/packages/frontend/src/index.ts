import { createApp } from 'vue';
import type { FrontendSDK } from './types';
import App from './views/App.vue';

export function init(caido: FrontendSDK): void {
  const root = document.createElement('div');
  root.className = 'h-full w-full';

  const app = createApp(App, { caido });
  app.mount(root);

  caido.navigation.addPage('/postprobe', {
    body: root,
  });

  caido.sidebar.registerItem('PostProbe', '/postprobe', {
    icon: 'fas fa-shield-alt',
    group: 'Plugins',
  });
}
