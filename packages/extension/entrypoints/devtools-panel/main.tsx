import React from 'react';
import ReactDOM from 'react-dom/client';
import '../../src/styles/app.css';
import { DevToolsPanelApp } from './App';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <DevToolsPanelApp />
  </React.StrictMode>
);
