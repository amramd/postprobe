import { startVulnServer } from './vuln-app/server.mjs';
import { startHardenedServer } from './hardened-app/server.mjs';

const vulnPort = Number(process.env.VULN_PORT ?? 4101);
const hardenedPort = Number(process.env.HARDENED_PORT ?? 4102);

const vuln = await startVulnServer(vulnPort);
const hardened = await startHardenedServer(hardenedPort);

console.log(`PostProbe vuln-app running at ${vuln.url}`);
console.log(`PostProbe hardened-app running at ${hardened.url}`);

const shutdown = async () => {
  await Promise.all([vuln.close(), hardened.close()]);
  process.exit(0);
};

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
