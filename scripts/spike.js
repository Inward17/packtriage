// Finds out how the router really behaves before the app depends on it.
import { mkdir, writeFile } from 'node:fs/promises';
import { connect } from '../src/produck.js';

const produck = await connect();
await mkdir('spike-output', { recursive: true });
const { tools } = await produck.listTools();
await writeFile('spike-output/tools.json', JSON.stringify(tools, null, 2));
for (const t of tools) console.log(`## ${t.name}\n${t.description}\n${JSON.stringify(t.inputSchema)}\n`);
await produck.close();
