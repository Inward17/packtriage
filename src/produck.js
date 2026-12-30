import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { CallError } from './retry.js';

const MCP_URL = 'https://agentic.tryproduck.com/mcp';

/** Open a Produck MCP session. Returns the router's two tools. */
export async function connect({ apiKey = process.env.PRODUCK_API_KEY, timeoutMs = 60_000 } = {}) {
  if (!apiKey) {
    throw new CallError('PRODUCK_API_KEY is not set. Create a key at https://agentic.tryproduck.com/quickstart', { status: 401 });
  }
  const client = new Client({ name: 'patchfirst', version: '0.1.0' });
  const transport = new StreamableHTTPClientTransport(new URL(MCP_URL), {
    requestInit: { headers: { Authorization: `Bearer ${apiKey}` } },
  });

  const wrap = async (fn) => {
    try {
      return await fn();
    } catch (error) {
      if (error instanceof CallError) throw error;
      const status = error.code >= 400 && error.code < 600 ? error.code : null;
      const message = status === 401 || status === 403
        ? 'Produck rejected the API key. Check PRODUCK_API_KEY'
        : `Produck request failed: ${error.message}`;
      throw new CallError(message, { status, cause: error });
    }
  };

  await wrap(() => client.connect(transport));

  const tool = (name) => (code) => wrap(async () => {
    const result = await client.callTool({ name, arguments: { code } }, undefined, { timeout: timeoutMs });
    const text = (result.content ?? []).filter((c) => c.type === 'text').map((c) => c.text).join('\n');
    // 400: the router ran and refused the code, so sending it again cannot help.
    if (result.isError) throw new CallError(`Produck ${name} failed: ${text.slice(0, 500)}`, { status: 400 });
    if (result.structuredContent) return result.structuredContent;
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  });

  return {
    search: tool('search'),
    execute: tool('execute'),
    listTools: () => wrap(() => client.listTools()),
    close: () => client.close(),
  };
}
