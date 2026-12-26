import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { createMemoryKv, handleWorkerRequest } from './index.mjs';

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

/**
 * Run the Cloudflare Worker fetch handler locally on Node's built-in HTTP server
 * for local development and headless integration testing.
 */
export async function startWorkerNodeServer({
  host = '127.0.0.1',
  port = 8787,
  env = {},
} = {}) {
  const effectiveEnv = {
    STRIPE_WEBHOOK_SECRET: process.env.STRIPE_WEBHOOK_SECRET || 'whsec_dev_local_secret',
    LICENSE_SIGNING_SECRET: process.env.LICENSE_SIGNING_SECRET || 'dev_license_signing_secret_32bytes',
    STRIPE_PRICE_TEAM: process.env.STRIPE_PRICE_TEAM || 'price_tokenguard_team_59_monthly',
    STRIPE_PRICE_ORG: process.env.STRIPE_PRICE_ORG || 'price_tokenguard_org_149_monthly',
    LICENSES_KV: createMemoryKv(),
    AUDIT_KV: createMemoryKv(),
    ...env,
  };

  const server = http.createServer(async (req, res) => {
    try {
      const origin = `http://${req.headers.host || `${host}:${port}`}`;
      const url = new URL(req.url || '/', origin);
      const body = req.method === 'GET' || req.method === 'HEAD' ? undefined : await readBody(req);

      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (v !== undefined) {
          headers.set(k, Array.isArray(v) ? v.join(', ') : String(v));
        }
      }

      const webRequest = new Request(url.toString(), {
        method: req.method,
        headers,
        body,
      });

      const webResponse = await handleWorkerRequest(webRequest, effectiveEnv);
      const respBuf = Buffer.from(await webResponse.arrayBuffer());
      const outHeaders = {};
      webResponse.headers.forEach((v, k) => {
        outHeaders[k] = v;
      });
      outHeaders['content-length'] = String(respBuf.length);

      res.writeHead(webResponse.status, outHeaders);
      res.end(respBuf);
    } catch (err) {
      const errBody = JSON.stringify({ error: err?.message || 'Internal Worker Error' });
      res.writeHead(500, {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(errBody),
      });
      res.end(errBody);
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });

  const addr = server.address();
  const boundPort = typeof addr === 'object' && addr ? addr.port : port;

  return {
    server,
    env: effectiveEnv,
    host,
    port: boundPort,
    url: `http://${host}:${boundPort}`,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

// Allow running directly via `node worker/src/nodeServer.mjs`
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT || 8787);
  const instance = await startWorkerNodeServer({ port });
  console.log(`TokenGuard Worker local Node server listening on ${instance.url}`);
}
