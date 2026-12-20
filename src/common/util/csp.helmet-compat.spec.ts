import express from 'express';
import { csp } from './csp';

describe('CSP middleware Helmet peer compatibility', () => {
  const originalReportOnly = process.env.CSP_REPORT_ONLY;

  beforeAll(() => {
    process.env.CSP_REPORT_ONLY = 'false';
  });

  afterAll(() => {
    if (originalReportOnly === undefined) {
      delete process.env.CSP_REPORT_ONLY;
    } else {
      process.env.CSP_REPORT_ONLY = originalReportOnly;
    }
  });

  it('emits a nonce-backed policy through a real HTTP response', async () => {
    const app = express();
    app.use(csp());
    app.get('/', (_req, res) => {
      res.setHeader('X-Csp-Nonce', res.locals.cspNonce);
      res.status(200).send('ok');
    });

    const server = app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.once('listening', resolve);
    });

    try {
      const address = server.address();
      if (!address || typeof address === 'string') {
        throw new Error('CSP compatibility server did not bind a TCP port.');
      }

      const response = await fetch(`http://127.0.0.1:${address.port}/`, {
        signal: AbortSignal.timeout(5_000)
      });
      const nonce = response.headers.get('x-csp-nonce');
      const policy = response.headers.get('content-security-policy');

      expect(response.status).toBe(200);
      expect(nonce).toMatch(/^[A-Za-z0-9+/]+=*$/);
      expect(Buffer.from(nonce ?? '', 'base64')).toHaveLength(16);
      expect(policy).toContain(`'nonce-${nonce}'`);
      expect(policy).toContain("default-src 'self'");
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
      });
    }
  });
});
