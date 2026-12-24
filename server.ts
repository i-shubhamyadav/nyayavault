/**
 * NyayaVault full-stack entry point on port 3000.
 * Mounts hardened Express API routes + Vite middleware in development
 * or static dist/ serving with SPA fallback in production.
 */
import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import { createNyayaVaultApp } from './src/server/app.ts';
import { openVaultDb } from './src/server/db.ts';
import { seedDatabaseIfEmpty } from './src/server/seed.ts';

async function bootstrap() {
  const port = Number(process.env.PORT ?? 3000);
  const isProd = process.env.NODE_ENV === 'production';

  const db = openVaultDb();
  const seedStatus = seedDatabaseIfEmpty(db);
  const app = createNyayaVaultApp(db);

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output missing. Run npm run build.');
      }
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`NyayaVault listening on http://0.0.0.0:${port} (env=${isProd ? 'production' : 'development'}, seeded=${seedStatus.seeded})`);
  });
}

bootstrap().catch((err) => {
  console.error('Failed to start NyayaVault server:', err);
  process.exit(1);
});
