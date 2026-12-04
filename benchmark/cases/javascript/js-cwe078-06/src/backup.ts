import Fastify from 'fastify';
import { exec } from 'node:child_process';

const app = Fastify();

app.post('/admin/backup', async (request, reply) => {
  const started = Date.now();
  await new Promise<void>((resolve, reject) => {
    exec('tar czf /var/backups/site.tgz /var/www/site', (err) => (err ? reject(err) : resolve()));
  });
  return { ok: true, ms: Date.now() - started };
});

app.listen({ port: 8080 });
