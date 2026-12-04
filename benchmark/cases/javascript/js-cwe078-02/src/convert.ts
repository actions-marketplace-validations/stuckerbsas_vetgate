import Fastify from 'fastify';
import { execSync } from 'node:child_process';

const app = Fastify();

function buildCmd(name: string, fmt: string): string {
  return 'convert uploads/' + name + ' -format ' + fmt + ' out/result';
}

app.post('/convert', async (request, reply) => {
  const { name, fmt } = request.body as { name: string; fmt: string };
  const cmd = buildCmd(name, fmt);
  const out = execSync(cmd);
  return { size: out.length };
});

app.listen({ port: 8080 });
