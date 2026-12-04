import Fastify from 'fastify';
import argon2 from 'argon2';

const app = Fastify();

app.post('/auth/login', async (request, reply) => {
  const { email, password } = request.body as { email: string; password: string };
  const user = await db.users.byEmail(email);
  if (!user || !(await argon2.verify(user.hash, password))) return reply.code(401).send();
  return { ok: true };
});

app.listen({ port: 3000 });
