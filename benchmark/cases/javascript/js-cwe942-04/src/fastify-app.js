const fastify = require('fastify')();

fastify.register(require('@fastify/cors'), { origin: true, credentials: true });

fastify.get('/profile', async () => ({ ok: true }));
fastify.listen({ port: 3000 });
