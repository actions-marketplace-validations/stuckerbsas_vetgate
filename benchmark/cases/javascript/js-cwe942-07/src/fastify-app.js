const fastify = require('fastify')();

fastify.register(require('@fastify/cors'), { origin: '*', methods: ['GET'] });

fastify.get('/public/prices', async () => ({ prices: [] }));
fastify.listen({ port: 3000 });
