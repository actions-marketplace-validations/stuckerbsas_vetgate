const fastify = require('fastify')();

fastify.get('/notes/:id', { preHandler: fastify.authenticate }, async (request) => {
  const note = await fastify.db.notes.findOne({ id: request.params.id });
  return note;
});

fastify.listen({ port: 3000 });
