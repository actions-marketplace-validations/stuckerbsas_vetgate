import { searchNotes } from './notes.js';
export default async function routes(fastify) {
  fastify.get('/notes', async (request, reply) => {
    return searchNotes(request.query.q);
  });
}
