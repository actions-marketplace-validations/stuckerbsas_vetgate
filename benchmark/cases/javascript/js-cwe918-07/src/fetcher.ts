import Fastify from 'fastify';
import axios from 'axios';

const app = Fastify();
const BASE = process.env.INTERNAL_API_URL;

app.get('/inventory/:sku', async (request) => {
  const { sku } = request.params as { sku: string };
  const r = await axios.get(`${BASE}/inventory/${encodeURIComponent(sku)}`);
  return r.data;
});

app.listen({ port: 3000 });
