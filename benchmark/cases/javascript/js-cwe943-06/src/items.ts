import Fastify from 'fastify';
import { MongoClient } from 'mongodb';

const client = new MongoClient(process.env.MONGO_URL as string);
const app = Fastify();

app.get('/items', async (request) => {
  const { category } = request.query as { category?: string };
  const items = client.db('shop').collection('items');
  return items.find({ category: String(category), active: true }).limit(50).toArray();
});

app.listen({ port: 3000 });
