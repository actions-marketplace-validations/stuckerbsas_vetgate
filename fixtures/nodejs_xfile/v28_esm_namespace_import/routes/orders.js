import * as orders from '../services/orders.js';
export default function mount(app) {
  app.get('/orders', async (req, res) => res.json(await orders.lookup(req.query.id)));
}
