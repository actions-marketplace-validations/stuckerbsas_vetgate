import { Router } from 'express';
import { OrderService } from '../services/OrderService';
import { parseOrderId } from '../lib/parse';
export const router = Router();
const svc = new OrderService();
router.get('/orders', async (req, res) => {
  res.json(await svc.lookup(parseOrderId(req.query.id)));
});
