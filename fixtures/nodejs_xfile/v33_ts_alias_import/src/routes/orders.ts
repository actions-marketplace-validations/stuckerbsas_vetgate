import { Router } from 'express';
import { lookupOrder } from '~/services/orders';
export const router = Router();
router.get('/orders', async (req, res) => {
  res.json(await lookupOrder(req.query.id as string));
});
