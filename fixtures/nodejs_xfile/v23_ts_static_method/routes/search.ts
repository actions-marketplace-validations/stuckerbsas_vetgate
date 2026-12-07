import { Router } from 'express';
import { OrderRepo } from '../repo/OrderRepo';
export const router = Router();
router.get('/search', async (req, res) => {
  res.json(await OrderRepo.search(req.query.q as string));
});
