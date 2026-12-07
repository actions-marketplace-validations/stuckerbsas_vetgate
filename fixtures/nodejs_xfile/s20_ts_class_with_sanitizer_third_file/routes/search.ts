import { Router } from 'express';
import { OrderRepo } from '../repo/OrderRepo';
export const router = Router();
const repo = new OrderRepo();
router.get('/search', async (req, res) => {
  res.json(await repo.search(req.query.q as string));
});
