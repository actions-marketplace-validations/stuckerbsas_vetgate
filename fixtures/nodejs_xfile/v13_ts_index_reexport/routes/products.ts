import { Router } from 'express';
import { searchProducts } from '../services';
export const router = Router();
router.get('/products', async (req, res) => {
  res.json(await searchProducts(String(req.query.q)));
});
