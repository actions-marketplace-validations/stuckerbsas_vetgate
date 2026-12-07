import { Router } from 'express';
import { orderLookup as lookup } from '../services';
export const router = Router();
router.get('/orders', async (req, res) => res.json(await lookup(String(req.query.id))));
