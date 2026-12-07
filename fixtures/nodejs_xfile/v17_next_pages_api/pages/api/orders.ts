import type { NextApiRequest, NextApiResponse } from 'next';
import { getOrder } from '../../lib/orders';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const order = await getOrder(String(req.query.id));
  res.status(200).json(order);
}
