import { Router } from 'express';
import { Exporter } from '../lib/Exporter';
export const router = Router();
router.get('/export', async (req, res) => {
  const exporter = new Exporter();
  res.send(await exporter.dump(req.query.table as string));
});
