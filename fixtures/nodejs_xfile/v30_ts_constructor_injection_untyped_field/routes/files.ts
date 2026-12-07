import { Router } from 'express';
import { FileService } from '../services/FileService';
const files = new FileService();
export const router = Router();
router.get('/files', async (req, res) => {
  res.send(await files.open(req.query.name as string));
});
