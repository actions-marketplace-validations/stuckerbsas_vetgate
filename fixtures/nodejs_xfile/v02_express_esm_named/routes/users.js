import express from 'express';
import { searchUsers } from '../services/users.js';
export const router = express.Router();
router.get('/users', async (req, res) => {
  res.json(await searchUsers(req.query.name));
});
