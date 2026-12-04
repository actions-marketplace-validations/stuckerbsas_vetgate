import express from 'express';
import { prisma } from './db';
import { authenticate } from './auth';

const app = express();

app.get('/invoices/:id', authenticate, async (req, res) => {
  const invoice = await prisma.invoice.findUnique({ where: { id: Number(req.params.id) } });
  if (!invoice || invoice.ownerId !== req.user.id) return res.sendStatus(404);
  res.json(invoice);
});

app.listen(3000);
