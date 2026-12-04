import express from 'express';
import crypto from 'crypto';

const app = express();

app.post('/webhook/pay', express.raw({ type: '*/*' }), async (req, res) => {
  const given = String(req.headers['x-signature'] || '');
  const expected = crypto.createHmac('sha256', process.env.WEBHOOK_SECRET as string).update(req.body).digest('hex');
  if (given.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(given), Buffer.from(expected))) {
    return res.sendStatus(401);
  }
  const evt = JSON.parse(req.body.toString());
  await db.orders.update({ id: evt.orderId }, { status: 'paid' });
  res.sendStatus(200);
});

app.listen(3000);
