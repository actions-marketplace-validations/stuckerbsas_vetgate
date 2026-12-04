const express = require('express');
const { MercadoPagoConfig, Payment } = require('mercadopago');
const client = new MercadoPagoConfig({ accessToken: process.env.MP_TOKEN });
const app = express();
app.use(express.json());

app.post('/webhook/mercadopago', async (req, res) => {
  const payment = await new Payment(client).get({ id: req.body.data.id });
  if (payment.status === 'approved') {
    await db.orders.update({ ref: payment.external_reference }, { status: 'paid' });
  }
  res.sendStatus(200);
});

app.listen(3000);
