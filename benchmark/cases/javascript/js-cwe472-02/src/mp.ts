import express from 'express';
import { MercadoPagoConfig, Preference } from 'mercadopago';

const client = new MercadoPagoConfig({ accessToken: process.env.MP_TOKEN as string });
const app = express();
app.use(express.json());

app.post('/api/checkout', async (req, res) => {
  const pref = await new Preference(client).create({
    body: { items: req.body.items },
  });
  res.json({ id: pref.id });
});

app.listen(3000);
