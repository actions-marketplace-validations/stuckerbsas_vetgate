import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const { items } = await req.json();
  const session = await stripe.checkout.sessions.create({ mode: 'payment', line_items: items, success_url: 'https://shop.acme.io/ok', cancel_url: 'https://shop.acme.io/cart' });
  return Response.json({ url: session.url });
}
