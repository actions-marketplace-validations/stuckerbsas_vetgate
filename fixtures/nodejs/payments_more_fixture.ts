// FIXTURE-RULES: CLIENT_TRUSTED_PRICE, PAYMENT_WEBHOOK_UNVERIFIED
import express from 'express';
import Stripe from 'stripe';
import { NextRequest, NextResponse } from 'next/server';
import { prisma } from './db';

const router = express.Router();
const stripe = new Stripe(process.env.STRIPE_API_KEY as string);
const endpointSecret = process.env.STRIPE_WEBHOOK_SECRET as string;

// an inline TS object type on the declaration does not hide req.body
router.post('/checkout/session', async (req, res) => {
  const items: Array<{ id: string; name: string; price: number; qty: number }> = req.body.items;
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: items.map((i) => ({
      quantity: i.qty,
      price_data: {
        currency: 'usd',
        product_data: { name: i.name },
        unit_amount: Math.round(i.price * 100), // EXPECT: CLIENT_TRUSTED_PRICE
      },
    })),
  });
  res.json({ url: session.url });
});

// a webhook secret that is declared but never passed to constructEvent verifies nothing
router.post('/webhooks/stripe', express.json(), async (req, res) => {
  const event = req.body; // EXPECT: PAYMENT_WEBHOOK_UNVERIFIED
  if (event.type === 'payment_intent.succeeded') {
    await prisma.order.update({
      where: { id: event.data.object.metadata.orderId },
      data: { status: 'paid' }, // EXPECT: PAYMENT_WEBHOOK_UNVERIFIED
    });
  }
  res.json({ received: true });
});

export { endpointSecret };

// a gateway charge call is a sink even outside a "checkout" route; `typeof x !== 'number'` is not a price check
export function createCompleteRideHandler(deps: any) {
  return async function POST(req: NextRequest) {
    const body = (await req.json()) as { tripId?: string; fareCents?: number };
    if (typeof body.fareCents !== 'number') {
      return NextResponse.json({ error: 'fareCents required' }, { status: 400 });
    }
    const chargeAmountCents = body.fareCents; // EXPECT: CLIENT_TRUSTED_PRICE
    const { receiptId } = await deps.chargeRider({
      tripId: body.tripId,
      amountCents: chargeAmountCents, // EXPECT: CLIENT_TRUSTED_PRICE
      idempotencyKey: `ride-${body.tripId}`,
    });
    return NextResponse.json({ receiptId });
  };
}

export function createCompleteRideHandlerSafe(deps: any) {
  return async function POST(req: NextRequest) {
    const body = (await req.json()) as { tripId?: string; fareCents?: number };
    const trip = await deps.findTrip(body.tripId);
    const fareCents = await deps.calculateFare(trip);
    const { receiptId } = await deps.chargeRider({
      tripId: trip.id,
      amountCents: fareCents,
      idempotencyKey: `ride-${trip.id}`,
    });
    return NextResponse.json({ receiptId });
  };
}

export default router;
