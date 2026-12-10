// FIXTURE-RULES: MONEY_FLOAT, CHARGE_NO_IDEMPOTENCY, PAID_CALL_UNCAPPED, PAID_CALL_NO_CACHE, BALANCE_LOST_UPDATE, CLIENT_DISCOUNT_UNBOUNDED
import { Pool } from 'pg';

const pool = new Pool();
const MAX_ALERTS_PER_RUN = 50;

// ---- MONEY_FLOAT
export function invoiceTotals(subtotalCents: number, taxRate: number) {
  const subtotalDollars = subtotalCents / 100; // EXPECT: MONEY_FLOAT
  const totalDollars = subtotalDollars * (1 + taxRate); // EXPECT: MONEY_FLOAT
  const taxCents = Math.round(subtotalCents * taxRate);
  const totalCents = subtotalCents + taxCents;
  const ratio = subtotalCents / 100;
  return { totalDollars, totalCents, ratio };
}

// ---- CHARGE_NO_IDEMPOTENCY
export async function settleOrder(gateway: any, order: any) {
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      return await gateway.charge({ customerId: order.buyerId, amountCents: order.totalCents }); // EXPECT: CHARGE_NO_IDEMPOTENCY
    } catch (e) {
      if (attempt === 2) throw e;
    }
  }
}

export async function settleOrderOnce(gateway: any, order: any) {
  return gateway.charge({
    customerId: order.buyerId,
    amountCents: order.totalCents,
    idempotencyKey: `order-${order.id}`,
  });
}

export async function refundOrder(gateway: any, order: any) {
  return gateway.refundCharge({ chargeId: order.chargeId });
}

// ---- PAID_CALL_UNCAPPED
export async function alertAttendants(sms: any, events: any[]) {
  for (const ev of events) {
    await sms.sendSms({ to: ev.phone, body: `Bay ${ev.bay}` }); // EXPECT: PAID_CALL_UNCAPPED
  }
}

export async function alertAttendantsCapped(sms: any, events: any[]) {
  for (const ev of events.slice(0, MAX_ALERTS_PER_RUN)) {
    await sms.sendSms({ to: ev.phone, body: `Bay ${ev.bay}` });
  }
}

export async function summarize(llmClient: any, segments: any[]) {
  return Promise.all(segments.map((s) => llmClient.completions.create({ prompt: s.text }))); // EXPECT: PAID_CALL_UNCAPPED
}

export function formatAll(rows: any[]) {
  const out: string[] = [];
  for (const r of rows) {
    out.push(r.name.trim());
  }
  return out;
}

// ---- PAID_CALL_NO_CACHE
export async function quoteDelivery(mapsClient: any, address: string) {
  const point = await mapsClient.geocodeAddress(address); // EXPECT: PAID_CALL_NO_CACHE
  return point;
}

// ---- BALANCE_LOST_UPDATE
export async function redeemCredit(creditId: string, amountCents: number) {
  const res = await pool.query('SELECT balance_cents FROM credits WHERE id = $1', [creditId]); // EXPECT: BALANCE_LOST_UPDATE
  const next = res.rows[0].balance_cents - amountCents;
  await pool.query('UPDATE credits SET balance_cents = $1 WHERE id = $2', [next, creditId]); // EXPECT: BALANCE_LOST_UPDATE
}

export async function redeemCreditAtomic(creditId: string, amountCents: number) {
  const res = await pool.query(
    'UPDATE wallets SET balance_cents = balance_cents - $1 WHERE id = $2 AND balance_cents >= $1',
    [amountCents, creditId],
  );
  return res.rowCount === 1;
}

// ---- CLIENT_DISCOUNT_UNBOUNDED
export function storageInvoice(units: number, rateCents: number, discountPct: number) {
  return Math.round(units * rateCents * (1 - discountPct / 100)); // EXPECT: CLIENT_DISCOUNT_UNBOUNDED
}

export function storageInvoiceBounded(units: number, rateCents: number, discountPct: number) {
  const pct = Math.min(Math.max(discountPct, 0), 30);
  return Math.round(units * rateCents * (1 - pct / 100));
}
