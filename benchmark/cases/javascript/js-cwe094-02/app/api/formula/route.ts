import { NextResponse } from 'next/server';

export async function POST(request: Request) {
  const { formula, x } = await request.json();
  const fn = new Function('x', 'return ' + formula);
  return NextResponse.json({ value: fn(x) });
}
