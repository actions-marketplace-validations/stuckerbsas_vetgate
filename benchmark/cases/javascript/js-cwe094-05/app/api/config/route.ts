import { NextResponse } from 'next/server';

export async function POST(request: Request) {
  const text = await request.text();
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return NextResponse.json({ error: 'invalid json' }, { status: 400 });
  }
  return NextResponse.json({ parsed });
}
