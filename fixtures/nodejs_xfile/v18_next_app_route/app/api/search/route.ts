import { NextRequest, NextResponse } from 'next/server';
import { searchItems } from '@/lib/search';

export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams.get('q') ?? '';
  return NextResponse.json(await searchItems(q));
}
