import { NextRequest, NextResponse } from 'next/server';
import { getOrder } from '../../../lib/orders';
import { asId } from '../../../lib/ids';

export async function GET(request: NextRequest) {
  const id = asId(request.nextUrl.searchParams.get('id'));
  return NextResponse.json(await getOrder(id));
}
