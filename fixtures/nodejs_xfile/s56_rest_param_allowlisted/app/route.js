import { listOrders } from '@/lib/repo';
export async function GET(request) {
  const sortBy = request.nextUrl.searchParams.get('sort');
  return Response.json(await listOrders(sortBy));
}
