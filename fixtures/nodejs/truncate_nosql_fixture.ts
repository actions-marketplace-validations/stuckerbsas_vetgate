// FIXTURE-RULES: NOSQL_INJ
// FIXTURE-MIN-SEVERITY: medium
// Truncating a value does not neutralise it: a helper that cuts the length or strips line breaks still passes request data into a $where string.
// A character-class strip (everything except word characters removed) does neutralise it.
import * as db from '../data/mongodb'
const trunc = function (str: string, length: number) {
  str = str.replace(/(\r\n|\n|\r)/gm, '')
  return (str.length > length) ? str.substr(0, length - 1) + '...' : str
}
export function truncated (req: any, res: any) {
  const id = trunc(req.params.id, 60)
  db.ordersCollection.find({ $where: `this.orderId === '${id}'` }) // EXPECT: NOSQL_INJ
}
export function branchy (req: any, res: any) {
  const id = !enabled() ? String(req.params.id).replace(/[^\w-]+/g, '') : trunc(req.params.id, 60)
  db.ordersCollection.find({ $where: `this.orderId === '${id}'` }) // EXPECT: NOSQL_INJ
}
export function concatenated (req: any, res: any) {
  const id = !enabled() ? Number(req.params.id) : trunc(req.params.id, 40)
  db.reviewsCollection.find({ $where: 'this.product == ' + id }) // EXPECT: NOSQL_INJ
}
export function stripped (req: any, res: any) {
  const id = String(req.params.id).replace(/[^\w-]+/g, '')
  db.ordersCollection.find({ $where: `this.orderId === '${id}'` })
}
export function numeric (req: any, res: any) {
  const id = Number(req.params.id)
  db.reviewsCollection.find({ $where: 'this.product == ' + id })
}
