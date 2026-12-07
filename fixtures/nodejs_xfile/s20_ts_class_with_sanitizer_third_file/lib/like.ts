export const likeTerm = (q: string) => '%' + q.replace(/[%_]/g, '') + '%';
