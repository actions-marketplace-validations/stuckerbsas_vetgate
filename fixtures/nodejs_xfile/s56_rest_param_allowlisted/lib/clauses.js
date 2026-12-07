export function joinSql(...parts) {
  return parts.filter(Boolean).join(' ');
}
