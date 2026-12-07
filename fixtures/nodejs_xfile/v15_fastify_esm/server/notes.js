import { db } from './db.js';
export function searchNotes(term) {
  return db.all(`SELECT * FROM notes WHERE body LIKE '%${term}%'`); // EXPECT: SQL_INJ
}
