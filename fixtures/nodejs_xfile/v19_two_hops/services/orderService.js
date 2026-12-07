const repo = require('../repo/orderRepo');
exports.search = async (term) => repo.searchByNote(term.trim());
