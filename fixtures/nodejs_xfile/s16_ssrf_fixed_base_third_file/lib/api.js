const axios = require('axios');
const { BASE_URL } = require('../config/urls');
exports.getJson = async (resource) => (await axios.get(BASE_URL + '/' + resource)).data;
