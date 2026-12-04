const { Client } = require('@googlemaps/google-maps-services-js');
const maps = new Client({});
const cache = new Map();

async function geocodeAll(addresses) {
  const out = [];
  for (const address of addresses) {
    if (!cache.has(address)) {
      const r = await maps.geocode({ params: { address, key: process.env.GMAPS_KEY } });
      cache.set(address, r.data.results[0]);
    }
    out.push(cache.get(address));
  }
  return out;
}

module.exports = { geocodeAll };
