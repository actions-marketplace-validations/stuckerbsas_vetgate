const { Client } = require('@googlemaps/google-maps-services-js');
const maps = new Client({});

async function geocodeAll(addresses) {
  const out = [];
  for (const address of addresses) {
    const r = await maps.geocode({ params: { address, key: process.env.GMAPS_KEY } });
    out.push(r.data.results[0]);
  }
  return out;
}

module.exports = { geocodeAll };
