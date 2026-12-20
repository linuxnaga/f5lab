/* ---------- Samples ---------- */
const SEARCH_SAMPLES = [
  { name: 'Two data centers with DNS', note: 'a DNS box and the two sites behind it', query: '203.0.113.20', boxes: [{ name: 'gtm1', files: [{ name: 'gtm1.conf', text: DNS.DNS_SAMPLES[0].gtm }] }, ...DNS.DNS_SAMPLES[0].units.map(u => ({ name: u.name, files: [{ name: u.name + '.conf', text: u.text }] }))] },
  { name: 'Four BIG-IPs', note: 'an HA pair, a web site, an old box', query: '10.1.20.21', boxes: FLEET.FLEET_SAMPLES[0].boxes },
];
