/* ---------- Samples ---------- */
const REPORT_SAMPLES = [
  { name: 'Site with live state', note: 'healthy config, a member down', text: LTM.SAMPLES[0].text, state: STATE_SAMPLE, fields: { customer: 'Example Corp, London DC', author: 'Network team', purpose: 'handover', notes: 'Web2 was down during the review: the server team is replacing its disk.' } },
  { name: 'Site with problems', note: 'LTM faults and a firewall', text: LTM.SAMPLES[1].text + '\n' + AFM.FW_SAMPLES[0].text, state: '', fields: { customer: 'Example Corp, lab', author: '', purpose: 'audit', notes: '' } },
];
