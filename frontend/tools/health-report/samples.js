/* ---------- Samples, made from the other tools' samples ---------- */
const HEALTH_SAMPLES = [
  { name: 'Lab with problems', note: 'LTM, DNS, SSL, iRules and a WAF policy', config: LTM.SAMPLES[1].text + '\n' + GTM.SAMPLES.find(s => s.name === 'Broken config').text, policies: [{ name: 'portal_waf.json', text: WAF.WAF_SAMPLES[0].text }] },
  { name: 'With live state', note: 'config plus tmsh show output from a qkview', config: LTM.SAMPLES[0].text, policies: [], state: STATE_SAMPLE },
  { name: 'Healthy setup', note: 'what a clean report looks like', config: LTM.SAMPLES[0].text + '\n' + GTM.SAMPLES[0].text, policies: [{ name: 'shop_waf.json', text: WAF.WAF_SAMPLES[1].text }] },
];
