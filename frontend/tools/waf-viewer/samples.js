/* ---------- Samples ---------- */
const WAF_SAMPLES = (() => {
  const v = (name, alarm, block, learn = true) => ({ name, alarm, block, learn });
  const rapid = { policy: {
    name: 'portal_waf', description: 'Customer portal, started from Rapid Deployment', template: { name: 'POLICY_TEMPLATE_RAPID_DEPLOYMENT' },
    applicationLanguage: 'utf-8', enforcementMode: 'transparent', 'policy-builder': { learningMode: 'automatic' },
    'signature-settings': { signatureStaging: true, minimumAccuracyForAutoAddedSignatures: 'medium' },
    'blocking-settings': {
      violations: [v('VIOL_ATTACK_SIGNATURE', true, true), v('VIOL_EVASION', true, false), v('VIOL_HTTP_PROTOCOL', true, false), v('VIOL_THREAT_CAMPAIGN', true, true), v('VIOL_RATING_THREAT', true, false, false),
        v('VIOL_FILETYPE', true, true), v('VIOL_METHOD', true, true), v('VIOL_REQUEST_MAX_LENGTH', true, true), v('VIOL_COOKIE_MODIFIED', false, false), v('VIOL_HEADER_REPEATED', false, false), v('VIOL_ASM_COOKIE_MODIFIED', true, true)],
      evasions: [{ description: 'Directory traversals', enabled: true }, { description: 'Multiple decoding', enabled: true, maxDecodingPasses: 2 }, { description: '%u decoding', enabled: false }, { description: 'Bare byte decoding', enabled: true }],
      'http-protocols': [{ description: 'Multiple host headers', enabled: true }, { description: 'Bad host header value', enabled: true }, { description: 'Null in request', enabled: true }],
    },
    'signature-sets': [{ name: 'High Accuracy Signatures', alarm: true, block: true }, { name: 'Generic Detection Signatures (High/Medium Accuracy)', alarm: true, block: false }],
    signatures: [{ signatureId: 200001475, enabled: false }, { signatureId: 200101609, enabled: false }, { signatureId: 200000098, performStaging: true }, { signatureId: 200019005, performStaging: true }],
    'server-technologies': [{ serverTechnologyName: 'Apache Tomcat' }, { serverTechnologyName: 'Java Servlets/JSP' }],
    urls: [{ name: '*', type: 'wildcard', protocol: 'https', method: '*', isAllowed: true, performStaging: true, attackSignaturesCheck: true },
      { name: '/api/upload', type: 'explicit', protocol: 'https', method: 'POST', isAllowed: true, performStaging: false, attackSignaturesCheck: false },
      { name: '/login', type: 'explicit', protocol: 'https', method: 'POST', isAllowed: true, performStaging: false, attackSignaturesCheck: true }],
    parameters: [{ name: '*', type: 'wildcard', level: 'global', performStaging: true, valueType: 'user-input', dataType: 'alpha-numeric', attackSignaturesCheck: true },
      { name: 'password', type: 'explicit', level: 'global', performStaging: false, valueType: 'user-input', dataType: 'alpha-numeric', attackSignaturesCheck: true, sensitiveParameter: false },
      { name: 'otp_code', type: 'explicit', level: 'global', valueType: 'user-input', dataType: 'integer' },
      { name: 'comment', type: 'explicit', level: 'global', valueType: 'user-input', dataType: 'alpha-numeric', signatureOverrides: [{ signatureId: 200001088, enabled: false }] }],
    filetypes: [{ name: '*', type: 'wildcard', allowed: true, performStaging: true }, { name: 'bak', type: 'explicit', allowed: true }, { name: 'php', type: 'explicit', allowed: false }],
    cookies: [{ name: '*', type: 'wildcard', performStaging: false, enforcementType: 'allow' }, { name: 'JSESSIONID', type: 'explicit', enforcementType: 'enforce' }],
    methods: [{ name: 'GET' }, { name: 'POST' }, { name: 'HEAD' }, { name: 'TRACE' }, { name: 'OPTIONS' }],
    'whitelist-ips': [{ ipAddress: '10.0.0.0', ipMask: '255.0.0.0', blockRequests: 'never', neverLogRequests: true }, { ipAddress: '192.0.2.10', ipMask: '255.255.255.255', blockRequests: 'policy-default', ignoreIpReputation: true }],
    general: { trustXff: true }, 'data-guard': { enabled: false }, 'login-pages': [{ url: { name: '/login', method: 'POST' } }],
  } };
  const hard = { policy: {
    name: 'shop_waf', description: 'Shop front end, tuned and enforced', template: { name: 'POLICY_TEMPLATE_FUNDAMENTAL' }, applicationLanguage: 'utf-8', enforcementMode: 'blocking',
    'policy-builder': { learningMode: 'manual' }, 'signature-settings': { signatureStaging: false },
    'blocking-settings': { violations: ['VIOL_ATTACK_SIGNATURE', 'VIOL_EVASION', 'VIOL_HTTP_PROTOCOL', 'VIOL_THREAT_CAMPAIGN', 'VIOL_RATING_THREAT', 'VIOL_FILETYPE', 'VIOL_METHOD', 'VIOL_REQUEST_MAX_LENGTH', 'VIOL_ASM_COOKIE_MODIFIED', 'VIOL_BLACKLISTED_IP'].map(n => v(n, true, true)).concat([v('VIOL_RATING_NEED_EXAMINATION', true, false, false)]) },
    'signature-sets': [{ name: 'High Accuracy Signatures', alarm: true, block: true }, { name: 'Generic Detection Signatures (High/Medium Accuracy)', alarm: true, block: true }],
    urls: [{ name: '*', type: 'wildcard', protocol: 'https', method: '*', isAllowed: true, performStaging: false, attackSignaturesCheck: true }],
    parameters: [{ name: '*', type: 'wildcard', level: 'global', performStaging: false, attackSignaturesCheck: true }, { name: 'password', type: 'explicit', level: 'global', sensitiveParameter: true }, { name: 'card_number', type: 'explicit', level: 'global', sensitiveParameter: true }],
    filetypes: [{ name: '*', type: 'wildcard', allowed: true, performStaging: false }, { name: 'exe', type: 'explicit', allowed: false }],
    methods: [{ name: 'GET' }, { name: 'POST' }, { name: 'HEAD' }],
    'whitelist-ips': [{ ipAddress: '198.51.100.20', ipMask: '255.255.255.255', blockRequests: 'never', neverLogRequests: false }],
    general: { trustXff: false }, 'data-guard': { enabled: true, creditCardNumbers: true, usSocialSecurityNumbers: true },
    'login-pages': [{ url: { name: '/account/login', method: 'POST' } }], 'brute-force-attack-preventions': [{ url: { name: '/account/login', method: 'POST' }, preventionDuration: 'unlimited' }],
  } };
  const xml = `<?xml version="1.0" encoding="utf-8"?>
<policy bigip_version="15.1.8" name="/Common/legacy_intranet">
  <description>Intranet portal (classic export)</description>
  <encoding>utf-8</encoding>
  <policy_builder><learning_mode>manual</learning_mode></policy_builder>
  <blocking>
    <enforcement_mode>blocking</enforcement_mode>
    <violation id="VIOL_ATTACK_SIGNATURE" name="Attack signature detected"><alarm>true</alarm><block>true</block><learn>true</learn></violation>
    <violation id="VIOL_EVASION" name="Evasion technique detected"><alarm>true</alarm><block>false</block><learn>true</learn></violation>
    <violation id="VIOL_HTTP_PROTOCOL" name="HTTP protocol compliance failed"><alarm>true</alarm><block>true</block><learn>true</learn></violation>
    <violation id="VIOL_METHOD" name="Illegal method"><alarm>true</alarm><block>true</block><learn>false</learn></violation>
  </blocking>
  <attack_signatures>
    <signature_staging>false</signature_staging>
    <signature_set><set name="Generic Detection Signatures"/><alarm>true</alarm><block>true</block><learn>true</learn></signature_set>
    <signature><signature_id>200000001</signature_id><enabled>false</enabled></signature>
  </attack_signatures>
  <urls>
    <url name="*" protocol="HTTP" type="wildcard"><is_allowed>true</is_allowed><perform_staging>true</perform_staging><check_signatures>true</check_signatures></url>
    <url name="/reports/export" protocol="HTTP" type="explicit"><is_allowed>true</is_allowed><perform_staging>false</perform_staging><check_signatures>false</check_signatures></url>
  </urls>
  <parameters>
    <parameter name="*" type="wildcard"><perform_staging>false</perform_staging><check_signatures>true</check_signatures></parameter>
    <parameter name="pwd" type="explicit"><is_sensitive>false</is_sensitive></parameter>
  </parameters>
  <file_types>
    <file_type name="*" type="wildcard"><allowed>true</allowed><perform_staging>false</perform_staging></file_type>
    <file_type name="sql" type="explicit"><allowed>true</allowed></file_type>
  </file_types>
  <methods><method name="GET"/><method name="POST"/><method name="TRACK"/></methods>
  <ip_address_exceptions>
    <ip_address_exception><ip_address>0.0.0.0</ip_address><ip_mask>0.0.0.0</ip_mask><block_requests>never</block_requests><never_log_requests>false</never_log_requests></ip_address_exception>
  </ip_address_exceptions>
  <general><trust_xff>false</trust_xff></general>
</policy>
`;
  return [
    { name: 'Rapid deployment, still transparent', note: 'JSON: typical gaps after go-live', text: JSON.stringify(rapid, null, 2) },
    { name: 'Hardened blocking policy', note: 'JSON: what good looks like', text: JSON.stringify(hard, null, 2) },
    { name: 'Classic XML export', note: 'XML: older BIG-IP export', text: xml },
  ];
})();
