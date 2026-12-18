/* ---------- Samples ---------- */
const AS3_SAMPLES = [
{ name: 'Declaration with problems', note: 'a dangling pointer, a clash, HTTPS without TLS', text: JSON.stringify({
  class: 'AS3', action: 'deploy', persist: true,
  declaration: {
    class: 'ADC', schemaVersion: '3.50.0', id: 'shop-and-api',
    Shop: {
      class: 'Tenant',
      Web: {
        class: 'Application',
        web_vs: { class: 'Service_HTTPS', virtualAddresses: ['10.1.10.100'], pool: 'web_pool', serverTLS: 'web_tls', iRules: ['block_admin'], persistenceMethods: ['cookie'], profileTCP: { bigip: '/Common/f5-tcp-progressive' } },
        web_pool: { class: 'Pool', monitors: [{ use: 'web_mon' }], members: [{ servicePort: 80, serverAddresses: ['10.1.20.11', '10.1.20.12'], shareNodes: true, priorityGroup: 10 }, { servicePort: 80, serverAddresses: ['10.1.20.19'], shareNodes: true, priorityGroup: 5 }] },
        web_mon: { class: 'Monitor', monitorType: 'http', interval: 10, timeout: 10, send: 'GET /health HTTP/1.1\r\nHost: shop.example.com\r\n', receive: '200' },
        web_tls: { class: 'TLS_Server', certificates: [{ certificate: 'web_cert' }], ciphers: 'DEFAULT:RC4-SHA' },
        web_cert: { class: 'Certificate', certificate: { bigip: '/Common/default.crt' }, privateKey: { bigip: '/Common/default.key' } },
        block_admin: { class: 'iRule', iRule: 'when HTTP_REQUEST {\n    if { [HTTP::uri] starts_with "/admin" } { HTTP::respond 403 }\n}' },
      },
      Legacy: {
        class: 'Application',
        legacy_vs: { class: 'Service_HTTP', virtualAddresses: ['10.1.10.100'], pool: 'legacy_pool' },
        legacy_pool: { class: 'Pool', members: [{ servicePort: 8080, serverAddresses: ['10.1.20.30'] }] },
      },
    },
    Api: {
      class: 'Tenant',
      Main: {
        class: 'Application',
        api_vs: { class: 'Service_HTTPS', virtualAddresses: ['10.1.10.101'], pool: 'api_pool', redirect80: false },
        api_pool: { class: 'Pool', monitors: ['https'], members: [{ servicePort: 443, serverAddresses: ['10.1.20.21'] }] },
        api_waf: { class: 'WAF_Policy', url: 'https://example.com/policy.json' },
        api_logs: { class: 'Log_Destination', type: 'remote-high-speed-log' },
      },
      Batch: {
        class: 'Application',
        batch_vs: { class: 'Service_TCP', virtualAddresses: ['10.1.10.102'], virtualPort: 9000, pool: { use: 'batch_pool' } },
      },
    },
  },
}, null, 2) },
];
