/* ---------- Samples ---------- */
const CIPHER_SAMPLES = (() => {
  const cert = (n, type) => `sys file ssl-cert /Common/${n}.crt {\n    certificate-key-size ${type === 'ec' ? 256 : 2048}\n    expiration-date 1893456000\n    issuer "CN=Example Issuing CA,O=Example"\n    key-type ${type === 'ec' ? 'ec-private' : 'rsa-private'}\n    subject "CN=${n},O=Example"\n}\n`;
  const prof = (n, c, body) => `ltm profile client-ssl /Common/${n} {\n    cert-key-chain {\n        main_0 {\n            cert /Common/${c}.crt\n            key /Common/${c}.key\n        }\n    }\n    defaults-from /Common/clientssl\n${body}}\n`;
  const vs = (n, ip, p) => `ltm virtual /Common/${n} {\n    destination /Common/${ip}:443\n    ip-protocol tcp\n    mask 255.255.255.255\n    pool /Common/pool_web\n    profiles {\n        /Common/${p} {\n            context clientside\n        }\n        /Common/http { }\n        /Common/tcp { }\n    }\n}\n`;
  const text = `#TMSH-VERSION: 16.1.4

ltm pool /Common/pool_web {
    members {
        /Common/10.1.20.11:80 {
            address 10.1.20.11
        }
    }
}
ltm cipher rule /Common/rule_modern {
    cipher TLSv1_3:ECDHE_ECDSA+AES-GCM:ECDHE+AES-GCM
    dh-groups DEFAULT
}
ltm cipher group /Common/group_modern {
    allow {
        /Common/rule_modern { }
    }
}
${prof('clientssl_portal', 'portal.example.com', '    options { dont-insert-empty-fragments no-tlsv1.3 }\n')}${prof('clientssl_partners', 'partners.example.com', '    ciphers DEFAULT:!DHE:3DES\n    options { dont-insert-empty-fragments no-tlsv1.3 }\n')}${prof('clientssl_api', 'api.example.com', '    cipher-group /Common/group_modern\n    ciphers none\n    options { dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }\n')}${vs('vs_portal', '192.0.2.10', 'clientssl_portal')}${vs('vs_partners', '192.0.2.20', 'clientssl_partners')}${vs('vs_api', '192.0.2.30', 'clientssl_api')}${cert('portal.example.com', 'rsa')}${cert('partners.example.com', 'rsa')}${cert('api.example.com', 'ec')}`;
  return [{ name: 'Portal, partners and an API', note: 'BIG-IP 16.1, three SSL profiles', text }, { name: 'Web app with SSL offload', note: 'from the LTM viewer', text: LTM.SAMPLES[0].text }];
})();
