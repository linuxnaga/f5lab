/* ---------- Samples. Expiry dates are set relative to today, so the sample stays meaningful. ---------- */
const SSL_SAMPLES = (() => {
  const now = Math.floor(Date.now() / 86400e3) * 86400, d = days => now + days * 86400;
  const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'], str = s => { const t = new Date(s * 1000); return `${MON[t.getUTCMonth()]} ${String(t.getUTCDate()).padStart(2, ' ')} 00:00:00 ${t.getUTCFullYear()} GMT`; };
  const cert = (name, { days, cn, sans = [], issuer = 'CN=Example Issuing CA G2,O=Example Trust,C=US', type = 'rsa-private', size = 2048, curve = '' }) => `sys file ssl-cert /Common/${name} {
    cache-path /config/filestore/files_d/Common_d/certificate_d/:Common:${name}_1
    certificate-key-size ${size}
${curve ? `    certificate-key-curve-name ${curve}\n` : ''}    expiration-date ${d(days)}
    expiration-string "${str(d(days))}"
    issuer "${issuer}"
    key-type ${type}
    subject "CN=${cn},O=Example Inc,C=US"
${sans.length ? `    subject-alternative-name "${sans.map(s => 'DNS:' + s).join(', ')}"\n` : ''}}
`;
  const cssl = (name, body) => `ltm profile client-ssl /Common/${name} {\n    defaults-from /Common/clientssl\n${body}}\n`;
  const vs = (name, dest, profiles, pool = '/Common/pool_web') => `ltm virtual /Common/${name} {\n    destination /Common/${dest}\n    ip-protocol tcp\n    mask 255.255.255.255\n    pool ${pool}\n    profiles {\n${profiles.map(p => `        ${p}`).join('\n')}\n    }\n    source-address-translation {\n        type automap\n    }\n}\n`;
  const text = `#TMSH-VERSION: 17.1.0

ltm pool /Common/pool_web {
    members {
        /Common/10.1.20.11:443 {
            address 10.1.20.11
        }
    }
    monitor /Common/https
}
${cssl('clientssl_www', `    cert-key-chain {
        www_0 {
            cert /Common/www.example.com.crt
            chain /Common/example_intermediate.crt
            key /Common/www.example.com.key
        }
    }
    ciphers DEFAULT
    options { dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }
    server-name www.example.com
    sni-default true
`)}${cssl('clientssl_shop', `    cert-key-chain {
        shop_0 {
            cert /Common/shop.example.com.crt
            chain /Common/example_intermediate.crt
            key /Common/shop.example.com.key
        }
    }
    options { dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }
    server-name shop.example.com
`)}${cssl('clientssl_api', `    cert-key-chain {
        api_0 {
            cert /Common/api.example.com.crt
            key /Common/api.example.com.key
        }
    }
    options { dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 no-tlsv1.3 }
`)}${cssl('clientssl_legacy', `    cert-key-chain {
        legacy_0 {
            cert /Common/legacy.example.com.crt
            chain /Common/example_intermediate.crt
            key /Common/legacy.example.com.key
        }
    }
    ciphers DEFAULT:RC4-SHA:DES-CBC3-SHA
    options { dont-insert-empty-fragments }
`)}${cssl('clientssl_intranet', `    cert-key-chain {
        intranet_0 {
            cert /Common/intranet.example.local.crt
            key /Common/intranet.example.local.key
        }
    }
    options { dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }
`)}${cssl('clientssl_mail_a', `    cert-key-chain {
        mail_0 {
            cert /Common/wildcard.example.com.crt
            chain /Common/example_intermediate.crt
            key /Common/wildcard.example.com.key
        }
    }
    options { dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }
    server-name mail.example.com
`)}${cssl('clientssl_mail_b', `    cert-key-chain {
        mail_0 {
            cert /Common/wildcard.example.com.crt
            chain /Common/example_intermediate.crt
            key /Common/wildcard.example.com.key
        }
    }
    options { dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }
`)}ltm profile client-ssl /Common/clientssl_test {
    defaults-from /Common/clientssl
}
ltm profile server-ssl /Common/serverssl_verify {
    ca-file /Common/internal_root_ca.crt
    defaults-from /Common/serverssl
    peer-cert-mode require
    server-name app.internal.example.com
}
ltm profile server-ssl /Common/serverssl_plain {
    defaults-from /Common/serverssl
}
${vs('vs_www', '10.1.10.100:https', ['/Common/clientssl_www {\n            context clientside\n        }', '/Common/clientssl_shop {\n            context clientside\n        }', '/Common/http { }', '/Common/tcp { }', '/Common/serverssl_verify {\n            context serverside\n        }'])}${vs('vs_api', '10.1.10.110:https', ['/Common/clientssl_api {\n            context clientside\n        }', '/Common/http { }', '/Common/tcp { }', '/Common/serverssl_plain {\n            context serverside\n        }'])}${vs('vs_legacy', '10.1.10.120:https', ['/Common/clientssl_legacy {\n            context clientside\n        }', '/Common/http { }', '/Common/tcp { }'])}${vs('vs_intranet', '10.1.10.130:https', ['/Common/clientssl_intranet {\n            context clientside\n        }', '/Common/http { }', '/Common/tcp { }'])}${vs('vs_mail', '10.1.10.140:https', ['/Common/clientssl_mail_a {\n            context clientside\n        }', '/Common/clientssl_mail_b {\n            context clientside\n        }', '/Common/tcp { }'])}${vs('vs_test', '10.1.10.150:https', ['/Common/clientssl_test {\n            context clientside\n        }', '/Common/http { }', '/Common/tcp { }'])}${cert('www.example.com.crt', { days: 540, cn: 'www.example.com', sans: ['www.example.com', 'example.com'] })}${cert('shop.example.com.crt', { days: 75, cn: 'shop.example.com', sans: ['shop.example.com'], type: 'ec-private', size: 256, curve: 'prime256v1' })}${cert('api.example.com.crt', { days: 20, cn: 'api.example.com', sans: ['api.example.com'] })}${cert('legacy.example.com.crt', { days: -18, cn: 'legacy.example.com', size: 1024 })}${cert('intranet.example.local.crt', { days: 800, cn: 'intranet.example.local', issuer: 'CN=intranet.example.local,O=Example Inc,C=US' })}${cert('wildcard.example.com.crt', { days: 300, cn: '*.example.com', sans: ['*.example.com', 'example.com'] })}${cert('example_intermediate.crt', { days: 1500, cn: 'Example Issuing CA G2', issuer: 'CN=Example Root CA,O=Example Trust,C=US', size: 4096 })}${cert('internal_root_ca.crt', { days: 3000, cn: 'Example Internal Root CA', issuer: 'CN=Example Internal Root CA,O=Example Inc,C=US', size: 4096 })}${cert('old_campaign.example.com.crt', { days: -200, cn: 'promo.example.com' })}`;
  return [{ name: 'SSL estate', note: 'expiring and weak certificates, SNI, TLS versions', text }, { name: 'Web app with SSL offload', note: 'from the LTM viewer: one healthy certificate', text: LTM.SAMPLES[0].text }];
})();
