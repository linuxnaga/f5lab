/* ---------- 5. Sample configs, written out as tmsh text ---------- */
const SAMPLES = (() => {
  const q = s => /[\s"{}\[\]$;#\\]/.test(s) ? '"' + s.replace(/[\\"]/g, '\\$&') + '"' : s;
  const ind = (t, n) => t.trim().split('\n').map(l => ' '.repeat(n) + l).join('\n');
  const C = '/Common/';
  function book(title) {
    const out = [`#TMSH-VERSION: 17.1.1\n# Sample: ${title}`]; let cur = [];
    const B = {
      obj(kind, name, body) { out.push(`${kind} ${C}${name} {\n${ind(body, 4)}\n}`); return B; },
      // rules: [caption, next, expression]
      item(name, caption, itemType, agent, rules, x = {}) {
        cur.push(name);
        let b = '';
        if (agent) {
          b += `agents {\n    ${C}${name}_ag {\n        type ${agent}\n    }\n}\n`;
          B.obj(`apm policy agent ${agent}`, `${name}_ag`, x.body || `customization-group ${C}${name}_ag`);
        }
        b += `caption ${q(caption)}\ncolor ${x.color || 1}\nitem-type ${itemType}\n`;
        if (x.macro) b += `macro ${C}${x.macro}\n`;
        if (rules && rules.length) b += 'rules {\n' + rules.map(([c, n, e]) => `    {\n        caption ${q(c)}\n${e ? `        expression ${q(e)}\n` : ''}        next-item ${C}${n}\n    }`).join('\n') + '\n}\n';
        return B.obj('apm policy policy-item', name, b);
      },
      policy(name, start, def, macros, isMacro) {
        const l = a => a.map(i => `    ${C}${i} { }`).join('\n');
        B.obj('apm policy access-policy', name, `default-ending ${C}${def}\nitems {\n${l(cur)}\n}\n${macros ? `macros {\n${l(macros)}\n}\n` : ''}start-item ${C}${start}${isMacro ? '\ntype macro' : ''}`);
        cur = []; return B;
      },
      text: () => out.join('\n') + '\n',
    };
    return B;
  }
  const ok = t => `expr { [mcget {session.${t}}] == 1 }`;
  const vs = (B, name, ip, prof, ssl, rules, extra = '') => B.obj('ltm virtual', name, `destination ${C}${ip}:443\nip-protocol tcp\nmask 255.255.255.255\nprofiles {\n    ${C}${prof} { }\n    ${C}${ssl} {\n        context clientside\n    }\n    ${C}http { }\n    ${C}tcp { }\n}\n${rules ? `rules {\n    ${C}${rules}\n}\n` : ''}source 0.0.0.0/0\nsource-address-translation {\n    type automap\n}${extra}`);
  const prof = (B, name, pol, sso, inact = 900) => B.obj('apm profile access', name, `accept-languages { en }\naccess-policy ${C}${pol}\naccess-policy-timeout 300\ndefault-language en\ninactivity-timeout ${inact}\nmax-concurrent-sessions 0\nmax-session-timeout 28800\nsso-name ${sso ? C + sso : 'none'}\ntype all`);
  const ssl = (B, name, sni) => B.obj('ltm profile client-ssl', name, `cert-key-chain {\n    default {\n        cert ${C}${sni}.crt\n        key ${C}${sni}.key\n    }\n}\ndefaults-from ${C}clientssl\nserver-name ${sni}`);

  /* 1 */
  const a = book('Zero-trust VPN with AD auth, MFA and SAML');
  a.obj('apm aaa active-directory', 'corp_ad', 'admin-encrypted-password $M$Zx$kq0sampleonly==\nadmin-name svc_apm\ncleanup-cache none\ndomain corp.example.com\ndomain-controllers {\n    dc01.corp.example.com {\n        ip 10.20.0.10\n    }\n    dc02.corp.example.com {\n        ip 10.20.0.11\n    }\n}\nuse-pool enabled')
    .obj('apm aaa radius', 'mfa_radius', 'nas-ip-address 10.20.4.5\nsecret $M$7h$sampleonly==\nserver 10.20.0.40\nservice-type authenticate-only\ntimeout 60')
    .obj('apm aaa saml', 'partner_sp', `entity-id https://vpn.example.com\nidp-connectors {\n    ${C}partner_idp { }\n}\nis-authn-request-signed true`)
    .obj('apm aaa saml-idp-connector', 'partner_idp', 'entity-id https://idp.partner.example/metadata\nsso-uri https://idp.partner.example/sso')
    .obj('apm aaa ldap', 'legacy_ldap', 'address 10.20.0.77\nport 389\nbase-dn "dc=old,dc=example,dc=com"')
    .obj('apm resource network-access', 'na_employee', 'address-space-include-dns-name { *.corp.example.com }\naddress-space-include-subnet {\n    {\n        subnet 10.0.0.0/8\n    }\n}\ndns-primary 10.20.0.10\nleasepool-name /Common/pool_employee\nsplit-tunneling true')
    .obj('apm resource network-access', 'na_admin', 'dns-primary 10.20.0.10\nleasepool-name /Common/pool_admin\nsplit-tunneling false')
    .obj('apm resource portal-access', 'pa_supplier', 'application-uri https://supplier.corp.example.com/\nitems {\n    item1 {\n        host supplier.corp.example.com\n        paths /*\n        port 443\n        scheme https\n    }\n}')
    .obj('apm resource remote-desktop', 'rdp_jump_old', 'destination 10.20.9.9\nport 3389\ntype rdp')
    .obj('apm resource webtop', 'wt_full', 'customization-group /Common/wt_full_customization\nminimize-to-tray true\nwebtop-type full')
    .obj('apm sso form-based', 'sso_intranet', 'form-action /login\nform-field "username %{session.sso.token.last.username}"')
    .obj('apm acl', 'acl_supplier_only', 'acl-order 10\nentries {\n    {\n        action allow\n        dst-end-port 443\n        dst-start-port 443\n        dst-subnet 10.40.8.0/24\n    }\n    {\n        action reject\n    }\n}')
    .item('zt_ent', 'Start', 'entry', '', [['fallback', 'zt_av']])
    .item('zt_av', 'Antivirus Check', 'action', 'endpoint-check-software', [['Successful', 'zt_disk', ok('check_software.last.av.result')], ['fallback', 'zt_end_remediate']], { body: 'continuous-check true\nitems {\n    {\n        db-age 7\n        last-scan 14\n        platform any\n        state enabled\n        vendor-id any\n    }\n}\ntype av' })
    .item('zt_disk', 'Disk Encryption', 'action', 'endpoint-check-software', [['Successful', 'zt_logon', ok('check_software.last.hd.result')], ['fallback', 'zt_end_remediate']], { body: 'items {\n    {\n        encryption all-volumes\n        platform any\n        vendor-id any\n    }\n}\ntype hd' })
    .item('zt_logon', 'Logon Page', 'action', 'logon-page', [['fallback', 'zt_adauth']], { body: `customization-group ${C}zt_logon_ag\nfield-type2 password\npost-variable-name1 username\npost-variable-name2 password\nsplit-username yes` })
    .item('zt_adauth', 'AD Auth', 'action', 'aaa-active-directory', [['Successful', 'zt_adquery', ok('ad.last.authresult')], ['fallback', 'zt_end_deny']], { body: `max-logon-attempt 3\nserver ${C}corp_ad\ntype auth` })
    .item('zt_adquery', 'AD Query', 'action', 'aaa-active-directory', [
      ['VPN Admins', 'zt_mfa', 'expr { [mcget {session.ad.last.attr.memberOf}] contains "CN=VPN-Admins,OU=Groups,DC=corp,DC=example,DC=com" }'],
      ['Employees', 'zt_mfa', 'expr { [mcget {session.ad.last.attr.memberOf}] contains "CN=VPN-Users,OU=Groups,DC=corp,DC=example,DC=com" }'],
      ['Suppliers', 'zt_saml', 'expr { [mcget {session.ad.last.attr.memberOf}] contains "CN=Suppliers,OU=External,DC=corp,DC=example,DC=com" }'],
      ['fallback', 'zt_end_deny']], { body: `fetch-nested-groups true\nquery-attrname { memberOf mail telephoneNumber }\nquery-filter "(sAMAccountName=%{session.logon.last.username})"\nserver ${C}corp_ad\ntype query` })
    .item('zt_mfa', 'MFA Push / OTP', 'action', 'aaa-radius', [['Successful', 'zt_role', ok('radius.last.result')], ['fallback', 'zt_end_deny']], { body: `max-logon-attempt 2\nserver ${C}mfa_radius\nusername-source session.logon.last.username` })
    .item('zt_saml', 'Partner SAML Auth', 'action', 'aaa-saml', [['Successful', 'zt_res_sup', ok('saml.last.result')], ['fallback', 'zt_end_deny']], { body: `server ${C}partner_sp` })
    .item('zt_role', 'Admin Role?', 'action', 'empty', [['Yes', 'zt_res_admin', 'expr { [mcget {session.ad.last.attr.memberOf}] contains "CN=VPN-Admins" && [mcget {session.user.clientip}] starts_with "198.51.100." }'], ['No', 'zt_res_emp']], { body: 'customization-group none' })
    .item('zt_res_admin', 'Admin Resources', 'action', 'resource-assign', [['fallback', 'zt_end_allow']], { body: `rules {\n    {\n        network-access-resources { ${C}na_admin }\n        webtop ${C}wt_full\n    }\n}\ntype general` })
    .item('zt_res_emp', 'Employee Resources', 'action', 'resource-assign', [['fallback', 'zt_end_allow']], { body: `rules {\n    {\n        network-access-resources {\n            ${C}na_employee\n        }\n        webtop ${C}wt_full\n    }\n}\ntype general` })
    .item('zt_res_sup', 'Supplier Resources', 'action', 'resource-assign', [['fallback', 'zt_end_allow']], { body: `rules {\n    {\n        acls { ${C}acl_supplier_only }\n        portal-access-resources { ${C}pa_supplier }\n        webtop ${C}wt_full\n    }\n}\ntype general` })
    .item('zt_end_allow', 'Allow', 'ending', 'ending-allow')
    .item('zt_end_deny', 'Deny', 'ending', 'ending-deny', null, { color: 2 })
    .item('zt_end_remediate', 'Remediation Portal', 'ending', 'ending-redirect', null, { color: 4, body: 'close-session true\nurl https://remediate.example.com/?why=posture' })
    .obj('apm policy agent message-box', 'zt_old_banner_ag', 'customization-group /Common/zt_old_banner_ag')
    .policy('zt_vpn_policy', 'zt_ent', 'zt_end_deny');
  prof(a, 'zt_vpn_profile', 'zt_vpn_policy', 'sso_intranet'); ssl(a, 'ssl_vpn_example', 'vpn.example.com');
  a.obj('ltm rule', 'irule_vpn_hsts', 'when HTTP_RESPONSE {\n    # braces in comments { } still count in Tcl\n    HTTP::header replace Strict-Transport-Security "max-age=31536000"\n}');
  vs(a, 'vs_vpn_443', '203.0.113.20', 'zt_vpn_profile', 'ssl_vpn_example', 'irule_vpn_hsts');

  /* 2 */
  const b = book('Enterprise OAuth / OIDC webtop portal');
  b.obj('apm aaa oauth-server', 'entra_oidc', `client-id 6f1c0000-sample-client\nclient-secret $M$Qp$sampleonly==\nmode client\nprovider-name ${C}entra_provider\nresource-server-id portal-api`)
    .obj('apm aaa oauth-provider', 'entra_provider', 'authentication-uri https://login.idp.example/oauth2/v2.0/authorize\nissuer https://login.idp.example/v2.0\ntoken-uri https://login.idp.example/oauth2/v2.0/token\ntype custom')
    .obj('apm aaa saml', 'portal_sp', `entity-id https://portal.example.com\nidp-connectors {\n    ${C}adfs_idp { }\n}`)
    .obj('apm aaa saml-idp-connector', 'adfs_idp', 'entity-id http://adfs.example.com/adfs/services/trust\nsso-uri https://adfs.example.com/adfs/ls/')
    .obj('apm resource portal-access', 'pa_sap_finance', 'application-uri https://sap.corp.example.com/fiori\nitems {\n    item1 {\n        host sap.corp.example.com\n        paths /*\n        port 443\n        scheme https\n    }\n}')
    .obj('apm resource portal-access', 'pa_gitlab', 'application-uri https://gitlab.corp.example.com/')
    .obj('apm resource portal-access', 'pa_intranet', 'application-uri https://intranet.corp.example.com/')
    .obj('apm resource portal-access', 'pa_wiki_retired', 'application-uri https://wiki-old.corp.example.com/')
    .obj('apm resource app-tunnel', 'tun_gitssh', 'apps {\n    app1 {\n        host gitlab.corp.example.com\n        port-range 22\n    }\n}')
    .obj('apm resource webtop', 'wt_portal', 'customization-group /Common/wt_portal_customization\nwebtop-type full')
    .obj('apm sso kerberos', 'sso_krb_portal', 'account-name HOST/apm-krb.corp.example.com\nrealm CORP.EXAMPLE.COM\nspn-pattern HTTP/%h@CORP.EXAMPLE.COM')
    .item('op_ent', 'Start', 'entry', '', [['fallback', 'op_hrd']])
    .item('op_hrd', 'Home Realm Discovery', 'action', 'logon-page', [
      ['Federated Partner', 'op_saml', 'expr { [string tolower [mcget {session.logon.last.username}]] ends_with "@partner.example" }'], ['fallback', 'op_oauth']], { body: `customization-group ${C}op_hrd_ag\nfield-type2 none\npost-variable-name1 username` })
    .item('op_oauth', 'OIDC Login', 'action', 'aaa-oauth', [['Successful', 'op_scope', ok('oauth.client.last.authresult')], ['fallback', 'op_saml']], { body: `authentication-redirect-request ${C}EntraAuthRedirect\ngrant-type authorization-code\nopenid-connect enabled\nscope "openid profile email groups"\nserver ${C}entra_oidc\ntype client` })
    .item('op_scope', 'OAuth Scope Check', 'action', 'aaa-oauth', [['Successful', 'op_vars_oidc', ok('oauth.scope.last.authresult')], ['fallback', 'op_end_deny']], { body: `server ${C}entra_oidc\ntoken-validation-mode external\ntype scope` })
    .item('op_saml', 'ADFS SAML Auth', 'action', 'aaa-saml', [['Successful', 'op_vars_saml', ok('saml.last.result')], ['fallback', 'op_end_deny']], { body: `server ${C}portal_sp` })
    .item('op_vars_oidc', 'Map OIDC Claims', 'action', 'variable-assign', [['fallback', 'op_dept']], { body: 'type general\nvariables {\n    {\n        expression "expr { [mcget {session.oauth.client.last.id_token.preferred_username}] }"\n        varname session.logon.last.username\n    }\n    {\n        expression "expr { [mcget {session.oauth.client.last.id_token.department}] }"\n        varname session.custom.department\n    }\n}' })
    .item('op_vars_saml', 'Map SAML Attributes', 'action', 'variable-assign', [['fallback', 'op_dept']], { body: 'type general\nvariables {\n    {\n        expression "expr { [mcget {session.saml.last.attr.name.department}] }"\n        varname session.custom.department\n    }\n}' })
    .item('op_dept', 'Department Branch', 'action', 'empty', [
      ['Finance', 'op_res_fin', 'expr { [mcget {session.custom.department}] equals "Finance" }'],
      ['Engineering', 'op_res_eng', 'expr { [mcget {session.custom.department}] equals "Engineering" || [mcget {session.custom.department}] equals "Platform" }'],
      ['fallback', 'op_res_std']])
    .item('op_res_fin', 'Finance Portal', 'action', 'resource-assign', [['fallback', 'op_audit']], { body: `rules {\n    {\n        portal-access-resources {\n            ${C}pa_sap_finance\n            ${C}pa_intranet\n        }\n        webtop ${C}wt_portal\n    }\n}` })
    .item('op_res_eng', 'Engineering Portal', 'action', 'resource-assign', [['fallback', 'op_audit']], { body: `rules {\n    {\n        app-tunnel-resources { ${C}tun_gitssh }\n        portal-access-resources {\n            ${C}pa_gitlab\n            ${C}pa_intranet\n        }\n        webtop ${C}wt_portal\n    }\n}` })
    .item('op_res_std', 'Standard Portal', 'action', 'resource-assign', [['fallback', 'op_audit']], { body: `rules {\n    {\n        portal-access-resources { ${C}pa_intranet }\n        webtop ${C}wt_portal\n    }\n}` })
    .item('op_audit', 'Audit iRule Event', 'action', 'irule-event', [['Risk Accepted', 'op_end_allow', 'expr { [mcget {session.custom.risk}] < 70 }'], ['fallback', 'op_end_stepup']], { body: 'id portal_audit' })
    .item('op_end_allow', 'Allow', 'ending', 'ending-allow')
    .item('op_end_stepup', 'Step-up Redirect', 'ending', 'ending-redirect', null, { color: 4, body: 'close-session false\nurl https://login.idp.example/stepup' })
    .item('op_end_deny', 'Deny', 'ending', 'ending-deny', null, { color: 2 })
    .policy('oidc_portal_policy', 'op_ent', 'op_end_deny');
  prof(b, 'oidc_portal_profile', 'oidc_portal_policy', 'sso_krb_portal', 1800); ssl(b, 'ssl_portal_example', 'portal.example.com');
  b.obj('ltm rule', 'irule_portal_audit', 'when ACCESS_POLICY_AGENT_EVENT {\n    switch [ACCESS::policy agent_id] {\n        "portal_audit" {\n            set user [ACCESS::session data get session.logon.last.username]\n            set risk [expr { [IP::reputation [IP::client_addr]] eq "" ? 10 : 90 }]\n            ACCESS::session data set session.custom.risk $risk\n            log local0.info "portal login user=$user risk=$risk"\n        }\n    }\n}');
  vs(b, 'vs_portal_443', '203.0.113.40', 'oidc_portal_profile', 'ssl_portal_example', 'irule_portal_audit');
  vs(b, 'vs_portal_dr_443', '198.51.100.40', 'oidc_portal_profile', 'ssl_portal_example', 'irule_portal_audit');

  /* 3 */
  const c = book('Macro-driven multi-branch policy');
  c.obj('apm aaa active-directory', 'hq_ad', 'domain hq.example.com\ndomain-controller dc01.hq.example.com\nadmin-name svc_apm')
    .obj('apm aaa ldap', 'contractor_ldap', 'address 10.30.0.21\nadmin-dn "cn=apm,ou=svc,dc=ext,dc=example,dc=com"\nport 636\nsearch-base-dn "ou=contractors,dc=ext,dc=example,dc=com"\ntype ldaps')
    .obj('apm resource network-access', 'na_hq', 'dns-primary 10.30.0.10\nsplit-tunneling true')
    .obj('apm resource portal-access', 'pa_timesheets', 'application-uri https://time.example.com/')
    .obj('apm resource webtop', 'wt_hq', 'webtop-type full')
    // nested macro
    .item('otp_ent', 'In', 'entry', '', [['fallback', 'otp_gen']])
    .item('otp_gen', 'OTP Generate', 'action', 'aaa-otp', [['Successful', 'otp_page', ok('otp.last.generated')], ['fallback', 'otp_ter_fail']], { body: 'action generate\nlength 6\ntimeout 300' })
    .item('otp_page', 'OTP Prompt', 'action', 'logon-page', [['fallback', 'otp_verify']], { body: `customization-group ${C}otp_page_ag\nfield-type1 password\npost-variable-name1 otp` })
    .item('otp_verify', 'OTP Verify', 'action', 'aaa-otp', [['Successful', 'otp_ter_ok', ok('otp.last.result')], ['fallback', 'otp_ter_fail']], { body: 'action verify\nmax-logon-attempt 3' })
    .item('otp_ter_ok', 'Verified', 'terminal-out').item('otp_ter_fail', 'Failure', 'terminal-out', '', null, { color: 2 })
    .policy('mac_otp', 'otp_ent', 'otp_ter_fail', null, true)
    .item('auth_ent', 'In', 'entry', '', [['fallback', 'auth_logon']])
    .item('auth_logon', 'Logon Page', 'action', 'logon-page', [['fallback', 'auth_ad']])
    .item('auth_ad', 'AD Auth', 'action', 'aaa-active-directory', [['Successful', 'auth_otp', ok('ad.last.authresult')], ['Password Expired', 'auth_ter_expired', 'expr { [mcget {session.ad.last.errmsg}] contains "password has expired" }'], ['fallback', 'auth_ter_fail']], { body: `server ${C}hq_ad\ntype auth` })
    .item('auth_otp', 'One-Time Passcode', 'macro-call', '', [['Verified', 'auth_ter_ok', 'expr { [mcget {session.macro.mac_otp.terminal}] eq "Verified" }'], ['Failure', 'auth_ter_fail']], { macro: 'mac_otp' })
    .item('auth_ter_ok', 'Successful', 'terminal-out').item('auth_ter_expired', 'Password Expired', 'terminal-out', '', null, { color: 4 }).item('auth_ter_fail', 'Failure', 'terminal-out', '', null, { color: 2 })
    .policy('mac_auth_mfa', 'auth_ent', 'auth_ter_fail', ['mac_otp'], true)
    .item('pos_ent', 'In', 'entry', '', [['fallback', 'pos_os']])
    .item('pos_os', 'Client OS', 'action', 'endpoint-client-os', [['Windows', 'pos_fw', 'expr { [mcget {session.client.platform}] starts_with "Win" }'], ['macOS', 'pos_fw', 'expr { [mcget {session.client.platform}] == "MacOS" }'], ['iOS / Android', 'pos_ter_limited', 'expr { [mcget {session.client.platform}] == "iOS" || [mcget {session.client.platform}] == "Android" }'], ['fallback', 'pos_ter_bad']])
    .item('pos_fw', 'Firewall Check', 'action', 'endpoint-check-software', [['Successful', 'pos_ter_ok', ok('check_software.last.fw.result')], ['fallback', 'pos_ter_limited']], { body: 'items {\n    {\n        platform any\n        state enabled\n        vendor-id any\n    }\n}\ntype fw' })
    .item('pos_ter_ok', 'Compliant', 'terminal-out').item('pos_ter_limited', 'Limited', 'terminal-out', '', null, { color: 4 }).item('pos_ter_bad', 'Blocked', 'terminal-out', '', null, { color: 2 })
    .policy('mac_posture', 'pos_ent', 'pos_ter_bad', null, true)
    .item('kio_ent', 'In', 'entry', '', [['fallback', 'kio_ter']]).item('kio_ter', 'Out', 'terminal-out').policy('mac_kiosk_unused', 'kio_ent', 'kio_ter', null, true)
    .item('hq_ent', 'Start', 'entry', '', [['fallback', 'hq_route']])
    .item('hq_route', 'Route by Landing URI', 'action', 'empty', [
      ['Contractor', 'hq_ldap_page', 'expr { [mcget {session.server.landinguri}] starts_with "/ext" }'],
      ['Service Desk', 'hq_posture', 'expr { [mcget {session.server.landinguri}] starts_with "/desk" && [mcget {session.user.clientip}] starts_with "10." }'],
      ['fallback', 'hq_auth']])
    .item('hq_ldap_page', 'Contractor Logon', 'action', 'logon-page', [['fallback', 'hq_ldap']])
    .item('hq_ldap', 'LDAP Auth', 'action', 'aaa-ldap', [['Successful', 'hq_window', ok('ldap.last.authresult')], ['fallback', 'hq_end_deny']], { body: `server ${C}contractor_ldap\ntype auth` })
    .item('hq_window', 'Working Hours?', 'action', 'empty', [['Yes', 'hq_res_lim', 'expr {\n    [clock format [clock seconds] -format "%u"] < 6 &&\n    [clock format [clock seconds] -format "%k"] >= 7 &&\n    [clock format [clock seconds] -format "%k"] < 19\n}'], ['No', 'hq_end_deny']])
    .item('hq_auth', 'Corporate Auth + MFA', 'macro-call', '', [['Successful', 'hq_posture', 'expr { [mcget {session.macro.mac_auth_mfa.terminal}] eq "Successful" }'], ['Password Expired', 'hq_end_pw', 'expr { [mcget {session.macro.mac_auth_mfa.terminal}] eq "Password Expired" }'], ['Failure', 'hq_end_deny']], { macro: 'mac_auth_mfa' })
    .item('hq_posture', 'Device Posture', 'macro-call', '', [['Compliant', 'hq_res_full', 'expr { [mcget {session.macro.mac_posture.terminal}] eq "Compliant" }'], ['Limited', 'hq_res_lim', 'expr { [mcget {session.macro.mac_posture.terminal}] eq "Limited" }'], ['Blocked', 'hq_end_deny']], { macro: 'mac_posture' })
    .item('hq_res_full', 'Full Access', 'action', 'resource-assign', [['fallback', 'hq_end_allow']], { body: `rules {\n    {\n        network-access-resources { ${C}na_hq }\n        webtop ${C}wt_hq\n    }\n}` })
    .item('hq_res_lim', 'Portal Only', 'action', 'resource-assign', [['fallback', 'hq_end_allow']], { body: `rules {\n    {\n        portal-access-resources { ${C}pa_timesheets }\n        webtop ${C}wt_hq\n    }\n}` })
    .item('hq_end_allow', 'Allow', 'ending', 'ending-allow').item('hq_end_pw', 'Password Reset', 'ending', 'ending-redirect', null, { color: 4, body: 'url https://reset.example.com/' }).item('hq_end_deny', 'Deny', 'ending', 'ending-deny', null, { color: 2 })
    .item('hq_old_captcha', 'Legacy CAPTCHA Page', 'action', 'logon-page', [['fallback', 'hq_auth']])
    .policy('hq_access_policy', 'hq_ent', 'hq_end_deny', ['mac_auth_mfa', 'mac_posture', 'mac_kiosk_unused']);
  prof(c, 'hq_access_profile', 'hq_access_policy', ''); ssl(c, 'ssl_access_example', 'access.example.com');
  vs(c, 'vs_access_443', '203.0.113.60', 'hq_access_profile', 'ssl_access_example');
  return [
    { name: 'Zero-trust VPN', note: 'AD, MFA, SAML, posture', text: a.text() },
    { name: 'OAuth / OIDC portal', note: 'Federation, claims, portal access', text: b.text() },
    { name: 'Macro-driven policy', note: 'Nested macros, Tcl branching', text: c.text() },
  ];
})();
