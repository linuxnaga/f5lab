/* ---------- Samples ---------- */
// Four boxes: an HA pair with problems, the healthy site (with live state) sharing a VIP with the
// pair, and an old box with many faults and older copies of the site's certificate, a monitor and
// an iRule. Built from the other tools' samples.
const FLEET_SAMPLES = [{
  name: 'Four BIG-IPs', note: 'an HA pair, a VIP clash, an old box',
  boxes: [
    { name: 'bigip1.ucs', files: [{ name: 'bigip.conf (from bigip1.ucs)', text: HA.HA_SAMPLES[0].a }] },
    { name: 'bigip2.ucs', files: [{ name: 'bigip.conf (from bigip2.ucs)', text: HA.HA_SAMPLES[0].b }] },
    { name: 'web-dc2.qkview', files: [{ name: 'bigip.conf (from web-dc2.qkview)', text: LTM.SAMPLES[0].text.replace('#TMSH-VERSION: 17.1.0', '#TMSH-VERSION: 17.1.0\nsys global-settings {\n    hostname web-dc2.example.com\n}') }, { name: 'tmsh show output (from web-dc2.qkview)', text: STATE_SAMPLE }] },
    { name: 'legacy-lb.ucs', files: [{ name: 'bigip.conf (from legacy-lb.ucs)', text: LTM.SAMPLES[1].text.replace(/^#TMSH-VERSION: .*$/m, '#TMSH-VERSION: 15.1.8\nsys global-settings {\n    hostname legacy-lb.example.com\n}') + '\nsys file ssl-cert /Common/www.example.com.crt {\n    certificate-key-size 2048\n    expiration-date 1801440000\n    key-type rsa-private\n    subject "CN=www.example.com,O=Example Inc,C=US"\n}\n'
      // Older copies of two building blocks from the web site: a monitor and an iRule.
      + 'ltm monitor http /Common/http_web_health {\n    adaptive disabled\n    defaults-from /Common/http\n    destination *:*\n    interval 5\n    recv "200"\n    send "GET / HTTP/1.0\\r\\n\\r\\n"\n    time-until-up 0\n    timeout 16\n}\n'
      + 'ltm rule /Common/irule_block_clients {\nwhen HTTP_REQUEST {\n    if { [class match [IP::client_addr] equals dg_blocked_clients] } {\n        reject\n    }\n}\n}\n' }] },
  ],
}];
