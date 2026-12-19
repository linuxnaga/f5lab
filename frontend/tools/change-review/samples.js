/* ---------- Samples ---------- */
const REVIEW_SAMPLES = [
{ name: 'Friday evening change', note: 'tmsh commands, one of them wrong', current: LTM.SAMPLES[0].text, plan: String.raw`# CHG-2041: move the API pool, drain web3, new health check
tmsh modify ltm pool /Common/pool_web members delete { /Common/web3:http }
tmsh modify ltm monitor http /Common/http_web_health interval 10 timeout 31
tmsh modify ltm virtual /Common/vs_www_https source-address-translation { type none }
tmsh create ltm pool /Common/pool_web_v2 {
    members add { /Common/web1:http { address 10.1.20.11 } /Common/web2:http { address 10.1.20.12 } }
    monitor /Common/http_web_health
}
tmsh modify ltm virtual /Common/vs_www_http pool /Common/pool_web_v2
tmsh delete ltm pool /Common/pool_wbe_old
tmsh save sys config
` },
{ name: 'A new config', note: 'the LTM change window from Config diff', current: DIFF_SAMPLES[0].before, plan: DIFF_SAMPLES[0].after },
];
