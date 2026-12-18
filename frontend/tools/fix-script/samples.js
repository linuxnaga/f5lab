/* ---------- Samples ---------- */
// What `tmsh -c 'cd /LabTenant/Fix_App; list ltm recursive'` prints for LabForge's fix-drill lab
// (AS3 names, shared nodes in /Common): the four faults the lab plants, one fix each.
const FIX_DRILL = String.raw`ltm monitor http /LabTenant/Fix_App/old_monitor {
    adaptive disabled
    defaults-from /Common/http
    interval 5
    recv 200
    send "GET / HTTP/1.0\r\n\r\n"
    timeout 16
}
ltm monitor http /LabTenant/Fix_App/web_monitor {
    adaptive disabled
    defaults-from /Common/http
    interval 5
    recv 200
    send "GET /health HTTP/1.1\r\nHost: app.lab.local\r\nConnection: close\r\n"
    timeout 5
}
ltm pool /LabTenant/Fix_App/web_pool {
    load-balancing-mode round-robin
    members {
        /Common/10.1.20.10:80 {
            address 10.1.20.10
            priority-group 10
        }
        /Common/10.1.20.10:8080 {
            address 10.1.20.10
            priority-group 5
        }
    }
    min-active-members 0
    monitor /LabTenant/Fix_App/web_monitor
}
ltm virtual /LabTenant/Fix_App/fix_vs {
    destination /LabTenant/10.1.10.100:80
    ip-protocol tcp
    mask 255.255.255.255
    pool /LabTenant/Fix_App/web_pool
    profiles {
        /Common/f5-tcp-progressive { }
        /Common/http { }
    }
    source-address-translation {
        type automap
    }
}
`;
const FIX_SAMPLES = [
  { name: 'Broken LTM config', note: 'from the LTM viewer', text: LTM.SAMPLES[1].text },
  { name: 'Network with problems', note: 'from the network view', text: NET.NET_SAMPLES[0].text },
  { name: 'Firewall with problems', note: 'from the firewall viewer', text: AFM.FW_SAMPLES[0].text },
  { name: 'LabForge fix-drill lab', note: 'the lab to test these scripts on', text: FIX_DRILL },
];
