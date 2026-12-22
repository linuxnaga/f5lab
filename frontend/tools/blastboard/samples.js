/* ================= 1. SAMPLE_SCENARIOS ================= */
// Made-up incidents. Every address and name is from the ranges and domains kept for documentation or private use.
const SAMPLE_SCENARIOS = [
  {
    id: 'checkout-502', title: 'Checkout 502 outage', about: 'F5 BIG-IP, one pool member offline, connections piling up on the other',
    steps: [
      { title: 'The failing request', text: `$ curl -v https://checkout.example.com/api/checkout
* Host checkout.example.com:443 was resolved.
* IPv4: 203.0.113.10
*   Trying 203.0.113.10:443...
* Connected to checkout.example.com (203.0.113.10) port 443
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384
* SSL certificate verify ok.
> POST /api/checkout HTTP/1.1
> Host: checkout.example.com
> Authorization: Bearer demo-token-not-real-1234
< HTTP/1.1 502 Bad Gateway
< Server: BigIP
< Content-Length: 0
* Connection #0 to host checkout.example.com left intact` },
      { title: 'The virtual server says it is fine', text: `# tmsh show ltm virtual vs_checkout_443
------------------------------------------------------------------
Ltm::Virtual Server: vs_checkout_443
------------------------------------------------------------------
Status
  Availability     : available
  State            : enabled
  Reason           : The virtual server is available
  CMP              : enabled
  Destination      : 203.0.113.10:443

Traffic                             ClientSide  Ephemeral  General
  Bits In                                 41.2G          0        -
  Bits Out                               388.7G          0        -
  Current Connections                       812          0        -
  Maximum Connections                      1.9K          0        -
  Total Connections                        5.4M          0        -

# tmsh list ltm virtual vs_checkout_443 destination pool
ltm virtual vs_checkout_443 {
    destination 203.0.113.10:https
    pool pool_checkout
}` },
      { title: 'Its pool has lost a member', text: `# tmsh show ltm pool pool_checkout members
------------------------------------------------------------------
Ltm::Pool: pool_checkout
------------------------------------------------------------------
Status
  Availability : available
  State        : enabled
  Reason       : The pool is available
  Monitor      : http_checkout
  Current Active Members : 1
           Total Members : 2

Traffic                ServerSide
  Current Connections         806

  ----------------------------------------------------------------
  | Ltm::Pool Member: 10.1.20.11:8080
  ----------------------------------------------------------------
  | Status
  |   Availability : offline
  |   State        : enabled
  |   Reason       : Pool member has been marked down by a monitor
  |   Monitor      : http_checkout (pool monitor)
  |   IP Address   : 10.1.20.11
  |
  | Traffic                ServerSide
  |   Current Connections           0

  ----------------------------------------------------------------
  | Ltm::Pool Member: 10.1.20.12:8080
  ----------------------------------------------------------------
  | Status
  |   Availability : available
  |   State        : enabled
  |   Reason       : Pool member is available
  |   Monitor      : http_checkout (pool monitor)
  |   IP Address   : 10.1.20.12
  |
  | Traffic                ServerSide
  |   Current Connections         806` },
      { title: 'The surviving member is not closing connections', text: `[ops@app-02 ~]$ netstat -antp
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:8080            0.0.0.0:*               LISTEN      2113/java
tcp        0      0 10.1.20.12:51514        10.1.30.40:5432         ESTABLISHED 2113/java
tcp        1      0 10.1.20.12:51520        10.1.30.40:5432         CLOSE_WAIT  2113/java
tcp        1      0 10.1.20.12:51522        10.1.30.40:5432         CLOSE_WAIT  2113/java
tcp        1      0 10.1.20.12:51526        10.1.30.40:5432         CLOSE_WAIT  2113/java
tcp        1      0 10.1.20.12:51530        10.1.30.40:5432         CLOSE_WAIT  2113/java
tcp        1      0 10.1.20.12:51534        10.1.30.40:5432         CLOSE_WAIT  2113/java` },
    ],
  },
  {
    id: 'k8s-latency', title: 'Kubernetes service mesh latency', about: 'A crash-looping pod, and lookups that time out',
    steps: [
      { title: 'Which services are there', text: `$ kubectl get svc -n payments
NAME              TYPE           CLUSTER-IP      EXTERNAL-IP    PORT(S)         AGE
checkout-web      LoadBalancer   10.96.12.40     203.0.113.60   443:31443/TCP   212d
payment-api       ClusterIP      10.96.44.17     <none>         8080/TCP        212d
ledger            ClusterIP      10.96.71.5      <none>         9090/TCP        98d` },
      { title: 'One payment-api pod keeps crashing', text: `$ kubectl get pods -n payments
NAME                 READY   STATUS             RESTARTS         AGE
checkout-web-pod-1   2/2     Running            0                9d
payment-api-pod-1    2/2     Running            1 (3h ago)       9d
payment-api-pod-2    1/2     CrashLoopBackOff   27 (2m14s ago)   9d
payment-api-pod-3    1/2     Running            4 (6m ago)       9d
ledger-pod-1         2/2     Running            0                30d` },
      { title: 'The call from inside the mesh never resolves', text: `$ kubectl exec checkout-web-pod-1 -- curl -v --max-time 10 http://payment-api.payments.svc.cluster.local:8080/v1/charge
* Resolving timed out after 10001 milliseconds
* closing connection #0
curl: (28) Resolving timed out after 10001 milliseconds` },
      { title: 'And the logs name the DNS server', text: `2026-11-04T09:41:07Z payment-api-pod-2 ERR lookup ledger.payments.svc.cluster.local on 10.96.0.10:53: read udp 10.244.3.18:41822->10.96.0.10:53: i/o timeout` },
    ],
  },
  {
    id: 'routing-blackhole', title: 'Cross-region routing blackhole', about: 'Packets stop after the fourth hop',
    steps: [
      { title: 'The path to the other region', text: `$ traceroute -n api.eu-west.example.com
traceroute to api.eu-west.example.com (198.51.100.20), 30 hops max, 60 byte packets
 1  10.8.0.1  0.612 ms  0.544 ms  0.518 ms
 2  10.8.255.9  1.904 ms  1.877 ms  1.850 ms
 3  192.0.2.33  4.310 ms  4.288 ms  4.401 ms
 4  192.0.2.129  131.722 ms  131.690 ms  131.804 ms
 5  * * *
 6  * * *
 7  * * *
 8  * * *` },
      { title: 'The connection never opens', text: `$ curl -v --connect-timeout 10 https://api.eu-west.example.com/healthz
* Host api.eu-west.example.com:443 was resolved.
* IPv4: 198.51.100.20
*   Trying 198.51.100.20:443...
* Connection timed out after 10002 milliseconds
* closing connection #0
curl: (28) Connection timed out after 10002 milliseconds` },
      { title: 'The same site still answers in the home region', text: `$ curl -v https://api.us-east.example.com/healthz
* Host api.us-east.example.com:443 was resolved.
* IPv4: 203.0.113.80
*   Trying 203.0.113.80:443...
* Connected to api.us-east.example.com (203.0.113.80) port 443
* SSL connection using TLSv1.3 / TLS_AES_128_GCM_SHA256
> GET /healthz HTTP/1.1
< HTTP/1.1 200 OK` },
    ],
  },
];
