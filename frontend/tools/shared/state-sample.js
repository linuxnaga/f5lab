/* A sample of tmsh show output for the LTM viewer's healthy sample: web2 down, vs_www_http disabled,
 * the unit active and the pair changed but not synced. Used by the health report and path tracer. */
const STATE_SAMPLE = String.raw`
------------------------------------------------------------------------
Ltm::Virtual Server: vs_www_https
------------------------------------------------------------------------
Status
  Availability     : available
  State            : enabled
  Reason           : The virtual server is available
  Destination      : 10.1.10.100:443

Traffic                             ClientSide  Ephemeral  General
  Current Connections                      182          0        -

------------------------------------------------------------------------
Ltm::Virtual Server: vs_www_http
------------------------------------------------------------------------
Status
  Availability     : unknown
  State            : disabled
  Reason           : The virtual server has been disabled
  Destination      : 10.1.10.100:80

------------------------------------------------------------------------
Ltm::Pool: pool_web
------------------------------------------------------------------------
Status
  Availability : available
  State        : enabled
  Reason       : The pool is available
  Monitor      : http_web_health
  Current Active Members : 2
  Available Members      : 2

  -----------------------------------------------------------------------
  | Ltm::Pool Member: web1:80
  -----------------------------------------------------------------------
  | Status
  |   Availability   : available
  |   State          : enabled
  |   Reason         : Pool member is available
  |   Monitor Status : up
  |
  | Traffic                    ServerSide  General
  |   Current Connections              97        -

  -----------------------------------------------------------------------
  | Ltm::Pool Member: web2:80
  -----------------------------------------------------------------------
  | Status
  |   Availability   : offline
  |   State          : enabled
  |   Reason         : Pool member has been marked down by a monitor
  |   Monitor Status : down

  -----------------------------------------------------------------------
  | Ltm::Pool Member: web3:80
  -----------------------------------------------------------------------
  | Status
  |   Availability   : available
  |   State          : enabled
  |   Reason         : Pool member is available
  |   Monitor Status : up

----------------------
CM::Failover Status
----------------------
Color    green
Status   ACTIVE
Summary  1/1 active

---------------------------------------------------
CM::Sync Status
---------------------------------------------------
Color    yellow
Status   Changes Pending
Summary  There is a possible change conflict between bigip1 and bigip2.
`;
