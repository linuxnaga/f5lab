/* ---------- Samples ---------- */
const IRULE_SAMPLES = [
{ name: 'Pasted iRule with problems', note: 'Tcl pitfalls, wrong events, CMP', text: String.raw`# Redirects and logging for the portal
when RULE_INIT {
    set maint_mode 0
    set static::debug 0
}
when CLIENT_ACCEPTED {
    set ::conn_count [expr $::conn_count + 1]
    if { [HTTP::uri] starts_with "/admin" } {
        reject
    }
}
when HTTP_REQUEST {
    log local0. "Request [HTTP::host][HTTP::uri] from [IP::client_addr]"
    if { [string tolower [HTTP::uri]] starts_with "/old" } {
        HTTP::redirect "https://[HTTP::host]/new[HTTP::uri]"
    }
    if { [regexp {^/api/v[0-9]+/} [string tolower [HTTP::uri]]] } {
        pool pool_api
    }
    if { [string tolower [HTTP::uri]] contains "maintenance" } {
        HTTP::respond 503 content "Down for maintenance"
    }
    if { [matchclass [IP::client_addr] equals blocked_ips] } {
        drop
    }
    set static::last_host [HTTP::host]
    if $static::debug { log local0. "debug [string tolower [HTTP::uri]]" }
}
when HTTP_RESPONSE {
    if { [HTTP::uri] ends_with ".js" } {
        HTTP::header replace Cache-Control "max-age=3600"
    }
    HTTP::collect 1024
}
when HTTP_RESPONSE_DATA {
    set body [HTTP::payload]
    eval "set result $body"
}
` },
{ name: 'Clean iRule', note: 'what good looks like', text: String.raw`when RULE_INIT {
    # Read-only settings for every connection
    set static::debug 0
    set static::maint_page {<html><body><h1>Back soon</h1></body></html>}
}
when HTTP_REQUEST {
    set path [string tolower [HTTP::path]]
    if { [class match [IP::client_addr] equals dg_blocked_clients] } {
        HTTP::respond 403 content "Forbidden"
        return
    }
    if { $path starts_with "/maintenance" } {
        HTTP::respond 503 content $static::maint_page "Content-Type" "text/html" "Retry-After" "600"
        return
    }
    if { $path starts_with "/api/" } {
        pool /Common/pool_api
    }
    if { $static::debug } {
        log local0.debug "[IP::client_addr] [HTTP::method] $path"
    }
}
when HTTP_RESPONSE {
    HTTP::header remove Server
    HTTP::header insert X-Frame-Options "SAMEORIGIN"
}
` },
{ name: 'iRules in a bigip.conf', note: 'from the LTM viewer: with virtual servers', text: LTM.SAMPLES[1].text },
];
