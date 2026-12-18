---
icon: edge
title: Block ARTEX agents at the Cloudflare edge
description: One Sigma rule for web traffic can hunt through Cloudflare's logs in your SIEM and also become a WAF rule that stops the same requests before they reach your origin.
badges: ["webserver", "cloudflare"]
---

ARTEX is an open-source penetration testing framework in which LLM-driven agents run scanners such as nuclei, ffuf and sqlmap against a target. It was written for authorised testing, but threat actors have adopted it, and [Wiz](https://wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors) and [Sophos](https://www.sophos.com/blog/backstage-at-an-artex-financial-campaign) have both reported campaigns built on it. Its agents leave fingerprints in web requests: distinctive user agents, probe paths that should never exist, and malformed OAuth callbacks that test how an application handles errors.

Those fingerprints are useful in two places. In your SIEM they answer the question "did these agents visit us before we noticed?", and at the edge they let you stop the requests before they reach the application. Most teams write those as two separate artefacts, a hunting query and a WAF rule, and the two drift apart. This page writes the logic once in Sigma and converts it for both.

## The rule

The rule uses Sigma's generic `webserver` log source, so its fields are the W3C names that every web log maps to: `cs-user-agent` for the user agent, `cs-uri-stem` for the path and `cs-uri-query` for the query string. The indicators come from [ThreatDefence's ARTEX detections](https://github.com/ThreatDefence/agentic-attack-detections), which collect them from public reporting.

```sigma live targets="splunk,athena,esql" focus="5-16"
title: ARTEX agent fingerprints
logsource:
  category: webserver
detection:
  agent:
    cs-user-agent|contains:
      - 'artex-pentest/'
      - 'artex-readonly/'
      - 'ARTEX-worker/'
      - 'spa-api-recon'
  probe:
    cs-uri-stem|contains:
      - 'zzz-nonexistent'
      - 'Notexist-xyz'
  oauth:
    cs-uri-query|contains: 'code=AAAA&state=notvalidb64!!'
  condition: 1 of them
level: high
```
```json events
[
  {"_expect": true, "_note": "agent UA", "ClientRequestUserAgent": "artex-pentest/0.4", "ClientRequestPath": "/api/v1/users", "ClientRequestQuery": "", "ClientIP": "203.0.113.50"},
  {"_expect": true, "_note": "UA, other case", "ClientRequestUserAgent": "ARTEX-Worker/1.2", "ClientRequestPath": "/login", "ClientRequestQuery": "", "ClientIP": "203.0.113.51"},
  {"_expect": true, "_note": "probe path", "ClientRequestUserAgent": "Mozilla/5.0 (X11; Linux x86_64)", "ClientRequestPath": "/zzz-nonexistent-4f2a", "ClientRequestQuery": "", "ClientIP": "203.0.113.52"},
  {"_expect": true, "_note": "OAuth probe", "ClientRequestUserAgent": "Mozilla/5.0 (X11; Linux x86_64)", "ClientRequestPath": "/oauth/callback", "ClientRequestQuery": "code=AAAA&state=notvalidb64!!", "ClientIP": "203.0.113.53"},
  {"_expect": false, "_note": "browser", "ClientRequestUserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "ClientRequestPath": "/pricing", "ClientRequestQuery": "plan=team", "ClientIP": "198.51.100.7"}
]
```
```yaml pipeline focus="6-10"
name: Cloudflare Logpush
priority: 100
transformations:
  - id: logpush_fields
    type: field_name_mapping
    mapping:
      c-ip: ClientIP
      cs-user-agent: ClientRequestUserAgent
      cs-uri-stem: ClientRequestPath
      cs-uri-query: ClientRequestQuery
      cs-method: ClientRequestMethod
      cs-host: ClientRequestHost
      sc-status: EdgeResponseStatus
```
```yaml pipeline target="splunk" focus="7"
name: Logpush in Splunk
priority: 101
transformations:
  - id: logpush_sourcetype
    type: add_condition
    conditions:
      sourcetype: cloudflare:json
```
```yaml pipeline target="athena" focus="7"
name: Logpush in Athena
priority: 101
postprocessing:
  - id: logpush_table
    type: replace
    pattern: '<TABLE>'
    replacement: cloudflare_logs.http_requests
```

The first pipeline maps the W3C names to the fields of Cloudflare's [Logpush](https://developers.cloudflare.com/logs/logpush/) `http_requests` dataset, which is what you have if Cloudflare ships its request logs to your SIEM or to a bucket. The test events are Logpush records, so they use those field names too. The second pipeline points the query at the right place: a sourcetype in Splunk, or a table in Athena for logs delivered to S3.

The second test event uses `ARTEX-Worker` with a capital W. Sigma matches case-insensitively, and Splunk and Athena keep that promise, Athena by lowering both sides. Switch the target to ES|QL and look at the query: `like` in ES|QL is case-sensitive, so `"*ARTEX-worker/*"` would miss that event in Elastic. The [Elastic](/docs/elastic) track shows how to work around it.

## The same rule as a WAF expression

Cloudflare's WAF evaluates custom rules written in the [Rules language](https://developers.cloudflare.com/ruleset-engine/rules-language/), a filter syntax similar to Wireshark's. Each custom rule has an expression and an action, and the expression sees the request as it arrives at the edge. A Sigma backend for Cloudflare is [in development](https://github.com/sifex/pySigma-backend-cloudflare), and the expression below is what it produces for this rule.

```txt [cloudflare-waf.txt]
(http.user_agent wildcard "*artex-pentest/*" or http.user_agent wildcard "*artex-readonly/*" or http.user_agent wildcard "*artex-worker/*" or http.user_agent wildcard "*spa-api-recon*")
or (http.request.uri.path wildcard "*zzz-nonexistent*" or http.request.uri.path wildcard "*notexist-xyz*")
or http.request.uri.query wildcard "*code=AAAA&state=notvalidb64!!*"
```

The backend has to make a few decisions that a person writing the rule by hand often gets wrong.

| Sigma | Cloudflare | Why |
| --- | --- | --- |
| `contains`, `startswith`, `endswith` | `wildcard "*value*"` | Cloudflare's `contains` and `eq` are case-sensitive. `wildcard` is the only operator that ignores case, which matches Sigma's default. |
| `cased` | `contains`, `eq`, `strict wildcard` | The rule asked for an exact case, so the case-sensitive operators are correct. |
| `re` | `matches` | Cloudflare uses the Rust regex engine, which has no lookarounds or backreferences, and `matches` needs a Business or Enterprise plan. |
| `cidr` | `ip.src in {203.0.113.0/24}` | Long lists belong in an IP list (`ip.src in $artex_ips`), which every plan supports. |
| `sc-status`, `sc-bytes` | Not available | A WAF rule runs before the origin answers, so response fields do not exist yet. The backend must refuse these rules rather than drop the condition. |

> [!WARNING] Expressions have limits
> A custom rule expression can be at most 4,096 characters, and the number of custom rules depends on the plan, from 5 on Free to 1,000 on Enterprise. Long indicator lists should become a list that the expression references rather than a chain of `or` clauses.

## Block the agents, challenge the addresses

Fingerprints and addresses deserve different actions. A request with an ARTEX user agent or a probe path is almost certainly the tool itself, so `block` is a safe action for this rule. The probe paths are deliberately nonsensical, and no real user requests `/zzz-nonexistent`.

The IP addresses in public reports are a different matter. Attackers rent them from hosting providers, and the next tenant of the same address may be a customer. ThreatDefence never blocks on addresses for this reason, and a [managed challenge](https://developers.cloudflare.com/waf/custom-rules/) is a better fit: a browser usually passes it without the user noticing, while an automated agent usually does not.

```yaml [artex-infrastructure.yml]
title: ARTEX reported infrastructure
logsource:
  category: webserver
detection:
  selection:
    c-ip|cidr:
      # Replace with the ranges from the report you are acting on
      - '198.51.100.0/24'
      - '203.0.113.0/24'
  condition: selection
level: medium
```

The backend turns `c-ip|cidr` into `ip.src in {...}` for Cloudflare and into a CIDR match on `ClientIP` for the Logpush hunt. The rule stays the source of truth for both, and an address removed from the rule disappears from the edge and the hunt in the same change.

## Other places one rule can run

Cloudflare is one example of a target that is not a SIEM. The same idea works wherever an engine can evaluate a condition on an event, and several Sigma backends already exist for that purpose.

| Target | What it does with a rule | Backend |
| --- | --- | --- |
| Cribl Stream | Adds the IDs of matching rules to each event in the pipeline, so storage holds the result before anyone searches | [pySigma-backend-cribl](https://github.com/SigmaHQ/pySigma-backend-cribl) |
| CrowdSec | Turns web rules into scenarios that bouncers can enforce on any web server | [pySigma-backend-crowdsec](https://github.com/crowdsecurity/pySigma-backend-crowdsec) |
| Go services | Compiles the rule to an `expr` expression that your own middleware evaluates per request | [pySigma-backend-golangexpr](https://github.com/SigmaHQ/pySigma-backend-golangexpr) |
| Tenzir | Runs rules as a filter inside a streaming pipeline | [Tenzir sigma operator](https://docs.tenzir.com/reference/operators/sigma) |

Each target accepts a different subset of Sigma, just as the WAF cannot see response fields. A good backend refuses what it cannot express, and a good pipeline makes the refusal visible, which the [Pipelines](/docs/pipelines) page shows how to do.

## References

- [ThreatDefence: Agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections)
- [Wiz: ARTEX in the wild](https://wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors)
- [Cloudflare: Rules language operators](https://developers.cloudflare.com/ruleset-engine/rules-language/operators/)
- [Cloudflare: Custom rules](https://developers.cloudflare.com/waf/custom-rules/)
- [Cloudflare: Logpush](https://developers.cloudflare.com/logs/logpush/)
- [Sigma taxonomy: webserver](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [pySigma plugin directory](https://github.com/SigmaHQ/pySigma-plugin-directory)
