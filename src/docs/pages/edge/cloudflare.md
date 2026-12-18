---
icon: edge
title: Cloudflare WAF
description: Hunt ARTEX agents in Cloudflare logs, then block them at the edge.
badges: ["webserver", "cloudflare"]
---

ARTEX is an open-source penetration testing framework in which LLM-driven agents run scanners such as nuclei, ffuf and sqlmap against a target. It was written for authorised testing, but threat actors have adopted it, and [Wiz](https://wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors) and [Sophos](https://www.sophos.com/blog/backstage-at-an-artex-financial-campaign) have both reported campaigns built on it. Its agents leave fingerprints in web requests: distinctive user agents, probe paths that should never exist, and malformed OAuth callbacks that test how an application handles errors.

Those fingerprints are useful in two places. In your SIEM they answer the question "did these agents visit us before we noticed?", and at the edge they stop the requests before they reach the application. Most teams write a hunting query and a WAF rule separately, and the two drift apart. This page writes the logic once in Sigma and converts it for both.

> [!FIELD] Mandiant, 2023
> The earliest [MOVEit Transfer exploitation](https://cloud.google.com/blog/topics/threat-intelligence/zero-day-moveit-data-theft) Mandiant found was on 27 May 2023, four days before Progress announced the flaw. A WAF rule written after disclosure protects you from then on, while the same logic run over stored web logs tells you whether you were already a victim.

## The rule

The rule uses Sigma's generic `webserver` log source, so its fields are the W3C names that every web log maps to: `cs-user-agent` for the user agent, `cs-uri-stem` for the path and `cs-uri-query` for the query string. The indicators come from [ThreatDefence's ARTEX detections](https://github.com/ThreatDefence/agentic-attack-detections), which collect them from public reporting.

```sigma live targets="splunk,athena,esql,cloudflare" focus="5-16"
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
```yaml pipeline focus="3,7-11"
name: Cloudflare Logpush
allowed_backends: [splunk, athena, esql]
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

The first pipeline maps the W3C names to the fields of Cloudflare's [Logpush](https://developers.cloudflare.com/logs/logpush/) `http_requests` dataset, which is what you have if Cloudflare ships its request logs to your SIEM or to a bucket. The test events are Logpush records, so they use those field names too.

Its `allowed_backends` line keeps it away from the WAF target, which needs the W3C names untouched. The other two pipelines point the query at the right place: a sourcetype in Splunk, or a table in Athena for logs delivered to S3.

The second test event uses `ARTEX-Worker` with a capital W. Sigma matches case-insensitively, and Splunk and Athena keep that promise, Athena by lowering both sides. Switch the target to ES|QL and look at the query: `like` in ES|QL is case-sensitive, so `"*ARTEX-worker/*"` would miss that event in Elastic. The [Elastic](/docs/elastic) track shows how to work around it.

## As a WAF expression

Cloudflare's WAF evaluates custom rules written in the [Rules language](https://developers.cloudflare.com/ruleset-engine/rules-language/), a filter syntax similar to Wireshark's. Each custom rule has an expression and an action, and the expression sees the request as it arrives at the edge. [pySigma-backend-cloudflare](https://github.com/sifex/pySigma-backend-cloudflare) converts Sigma rules into those expressions, and it is the Cloudflare WAF target in the editor above. Switch to it and the query becomes this:

```txt [cloudflare-waf.txt]
lower(http.user_agent) contains "artex-pentest/" or lower(http.user_agent) contains "artex-readonly/" or lower(http.user_agent) contains "artex-worker/" or lower(http.user_agent) contains "spa-api-recon" or lower(http.request.uri.path) contains "zzz-nonexistent" or lower(http.request.uri.path) contains "notexist-xyz" or lower(http.request.uri.query) contains "code=aaaa&state=notvalidb64!!"
```

The backend maps the W3C fields to Cloudflare's own, so `cs-user-agent` becomes `http.user_agent` and `c-ip` becomes `ip.src`. A field it does not know, such as `Image` or `ClientRequestPath`, stops the conversion with an error instead of producing a rule that never matches. That is also why the Logpush pipeline has to stay out of the way.

Before reading on, try to break the case handling. Change the agent selection to `cs-user-agent|cased|contains`, then watch the test events and the WAF expression. One event stops matching, and `lower()` disappears from the user agent clauses.

Cloudflare's string operators are case-sensitive, so a plain `contains` would miss `ARTEX-Worker`. The backend keeps Sigma's promise by wrapping the field in `lower()` and lowering the value too. With `cased`, it drops `lower()` and matches the exact text. The other modifiers follow the same pattern.

| Sigma | Cloudflare | Note |
| --- | --- | --- |
| `contains`, `startswith`, `endswith` | `lower(f) contains`, `starts_with(lower(f), ...)`, `ends_with(lower(f), ...)` | Case-insensitive, like Sigma. |
| `cased` | `contains`, `eq` without `lower()` | The rule asked for an exact case. |
| `re` | `matches` | Rust regex syntax, so no lookarounds or backreferences. `matches` needs a Business or Enterprise plan. |
| `cidr` | `ip.src in {203.0.113.0/24}` | Long lists belong in an [IP list](https://developers.cloudflare.com/waf/tools/lists/) instead. |
| `sc-status` | `http.response.code` | A response field. See the warning below. |

> [!WARNING] Response fields need a response rule
> The backend converts `sc-status` to `http.response.code`, but a request custom rule runs before the origin answers. Cloudflare evaluates response fields in [response custom rules](https://developers.cloudflare.com/waf/custom-rules/), which run in the `http_response_firewall_custom` phase and support only the `block`, `log` and `execute` actions. Every plan gets three per zone. The Terraform output targets the request phase, so move a rule like this one by hand.

## Deploying the rule

A bare expression is fine for pasting into the dashboard, but most teams manage WAF rules as code. The backend has two more output formats for that. The `rule` format returns the JSON body that Cloudflare's [Rulesets API](https://developers.cloudflare.com/ruleset-engine/rulesets-api/) expects, with the action taken from the `rule_action` option. The default action is `log`, which is the safe way to start: you see what the rule would have blocked before it blocks anything.

```json [artex.rule.json]
{
  "action": "block",
  "description": "ARTEX agent fingerprints",
  "enabled": true,
  "expression": "lower(http.user_agent) contains \"artex-pentest/\" or ..."
}
```

The `terraform` format writes a `cloudflare_ruleset` resource for the zone's custom rules phase. Convert a whole folder of rules at once and each one becomes an entry in `rules`, with its `ref` taken from the title, so the Sigma repository and the zone's rules change in the same pull request.

```hcl [artex.tf]
resource "cloudflare_ruleset" "sigma_custom_rules" {
  zone_id = var.cloudflare_zone_id
  name    = "Custom rules converted from Sigma"
  kind    = "zone"
  phase   = "http_request_firewall_custom"

  rules = [
    {
      ref         = "artex_agent_fingerprints"
      description = "ARTEX agent fingerprints"
      expression  = "lower(http.user_agent) contains \"artex-pentest/\" or ..."
      action      = "block"
      enabled     = true
    },
  ]
}
```

> [!TIP] Overwriting the whole phase
> A `cloudflare_ruleset` owns every rule in its phase. If someone has added custom rules in the dashboard, the first `terraform apply` removes them. Import the existing ruleset first, or keep the Sigma rules as the only source of custom rules for that zone.

## Block or challenge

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

The backend turns `c-ip|cidr` into `ip.src in {198.51.100.0/24} or ip.src in {203.0.113.0/24}` for Cloudflare, and the Logpush pipeline turns it into a CIDR match on `ClientIP` for the hunt. Convert it with `rule_action` set to `managed_challenge` rather than `block`. The rule stays the source of truth for both, and an address removed from the rule disappears from the edge and the hunt in the same change.

> [!WARNING] Expressions have limits
> A custom rule expression can be at most 4,096 characters and contain at most 64 regular expressions. The backend checks both before it returns, through its `max_expression_length` and `max_regexes` options. Long indicator lists should become a list that the expression references rather than a chain of `or` clauses.

Fingerprints age as well. A user agent string costs the attacker nothing to change, so treat this rule as a snapshot of one tool at one point in time and review it when new reporting appears.

> [!FIELD] Florian Roth, SigmaHQ, 2021
> SigmaHQ's [generic Log4Shell rule](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2021/Exploits/CVE-2021-44228/web_cve_2021_44228_log4j.yml) was written on 10 December 2021, and its last revision in February 2022 lists more than twenty strings, many of them obfuscated forms of the same lookup such as `${${lower:j}ndi:` and `${::-j}`. Exact strings invite this kind of evasion, so the probe paths and user agents here should sit alongside behavioural rules rather than replace them.

## Other targets

Cloudflare is one example of a target that is not a SIEM. The same idea works wherever an engine can evaluate a condition on an event, and several Sigma backends already exist for that purpose.

| Target | What it does with a rule | Backend |
| --- | --- | --- |
| Cribl Stream | Adds the IDs of matching rules to each event in the pipeline, so storage holds the result before anyone searches | [pySigma-backend-cribl](https://github.com/SigmaHQ/pySigma-backend-cribl) |
| CrowdSec | Turns web rules into scenarios that bouncers can enforce on any web server | [pySigma-backend-crowdsec](https://github.com/crowdsecurity/pySigma-backend-crowdsec) |
| Go services | Compiles the rule to an `expr` expression that your own middleware evaluates per request | [pySigma-backend-golangexpr](https://github.com/SigmaHQ/pySigma-backend-golangexpr) |
| Tenzir | Runs rules as a filter inside a streaming pipeline | [Tenzir sigma operator](https://docs.tenzir.com/reference/operators/sigma) |

Each target accepts a different subset of Sigma, just as the WAF refuses fields it has no equivalent for. A good backend refuses what it cannot express, and a good pipeline makes the refusal visible, which the [Pipelines](/docs/pipelines) page shows how to do.

## References

- [ThreatDefence: Agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections)
- [Mandiant: Zero-day vulnerability in MOVEit Transfer (2023)](https://cloud.google.com/blog/topics/threat-intelligence/zero-day-moveit-data-theft)
- [SigmaHQ: Log4j RCE CVE-2021-44228 Generic](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2021/Exploits/CVE-2021-44228/web_cve_2021_44228_log4j.yml)
- [Wiz: ARTEX in the wild](https://wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors)
- [Cloudflare: Rules language operators](https://developers.cloudflare.com/ruleset-engine/rules-language/operators/)
- [Cloudflare: Custom rules](https://developers.cloudflare.com/waf/custom-rules/)
- [pySigma-backend-cloudflare](https://github.com/sifex/pySigma-backend-cloudflare)
- [pysigma-backend-cloudflare on PyPI](https://pypi.org/project/pysigma-backend-cloudflare/)
- [Cloudflare: Logpush](https://developers.cloudflare.com/logs/logpush/)
- [Sigma taxonomy: webserver](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [pySigma plugin directory](https://github.com/SigmaHQ/pySigma-plugin-directory)
