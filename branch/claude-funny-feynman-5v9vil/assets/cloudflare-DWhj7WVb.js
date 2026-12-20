var e=`---
icon: cloudflare
title: Cloudflare WAF
description: Hunt ARTEX agents in Cloudflare logs, then block them at the edge.
badges: ["webserver", "cloudflare", "terraform"]
---

ARTEX is an open-source penetration testing framework in which LLM-driven agents run scanners such as nuclei, ffuf and sqlmap against a target. It was written for authorised testing, but threat actors have adopted it, and [Wiz](https://wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors) and [Sophos](https://www.sophos.com/blog/backstage-at-an-artex-financial-campaign) have both reported campaigns built on it. The agents are noisy in a way that helps defenders. They send distinctive user agents, probe paths that should not exist on your site, and malformed OAuth callbacks to see how an application handles errors. Your web logs record those requests.

Those fingerprints are useful in two places. In your SIEM they answer "did these agents visit us before we noticed?", and at the edge they stop the requests before they reach the application. If you write a hunting query and a WAF rule separately, within a few months the two disagree. On this page you'll write the logic once in Sigma, hunt with it, and then ship the same rule to Cloudflare.

> [!FIELD] Mandiant, 2023
> The earliest [MOVEit Transfer exploitation](https://cloud.google.com/blog/topics/threat-intelligence/zero-day-moveit-data-theft) Mandiant found was on 27 May 2023, four days before Progress announced the flaw. A WAF rule written after disclosure protects you from then on, while the same logic run over stored web logs tells you whether you were already a victim.

## The rule

The rule uses Sigma's generic \`webserver\` [log source](/docs/coverage/telemetry), which means its fields are the W3C names that every web log can map to, such as \`cs-user-agent\` for the user agent, \`cs-uri-stem\` for the path and \`cs-uri-query\` for the query string. Writing against the generic names is what lets one rule serve a SIEM and a WAF. The indicators come from [ThreatDefence's ARTEX detections](https://github.com/ThreatDefence/agentic-attack-detections), which collect them from public reporting.

\`\`\`sigma live targets="splunk,athena,esql,cloudflare" focus="5-16"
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
\`\`\`
\`\`\`json events
[
  {"_expect": true, "_note": "An ARTEX agent calls the users API with its pentest user agent", "ClientRequestUserAgent": "artex-pentest/0.4", "ClientRequestPath": "/api/v1/users", "ClientRequestQuery": "", "ClientIP": "203.0.113.50"},
  {"_expect": true, "_note": "An ARTEX worker hits the login page with an uppercase user agent", "ClientRequestUserAgent": "ARTEX-Worker/1.2", "ClientRequestPath": "/login", "ClientRequestQuery": "", "ClientIP": "203.0.113.51"},
  {"_expect": true, "_note": "An agent behind a browser user agent requests a nonexistent probe path", "ClientRequestUserAgent": "Mozilla/5.0 (X11; Linux x86_64)", "ClientRequestPath": "/zzz-nonexistent-4f2a", "ClientRequestQuery": "", "ClientIP": "203.0.113.52"},
  {"_expect": true, "_note": "An agent sends a malformed OAuth callback to test error handling", "ClientRequestUserAgent": "Mozilla/5.0 (X11; Linux x86_64)", "ClientRequestPath": "/oauth/callback", "ClientRequestQuery": "code=AAAA&state=notvalidb64!!", "ClientIP": "203.0.113.53"},
  {"_expect": false, "_note": "A customer browses the team pricing page in a normal browser", "ClientRequestUserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "ClientRequestPath": "/pricing", "ClientRequestQuery": "plan=team", "ClientIP": "198.51.100.7"}
]
\`\`\`
\`\`\`yaml pipeline focus="3,7-11"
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
\`\`\`
\`\`\`yaml pipeline target="splunk" focus="7"
name: Logpush in Splunk
priority: 101
transformations:
  - id: logpush_sourcetype
    type: add_condition
    conditions:
      sourcetype: cloudflare:json
\`\`\`
\`\`\`yaml pipeline target="athena" focus="7"
name: Logpush in Athena
priority: 101
postprocessing:
  - id: logpush_table
    type: replace
    pattern: '<TABLE>'
    replacement: cloudflare_logs.http_requests
\`\`\`

For hunting, the first pipeline maps the W3C names to the fields of Cloudflare's [Logpush](https://developers.cloudflare.com/logs/logpush/) \`http_requests\` dataset, which is what you have if Cloudflare ships its request logs to your SIEM or to a bucket. The test events are Logpush records, so they use those field names too. Its \`allowed_backends\` line keeps it away from the WAF target, which needs the W3C names untouched. The other two pipelines only point the query at the right place, a sourcetype in [Splunk](/docs/splunk) or a table in Athena for logs delivered to S3.

Look at the second test event, which uses \`ARTEX-Worker\` with a capital W. Sigma matches case-insensitively, and the Splunk, Athena and ES|QL outputs all keep that promise, the last two by lowering both sides of the comparison. That is easy to lose when you hand-write the hunt, because a plain ES|QL \`like\` is case-sensitive, as the [Elastic](/docs/elastic) guide explains.

## As a WAF expression

Once the hunt has told you whether these agents already visited, you'll want to stop them. Cloudflare's WAF evaluates custom rules written in the [Rules language](https://developers.cloudflare.com/ruleset-engine/rules-language/), a filter syntax much like Wireshark's. Each custom rule pairs an expression with an action, and the expression sees the request as it arrives at the edge. [pySigma-backend-cloudflare](https://github.com/sifex/pySigma-backend-cloudflare) converts Sigma rules into those expressions, and it is the Cloudflare WAF target in the editor above. Switch to that tab and the same rule becomes this:

\`\`\`txt [cloudflare-waf.txt]
lower(http.user_agent) contains "artex-pentest/" or lower(http.user_agent) contains "artex-readonly/" or lower(http.user_agent) contains "artex-worker/" or lower(http.user_agent) contains "spa-api-recon" or lower(http.request.uri.path) contains "zzz-nonexistent" or lower(http.request.uri.path) contains "notexist-xyz" or lower(http.request.uri.query) contains "code=aaaa&state=notvalidb64!!"
\`\`\`

The backend maps the W3C fields to Cloudflare's own, so \`cs-user-agent\` becomes \`http.user_agent\` and \`c-ip\` becomes \`ip.src\`. A field it does not know, such as \`Image\` or \`ClientRequestPath\`, stops the conversion with an error rather than producing a rule that cannot match. A deploy target should fail this way, so the Logpush pipeline has to stay out of the way.

Before reading on, try to break the case handling. Change the agent selection to \`cs-user-agent|cased|contains\`, then watch the test events and the WAF expression. One event stops matching, and \`lower()\` disappears from the user agent clauses.

Cloudflare's string operators are case-sensitive, so a plain \`contains\` would miss \`ARTEX-Worker\`. The backend keeps Sigma's promise by wrapping the field in \`lower()\` and lowering the value as well, and when you ask for \`cased\` it drops \`lower()\` and matches the text as written. The other modifiers convert along the same lines.

| Sigma | Cloudflare | Note |
| --- | --- | --- |
| \`contains\`, \`startswith\`, \`endswith\` | \`lower(f) contains\`, \`starts_with(lower(f), ...)\`, \`ends_with(lower(f), ...)\` | Case-insensitive, like Sigma. |
| \`cased\` | \`contains\`, \`eq\` without \`lower()\` | The rule asked for an exact case. |
| \`re\` | \`matches\` | Rust regex syntax, so no lookarounds or backreferences. \`matches\` needs a Business or Enterprise plan. |
| \`cidr\` | \`ip.src in {203.0.113.0/24}\` | Long lists belong in an [IP list](https://developers.cloudflare.com/waf/tools/lists/) instead. |
| \`sc-status\` | \`http.response.code\` | A response field. See the warning below. |

> [!WARNING] Response fields need a response rule
> The backend converts \`sc-status\` to \`http.response.code\`, but a request custom rule runs before the origin answers. Cloudflare evaluates response fields in [response custom rules](https://developers.cloudflare.com/waf/custom-rules/), which run in the \`http_response_firewall_custom\` phase and support only the \`block\`, \`log\` and \`execute\` actions. Every plan gets three per zone. The Terraform output targets the request phase, so move a rule like this one by hand.

## Rules to the edge

One rule is easy to paste into the dashboard, but thirty rules with different actions need a deploy that someone can review. The setup below converts a folder of Sigma web rules into one Cloudflare ruleset in a single \`sigma convert\` run. Terraform shows the change to the zone in every pull request and applies it on merge.

<Flow :steps="[
  { label: 'rules/', kind: 'file', sub: 'action set per rule', code: true, icon: 'rule' },
  { label: 'sigma convert', kind: 'process', sub: '-f terraform', code: true, via: 'with filters/', icon: 'rule' },
  { label: 'sigma_rules.tf', kind: 'file', sub: 'one cloudflare_ruleset', code: true, icon: 'cloudflare' },
  { label: 'terraform plan', kind: 'process', sub: 'on the pull request', code: true, via: 'reads' },
  { label: 'Cloudflare', kind: 'service', sub: 'custom rules phase', via: 'apply on merge', accent: true, icon: 'cloudflare' },
]" />

### Actions per rule

Each rule names its action in a \`cloudflare_action\` key. A rule without one takes the backend's \`rule_action\` option, which defaults to \`log\`. That default is a good one, as a new rule soaks in log mode until someone promotes it. Promotion is then a one-line change in a pull request, with the Terraform plan beside it showing the same change on the zone.

\`\`\`yaml [rules/artex-fingerprints.yml]
title: ARTEX agent fingerprints
id: 3b7e9a2c-1f4d-4a8b-9e6c-7d2a5b8f1c03
status: stable
cloudflare_action: block
logsource:
  category: webserver
detection:
  agent:
    cs-user-agent|contains:
      - 'artex-pentest/'
      - 'artex-readonly/'
      - 'ARTEX-worker/'
  probe:
    cs-uri-stem|contains: 'zzz-nonexistent'
  condition: 1 of them
level: high
\`\`\`

| \`cloudflare_action\` | Use it for |
| --- | --- |
| none (\`log\`) | New rules soaking before they act |
| \`block\` | Tool fingerprints and exploit strings that no real user sends |
| \`managed_challenge\` | Reported addresses, whose next tenant may be a customer |

The backend accepts \`block\`, \`challenge\`, \`js_challenge\`, \`managed_challenge\` and \`log\`, and fails the conversion on anything else. A typo in an action fails the pull request instead of reaching the zone. If your rules already carry ATT&CK tags, a pipeline can set the key instead with a \`set_custom_attribute\` transformation and a \`tag\` rule condition. The [backend's README](https://github.com/sifex/pySigma-backend-cloudflare#actions-per-rule) shows one.

Check your plan before you trust that default. Cloudflare's [custom rules](https://developers.cloudflare.com/waf/custom-rules/) page lists the Log action as Enterprise only, and it caps a zone at 5 custom rules on Free, 20 on Pro, 100 on Business and 1,000 on Enterprise. On Pro, your Sigma folder can hold 20 rules at most, and none of them can soak in \`log\` mode. There you're better off soaking each rule as a hunting query over your Logpush or origin logs, which the same Sigma file converts for, and setting \`cloudflare_action\` to \`managed_challenge\` when it reaches the zone.

### Your own traffic

Your own uptime monitor will trip some of these rules sooner or later. Cloudflare's usual answer is a \`skip\` rule, but \`skip\` needs parameters the backend does not write, so it is handled before conversion with a [filter](/docs/filtering). The filter adds the exclusion to every rule, and the uptime checks do not match any of them.

\`\`\`yaml [filters/uptime-monitor.yml]
title: Contoso uptime monitor
logsource:
  category: webserver
filter:
  rules: any
  selection:
    cs-user-agent|startswith: 'ContosoUptime/'
    c-ip|cidr: '192.0.2.0/28'
  condition: not selection
\`\`\`

\`rules: any\` applies the filter to every rule with a matching log source, so each converted expression ends in \`and not (starts_with(lower(http.user_agent), "contosouptime/") and ip.src in {192.0.2.0/28})\`.

### Deploy with Terraform

\`\`\`bash
sigma convert -t cloudflare -f terraform \\
  --filter filters/uptime-monitor.yml rules/*.yml > sigma_rules.tf
\`\`\`

The output is a complete \`cloudflare_ruleset\` for the zone's custom rules phase. Here it is trimmed to one rule.

\`\`\`hcl [sigma_rules.tf]
variable "cloudflare_zone_id" {
  description = "ID of the Cloudflare zone the custom rules apply to"
  type        = string
}

resource "cloudflare_ruleset" "sigma_custom_rules" {
  zone_id     = var.cloudflare_zone_id
  name        = "Custom rules converted from Sigma"
  description = "Converted from Sigma rules by pySigma-backend-cloudflare"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  rules = [
    {
      ref         = "3b7e9a2c-1f4d-4a8b-9e6c-7d2a5b8f1c03"
      description = "ARTEX agent fingerprints"
      expression  = "(lower(http.user_agent) contains \\"artex-pentest/\\" or lower(http.user_agent) contains \\"artex-readonly/\\" or lower(http.user_agent) contains \\"artex-worker/\\" or lower(http.request.uri.path) contains \\"zzz-nonexistent\\") and not (starts_with(lower(http.user_agent), \\"contosouptime/\\") and ip.src in {192.0.2.0/28})"
      action      = "block"
      enabled     = true
    },
    ...
  ]
}
\`\`\`

Each rule's \`ref\` is its Sigma \`id\`, so Cloudflare keeps the rule's identity when you edit it and the plan shows an in-place change rather than a delete and create. Rules are written in the order sigma-cli reads them, and passing \`rules/*.yml\` makes that file name order, which keeps the plan stable between runs. Order matters here because Cloudflare evaluates custom rules [top to bottom](https://developers.cloudflare.com/waf/custom-rules/) and \`block\` and \`managed_challenge\` stop evaluation, so a \`log\` rule only sees requests that no earlier rule stopped.

The generated file sits beside a hand-written \`main.tf\` that pins the provider and keeps state.

\`\`\`hcl [main.tf]
terraform {
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.30"
    }
  }
  backend "s3" {
    bucket = "contoso-terraform-state"
    key    = "cloudflare/waf-custom-rules.tfstate"
    region = "eu-west-1"
  }
}
\`\`\`

The provider reads \`CLOUDFLARE_API_TOKEN\` from the environment. State has to persist between CI runs, so use a remote backend, because a fresh state on every run would try to create the zone's entry point again and fail. If the zone already has custom rules, [import](https://github.com/cloudflare/terraform-provider-cloudflare/blob/main/docs/resources/ruleset.md#import) the entry point once with \`terraform import cloudflare_ruleset.sigma_custom_rules zones/<zone_id>/<ruleset_id>\`.

The workflow converts and plans on every pull request, and only applies from \`main\`.

\`\`\`yaml [.github/workflows/cloudflare.yml]
name: Cloudflare rules
on:
  pull_request: { paths: ["rules/**", "filters/**", "main.tf"] }
  push: { branches: [main], paths: ["rules/**", "filters/**", "main.tf"] }
jobs:
  deploy:
    runs-on: ubuntu-latest
    env:
      CLOUDFLARE_API_TOKEN: \${{ secrets.CLOUDFLARE_API_TOKEN }}
      TF_VAR_cloudflare_zone_id: \${{ vars.CLOUDFLARE_ZONE_ID }}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install sigma-cli==4.2.0 pysigma-backend-cloudflare==0.2.0
      - run: sigma check --fail-on-error --fail-on-issues rules/
      - run: sigma convert -t cloudflare -f terraform --filter filters/uptime-monitor.yml rules/*.yml > sigma_rules.tf
      - uses: hashicorp/setup-terraform@v3
      - run: terraform init -input=false
      - run: terraform plan -input=false -out=tfplan
      - if: github.event_name == 'push'
        run: terraform apply -input=false tfplan
\`\`\`

The state backend needs its own credentials too, such as AWS keys for the S3 bucket above. The generated \`sigma_rules.tf\` with this \`main.tf\` passes \`terraform validate\` and \`terraform fmt -check\` with Terraform 1.17 and provider 5.30.0. \`plan\` and \`apply\` need a real zone.

The plan does more than diff the files, because it also checks the rules with Cloudflare. Provider 5.30 [sends the new rule list](https://github.com/cloudflare/terraform-provider-cloudflare/blob/v5.30.0/internal/services/ruleset/resource.go) to the API with \`dry_run=true\`. When the ruleset already exists, an expression Cloudflare rejects fails the plan, so a broken rule fails the pull request instead of the deploy. The dry run calls the same create and update endpoints as the apply, so the token for plans needs the same WAF edit permission.

> [!WARNING] The repository owns the phase
> Terraform manages the whole rule list, so an apply removes any custom rule that is not in the build, including rules someone added in the dashboard. Import the zone's existing custom rules into the repository first, or keep Sigma as the only source of custom rules for that zone.

### Without Terraform

If you would rather not run Terraform, the \`rule\` format writes the same rules, with their actions and \`ref\`s, as a stream of JSON objects. A \`PUT\` to the phase entry point [replaces the whole rule list](https://developers.cloudflare.com/ruleset-engine/rulesets-api/update/) with no state to keep. Nothing shows the change before it goes live, so it only suits a zone with a few rules and one owner.

\`\`\`bash
sigma convert -t cloudflare -f rule --filter filters/uptime-monitor.yml rules/*.yml \\
  | jq -s '{rules: .}' \\
  | curl --fail-with-body -X PUT \\
      "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/rulesets/phases/http_request_firewall_custom/entrypoint" \\
      -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" -H "Content-Type: application/json" \\
      --data @-
\`\`\`

> [!WARNING] Expressions have limits
> A custom rule expression can be at most 4,096 characters and contain at most 64 regular expressions. The backend checks both before it returns, through its \`max_expression_length\` and \`max_regexes\` options. Long indicator lists belong in an [IP list](https://developers.cloudflare.com/waf/tools/lists/) that the expression references.

> [!FIELD] Florian Roth, SigmaHQ, 2021
> SigmaHQ's [generic Log4Shell rule](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2021/Exploits/CVE-2021-44228/web_cve_2021_44228_log4j.yml) was written on 10 December 2021, and its last revision in February 2022 lists more than twenty strings, many of them [obfuscated](/docs/deeper/windash) forms of the same lookup such as \`\${\${lower:j}ndi:\` and \`\${::-j}\`. Exact strings invite this kind of evasion, so treat the probe paths and user agents on this page as one layer next to behavioural rules, not as a replacement for them.

## Other targets

Cloudflare is one example of a target that is not a SIEM. The same approach works anywhere an engine can evaluate a condition on an event, and several Sigma backends already exist for that.

| Target | What it does with a rule | Backend |
| --- | --- | --- |
| Cribl Stream | Adds the IDs of matching rules to each event in the pipeline, so storage holds the result before anyone searches | [pySigma-backend-cribl](https://github.com/SigmaHQ/pySigma-backend-cribl) |
| CrowdSec | Turns web rules into scenarios that bouncers can enforce on any web server | [pySigma-backend-crowdsec](https://github.com/crowdsecurity/pySigma-backend-crowdsec) |
| Go services | Compiles the rule to an \`expr\` expression that your own middleware evaluates per request | [pySigma-backend-golangexpr](https://github.com/SigmaHQ/pySigma-backend-golangexpr) |
| Tenzir | Runs rules as a filter inside a streaming pipeline | [Tenzir sigma operator](https://docs.tenzir.com/reference/operators/sigma) |

Each of these accepts a different subset of Sigma, in the same way the WAF refuses fields it has no equivalent for. When you evaluate one, check that it refuses what it cannot express instead of emitting a rule that cannot fire. Use a pipeline to make the refusal visible, as the [Pipelines](/docs/data-quality/field-mapping) page shows.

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
- [Cloudflare: Exploitation of Log4j CVE-2021-44228 before public disclosure and evolution of evasion](https://blog.cloudflare.com/exploitation-of-cve-2021-44228-before-public-disclosure-and-evolution-of-waf-evasion-patterns/)
- [Cloudflare: Actual CVE-2021-44228 payloads captured in the wild](https://blog.cloudflare.com/actual-cve-2021-44228-payloads-captured-in-the-wild/)
- [Cloudflare: Rules language actions](https://developers.cloudflare.com/ruleset-engine/rules-language/actions/)
`;export{e as default};
//# sourceMappingURL=cloudflare-DWhj7WVb.js.map