var e=`---
icon: cloudflare
title: Cloudflare WAF
description: Hunt ARTEX agents in Cloudflare logs, then block them at the edge.
badges: ["webserver", "cloudflare", "terraform"]
---

ARTEX is an open-source penetration testing framework whose LLM-driven agents run nuclei, ffuf and sqlmap against a target. Threat actors have adopted it, and [Wiz](https://wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors) and [Sophos](https://www.sophos.com/blog/backstage-at-an-artex-financial-campaign) have reported campaigns built on it. The agents probe paths that don't exist on your site and send malformed OAuth callbacks, and web server logs record each request. Some name themselves in the user agent. Wiz counted more than 15 user agent strings from one actor, with a new one for each burst, so expect the path and callback conditions to last longer than the names.

The same fingerprints answer two questions. In the SIEM they show whether the agents visited before anyone noticed, and at the edge they stop the requests. A hunting query and a WAF rule written separately drift apart within months, so write the logic once in Sigma, hunt with it and ship the same rule to Cloudflare.

> [!FIELD] Mandiant, 2023
> The earliest [MOVEit Transfer exploitation](https://cloud.google.com/blog/topics/threat-intelligence/zero-day-moveit-data-theft) Mandiant found was on 27 May 2023, four days before Progress announced the flaw. A WAF rule written after disclosure protects you from then on, while the same logic run over stored web logs tells you whether you were already a victim.

## The rule

The rule uses Sigma's generic \`webserver\` [log source](/docs/coverage/telemetry), whose fields are W3C names such as \`cs-user-agent\`, \`cs-uri-stem\` and \`cs-uri-query\`. Those generic names let one rule serve a SIEM and a WAF. The indicators come from [ThreatDefence's ARTEX detections](https://github.com/ThreatDefence/agentic-attack-detections).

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

The first pipeline maps the W3C names to Cloudflare's [Logpush](https://developers.cloudflare.com/logs/logpush/) \`http_requests\` fields for hunting, so the test events are Logpush records. Its \`allowed_backends\` line keeps it away from the WAF target, which needs the W3C names. The other two pipelines point the query at a sourcetype in [Splunk](/docs/splunk) or an Athena table over S3.

The second test event sends \`ARTEX-Worker\` with a capital W. Sigma matches case-insensitively, and the Splunk, Athena and ES|QL outputs keep that, the last two by lowering both sides. A hand-written ES|QL \`like\` is case-sensitive and loses it, as the [Elastic](/docs/elastic) guide explains.

## As a WAF expression

Cloudflare's WAF evaluates custom rules in the [Rules language](https://developers.cloudflare.com/ruleset-engine/rules-language/), a filter syntax much like Wireshark's, where each rule pairs an expression with an action. [pySigma-backend-cloudflare](https://github.com/sifex/pySigma-backend-cloudflare) converts Sigma rules into those expressions, and the Cloudflare WAF tab in the editor above shows the rule as an expression.

\`\`\`txt [cloudflare-waf.txt]
lower(http.user_agent) contains "artex-pentest/" or lower(http.user_agent) contains "artex-readonly/" or lower(http.user_agent) contains "artex-worker/" or lower(http.user_agent) contains "spa-api-recon" or lower(http.request.uri.path) contains "zzz-nonexistent" or lower(http.request.uri.path) contains "notexist-xyz" or lower(http.request.uri.query) contains "code=aaaa&state=notvalidb64!!"
\`\`\`

The backend maps the W3C fields to Cloudflare's own, so \`cs-user-agent\` becomes \`http.user_agent\` and \`c-ip\` becomes \`ip.src\`. A field it doesn't know, such as \`Image\` or \`ClientRequestPath\`, fails the conversion instead of producing a rule that can't match, so the Logpush pipeline stays off this target.

Before reading on, try to break the case handling. Change the agent selection to \`cs-user-agent|cased|contains\`, then watch the test events and the WAF expression. One event stops matching, and \`lower()\` disappears from the user agent clauses.

Cloudflare's string operators are case-sensitive. The backend wraps the field in \`lower()\` and lowers the value, and \`cased\` drops \`lower()\` to match the text as written.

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

Thirty rules with different actions need a deploy someone can review. The setup below converts a folder of Sigma web rules into one Cloudflare ruleset with one \`sigma convert\`, and Terraform shows the zone change in every pull request and applies it on merge.

<Flow title="Sigma rules to a Cloudflare zone" :steps="[
  { label: 'rules/', kind: 'file', sub: 'action set per rule', icon: 'rule' },
  { label: 'sigma convert', kind: 'process', sub: '-f terraform, with filters/', via: 'checkout', icon: 'rule', group: 'GitHub Actions job' },
  { label: 'sigma_rules.tf', kind: 'file', sub: 'one cloudflare_ruleset', icon: 'cloudflare', group: 'GitHub Actions job' },
  { label: 'terraform plan', kind: 'process', sub: 'saved as tfplan', via: 'with main.tf', group: 'GitHub Actions job' },
  { label: 'Plan', via: 'tfplan', branches: [
    { label: 'Pull request', kind: 'event', sub: 'plan in the job log to review', icon: 'github' },
    { label: 'Cloudflare zone', kind: 'service', sub: 'apply on push to main', accent: true, icon: 'cloudflare' },
    { label: 'S3 bucket', kind: 'store', sub: 'Terraform state' },
  ] },
]" />

### Actions per rule

Each rule names its action in a \`cloudflare_action\` key. A rule without one takes the backend's \`rule_action\` option, which defaults to \`log\`, so a new rule soaks in log mode until a one-line pull request promotes it.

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

Check your plan before you rely on that default. Cloudflare's [custom rules](https://developers.cloudflare.com/waf/custom-rules/) page lists the Log action as Enterprise only and caps a zone at 5 custom rules on Free, 20 on Pro, 100 on Business and 1,000 on Enterprise. Below Enterprise, soak each rule as a hunting query over Logpush or origin logs from the same Sigma file, and set \`cloudflare_action\` to \`managed_challenge\` when it reaches the zone.

### Your own traffic

Your uptime monitor will trip some of these rules. Cloudflare's usual answer is a \`skip\` rule, but the backend doesn't write \`skip\` parameters, so a [filter](/docs/filtering) excludes the monitor before conversion.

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

\`rules: any\` applies the filter to every rule with a matching log source. Each converted expression then ends with it:

\`\`\`text
and not (starts_with(lower(http.user_agent), "contosouptime/") and ip.src in {192.0.2.0/28})
\`\`\`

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

Each rule's \`ref\` is its Sigma \`id\`, so the plan shows an edited rule as an in-place change. Rules keep the order sigma-cli reads them in, and \`rules/*.yml\` makes that file name order. Order matters because Cloudflare evaluates custom rules [top to bottom](https://developers.cloudflare.com/waf/custom-rules/) and \`block\` and \`managed_challenge\` stop evaluation, so a \`log\` rule sees only requests no earlier rule stopped.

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

The provider reads \`CLOUDFLARE_API_TOKEN\` from the environment. Keep state in a remote backend, as a fresh state on every run tries to create the zone's entry point again and fails. The same happens when the zone already has custom rules. In that case, [import](https://github.com/cloudflare/terraform-provider-cloudflare/blob/main/docs/resources/ruleset.md#import) the entry point once:

\`\`\`bash
terraform import cloudflare_ruleset.sigma_custom_rules zones/<zone_id>/<ruleset_id>
\`\`\`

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

Provider 5.30 [sends the new rule list](https://github.com/cloudflare/terraform-provider-cloudflare/blob/v5.30.0/internal/services/ruleset/resource.go) to the API with \`dry_run=true\` during the plan. When the ruleset exists, an expression Cloudflare rejects fails the plan and the pull request instead of the deploy. The dry run calls the same endpoints as the apply, so the plan token needs WAF edit permission too.

> [!WARNING] The repository owns the phase
> Terraform manages the whole rule list, so an apply removes any custom rule that is not in the build, including rules someone added in the dashboard. Import the zone's existing custom rules into the repository first, or keep Sigma as the only source of custom rules for that zone.

### Without Terraform

The \`rule\` format writes the same rules, with their actions and \`ref\`s, as a stream of JSON objects. A \`PUT\` to the phase entry point [replaces the whole rule list](https://developers.cloudflare.com/ruleset-engine/rulesets-api/update/) with no state to keep, but nothing shows the change before it goes live, so it suits a zone with a few rules and one owner.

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
> SigmaHQ's [generic Log4Shell rule](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2021/Exploits/CVE-2021-44228/web_cve_2021_44228_log4j.yml) was written on 10 December 2021, and its last revision in February 2022 lists more than twenty strings, many of them [obfuscated](/docs/deeper/obfuscation) forms of the same lookup such as \`\${\${lower:j}ndi:\` and \`\${::-j}\`. Exact strings invite this evasion, so run the ARTEX probe paths and user agents next to behavioural rules.

## Other targets

The same approach works for any engine that evaluates a condition on an event, and Sigma backends exist for several.

| Target | What it does with a rule | Backend |
| --- | --- | --- |
| Cribl Stream | Adds the IDs of matching rules to each event in the pipeline, so storage holds the result before anyone searches | [pySigma-backend-cribl](https://github.com/SigmaHQ/pySigma-backend-cribl) |
| CrowdSec | Turns web rules into scenarios that bouncers can enforce on any web server | [pySigma-backend-crowdsec](https://github.com/crowdsecurity/pySigma-backend-crowdsec) |
| Go services | Compiles the rule to an \`expr\` expression that your own middleware evaluates per request | [pySigma-backend-golangexpr](https://github.com/SigmaHQ/pySigma-backend-golangexpr) |
| Tenzir | Runs rules as a filter inside a streaming pipeline | [Tenzir sigma operator](https://docs.tenzir.com/reference/operators/sigma) |

Each accepts a different subset of Sigma. When you evaluate one, check that it refuses what it can't express instead of emitting a rule that can't fire, and use a [pipeline](/docs/data-quality/field-mapping) to make the refusal visible.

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
//# sourceMappingURL=cloudflare-CPWzMhfN.js.map