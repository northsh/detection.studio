# Introduction

> Convert one Sigma rule for five SIEMs, set up sigma-cli, and pick a reading order through these docs.

Source: https://detection.studio/docs/introduction

Every example in these docs is a Sigma rule that converts in your browser as you edit it, with the same pySigma backends you'd run in CI. You don't need anything installed to read along. To ship the rules to your own SIEM you need [uv](https://docs.astral.sh/uv/) for sigma-cli, or the Studio.

> [!TIP] Do this
> 1. Edit the rule below and watch five query languages change with it.
> 2. Run `uvx --from sigma-cli sigma check rules/` on your first rule, then convert it with your SIEM's backend.
> 3. Read [Getting started with Sigma](https://detection.studio/docs/first-rule), then [Pipelines](https://detection.studio/docs/pipelines) and [Filter files](https://detection.studio/docs/pipelines/filters), then your SIEM's guide.

## One rule, five languages

Every SIEM has its own query language. If you're on Splunk you write SPL, on Microsoft Sentinel you write KQL, and if you run both you end up writing each detection twice and keeping the two copies in step by hand. [Sigma](https://sigmahq.io/docs/basics/rules.html) is a YAML format for the detection logic itself, and the pySigma converter turns each rule into the query language of whichever SIEM you run.

```sigma live stacked tutorial targets="splunk,esql,kusto@microsoft_xdr,loki,sqlite" focus="6-12"
title: Whoami spawned by a web server
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith:
      - '\w3wp.exe'
      - '\httpd.exe'
      - '\tomcat9.exe'
    Image|endswith: '\whoami.exe'
  condition: selection
level: high
```

The rule looks for `whoami.exe` started by a web server, which is often the first command an attacker runs after landing a [web shell](https://attack.mitre.org/techniques/T1505/003/). Try adding `'\nginx.exe'` to the parent list and watch how each language spells the same change.

> [!FIELD] Microsoft Security, 2021
> During the ProxyLogon attacks on Exchange, Microsoft's hunting guidance included a query for [processes started by the IIS worker process](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/), `w3wp.exe`, and another for PowerShell started by it. A web server has little reason to start a shell or a discovery tool, so this parent and child pair is still one of the first rules worth deploying.

These pages treat Sigma as a tool, with no loyalty attached. [Hayabusa](https://github.com/Yamato-Security/hayabusa) and [Chainsaw](https://github.com/WithSecureLabs/chainsaw) run Sigma rules straight over EVTX files during an investigation. Elastic, Splunk and Microsoft publish large rule libraries in their own languages, such as [Elastic's detection-rules](https://github.com/elastic/detection-rules) and [Splunk Security Content](https://github.com/splunk/security_content).

## sigma-cli on your machine

sigma-cli runs from [uv](https://docs.astral.sh/uv/) with no install step. Name the backend for your SIEM with `--with`, and pin its version so the query in review is the query you deploy.

```bash
# Is every rule valid?
uvx --from sigma-cli sigma check rules/

# Splunk, with the Windows field names
uvx --from sigma-cli --with pysigma-backend-splunk==3.2.0 \
  sigma convert -t splunk -p splunk_windows rules/

# Microsoft Defender advanced hunting
uvx --from sigma-cli --with pysigma-backend-kusto==1.0.1 \
  sigma convert -t kusto -p microsoft_xdr rules/
```

Run one backend per command. The Splunk 3.2.0 and Kusto 1.0.1 backends need different major versions of pySigma, so uv refuses to install them together. `sigma list pipelines splunk` shows the built-in pipelines for a backend, and [Pipelines](https://detection.studio/docs/pipelines) covers when to write your own.

Keep the rules in Git from the first one. A repository with `rules/`, `filters/`, `pipelines/` and a folder of test events is all [Testing in CI](https://detection.studio/docs/ci) needs, and that page has a working example to copy.

## A reason for each rule

Before you write a rule, write down why it exists. Palantir's [Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework) asks for nine sections per detection, from Goal and Blind Spots and Assumptions to Validation and Response. Most of them fit inside a Sigma rule, with `description` for the goal, `tags` for the categorization, `falsepositives` for known benign causes and test events for validation. Blind spots and response steps have no field, so keep them in a markdown file next to the rule where the analyst who gets paged can find them.

<StudioCta />

## Reading order

1. [Getting started with Sigma](https://detection.studio/docs/first-rule): a rule for AWS root sign-ins, its test events and a filter.
2. [Pipelines](https://detection.studio/docs/pipelines) and [Filter files](https://detection.studio/docs/pipelines/filters): map fields to your schema, and keep exclusions out of rules.
3. Your SIEM's guide, and the [language quirks](https://detection.studio/docs/quirks) of its query language.
4. [Operating model](https://detection.studio/docs/operating-model), before you plan the first 90 days of a programme.
5. [Rule packs](https://detection.studio/docs/packs) and [Testing in CI](https://detection.studio/docs/ci), before you import anything from SigmaHQ.
6. A technique from Digging deeper whenever an incident or a threat report asks for one. The [home page](https://detection.studio/docs) lists every page.

## References

- [Sigma documentation: rules](https://sigmahq.io/docs/basics/rules.html)
- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification)
- [SigmaHQ rule repository](https://github.com/SigmaHQ/sigma)
- [pySigma backends](https://sigmahq.io/docs/digging-deeper/backends.html)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Palantir: Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework)
- [ATT&CK T1505.003: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [Microsoft: Analyzing attacks on Exchange Server vulnerabilities (2021)](https://www.microsoft.com/en-us/security/blog/2021/03/25/analyzing-attacks-taking-advantage-of-the-exchange-server-vulnerabilities/)
- [SigmaHQ: Webshell Detection With Command Line Keywords](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_webshell_recon_commands_and_processes.yml)
