---
icon: ci
title: Testing and deployment
description: A pull request check that lints rules, proves each one fires, proves benign events stay quiet, runs the converted query in a real engine, and builds what you deploy.
---

Every pull request to a rule repository should answer five questions. Is every rule valid, does each rule still catch its attack, does anything fire on normal activity, does the query your SIEM runs behave like the rule, and what will be deployed? sigma-cli answers the first three on the runner with `sigma match`. The fourth needs the real query engine, so a second job starts one in a container and runs the converted queries against the same events, and the fifth is the build output you read in review.

> [!TIP] Do this
> Copy [examples/sigma-ci](https://github.com/northsh/detection.studio/tree/main/examples/sigma-ci) into a new repository and push. The workflow below runs as it is, and [runs on every change](https://github.com/northsh/detection.studio/actions/workflows/sigma-example.yml) to that folder in this site's repository.
>
> A workspace export from the [Studio](/) writes `rules/`, `pipelines/` and `filters/`, so it unzips straight into this layout.

<Flow :steps="[
  { label: 'Pull request', sub: 'rules, filters, events' },
  { label: 'sigma check', sub: 'syntax and conventions', code: true, via: 'lint' },
  { label: 'sigma match', sub: 'attacks fire, benign quiet', code: true, via: 'test' },
  { label: 'Engines', sub: 'Elastic, Loki, SQLite', via: 'run queries' },
  { label: 'sigma convert', sub: 'pipelines and filters', code: true, via: 'build' },
  { label: 'build/', sub: 'Splunk config to review', code: true, via: 'upload', accent: true },
]" />

## sigma-cli on your machine

sigma-cli runs from [uv](https://docs.astral.sh/uv/) with no install step. Name the backend for your SIEM with `--with`, and pin its version so the query in review is the query you deploy.

```bash
# Is every rule valid?
uvx --from sigma-cli sigma check rules/

# Splunk, with the Windows field names and your filters
uvx --from sigma-cli --with pysigma-backend-splunk==3.2.0 \
  sigma convert -t splunk -p splunk_windows --filter filters/ rules/

# Microsoft Defender advanced hunting
uvx --from sigma-cli --with pysigma-backend-kusto==1.0.1 \
  sigma convert -t kusto -p microsoft_xdr rules/
```

Run one backend per command. The Splunk 3.2.0 and Kusto 1.0.1 backends need different major versions of pySigma, so uv refuses to install them together. `sigma list pipelines splunk` shows a backend's built-in pipelines.
Run the same commands the workflow runs before you push, so a red build is a surprise rather than a routine.

## Repository

```text
rules/                      one Sigma rule per file
  encoded-powershell.yml
  whoami-web-server.yml
filters/
  deployment-tools.yml      exclusions, applied at conversion and in tests
pipelines/
  splunk-index.yml          adds index="windows"
tests/
  attacks/                  <rule file name>.jsonl, every line must match
  benign/windows.jsonl      no rule may match any line
scripts/check-attacks.sh
scripts/engine_test.py      loads events into an engine, runs the queries
scripts/check_filters.py    from the filters page
.github/workflows/sigma.yml
```

You should name each attack file after its rule, so the check needs no mapping file. Benign events go in one place per log source instead, as every rule must survive each one, including rules someone writes next year.

## Workflow

```yaml [.github/workflows/sigma.yml]
name: Sigma
on:
  pull_request:
  push:
    branches: [main]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install sigma-cli and the Splunk backend
        run: pip install sigma-cli==4.2.0 pysigma-backend-splunk==3.2.0

      - name: Lint
        run: sigma check --fail-on-error --fail-on-issues rules/

      - name: Filters name real rules
        run: python scripts/check_filters.py

      - name: Attacks match
        run: ./scripts/check-attacks.sh

      - name: Benign events stay quiet
        run: >
          sigma match --filter filters/ --product windows --category process_creation
          --fail-on-match -e tests/benign/windows.jsonl rules/

      - name: Convert
        run: >
          mkdir -p build && sigma convert -t splunk -p splunk_windows
          -p pipelines/splunk-index.yml --filter filters/ -f savedsearches
          rules/ -o build/savedsearches.conf

      - uses: actions/upload-artifact@v4
        with:
          name: splunk
          path: build/

  engines:
    needs: test
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        engine: [elasticsearch, loki, sqlite]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install sigma-cli and the backends
        run: >
          pip install sigma-cli==4.2.0 pysigma-backend-elasticsearch==2.3.0
          pysigma-backend-loki==0.17.0 pysigma-backend-sqlite==2.3.0

      - name: Start Elasticsearch
        if: matrix.engine == 'elasticsearch'
        run: |
          docker run -d -p 9200:9200 -e discovery.type=single-node \
            -e xpack.security.enabled=false -e ES_JAVA_OPTS="-Xms512m -Xmx512m" \
            elasticsearch:8.19.3
          timeout 120 bash -c 'until curl -s localhost:9200 >/dev/null; do sleep 2; done'

      - name: Start Loki
        if: matrix.engine == 'loki'
        run: |
          docker run -d -p 3100:3100 grafana/loki:3.5.0
          timeout 120 bash -c 'until curl -sf localhost:3100/ready >/dev/null; do sleep 2; done'

      - name: Run the converted rules in ${{ matrix.engine }}
        run: python scripts/engine_test.py ${{ matrix.engine }}
```

| Step | Fails when | Note |
| --- | --- | --- |
| Lint | A rule has an error or breaks a SigmaHQ convention | `sigma check` reports issues and exits 0 unless `--fail-on-issues` is set |
| Filters name real rules | A filter lists a rule `id` that doesn't exist, which Sigma ignores silently | [check_filters.py](/docs/filtering#checking-filter-ids) |
| Attacks match | A rule misses a line of its attack file | |
| Benign events stay quiet | Any rule matches any benign line | `sigma match` exits 0 on matches unless `--fail-on-match` is set |
| Convert | A pipeline or filter can't apply, or the backend rejects a rule | |
| Engines | A converted query misses an attack or matches a benign event in the real engine | One job per engine |

Notice that `sigma match` and `sigma convert` get the same `--filter filters/`. That way the test exercises the exclusions you deploy, and a filter that drops an attack fails the build.

## Attack check

`sigma match` has no "must match" flag, so a short script compares the match count with the number of events in each attack file.

```bash [scripts/check-attacks.sh]
#!/usr/bin/env bash
# Every rule must match every event in tests/attacks/<rule file name>.jsonl.
set -euo pipefail
status=0
for events in tests/attacks/*.jsonl; do
  rule="rules/$(basename "$events" .jsonl).yml"
  want=$(grep -c . "$events")
  got=$(sigma match -q --filter filters/ --product windows --category process_creation \
        -F jsonl -e "$events" "$rule" | grep -c . || true)
  if [ "$got" -ne "$want" ]; then
    echo "FAIL $rule matched $got of $want attack events"; status=1
  else
    echo "ok   $rule matched $got of $want"
  fi
done
exit $status
```

Before reading on, try to predict what happens when someone adds a web shell running under nginx to the attack file.

```json [tests/attacks/whoami-web-server.jsonl, new line]
{"Image": "C:\\Windows\\System32\\whoami.exe", "ParentImage": "C:\\Program Files\\nginx\\nginx.exe", "CommandLine": "whoami"}
```

```text
ok   rules/encoded-powershell.yml matched 2 of 2
FAIL rules/whoami-web-server.yml matched 1 of 2 attack events
```

The rule lists `w3wp.exe`, `httpd.exe` and `tomcat9.exe`, so your build stays red until you add `'\nginx.exe'` to `ParentImage`. From then on the attack file records why that line exists. Whoever trims the list next finds out in CI rather than in an incident.

## Run it in the SIEM

Passing `sigma match` proves the rule is right. Your SIEM runs something else. It runs the query the backend wrote, with its own case rules, escaping and field types, so the `engines` job loads each events file into a fresh index, stream or table and runs the converted queries there. [engine_test.py](https://github.com/northsh/detection.studio/blob/main/examples/sigma-ci/scripts/engine_test.py) only rewrites the source clause (`from *`, the Loki stream selector) to point at the loaded events, so the rest of the query is the backend's own output.

Before reading on, try to predict which engines catch this event. Windows records the image path as `C:\WINDOWS\...` on many hosts, and attackers type switches in any case.

```json [tests/attacks/encoded-powershell.jsonl, third line]
{"Image": "C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\PowerShell.exe", "ParentImage": "C:\\WINDOWS\\system32\\cmd.exe", "CommandLine": "PowerShell.exe -NoP -W Hidden -ENC SQBFAFgA"}
```

With pysigma-backend-elasticsearch 2.2.1 the result was a miss in one engine.

```text
ok   rules/encoded-powershell.yml matched 3 of 3                  # sigma match
ok   sqlite encoded-powershell.yml: 3/3 attacks, 0 benign
ok   loki encoded-powershell.yml: 3/3 attacks, 0 benign
FAIL elasticsearch encoded-powershell.yml: 2/3 attacks, 0 benign
```

Sigma matching is case-insensitive, SQLite's `LIKE` ignores ASCII case, and the Loki backend adds `(?i)` to every regular expression. ES|QL's `ends_with` and `like` compare case-sensitively, though, and 2.2.1 emitted them on the raw field. Version 2.3.0 wraps both sides in `to_lower`, and the same event passes.

```text
2.2.1  ends_with(Image, "\\powershell.exe")
2.3.0  ends_with(to_lower(`Image`), "\\powershell.exe")
```

Every check before this job passed, so only the real engine found the miss. That event belongs in the attack file for good, because it pins the backend behaviour you depend on. A backend upgrade that regresses it will fail the build. The [Elastic](/docs/elastic) page covers ES|QL case handling in more depth.

> [!NOTE] Splunk and KQL
> The matrix covers engines with small public images. Splunk's image runs too, but it takes minutes to start and needs a licence acceptance. Run it on a schedule rather than on every pull request. For KQL, test in a Log Analytics workspace or with the Kusto emulator on a schedule as well.

## ATT&CK tags

> [!WARNING] Tags fail when ATT&CK changes
> `sigma check` validates `attack.*` tags against ATT&CK data that pySigma downloads from GitHub at run time. The current release (20.1) has no Defense Evasion tactic: T1027 now sits under Stealth, so `attack.defense-evasion` fails `--fail-on-issues`. Expect an upstream ATT&CK release to break a build that changed nothing, and fix the tags instead of dropping the flag.

> [!DANGER] No network, every tag invalid
> On a runner that can't reach GitHub, pySigma loads empty ATT&CK data and reports every `attack.*` tag as invalid, with no download error. If every tag fails at once, check the runner's network before the rules.

## Events to test with

The checks above are only as good as the attack and benign files. [Testing detections](/docs/testing#recorded-attacks) covers where recorded attacks come from. For benign events, export a day from a quiet host or use [evtx-baseline](https://github.com/NextronSystems/evtx-baseline), which `sigma match` reads directly as EVTX.

> [!FIELD] SigmaHQ, 2025
> SigmaHQ stores regression data next to its rules. The [certutil download rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml) carries a `regression_tests_path` pointing at an EVTX sample and the match count it must produce, and every pull request also runs against the evtx-baseline false positive set.

SigmaHQ runs the benign half against seven Windows builds, and you can borrow its job. Its [Goodlog Tests](https://github.com/SigmaHQ/sigma/blob/master/.github/workflows/goodlog-tests.yml) workflow downloads `evtx-sigma-checker` and baseline EVTX archives from the [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) releases, covering Windows 7, 10, 11 and Server 2022 with a domain controller, and reports every rule match not listed in `known-FPs.csv`. Copy one job and point `--rule-path` at your `rules/` folder to get benign Windows events you didn't have to record. The checker reads raw EVTX field names through SigmaHQ's `tests/thor.yml` log source map, so a rule written against your pipeline's field names won't match there.

## Shadow, release and rollback

The workflow stops at `build/`. Shipping that output is a step per platform, and the guides show it with the real converted output.

| Platform | Shipped as | Guide |
| --- | --- | --- |
| Splunk | `savedsearches.conf` in an app | [Ship as savedsearches.conf](/docs/splunk#ship-as-savedsearchesconf) |
| Microsoft Sentinel | Analytics rules from Terraform | [Deploy with Terraform](/docs/sentinel#deploy-with-terraform) |
| Cloudflare WAF | One `cloudflare_ruleset` from Terraform | [Deploy with Terraform](/docs/edge/cloudflare#deploy-with-terraform) |

Stage new rules before they page anyone. The [status gate](/docs/detection-as-code/rule-packs#build-your-own-gate) converts the same folder twice, once into a shadow set that records matches without alerting and once into the production set. A rule moves across in a one-line pull request once its shadow matches are reviewed, as [promoting by status](/docs/detection-as-code/rule-packs#promoting-by-status) describes.

Deploy only from `main`, so every deployed set matches a commit you can name. A rollback is then `git revert` of the merge, which goes through the same checks. A deploy job triggered by the push to `main` ships the previous build. A content pack update or a console edit can still overwrite a deployed rule, so diff the deployed rules against `main` every night.

CI proves the logic at merge time. A parser change can still break a rule a week later. [Detection health](/docs/health) reruns the workflow on a schedule and checks production with canaries.

## References

- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [uv](https://docs.astral.sh/uv/)
- [The example repository](https://github.com/northsh/detection.studio/tree/main/examples/sigma-ci)
- [SigmaHQ: Contributing and testing](https://github.com/SigmaHQ/sigma/blob/master/CONTRIBUTING.md)
- [Nextron: evtx-baseline](https://github.com/NextronSystems/evtx-baseline)
- [MITRE ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data)
- [SigmaHQ: Goodlog Tests workflow](https://github.com/SigmaHQ/sigma/blob/master/.github/workflows/goodlog-tests.yml)
- [Splunk: contentctl build and test tooling](https://github.com/splunk/contentctl)
- [Elastic: Rolling your own Detections as Code with Elastic Security](https://www.elastic.co/blog/detections-as-code-elastic-security)
