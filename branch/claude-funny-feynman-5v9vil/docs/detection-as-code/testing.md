# Automated testing

> Test layers from static validation to end-to-end alerts, which run on a CI runner and which need your SIEM, and a pull request workflow built from sigma-cli.

Source: https://detection.studio/docs/detection-as-code/testing

Every pull request to a rule repository should answer five questions. Is every rule valid, does each rule still catch its attack, does anything fire on normal activity, does the query your SIEM runs behave like the rule, and what will be deployed? sigma-cli answers the first three on the runner with `sigma match`. The fourth needs the real query engine, so a second job starts one in a container and runs the converted queries against the same events, and the fifth is the build output you read in review.

> [!TIP] Do this
> Copy [examples/sigma-ci](https://github.com/northsh/detection.studio/tree/main/examples/sigma-ci) into a new repository and push. The workflow below runs as it is, and [runs on every change](https://github.com/northsh/detection.studio/actions/workflows/sigma-example.yml) to that folder in this site's repository.
>
> A workspace export from the [Studio](https://detection.studio/) writes `rules/`, `pipelines/` and `filters/`, so it unzips straight into this layout.

<Flow :steps="[
  { label: 'Pull request', kind: 'file', sub: 'rules, filters, events', icon: 'github' },
  { label: 'sigma check', kind: 'process', sub: 'syntax and conventions', code: true, via: 'lint', icon: 'rule' },
  { label: 'sigma match', kind: 'process', sub: 'attacks fire, benign quiet', code: true, via: 'test', icon: 'rule' },
  { label: 'Engines', kind: 'service', sub: 'Elastic, Loki, SQLite', via: 'run queries' },
  { label: 'sigma convert', kind: 'process', sub: 'pipelines and filters', code: true, via: 'build', icon: 'rule' },
  { label: 'build/', kind: 'file', sub: 'Splunk config to review', code: true, via: 'upload', accent: true, icon: 'splunk' },
]" />

<Flow :steps="[
  { label: 'Pull request', kind: 'file', sub: 'rules, filters, events', icon: 'github' },
  { label: 'sigma check', kind: 'process', sub: 'syntax and conventions', code: true, via: 'lint', icon: 'rule' },
  { label: 'sigma match', kind: 'process', sub: 'attacks fire, benign quiet', code: true, via: 'test', icon: 'rule' },
  { label: 'Engines', kind: 'service', sub: 'Elastic, Loki, SQLite', via: 'run queries' },
  { label: 'sigma convert', kind: 'process', sub: 'pipelines and filters', code: true, via: 'build', icon: 'rule' },
  { label: 'build/', kind: 'file', sub: 'Splunk config to review', code: true, via: 'upload', accent: true, icon: 'splunk' },
]" />

## Test layers

| Layer | Proves | Tool | Runs where |
| --- | --- | --- | --- |
| Static validation | Rules parse, tags exist in ATT&CK, filters name real rule IDs | `sigma check`, [check_filters.py](https://detection.studio/docs/filtering#checking-filter-ids) | CI runner, shared |
| Detection unit tests | Each rule matches its attacks and ignores benign events and near misses | `sigma match`, [check-attacks.sh](#attack-check) | CI runner, shared |
| Conversion tests | Every rule converts, and the committed query changes only in a reviewed diff | `sigma convert`, [`git diff`](#conversion-tests) | CI runner, per backend |
| Semantic tests | The converted query matches the same events as the rule in the real engine | [engine_test.py](https://detection.studio/docs/detection-as-code/deployment#run-it-in-the-siem) | Container, per query language |
| Telemetry validation | The sources and fields the rule reads arrive in your SIEM, populated | [Source and field validation](https://detection.studio/docs/data-quality/validation) | Your SIEM |
| Deployment validation | The deployed rule matches the build, is enabled and runs on schedule | [Deployment validation](https://detection.studio/docs/detection-as-code/deployment) | Your SIEM |
| End-to-end validation | A real technique on a real host produces an alert in the queue | [Canary atomics](https://detection.studio/docs/detection-as-code/deployment#atomics-on-canary-hosts) | Canary hosts and your SIEM |
| Regression | Past misses, false positives and backend bugs stay fixed | [Test files](https://detection.studio/docs/testing#regression-tests), [weekly rerun](https://detection.studio/docs/health#rerunning-every-week) | Every layer |

The first four layers need only the repository. The same rules, events and checks then work for any team on any SIEM, and can be published with the rules. They stop at the converted query. The next three depend on your parsers, field mappings, schedules, permissions and hosts. Each team builds them for its own SIEM, and a pass in one environment proves nothing about another.

## Scenario to alert

Each new detection passes through the same nine steps. A failure late in the list goes back to the first test that should have caught it.

1. Choose one attacker behaviour in your scope, such as a web shell running commands under IIS, from [Scoping ATT&CK](https://detection.studio/docs/coverage/scoping).
2. Name the log source, event and fields that record it, and check them against your [telemetry requirements](https://detection.studio/docs/coverage/telemetry).
3. Collect fixtures: attack events from a [recording](https://detection.studio/docs/testing#recorded-attacks), plus benign events and near misses from your estate.
4. Test the logic with `sigma match` against the fixtures, with your filters applied.
5. Convert with pinned backends and commit the generated query.
6. Run the converted query in the engine, and confirm the fields are populated in your SIEM.
7. Diff the deployed rule against the build and confirm it is [enabled and running](https://detection.studio/docs/detection-as-code/deployment#rule-enabled).
8. Run a [canary atomic](https://detection.studio/docs/detection-as-code/deployment#atomics-on-canary-hosts) and confirm the alert reaches the queue an analyst reads.
9. Turn each miss from steps 5 to 8 into a fixture for step 3, and rerun the whole chain [every week](https://detection.studio/docs/health#rerunning-every-week).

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
| Filters name real rules | A filter lists a rule `id` that doesn't exist, which Sigma ignores silently | [check_filters.py](https://detection.studio/docs/filtering#checking-filter-ids) |
| Attacks match | A rule misses a line of its attack file | |
| Benign events stay quiet | Any rule matches any benign line | `sigma match` exits 0 on matches unless `--fail-on-match` is set |
| Convert | A pipeline or filter can't apply, or the backend rejects a rule | |
| Engines | A converted query misses an attack or matches a benign event in the real engine | One job per engine, [explained here](https://detection.studio/docs/detection-as-code/deployment#run-it-in-the-siem) |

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

## Conversion tests

That repeatability only holds while your versions stay put. pySigma-backend-elasticsearch 2.2.1 converts `CommandLine|contains: 'urlcache'` to ``CommandLine like "*urlcache*"``, and 2.3.0 converts the same rule to ``to_lower(`CommandLine`) like "*urlcache*"``, so one minor release rewrote every ES|QL query in your repository. Pin each backend version, as the workflow's install step does. Commit the generated queries too, so an upgrade shows up as one reviewable diff instead of a change in alert volume.

```diff [.github/workflows/sigma.yml]
       - name: Convert
         run: >
           mkdir -p build && sigma convert -t splunk -p splunk_windows
           -p pipelines/splunk-index.yml --filter filters/ -f savedsearches
           rules/ -o build/savedsearches.conf
+
+      - name: Committed queries are current
+        run: git diff --exit-code build/
```

With `build/` committed, a pull request that changes a rule, filter, pipeline or backend version fails until its author regenerates the queries. The reviewer then reads the query diff next to the rule diff.

## ATT&CK tags

> [!WARNING] Tags fail when ATT&CK changes
> `sigma check` validates `attack.*` tags against ATT&CK data that pySigma downloads from GitHub at run time. The current release (20.1) has no Defense Evasion tactic: T1027 now sits under Stealth, so `attack.defense-evasion` fails `--fail-on-issues`. Expect an upstream ATT&CK release to break a build that changed nothing, and fix the tags instead of dropping the flag.

> [!DANGER] No network, every tag invalid
> On a runner that can't reach GitHub, pySigma loads empty ATT&CK data and reports every `attack.*` tag as invalid, with no download error. If every tag fails at once, check the runner's network before the rules.

## Events to test with

The checks above are only as good as the attack and benign files. [Testing detections](https://detection.studio/docs/testing#recorded-attacks) covers where recorded attacks come from. For benign events, export a day from a quiet host or use [evtx-baseline](https://github.com/NextronSystems/evtx-baseline), which `sigma match` reads directly as EVTX.

> [!FIELD] SigmaHQ, 2025
> SigmaHQ stores regression data next to its rules. The [certutil download rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_certutil_download.yml) carries a `regression_tests_path` pointing at an EVTX sample and the match count it must produce, and every pull request also runs against the evtx-baseline false positive set.

SigmaHQ runs the benign half against seven Windows builds, and you can borrow its job. Its [Goodlog Tests](https://github.com/SigmaHQ/sigma/blob/master/.github/workflows/goodlog-tests.yml) workflow downloads `evtx-sigma-checker` and baseline EVTX archives from the [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) releases, covering Windows 7, 10, 11 and Server 2022 with a domain controller, and reports every rule match not listed in `known-FPs.csv`. Copy one job and point `--rule-path` at your `rules/` folder to get benign Windows events you didn't have to record. The checker reads raw EVTX field names through SigmaHQ's `tests/thor.yml` log source map, so a rule written against your pipeline's field names won't match there.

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
