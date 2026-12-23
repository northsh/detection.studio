# Handbook review against outside sources (2026-12-23)

Compared with the handbook's own pages. Pick the items to write; nothing below is started unless it says so.

## Sources

| Source | Use | Limits |
| --- | --- | --- |
| The Detection Engineering Handbook (Neshboy SOC Professional Library, PDF, 535 pages) | Topic checklist. Strongest on false negatives, dispositions, hunt to rule, AI systems and email | No licence found, so no text from it. Most samples are marked "conceptual". Its Sigma still uses the removed `count() by` syntax, and it cites the T1562 IDs that ATT&CK 20.1 revoked. Read by section, not cover to cover |
| [Cloud-Native Detection Engineering Handbook](https://cloudnativedetection.substack.com/p/the-cloud-native-detection-engineering) and its [normalization post](https://cloudnativedetection.substack.com/p/multi-cloud-detection-at-scale-a) (Ved K) | Enrichment, dormant service accounts, one rule across three clouds, alert contents | Don't copy the samples. `DeleteCloudTrailLog` and `ModifyIAMPolicy` aren't CloudTrail event names, cluster-admin bindings are tagged T1078.001, `AssumedRole` is mapped to a service account, and one unit test asserts 2 failures for 3 events |
| [awesome-detection-engineering](https://github.com/infosecB/awesome-detection-engineering) | Links the handbook doesn't have yet | A link list. Each entry needs reading before it is cited |
| [Practical Threat Detection Engineering](https://github.com/PacktPublishing/Practical-Threat-Detection-Engineering) | One idea, the VHDMP mount event | The repository holds lab Docker files, a Sysmon config and one rule. The book's text isn't in it |

## In this pull request

| Page | Change |
| --- | --- |
| `enrichment` | New. Context and enrichment was in the nav and the restructure brief with no file |
| `detection-as-code` | The CTI intake table had no outcome for observability 1 with relevance 2, so a technique whose field isn't parsed fell through |
| `scoring` | `precision` now says how benign true positives and duplicates count. The closing reasons listed on `detection-as-code` left it open |
| `coverage/effectiveness` | The false positive rate has a denominator |
| `deeper/kubernetes-exec` | The page sends GKE readers to Cloud Logging, where its rules match nothing |

## Next, in order

| # | Item | Gap today | Prompted by |
| --- | --- | --- | --- |
| 1 | Finding missed attacks: start from an attack that raised no alert and walk back through collection, parsing, logic and routing | `methodology` draws the failure points and `health` checks some. No page gives a procedure for one miss, or a sample size for recall from atomic runs | PDF parts 39 and 42 |
| 2 | Hunt to rule: choosing the fields, a 30-day backtest, when to stop without a rule | About 100 pages mention hunting, none covers the hand-over | PDF part 36, Ved K phase 2 |
| 3 | GKE and AKS on `kubernetes-exec` and `container-escape`: a pipeline per provider and a test event for each | The new warning names the problem. The fix needs real GKE and AKS samples, WebSocket exec included | Ved K phase 3 |
| 4 | Dormant workload credentials: an access key or service principal used after 30 quiet days | No page mentions dormant accounts | Ved K phase 5 |
| 5 | Public exposure in AWS: bucket policies, snapshots shared to another account, security groups open to the internet | `sources/aws` covers S3 public access block only, with no technique page | PDF part 19 |
| 6 | Distributed sprays as a graded rule | `spraying` explains the limit of grouping by address in prose and has no correlation for it | PDF part 39 |
| 7 | DNS over HTTPS as a blind spot on `dns-tunnelling` | Not mentioned anywhere in the handbook | PDF part 39 |
| 8 | Disk image mounts from `Microsoft-Windows-VHDMP-Operational` on `iso-lnk-delivery` | The page uses event 4663, which needs removable storage auditing. Check the event IDs on a Windows host first: SigmaHQ has no VHDMP rule | Packt chapter 8 |
| 9 | AttackRuleMap next to the atomics on `testing` | It maps Atomic Red Team tests to the Sigma and Splunk rules that fired | awesome list |

## Bigger, needs your decision

- **Attacks on your own AI agents** (prompt injection, MCP tools, stolen model API keys). "Agent-driven intrusions" covers attackers who use agents. SigmaHQ has no log source for agent audit logs, so a page would rest on a schema we pick.
- **Email as a log source** (DMARC failures, lookalike domains, first contact). Nothing covers it. Email never got a page because no Sigma taxonomy or pipeline exists for it.
- **Web server logs.** Web shells are covered from the process side and Cloudflare at the edge. Access logs have no page, though SigmaHQ ships `webserver_generic` rules.

## Left out

- QRadar AQL: no target in the Studio.
- Maturity models: `detection-as-code` links one, and a list of them helps no rule.
- A glossary chapter: the terms are defined where they are used.
- A 20% false positive threshold for tuning (Ved K): the source gives no basis for the number.
