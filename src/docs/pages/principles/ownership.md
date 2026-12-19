---
icon: community
title: Portable rules and named owners
description: Write detection logic once in Sigma, let models draft and triage, and give every rule one named owner who signs off its coverage.
---

Write each rule once in Sigma and treat Splunk, Sentinel or CrowdStrike as the place it runs. Models can draft rules, write test events and summarise alerts, but one named person decides whether a rule counts as coverage and signs it off. That person also hears about it when the rule's weekly test stops firing.

> [!TIP] Do this
> 1. Keep every rule in Sigma in Git, and convert it for each SIEM in [CI](/docs/ci).
> 2. Give each rule an `owner` key naming one team or person, and fail CI when a rule has none.
> 3. Run every rule's tests once a week as well as on each pull request, and send a failure to the rule's owner.
> 4. Count a technique as covered only after its owner has seen the test pass.

## Logic once, SIEM as a detail

A rule written in SPL stays in Splunk when the SIEM contract changes, and its exclusions and history stay with it. The same rule in Sigma converts to each backend from one file, with exclusions in filter files and SIEM details in a pipeline. [Why Sigma](/docs/why) walks through that split on one rule and shows the query each backend writes.

## The owner in the rule

Sigma's `author` names who wrote the rule, which is often SigmaHQ or a person who has left. Ownership is a separate fact, so add a custom key. pySigma keeps unknown top-level keys as custom attributes, which a [pipeline](/docs/pipelines#settings-per-rule) can read to route alerts and a report can count.

```yaml [rules/identity/entra-admin-role-added.yml]
title: Entra ID admin role assigned outside PIM
author: Contoso detection engineering
owner: identity-detection
status: stable
level: high
```

A `CODEOWNERS` file then makes the same team review every change to the folder, as [managing rule packs](/docs/packs/managing#ownership-and-review) sets up. This command lists rules without an owner, and it belongs in CI next to `sigma check`.

```bash
grep -rL --include='*.yml' '^owner:' rules/
```

The [operating model](/docs/operating-model#tiering-a-large-rule-set) adds a `tier` key the same way and retires rules whose owner left without anyone claiming them.

## Weekly runs

A rule that passed its tests in March can stop firing in June without a commit. ATT&CK releases change which tags pass `sigma check`, and agent and parser updates change what reaches the SIEM. Add a schedule to the workflow so every rule's tests run each Monday even when the repository has no new commits.

```diff [.github/workflows/sigma.yml]
 on:
   pull_request:
   push:
     branches: [main]
+  schedule:
+    - cron: "0 6 * * 1"
```

That covers the converter and the test events. The SIEM side, where agents and parsers break, needs the scheduled atomics on canary hosts in [Atomics in production](/docs/operating-model#atomics-in-production). Send each miss to the rule's owner, and treat a rule that stopped firing as a lost technique until they fix it.

## Models and people

Models draft well and invent field names, so they get the CI gate a person gets. The [split of tasks](/docs/operating-model#models-and-agents) between models and people is on the operating model page. What stays with the owner is the sign-off, that the rule fires on the recorded attack, stays quiet on a normal week and reads a source that is healthy.

A managed platform team owns its own Sigma rules and the vendor's promise, so it also tests the vendor detections it relies on and names an owner for each. A self-built pipeline team owns every stage from collector to alert, so each owner also watches the [health of the sources](/docs/principles/source-health) their rules read.

## References

- [Sigma rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
- [GitHub Docs: About code owners](https://github.com/github/docs/blob/main/content/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners.md)
- [GitHub Docs: Events that trigger workflows (schedule)](https://github.com/github/docs/blob/main/content/actions/reference/workflows-and-actions/events-that-trigger-workflows.md)
- [pySigma](https://github.com/SigmaHQ/pySigma)
