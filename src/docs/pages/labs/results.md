---
icon: target
title: Reading a Labs result
description: Tell a rule that matched from an attack that was detected, and find out why a rule stayed quiet.
---

A rule can match something the machine did in the background while a test was running. To check whether it caught the attack, start with the action in the Labs result. Follow it to the events it caused, then look at which rules matched those events.

## Events that belong to the test

To separate the test from background activity, Labs follows the processes the test started and compares the times of the events.

```mermaid [Sorting one event]
flowchart TD
  A[Event] --> B{{Made by the test's processes?}}
  B -->|yes| C[Detections]
  B -->|no| D{{Made by a service for the test?}}
  D -->|yes| C
  D -->|no| E[Background activity]
```

The second question matters on Windows. When a test starts a program through WMI, the WMI service is the parent in the log, so a sort by process alone would file the attack's own program under background activity. [Blind spots](/docs/labs/blind-spots#wrong-program-in-the-log) lists more of these.

On a test's page, Detections holds the rules that the test set off. Background activity holds rules that matched something else in the same recording, often the remote session that starts the tests.

## Matched and detected

"Matched" means that an event fits a rule. "Detected" means that the matching event shows the attack itself. Every detection starts with a match, but many matches come from a side effect.

| The test | A match on | Detected? |
| --- | --- | --- |
| Creates a scheduled task | `schtasks /create` with a suspicious command | Yes |
| Creates a scheduled task | `whoami`, which the test also runs | No |
| Reads LSASS memory | LSASS opened with the right to read memory | Yes |
| Reads LSASS memory | A file name from a known tool | Only for that file name |

Open the event behind a match and look for the action the test was meant to exercise. In the scheduled task example, the same recording contains evidence of two commands, but only one tells you the task was created. Labs publishes the matches so you can make that judgement yourself. Each event opens in [Detection Studio](/docs/studio) with its rule.

## A rule that stays quiet

If you expected a match, start at the top of the diagram with the outcome of the test. Once you know the action took place, check whether the log contains an event for it and whether the fields your rule reads are populated.

```mermaid [Before you call a rule bad]
flowchart TD
  A[Rule is quiet] --> B{{Attack worked?}}
  B -->|no| C[Fix the test]
  B -->|yes| D{{Log switched on?}}
  D -->|no| E[Record with that log]
  D -->|yes| F{{Field filled in?}}
  F -->|no| G[Fix the collection]
  F -->|yes| H[Look at the rule]
```

The Systems table on a test's page shows every system and logging setup it ran with. A warning sign marks a test that ended with an error, so its log may hold only part of the attack.

## Use in your own reports

| You can say | Labs can't show |
| --- | --- |
| This setting logs this attack on Windows 11 | The attack is logged on every Windows version |
| This rule matched this test | The rule catches the technique |
| Setup A logs fewer events than setup B for the same tests | Your storage needs |
| The rule was quiet on the lab's background activity | The rule is quiet in your network |

<Cards>
<Card href="/docs/coverage/effectiveness">Evidence states for your own rules, from written to proven.</Card>
<Card href="/docs/labs/tests">Write a test that can prove a rule wrong.</Card>
</Cards>
