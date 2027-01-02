# Reading a Labs result

> Tell a rule that matched from an attack that was detected, and find out why a rule stayed quiet.

Source: https://detection.studio/docs/labs/results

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

The second question matters on Windows. When a test starts a program through WMI, the WMI service is the parent in the log, so a sort by process alone would file the attack's own program under background activity. [Blind spots](https://detection.studio/docs/labs/blind-spots#wrong-program-in-the-log) lists more of these.

On a test's page, Detections holds the rules that the test set off. Background activity holds rules that matched something else in the same recording, often the remote session that starts the tests.

## Matched and detected

"Matched" means that an event fits a rule. "Detected" means that the matching event shows the attack itself. Every detection starts with a match, but many matches come from a side effect.

| The test | A match on | Detected? |
| --- | --- | --- |
| Creates a scheduled task | `schtasks /create` with a suspicious command | Yes |
| Creates a scheduled task | `whoami`, which the test also runs | No |
| Reads LSASS memory | LSASS opened with the right to read memory | Yes |
| Reads LSASS memory | A file name from a known tool | Only for that file name |

Labs publishes matches and doesn't claim detections. Open the event behind a match and decide for yourself. Each one opens in [Detection Studio](https://detection.studio/docs/studio) with its rule.

## A rule that stays quiet

Check the log first. A rule can only match an event that was recorded, with the fields that the rule reads.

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

- [Measuring effectiveness](https://detection.studio/docs/coverage/effectiveness): Evidence states for your own rules, from written to proven.
- [Writing a Labs test](https://detection.studio/docs/labs/tests): Write a test that can prove a rule wrong.
