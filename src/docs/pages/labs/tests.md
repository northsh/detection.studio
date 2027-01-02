---
icon: test
title: Writing a Labs test
description: Test a rule with three ways of doing the same thing and one harmless look-alike, so that it learns the behaviour and not one command.
---

After a rule matches a recorded command, try to find out how much it depends on that particular command. Labs tests each new rule against three different ways to reach the same goal. It also checks whether the rule picks up harmless work that looks similar.

<Flow title="A trial" :steps="[
  { label: 'Behaviour', kind: 'concept', sub: 'read the system language' },
  { label: 'Four recordings', kind: 'action', via: 'acted out as', branches: [
    { label: 'Shell tools', kind: 'process', sub: 'first way' },
    { label: 'Python', kind: 'process', sub: 'second way' },
    { label: 'Node', kind: 'process', sub: 'third way' },
    { label: 'Invoice program', kind: 'process', sub: 'harmless look-alike' },
  ] },
  { label: 'Rule', kind: 'file', sub: 'matches or stays quiet', via: 'read by', accent: true, icon: 'rule' },
]" />

Changing the spelling won't do. To check whether the rule recognises the activity when the original command is missing, try using Python in place of a shell script or doing the work through another part of the system.

## Describe the attack

A test is a short file in the format of [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team/wiki/Contributing), so the same file works outside Labs. It needs a command, a clean-up and a way to tell whether the attack worked.

```yaml [T1053.003.yaml]
attack_technique: T1053.003
display_name: "Scheduled Task/Job: Cron"
atomic_tests:
- name: A shell writes a job into cron.d
  description: The job starts a harmless program each minute.
  supported_platforms: [linux]
  executor:
    name: bash
    elevation_required: true
    command: |
      echo '* * * * * root /bin/true' > /etc/cron.d/labs-test
      test -s /etc/cron.d/labs-test
    cleanup_command: |
      rm -f /etc/cron.d/labs-test
```

Look at the last line of `command`. It checks whether the action succeeded, which you'll need to know before you can treat an empty log as evidence that the system missed the activity.

## Judge the rule

Decide which results you'd expect before you read the rule. Once you've seen the exact text it looks for, it's easy to choose examples that happen to use that spelling.

```mermaid [Outcome of a trial]
flowchart TD
  A[Run the rule on all four] --> B{{Matches two of three ways?}}
  B -->|no| C[Too narrow]
  B -->|yes| D{{Quiet on the look-alike?}}
  D -->|yes| E[Passed]
  D -->|no| F{{Level low?}}
  F -->|yes| E
  F -->|no| G[Too broad]
```

The cost of a false positive depends on who sees it. Labs allows a harmless example to match at low severity because that alert won't wake the engineer on call. A rule that recognises only one tool can still be useful too, provided its description makes that limit clear.

## Aim for the effect

Labs' first rules often named a tool, a folder or an exact spelling, and missed the next variant. Rules that describe what the attack has to do last longer.

| The attacker chooses it | The attack needs it |
| --- | --- |
| File name, folder or hash | The key or file that has to change |
| Order and spelling of options | The access rights it asks for |
| Name of the tool | Who does it to whom, such as a database that starts a shell |
| A known script's text | How often, and how fast |

In one recording, known ransom note names identified 7 of 10 ransomware samples. Looking for a single program writing ten such notes within five minutes picked up all 10 samples. It also picked up a harmless installer, which gives you an example to keep alongside the attacks when you decide how to use that broader rule.

<Cards>
<Card href="/docs/behaviour">Write rules for behaviour, with the Pyramid of Pain.</Card>
<Card href="/docs/testing">Test events for your own rules.</Card>
<Card href="/docs/labs/results">Read what a recorded match does and doesn't show.</Card>
</Cards>

## References

- [Atomic Red Team: Contributing](https://github.com/redcanaryco/atomic-red-team/wiki/Contributing)
- [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
