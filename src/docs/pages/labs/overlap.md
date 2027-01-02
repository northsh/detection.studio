---
icon: filter
title: Labs and SigmaHQ
description: See which recorded attacks SigmaHQ's rules match, what Labs' rules add, and which SigmaHQ rules Labs has corrected.
---

SigmaHQ's rules are the base, and Labs runs them on every attack it records. Labs then writes rules for attacks that SigmaHQ's rules don't match, and corrects SigmaHQ rules that can't do what their title says.

## Attack tests

Follow the bands from left to right. The last column shows whose rules matched each recorded test.

<LabsOverlap view="tests" />

| State | Meaning |
| --- | --- |
| Recorded | The test ran and its logs were kept, or it is next in line |
| Result to come | Next in line, so whose rules match isn't known yet |
| Set aside | Kept unread, to judge new rules later |
| Not recorded | The test needs something the lab doesn't have, such as an AWS account or Microsoft Office |

Raise the level to leave out weak matches. Low rules often match a side command such as `whoami`. "High and up" comes closer to the alerts an analyst would open, and there most tests have no match from either set of rules.

## Both rule sets

Follow either set from the left. The middle shows whether the other set has a rule like it, and the right shows the platform. The table splits cloud, SaaS, apps and network into products.

<LabsOverlap view="rules" />

SigmaHQ's count includes its threat hunting and emerging threat rules. Labs' count leaves out the SigmaHQ rules it corrected.

An AI model read each rule beside the closest ones from the other set, twice. When it found nothing alike, it searched a second time. "In both" counts rules from each side: most overlap in part, and a single broad rule can cover several narrow ones.

"Only in" compares rules, not attacks. Either set may still catch the same attack at another step, which the attack tests above show better.

## Coverage by tactic

The number on each row is the count of tests that only Labs' rules match. A test with two tactics counts in both.

<LabsOverlap view="tactics" />

## Fixed from SigmaHQ

Labs read all of SigmaHQ's rules and corrected those that miss what they describe. So far, 151 of the 233 fixes have been shown to work on a real log event.

<LabsOverlap view="fixes" />

Most fixes are short. The rule below looks for a connection to the `ADMIN$` share, but Windows writes the share's name with a prefix in event 5140, so the exact comparison found nothing. The corrected rule matches 11 events in Labs' attack recordings.

```diff [win_security_admin_share_access.yml]
 detection:
     selection:
         EventID: 5140
-        ShareName: 'Admin$'
+        ShareName|endswith: '\ADMIN$'
```

## Limits of the comparison

- The same attacks don't mean the same logic. One test writes many events, and each rule may match a different one.
- Many of Labs' rules were written after reading these recordings, which favours them here.
- A match isn't a detection. [Reading a result](/docs/labs/results#matched-and-detected) has the difference.
