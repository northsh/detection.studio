---
icon: shield
title: Managed platforms
description: Find the coverage gaps in CrowdStrike, Google SecOps, SentinelOne or Defender content, and test that content from outside the platform.
---

On a managed platform the vendor runs the agent, the parser and most of the detection content. You see alerts and a search console, and the pipe between them is hidden. A vendor rule that stopped matching after a parser update looks the same as a quiet week, so your job is to test the vendor's content and write rules for what it misses.

> [!TIP] Do this
> 1. List the techniques that [attackers use against estates like yours](/docs/principles/attackers), and replay a sample of each on a canary host.
> 2. Write a custom rule in Sigma for every miss, or turn on a [prevention setting](/docs/principles/prevention) if the vendor offers one.
> 3. Run a harmless marker command every hour and alert when it arrives late or not at all.

## Vendor work and yours

| The vendor runs | Your team owns |
| --- | --- |
| Agent code, collection and parsing | Which hosts, tenants and cloud accounts have an agent or connector |
| Vendor detections and their tuning | Knowing which techniques those detections catch in your estate |
| Search and storage | Custom rules for the gaps, each with an [owner](/docs/principles/ownership) and a test |
| Platform uptime | The exclusions you add, with a reason and a [review date](/docs/principles/tuning) |

## Replaying attack samples

You can't read most vendor content, so test it the way an attacker meets it. Run an [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) test per technique on a canary host, then search the console for the vendor's alert. Record pass or miss with the date and the agent version, as a pass last quarter says nothing about this one.

Tell your responders, and the vendor's managed detection service if you use one, which hosts run tests and when. [Testing with real data](/docs/principles/testing) covers keeping each sample as a test that must keep firing.

## Timing a known event

Lag is the number a managed console doesn't show you. Run a harmless command with a unique marker on a canary host every hour, then poll the console search every minute and record when the marker first appears.

```powershell
$marker = "ds-canary-$(Get-Date -Format yyyyMMddHHmm)"
cmd.exe /c echo $marker
```

Subtract the run time from the time the marker appeared, and keep the median and the worst case per week. Alert when the marker takes longer than your rules' look-back, as [late events](/docs/late-events) explains, or doesn't appear at all. [Source health](/docs/principles/source-health) covers baselines for the rest of your sources.

## Custom rules per platform

Each guide converts Sigma into the platform's language and deploys the result.

| Platform | Guide |
| --- | --- |
| CrowdStrike Falcon | [CQL and correlation rules](/docs/crowdstrike) |
| Google SecOps | [UDM search and YARA-L](/docs/secops) |
| SentinelOne | [Deep Visibility and PowerQuery](/docs/sentinelone) |
| Microsoft Defender | [Advanced Hunting and custom detections](/docs/defender) |

Then report the replay results as [proven, hoped for and missing](/docs/principles/measure), rerun every month.

## References

- [Red Canary: Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Red Canary: Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam)
- [Samir Bousseaden: EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
