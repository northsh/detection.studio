---
icon: test
title: Advanced tradecraft
description: Break nation-state and infrastructure tradecraft into rules you can test, each with a lab plan for recording the telemetry.
badges: ["labs"]
---

A new computer account in Active Directory might be part of a routine domain join. If the same account appears in a change to delegation and then in a service ticket request, you have a reason to look more closely.

The [technique pages](/docs/deeper/clickfix) explain individual techniques. Here you can follow a campaign across several systems and work out which parts of the intrusion you'd still see if you missed the first sign.

> [!NOTE] Labs
> Until a page's lab has run, treat its test data as a sketch of what the logs should contain. A separate Labs project will run each plan in an isolated lab and publish the recordings here, so these pages get tested against real attack telemetry instead of hand-written samples.

## Nation-state tradecraft

<Cards>
<Card title="Volt Typhoon living off the land" icon="shield" href="/docs/advanced/volt-typhoon">Built-in tools on domain controllers and edge devices, caught by rare combinations per host and account.</Card>
<Card title="Midnight Blizzard and OAuth apps" icon="shield" href="/docs/advanced/midnight-blizzard">A sprayed test tenant, an over-privileged legacy app, then mailbox reads over EWS.</Card>
<Card title="Kerberos delegation abuse" icon="shield" href="/docs/advanced/delegation-abuse">New machine accounts, a written delegation attribute and S4U service tickets.</Card>
</Cards>

## Infrastructure takeover

<Cards>
<Card title="SCCM abuse" icon="windows" href="/docs/advanced/sccm-abuse">Policy secrets, coerced client push and deployments used for lateral movement.</Card>
<Card title="ESXi ransomware" icon="windows" href="/docs/advanced/esxi-ransomware">From a help desk call to vCenter, SSH on the hosts and every VM powered off.</Card>
</Cards>

## Red team research

<Cards>
<Card title="Service creation over ntsvcs" icon="target" href="/docs/advanced/ntsvcs-lateral-movement">PsExec-style lateral movement through the pipe alias that SigmaHQ's svcctl rule misses, with a staged binary renamed over WMI.</Card>
</Cards>

## Using a lab plan

You can try a plan in your own isolated lab before Labs publishes its results. Each step describes the event you'd expect to see and the rule that should match it. If the rule stays quiet, check the event your machine recorded before changing a condition to fit a hand-written example.

Keep the recordings alongside the rule as true positives. That gives you a way to catch a regression. If a later edit causes the rule to miss an event you've seen on a real machine, the check in [Testing in CI](/docs/detection-as-code/testing#events-to-test-with) can block the merge before the change reaches the machines you're monitoring.

<Cards>
<Card href="/docs/testing#recorded-attacks" title="Recorded attacks">Why recorded attacks beat hand-written events as test data.</Card>
</Cards>
