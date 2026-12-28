var e=`---
icon: test
title: Advanced tradecraft
description: Break nation-state and infrastructure tradecraft into rules you can test, each with a lab plan for recording the telemetry.
badges: ["labs"]
---

Each page here follows a whole intrusion by a named actor or crew, from first access to the systems that run your estate, because the detections for each step only work when read together. The other [technique pages](/docs/deeper/clickfix) take one technique each.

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

You can run a lab plan yourself before the Labs results arrive. Each one lists the steps, the telemetry each step should write and the rule on the page that should fire. Record the events from your own lab. Put them next to the rule as true positives, and gate merges on them as [Testing in CI](/docs/detection-as-code/testing#events-to-test-with) shows.

<Cards>
<Card href="/docs/testing#recorded-attacks" title="Recorded attacks">Why recorded attacks beat hand-written events as test data.</Card>
</Cards>
`;export{e as default};
//# sourceMappingURL=advanced-XOZi0E1p.js.map