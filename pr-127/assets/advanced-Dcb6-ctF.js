var e=`---
icon: test
title: Advanced tradecraft
description: Break nation-state and infrastructure tradecraft into rules you can test, each with a lab plan for recording the telemetry.
badges: ["labs"]
---

Where else could you catch an intrusion if you missed the first sign? Follow a named actor or crew from initial access to the systems that run your estate, looking for points where the evidence from one step helps you make sense of the next. The other [technique pages](/docs/deeper/clickfix) cover one technique at a time.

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

You can test the rules before Labs publishes its results. Start with your own lab. Each step in the plan tells you which events to expect and which rule should fire. Save those events as true positives beside the rule so that CI can block a merge if the rule misses them, as shown in [Testing in CI](/docs/detection-as-code/testing#events-to-test-with).

<Cards>
<Card href="/docs/testing#recorded-attacks" title="Recorded attacks">Why recorded attacks beat hand-written events as test data.</Card>
</Cards>
`;export{e as default};
//# sourceMappingURL=advanced-Dcb6-ctF.js.map