# Advanced techniques

> Break nation-state and infrastructure tradecraft into rules you can test, each with a lab plan for recording the telemetry.

Source: https://detection.studio/docs/advanced

The [Digging deeper](https://detection.studio/docs/deeper/clickfix) pages take one technique each. The pages here follow a whole intrusion by a named actor or crew, from first access to the systems that run your estate, because the rules that catch them only work when they're read together.

> [!NOTE] Labs
> A separate Labs project will run each plan in an isolated lab and publish the recorded events here, so the rules on these pages get tested against real attack telemetry instead of hand-written events. Until a page's lab has run, treat its test events as a sketch of what the logs should contain.

## Nation-state tradecraft

<Cards>
<Card title="Volt Typhoon living off the land" icon="shield" href="https://detection.studio/docs/advanced/volt-typhoon">Built-in tools on domain controllers and edge devices, caught by rare combinations per host and account.</Card>
<Card title="Midnight Blizzard and OAuth apps" icon="shield" href="https://detection.studio/docs/advanced/midnight-blizzard">A sprayed test tenant, an over-privileged legacy app, then mailbox reads over EWS.</Card>
<Card title="Kerberos delegation abuse" icon="shield" href="https://detection.studio/docs/advanced/delegation-abuse">New machine accounts, a written delegation attribute and S4U service tickets.</Card>
</Cards>

## Infrastructure takeover

<Cards>
<Card title="SCCM abuse" icon="windows" href="https://detection.studio/docs/advanced/sccm-abuse">Policy secrets, coerced client push and deployments used for lateral movement.</Card>
<Card title="ESXi ransomware" icon="windows" href="https://detection.studio/docs/advanced/esxi-ransomware">From a help desk call to vCenter, SSH on the hosts and every VM powered off.</Card>
</Cards>

## Red team research

<Cards>
<Card title="Service creation over ntsvcs" icon="target" href="https://detection.studio/docs/advanced/ntsvcs-lateral-movement">PsExec-style lateral movement through the pipe alias that SigmaHQ's svcctl rule misses, with a staged binary renamed over WMI.</Card>
</Cards>

## Using a lab plan

Each lab plan lists the steps, the telemetry each step should write and the rule on the page that should fire. You can run a plan yourself before the Labs results arrive. Record the events from your own lab, put them next to the rule as true positives, and gate merges on them as [Testing in CI](https://detection.studio/docs/ci#true-positives) shows. [Detection engineering in 2027](https://detection.studio/docs/principles/testing#recorded-attacks) explains why recorded attacks beat hand-written events as test data.
