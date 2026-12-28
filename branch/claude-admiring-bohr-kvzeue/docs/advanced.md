# Advanced tradecraft

> Break nation-state and infrastructure tradecraft into rules you can test, each with a lab plan for recording the telemetry.

Source: https://detection.studio/docs/advanced

The other [technique pages](https://detection.studio/docs/deeper/clickfix) take one technique each. The pages here follow a whole intrusion by a named actor or crew, from first access to the systems that run your estate, because the detections for each step only work when read together.

> [!NOTE] Labs
> A separate Labs project will run each plan in an isolated lab and publish the recordings here, so these pages get tested against real attack telemetry instead of hand-written samples. Until a page's lab has run, treat its test data as a sketch of what the logs should contain.

## Nation-state tradecraft

- [Volt Typhoon living off the land](https://detection.studio/docs/advanced/volt-typhoon): Built-in tools on domain controllers and edge devices, caught by rare combinations per host and account.
- [Midnight Blizzard and OAuth apps](https://detection.studio/docs/advanced/midnight-blizzard): A sprayed test tenant, an over-privileged legacy app, then mailbox reads over EWS.
- [Kerberos delegation abuse](https://detection.studio/docs/advanced/delegation-abuse): New machine accounts, a written delegation attribute and S4U service tickets.

## Infrastructure takeover

- [SCCM abuse](https://detection.studio/docs/advanced/sccm-abuse): Policy secrets, coerced client push and deployments used for lateral movement.
- [ESXi ransomware](https://detection.studio/docs/advanced/esxi-ransomware): From a help desk call to vCenter, SSH on the hosts and every VM powered off.

## Red team research

- [Service creation over ntsvcs](https://detection.studio/docs/advanced/ntsvcs-lateral-movement): PsExec-style lateral movement through the pipe alias that SigmaHQ's svcctl rule misses, with a staged binary renamed over WMI.

## Using a lab plan

Each lab plan lists the steps, the telemetry each step should write and the rule on the page that should fire. You can run a plan yourself before the Labs results arrive. Record the events from your own lab, put them next to the rule as true positives, and gate merges on them as [Testing in CI](https://detection.studio/docs/detection-as-code/testing#events-to-test-with) shows.

- [Recorded attacks](https://detection.studio/docs/testing#recorded-attacks): Why recorded attacks beat hand-written events as test data.
