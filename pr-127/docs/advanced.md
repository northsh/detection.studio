# Advanced tradecraft

> Break nation-state and infrastructure tradecraft into rules you can test, each with a lab plan for recording the telemetry.

Source: https://detection.studio/docs/advanced

Where else could you catch an intrusion if you missed the first sign? Follow a named actor or crew from initial access to the systems that run your estate, looking for points where the evidence from one step helps you make sense of the next. The other [technique pages](https://detection.studio/docs/deeper/clickfix) cover one technique at a time.

> [!NOTE] Labs
> Until a page's lab has run, treat its test data as a sketch of what the logs should contain. A separate Labs project will run each plan in an isolated lab and publish the recordings here, so these pages get tested against real attack telemetry instead of hand-written samples.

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

You can test the rules before Labs publishes its results. Start with your own lab. Each step in the plan tells you which events to expect and which rule should fire. Save those events as true positives beside the rule so that CI can block a merge if the rule misses them, as shown in [Testing in CI](https://detection.studio/docs/detection-as-code/testing#events-to-test-with).

- [Recorded attacks](https://detection.studio/docs/testing#recorded-attacks): Why recorded attacks beat hand-written events as test data.
