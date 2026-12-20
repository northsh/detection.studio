# Unverified facts from the research round (2026-12-19)

The research agents could not open these sources from the cloud container, so each claim rests on a search summary, memory or a secondary source. The page sentences are phrased cautiously. Check each against the original and then delete its line.

## New page: okta

Files: sources/okta.md

- Log Streaming: two delivery attempts before Okta deactivates the stream, and no replay (help.okta.com was blocked, so this rests on a search summary; the sentence says 'Okta's help pages describe')
- Okta support-breach figures (134 customers, 28 Sep to 17 Oct 2023, 5 hijacked sessions) in the FIELD callout come from a search summary of sec.okta.com's root cause analysis. sec.okta.com was blocked
- Cross-tenant advisory details: help desks reset super admin MFA, the IdP was added for impersonation, and the suggested query eventType sw "system.idp.lifecycle" (search summary only)
- Admin session binding to the AS number, protected actions, and the support article suggesting user.session.access_admin_app (search summaries of sec.okta.com/protectingadminsessions and support.okta.com)
- ASD Blueprint requiring phishing-resistant MFA for privileged users (search summary of blueprint.asd.gov.au)
- Microsoft Sentinel content hub solution name 'Okta Single Sign-On' (the Azure-Sentinel Solutions folder exists, but its table names weren't checked)
- Splunk add-on sourcetype OktaIM2:log (taken from the existing saas-hunting page, not checked again)

## New page: ntp-hijacking

Files: deeper/ntp-hijacking.md

- No published in-the-wild case for T1547.003 or for rogue NTP repointing was found, so the page has no FIELD callout. It says ATT&CK lists no procedure examples, which was checked against mitre/cti.
- These rest on memory because learn.microsoft.com was blocked: the w32tm /config /manualpeerlist /syncfromflags:manual /update syntax, the W32Time Parameters NtpServer and Type values (NT5DS, NTP), the Policies\Microsoft\W32Time\Parameters GPO path, MaxPos/NegPhaseCorrection as a cap on how far one sync moves the clock, and the Kerberos five-minute default skew.
- The Linux paths also rest on memory: /etc/chrony.conf, /etc/chrony/chrony.conf, /etc/ntpsec/ntp.conf, /etc/systemd/timesyncd.conf, chrony's sources.d and conf.d drop-ins, and chronyc sources.
- The Timeroasting details come from search summaries only: unauthenticated MS-SNTP MACs derived from computer-account passwords, and the Secura whitepaper's authorship and content. The Secura, Huntress, Rapid7, Elastic docs, ATT&CK and Microsoft KB 884776 URLs were seen verbatim in search results but could not be opened (hosts blocked).
- The Elastic VMware Tools exclusion (msiexec.exe writing vmwTimeProvider.dll) was confirmed from elastic/detection-rules on raw.githubusercontent.com. The scottlundgren/w32time and Atomic Red Team URLs were confirmed with curl.

## New page: adcs-abuse

Files: deeper/adcs-abuse.md

- Symantec LockFile/PetitPotam report (www.security.com URL and the August 2021 claim) seen only in search results; host blocked, so no FIELD callout
- specterops.io/research/certified-pre-owned/ URL seen only in search results (specterops.io and medium.com blocked); ESC1/ESC8 conditions verified via the PSPKIAudit README instead
- KB5005413 contents (EPA, require HTTPS) and KB5014754 Kdcsvc events 39 and 41 rest on search summaries (support.microsoft.com and msrc.microsoft.com not opened)
- Certify leaving the 4887 Attributes field empty (the sample event shows ""). PSPKIAudit confirms Certify puts the SAN in the CSR extension, but the exact Attributes value is assumed
- PreAuthType 16 = PKINIT (PA-PK-AS-REQ) in event 4768, from memory and RFC 4556
- That Windows Hello for Business sign-ins also produce PKINIT 4768 events, phrased cautiously
- The attacker.mitre.org T1649 link was not opened (host blocked). The T1649 tag comes from the SigmaHQ rules

## New page: shadow-credentials

Files: deeper/shadow-credentials.md

- %%14675 as the 5136 OperationType code for 'Value Deleted' (only %%14674 'Value Added' is confirmed, from a SigmaHQ rule comment); the events use it for Certipy's restore step
- Whether a Certipy restore (LDAP replace) logs a 5136 'Value Deleted' for the removed key
- Event 4768 certificate fields (CertIssuerName, CertThumbprint) being populated for key trust / shadow credential PKINIT logons, and what issuer a self-signed Whisker cert shows there (search summaries only; the hunting tip is phrased conditionally)
- Computers can self-write msDS-KeyCredentialLink only when no key exists (Metasploit snippet in search only; page says only that relay can add a credential to the computer's own object, per FalconForce)
- AD FS service account as a legitimate writer for on-prem key trust (from SigmaHQ falsepositives text only)
- SpecterOps blog URL and Unit 42 URL were taken verbatim from search results; neither page could be opened (hosts blocked)
- No verified in-the-wild incident report found, so the page has no FIELD callout
- BloodHound edge name AddKeyCredentialLink (from search result URL only)

## New page: coercion

Files: deeper/coercion.md

- Symantec LockFile report details (Exchange entry, PetitPotam, SYSVOL drop, August 2021). security.com was blocked, so these rest on search summaries. The URL appeared verbatim in the results
- CVE-2021-36942 (August 2021) blocking the anonymous EFSRPC call. The page phrases this as 'is reported to'
- KB5005413 content (EPA, HTTPS on web enrollment). support.microsoft.com was blocked
- SpecterOps Certified Pre-Owned recommending removal of the web enrollment role. Seen in search summaries only
- Microsoft techcommunity (PetitPotam and DFSCoerce MDI posts) and the Akamai RPC filter guide. These URLs appeared verbatim in search results but could not be opened
- That only permit RPC filters can carry audit=enable, and that RPC audit events go to the Security log (event 5712). This comes from search summaries and the RPCFilterManager page. 5712 is not named on the page
- That IIS on the CA logs a relayed NTLM logon as 4624 type 3 for DC01$ with the relay host's IpAddress. This rests on memory
- That domain controllers rarely start SMB sessions to workstations or authenticate to member servers with NTLM. These are general claims, not sourced

## New page: device-code-phishing

Files: deeper/device-code-phishing.md

- Volexity post (volexity.com blocked): URL and content seen only in search results, cited cautiously
- Proofpoint 'Access granted' post (proofpoint.com blocked): late-2025 financially motivated actors and kits rest on a search summary
- Sentinel's OriginalTransferMethod column value 'deviceCodeFlow' comes from the Graph enum and a community KQL query, not a Log Analytics sample
- Advice to delete the rogue device before revokeSignInSessions comes from Elastic's rule triage guide
- That Sentinel writes the broker refresh to AADNonInteractiveUserSignInLogs and that the default Sigma signinlogs mapping covers only SigninLogs
- T1098.005 named as Device Registration, from memory

## New page: clickfix

Files: deeper/clickfix.md

- Proofpoint ClickFix security brief and 'Around the world in 90 days' URLs and content (proofpoint.com blocked; URLs seen verbatim in search results only; North Korea/Iran/Russia actors claim from search summaries)
- mr.d0x FileFix post (mrd0x.com blocked): June 2025 date, Ctrl+L instruction, padding and # decoy path rest on search summaries; URL taken from SigmaHQ rule references
- Check Point FileFix, Expel cache smuggling, Zscaler COLDRIVER BAITSWITCH/SIMPLEFIX and JohnHammond/recaptcha-phish URLs were not opened; taken verbatim from SigmaHQ rule references
- ATT&CK T1204.004 name 'Malicious Copy and Paste' and the attack.mitre.org URL (blocked; tag confirmed only via SigmaHQ rules)
- Browser (chrome/msedge/firefox) as parent of a command pasted into an upload dialog rests on the SigmaHQ FileFix rule, not a vendor write-up
- Lures that open Windows Terminal or PowerShell first leave no RunMRU value: inferred from Microsoft's description of the variant
- Group Policy name for removing the Run dialog is not named on the page; Microsoft's blog only says to disable it via Group Policy

## New page: com-hijacking

Files: deeper/com-hijacking.md

- ESET WinRAR CVE-2025-8088 write-up: the shortcut setting a per-user InprocServer32 to %TEMP%\msedge.dll is from a search summary only. The URL and the msedge.dll filename are confirmed in ESET's malware-ioc GitHub repository. The CLSID was left out
- The Kaspersky ForumTroll reference card title 'ForumTroll and Dante spyware' is paraphrased. The URL is confirmed from a search result and the SigmaHQ rule
- SpecterOps 'Revisiting COM Hijacking' and the VirusTotal 2024 blog URLs come from search results. Neither page could be opened (host blocked)
- The bohops Part 2 content (ScriptletURL as a key under the CLSID, fetched by scrobj.dll) rests on a search summary and on SigmaHQ and Elastic rule descriptions
- UsrClass.dat loading as HKEY_USERS\<SID>_Classes, and Sysmon logging HKCU\Software\Classes writes as HKU\<SID>_Classes, rest on memory plus the path examples in SigmaHQ rule comments
- Finding hijackable CLSIDs with Process Monitor NAME NOT FOUND lookups is from general tradecraft and search summaries
- The filter file's paths (OneDrive, OneDriveSetup, classic Teams, per-user Chrome) and the OneDrive and Teams CLSIDs in the test events are illustrative. The noisy process names are confirmed from Elastic's rule
- Microsoft Knotweed blog URL and title come from the SigmaHQ rule's references and were not opened

## New page: edr-silencing

Files: deeper/edr-silencing.md

- Trend Micro (2024): threat actors attempting to use EDRSilencer, and adding missing binaries made the tested EDR stop sending logs. Seen only in search summaries, as trendmicro.com is blocked. October 2024 comes from the /24/j/ URL path.
- Huntress 'Silencing the EDR Silencers' is cited as a reference card only. The host is blocked and its content was seen only in a search summary.
- 5447 audit subcategory: Microsoft (search summary) files it under Other Policy Change Events, while SigmaHQ names Filtering Platform Policy Change. The page tells you to enable both.
- The 'ALE Connect v6 Layer' display name was inferred from the v4 sample. The rule uses startswith 'ALE Connect v'.
- The rendered strings 'Add', 'Block' and 'Permit' as collector output (the Splunk detection accepts Add and Block). The meaning of %%16388 is not used.
- That netsh wfp show filters writes filters.xml to the current folder.
- That 5157 failure auditing also logs every dropped inbound connection (volume claim).
- MDSec Nighthawk 0.2.6 and Microsoft learn.microsoft.com links were taken verbatim from opened files and search results, not opened.

## New page: inbox-rules

Files: deeper/inbox-rules.md

- UpdateInboxRules as the audit operation for Outlook desktop rule changes (search summaries only; the page tells readers to confirm it in their tenant, and SigmaHQ's rule matches it)
- Compass Security 2018 hidden inbox rules via blanked MAPI properties, and Get-InboxRule -IncludeHidden now listing them (search summaries only; blog.compass-security.com blocked)
- The outbound spam policy default 'Automatic - System-controlled' equals Off (search summary; learn.microsoft.com and techcommunity blocked). The reference URL learn.microsoft.com/en-us/defender-office-365/outbound-spam-policies-external-email-forwarding was shown verbatim in search results but not opened
- RecordType 1 named ExchangeAdmin (RecordType 1 confirmed from Splunk attack_data sample, the name rests on memory)
- DeliverToMailboxAndForward as a Set-Mailbox parameter appearing in audit Parameters (memory, used only in an example event)
- Red Canary email hiding rules report (redcanary.com blocked); the page credits Red Canary only through mbabinski's rule files

## New page: golden-saml

Files: deeper/golden-saml.md

- The learn.microsoft.com URLs for 'Monitor changes to federation configuration' and 'AD FS troubleshooting, events and logging' were built from the MicrosoftDocs repo paths. I read the content from raw.githubusercontent.com, but the learn host is blocked here.
- The ASD 'Detecting and mitigating Active Directory compromises' URL comes from search results only. cyber.gov.au and media.defense.gov are blocked, so the ASD Golden SAML event list (70, 1007, 1200, 1202) is only confirmed through a mirror.
- Event 1007 (certificate exported) was left out of the page because I couldn't confirm its log channel.
- Format of the 4662 Properties field for a thumbnailPhoto read (%%7684 followed by the attribute and class GUIDs) is approximated in the test events.
- CyberArk naming the technique 'Golden SAML' is backed only by ATT&CK's citation, because cyberark.com is blocked. ADFSDump and Export-AADIntADFSCertificates being the usual tools is from memory.
- That the AD FS service usually runs as a gMSA, and that the audit ACE is set in ADSI Edit, are from memory.
- That Sigma correlations can't express an absent event (the reason the no-issuance hunt is a SIEM join) is my reading of the spec.

## New page: dll-sideloading

Files: deeper/dll-sideloading.md

- The DFIR Report Bumblebee/Akira 2025 details (staged consent.exe beside msimg32.dll) come from search summaries only; thedfirreport.com is blocked. The page says 'Search summaries of that report say' and the card URL is copied from a search result.
- DeviceFileCertificateInfo fields (IsSigned, SHA1 join key, kind=leftouter advice) and the learn.microsoft.com URL rest on search results; the raw MicrosoftDocs copy was not found.
- The DeviceImageLoadEvents 'no signature column' claim rests on the microsoft_xdr pipeline rejecting Signed, not on Microsoft's schema page.
- attack.mitre.org/techniques/T1574/001/ was not opened; the revocation of T1574.002 into T1574.001 and the name 'DLL' were confirmed from mitre/cti enterprise-attack.json.
- learn.microsoft.com Sysmon URL was not opened directly; its content (event 7 off by default, volume warning) was verified from MicrosoftDocs/sysinternals on raw.githubusercontent.com.

## Batch deeper 1

Files: deeper/office-child-processes.md, deeper/remote-services.md, deeper/honeytokens.md, deeper/cloudtrail-stopped.md, deeper/hallucinations.md

- Truffle Security canaries page (trufflesecurity.com/canaries): the claim that TruffleHog decodes the AWS account ID offline and flags canarytokens.org keys rests only on a search summary. The host is blocked here (honeytokens tip).
- Proofpoint post-macro world, Synacktiv traces of remote command execution, Intel 471 PsExec case study and Datadog non-production endpoints: these cards use URLs shown verbatim in search results, but the pages were not opened because the hosts are blocked or were not fetched.
- GuardDuty findings reaching you through EventBridge or Security Hub (cloudtrail-stopped tip) comes from memory. Datadog confirms only the IAMUser/CloudTrailLoggingDisabled finding.
- CVE-2017-11882 running inside EQNEDT32.EXE comes from general knowledge. The SigmaHQ rules only list eqnedt32 as a parent and as a network source.
- APT28 using PROMPTSTEAL in Ukraine comes from a search summary. The GTIG page I fetched confirms the APT28 attribution, LAMEHUG, the Hugging Face API, Qwen2.5-Coder, C:\Programdata\info and thinking_robot_log.txt.

## Batch deeper 2

Files: deeper/iso-lnk-delivery.md, deeper/wmi-execution.md, deeper/secrets-sweeps.md, deeper/kubernetes-exec.md

- Graham Helton nodes/proxy research (grahamhelton.com was blocked, so only search summaries were available): that GET on nodes/proxy is enough to run commands, and that a direct kubelet connection on port 10250 leaves no exec record in the audit log. The kubernetes-exec page words this cautiously as 'reports', and the card URL appeared verbatim in search results.
- That kubectl sends one command= parameter per argument and that requestURI is often URL-encoded. This rests on SigmaHQ's enumeration rule, which lists encoded and plain forms, plus memory.
- The SigmaHQ 'Kubernetes Potential Enumeration Activity' rule matches responseStatus.code 'ALLOW', which looks wrong for a raw audit log. The table flags it.

## Batch deeper 3

Files: deeper/encoded.md, deeper/pass-the-hash.md, deeper/metadata-credentials.md, deeper/iam-persistence.md

- pass-the-hash.md: SpecterOps 'Pass-the-Hash Is Dead: Long Live LocalAccountTokenFilterPolicy' card. The title and URL appear verbatim in search results, but specterops.io and posts.specterops.io are blocked, so the page makes no claim from it.
- metadata-credentials.md: the meaning of ec2RoleDelivery '1.0' (IMDSv1). Only a search summary of the AWS Security Blog says this, because aws.amazon.com is blocked. The page only says 'any other value than 2.0'.
- iam-persistence.md: the Stratus Red Team card points to the GitHub doc source I opened (DataDog/stratus-red-team docs/...iam-backdoor-user.md), not the stratus-red-team.cloud site.
- iam-persistence.md: adding AddUserToGroup on admin groups is my inference. Datadog's post names AttachUserPolicy and AttachGroupPolicy.

## Batch deeper 4

Files: deeper/windash.md, deeper/rdp-tunnelling.md, deeper/ldap-recon.md, deeper/mfa-fatigue.md

- Wietze Beukema blog URL https://www.wietzebeukema.nl/blog/bypassing-detections-with-command-line-obfuscation (search result only, host blocked)
- argfuscator.net card (URL taken from the Invoke-ArgFuscator README, not opened)
- The DFIR Report Bumblebee/AdaptixC2/Akira URL (2025-08-05, search result only, host blocked)
- Huntress 'From Code to Coverage' Part 5B and Part 6 URLs and titles (search results only, host blocked)
- Unit 42 LDAP-based attacks URL and title (search result only)
- Okta Security 'Everything is Yes' at sec.okta.com/everythingisyes (search result only, host blocked)
- ServiceNow Security Lab number-challenge phishing post and CISA number-matching fact sheet URLs (search results only)
- mdecrevoisier ngrok rule's '::%' address prefix rests only on that rule's comment

## Batch deeper 5

Files: deeper/lolbin-downloads.md, deeper/named-pipes.md, deeper/log-tampering.md, deeper/saas-hunting.md

- sec.okta.com, labs.withsecure.com, ired.team, obsidiansecurity.com, unit42, engineering.statefarm.com and redcanary.com could not be fetched (DNS blocked); their reference-card URLs come verbatim from search results only
- named-pipes: State Farm write-up says the PSHost pipe name carries the host's process ID and name (search summary only, phrased as 'reports')
- named-pipes: Winsock2\CatalogChangeListener-###-0 being a real Windows pipe name (inferred from the threatexpress profile and the SigmaHQ rule design)
- log-tampering: Phant0m produces no 1100 event (inferred from the service staying up)
- lolbin-downloads: a renamed certutil.exe still sends the 'CertUtil URL Agent' user agent (inference, phrased with 'should')

## Batch deeper 6

Files: deeper/obfuscation.md, deeper/uac-bypass.md, deeper/time-tampering.md, deeper/oauth-consent.md

- Red Canary windows-command-shell and obfuscated-files-information URLs: seen verbatim in search results only (redcanary.com blocked). The eight-character threshold comes from the mbabinski rule file, which was read
- DEVCORE WorstFit (obfuscation.md): devco.re was blocked. The best-fit claims and the CVE-2024-4577 link rest on search summaries, and the sentence is phrased as 'reports'
- Elastic Security Labs UAC bypass article URL: search result only (elastic.co blocked). The tips cite the elastic/protections-artifacts rule files, which were cloned and read
- w32tm /config /manualpeerlist (time-tampering.md): from search summaries of the Microsoft Windows Time service page. learn.microsoft.com was blocked
- ConsentFix (oauth-consent.md): pushsecurity.com, blog.nviso.eu and bleepingcomputer were blocked. The mechanism (Azure CLI first-party app, localhost URL carrying the auth code, no consent event) rests on search summaries. The hunting advice on the sign-in log is our own suggestion

## Batch deeper 7

Files: deeper/renamed.md, deeper/accessibility-features.md, deeper/silent-hosts.md, deeper/cron-persistence.md

- Praetorian Brutus post (praetorian.com blocked): that Brutus checks RDP logon screens for sticky keys backdoors and found them on about 1 in 1,000 internet-exposed RDP servers. Search summary only, phrased as 'Praetorian's write-up reports'.
- Datadog RedisRaider: the short key expiry (120 s TTL) rests on a search summary. The page phrases it as 'Datadog's report says'.
- Reference card URLs seen only in search results or in a README, not opened (hosts blocked): Red Canary Rename System Utilities, MITRE DET0005, Trend Micro EDRSilencer, MDSec Nighthawk 0.2.6 (linked from the EDRSilencer README), Alert Logic sticky keys article, Elastic Security Labs primer and sequel on Linux persistence, Datadog RedisRaider.
- accessibility-features: inferred from Elastic's rule, which accepts a Utilman.exe parent, that tools started from the Ease of Access menu run as children of utilman.exe.
- cron-persistence: the definition of a systemd generator as a program systemd runs at boot to write units comes from memory of the systemd docs.

## Batch deeper 8

Files: deeper/masquerading.md, deeper/spraying.md, deeper/defender-tampering.md, deeper/ssh-keys.md

- BleepingComputer 'Bypassing Windows 10 UAC with mock folders and DLL hijacking' card (masquerading): host blocked, URL and title seen only in search results. The mock-folder tip itself rests on the SigmaHQ TrustedPath rule text.
- Entra sign-in logs carry the lockout code in ResultType as 50053 (spraying): the doc I opened says AADSTS50053. The field name comes from SigmaHQ's Account Lockout rule, not from Microsoft docs.
- Kerberos 4771 Status 0x18 as the wrong-password code (spraying): this comes from a comment in a SigmaHQ rule, not from Microsoft docs.
- Event 5013 meaning and the settings it records (defender-tampering): this comes from SigmaHQ rule comments, because the Microsoft defender-docs raw paths returned 404.
- The claim that the SigmaHQ rule set has no host rule for authorized_keys (ssh-keys) covers only the local corpus clones.

## Batch deeper 9

Files: deeper/kerberoasting.md, deeper/byovd.md, deeper/lineage.md, deeper/reverse-shells.md

- TrustedSec Orpheus blog (trustedsec.com blocked): the claim that earlier Kerberoast detections keyed on one Ticket Options value comes from a search summary only. The Orpheus GitHub README was opened and confirms it changes the KDC options and the encryption type
- Rubeus /nopreauth: the page says not to count on a 4769 for this path. That is inferred from the README's 'sending AS-REQ's' and was not confirmed in a DC event
- Check Point Research Truesight.sys (research.checkpoint.com, blog.checkpoint.com and virusbulletin.com all blocked): the 2,500+ builds, version 2.0.2, the exemption for drivers signed before 29 July 2015 and Microsoft's December 2024 blocklist update all rest on search summaries
- Microsoft Defender Experts techcommunity article on vulnerable driver attacks: the reference card URL comes from a search result; the page could not be opened (host blocked)
- GSocket tip: the inference that gs-netcat holds the relay connection, so a bash network_connection rule stays quiet, is not stated in Microsoft's post
- lineage: 'auditd records a ppid but no parent path' rests on memory of the auditd SYSCALL record format
- Microsoft Beyond RC4 post: the exact XML field names for the new 4768/4769 fields were not seen, so the page names them only in prose
- Microsoft's web shell hunting query excludes 'C# and VB compilers'. The names csc.exe and vbc.exe are my mapping, not a quote

## Batch deeper 10

Files: deeper/run-keys.md, deeper/asrep-roasting.md, deeper/shadow-copies.md, deeper/ld-preload.md

- Semperis 'New Attack Paths? AS Requested Service Tickets' (semperis.com blocked): the URL and title come from search results, and so do Charlie Clark as author and 2022 as the date. Its claim that only the account name and a target list are needed also rests on search summaries; the Rubeus README backs the /nopreauth and 4768 parts.
- Which ServiceName event 4768 carries for a Rubeus /nopreauth AS-REQ for an SPN. The asrep-roasting page tells readers to test this in a lab instead of asserting it.
- Symbiote hooking execve to hide from ldd (ld-preload, 'Checking a suspect host'): rests on search summaries of the BlackBerry/Intezer report, as blogs.blackberry.com was blocked.
- Card URLs taken verbatim from search results but not opened: labs.jumpsec.com RunOnce post, compass-security.com Kerberos part 3 PDF, blogs.vmware.com shadow-deletion post, blogs.blackberry.com Symbiote post. The Intezer OrBit URL and Fortinet 'Stomping Shadow Copies' URL come from opened Elastic rules. The Trend Micro AvosLocker and Fortinet Diavol URLs come from mitre/cti.
- The ld-preload page suggests the glibc loader path /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 as an auditd watch target. The path comes from Elastic's rule, but whether auditd follows a symlinked /lib64 path was not checked.

## Batch deeper 11

Files: deeper/scheduled-tasks.md, deeper/dcsync.md, deeper/egress.md, deeper/container-escape.md

- Container escape page, CVE-2022-0492 tip: the claim that ordinary workloads never write a cgroup release_agent file is reasoning, not sourced. The CVE record I opened gives only the kernel description
- Container escape page: `-w /proc/self/fd/` as a docker run trigger for CVE-2024-21626 is inferred. The GHSA says `process.cwd` and `runc exec --cwd`
- Container escape cards link to github.com blob pages for the GHSA and CVE JSON. I opened the raw.githubusercontent.com copies because github.com returns 403 from the shell
- Card 'jsecurity101: MS-DRSR in MSRPC-to-ATT&CK' was opened through raw.githubusercontent.com, not through the github.com URL it cites
- unit42.paloaltonetworks.com, snyk.io, blog.fox-it.com, simondotsh.com, adsecurity.org, redcanary.com and datatracker.ietf.org are blocked in this session, so I used none of them

## Batch deeper 12

Files: deeper/bits-jobs.md, deeper/hive-dumps.md, deeper/dns-tunnelling.md, deeper/machine-speed.md

- hive-dumps: 'Event 5145 comes from the Detailed File Share audit subcategory' is from memory. The MicrosoftDocs raw path I tried returned nothing.
- dns-tunnelling: the DNS blog posts from Unit 42, Talos and Infoblox were blocked, so the new cards point at the iodine and dnscat2 docs on GitHub instead.
- machine-speed: the Palisade README confirms that hidden ANSI text in recon command output is a working trap. The /etc/motd canary is an extension of that idea and has not been tested. arxiv and lesswrong were blocked, so the paper's timing threshold is not cited.

## Batch deeper 13

Files: deeper/wmi-subscriptions.md, deeper/ntds.md, deeper/identity-grouping.md, deeper/agent-banners.md

- ESENT event 325 meaning ('new database created') rests on the SigmaHQ rule comment only. learn.microsoft.com and the HTB, Semperis and Trellix write-ups were blocked.
- wbemcons.dll and scrcons.exe DLL-load behaviour rests on the SigmaHQ image_load rules, not on a Microsoft source.
- The GTIG November 2026 tracker came through WebFetch. Its quotes ('trade stealth for velocity', 'recognizable identifiers', CyberStrikeAI, HexStrike AI, PentAGI, and credentials reused from many IPs sharing one User-Agent) were not cross-checked.
- These hosts were blocked, so their posts could not be cited: sysdig.com, elastic.co, sans.org, semperis.com, hackthebox.com, thedfirreport.com, trellix.com, unit42.paloaltonetworks.com, blackhat.com, darkoperator.com.

## Batch guides 1

Files: index.md, first-rule.md, why/index.md, sources/index.md, late-events.md, pipelines/index.md, pipelines/filters.md

- ASD's ACSC and partners: Best practices for event logging and threat detection card (cisa.gov URL seen verbatim in search only, cyber.gov.au and ic3.gov blocked)
- ASD's ACSC: Windows event logging and forwarding card (cyber.gov.au URL from search results only)
- Palantir: Windows Event Forwarding for network defense card (medium.com URL from search results only)
- Microsoft Tech Community: Handling ingestion delay in Azure Sentinel scheduled alert rules (2021) card (URL from search results only)
- Panther: Your guide to the Sigma rules open standard card (URL from search results only, content not opened)
- hack.lu 2024 pretalx talk card (URL from search results only)
- SigmaHQ Medium post on processing pipelines: URL taken from Thomas Patzke's gist, the post itself was not opened (medium.com blocked)

## Batch guides 2

Files: method/index.md, method/coverage.md, method/baselines.md, method/weak-signals.md, method/anomaly-scoring.md, packs/index.md, packs/managing.md, ci/index.md

- specterops.io Capability Abstraction URL (card) seen in search results only, host blocked
- cyber.gov.au ASD best practices event logging URL (card) from search results only; host blocked
- Splunk PEAK baseline hunting claim (group similar systems, baseline each group) from search summary only; splunk.com blocked
- Splunk RBA blog and Lantern URLs (cards) from search results only
- Elastic building-block docs URL and Elastic DaC blog URLs (cards) from search results; facts in the tip verified via elastic/docs-content raw
- Active Countermeasures jitter post: the claim that jitter around 60s averages to about 60 connections per hour rests on search summary
- Nextron 'How to Write Sigma Rules' URL from search results only

## Batch guides 3

Files: splunk/index.md, splunk/tuning.md, elastic/index.md, elastic/tuning.md, defender/index.md, sentinel/index.md

- Splunk blog 'Schedule windows vs. skewing' prefers schedule_window (search summary only; splunk.com blocked). The allow_skew facts come from the savedsearches.conf.spec I opened
- Splunk 'Are you skipping? Please read' card URL and title come from search results only
- ASD's ACSC 'Best practices for event logging and threat detection' card (cyber.gov.au blocked). Only the link is cited, with no facts from it
- FalconForce MDE internals 0x02 (medium.com blocked): the claim that audit policy gaps leave MDE telemetry missing and that the post shares a check script rests on a search summary
- Microsoft Learn FileProfile() and transformation-filter-split pages (learn.microsoft.com blocked). FileProfile usage and the Sentinel limitation are confirmed only through Bert-Jan Pals' repository
- NVISO Sentinel cost blog part 2 and the Elastic Security Labs posts (AI ES|QL rule creation, curl/wget COMPLETION triage): URLs come from search results. The card titles are paraphrased
- Attribution of reprise99/Sentinel-Queries to Matt Zorich comes from memory. The LICENSE says only 'reprise99'
- Elastic nested exception tip: the claim that flat conditions can each match a different array entry is inferred from Elasticsearch nested semantics. The docs say only that nesting is required

## Batch guides 4

Files: crowdstrike/index.md, secops/index.md, sentinelone/index.md, loki/index.md, datalake/index.md, sqlite/index.md, edge/cloudflare.md

- CrowdStrike: ContextProcessId equals TargetProcessId and the KB join with field=TargetProcessId, key=ContextProcessId (search summary of library.humio.com only); research.splunk.com ProcessRollup2 card URL from search
- SecOps: reference list 'in' limits (10 overall, 5 regex, 5 cidr) and translation disagreement, from search summary; docs.cloud.google.com URLs from search results
- SentinelOne: both sentinelone.com blog card URLs from search results only; 'PowerQuery search in the console' UI naming not confirmed
- Datalake: Security Lake 2.0 partitions time_dt/region/accountid and 1.0 eventDay YYYYMMDD, from search summary of AWS docs; AWS blog and ASD publication URLs from search results
- SQLite: ->> operator version (3.38+) not stated, tested only on 3.53.1; SANS ISC and WithSecure card URLs from search results
- Cloudflare: blog.cloudflare.com Log4j card URLs from search results (blog host blocked)

## Source pages and illustrations (2026-12-19)

### src/docs/pages/deeper/inbox-rules.md, src/docs/pages/deeper/log-tampering.md, src/docs/pages/deeper/edr-silencing.md

- filters.xml element layout from netsh wfp show filters (displayData/name, flags numItems, layerKey FWPM_LAYER_ALE_AUTH_CONNECT_V4, conditionValue asString, FWP_ACTION_BLOCK) rests on memory
- netsh output line 'Data collection successful; output = filters.xml' rests on memory
- Event Viewer 1102 rendering (Source Eventlog, Task Category Log clear, User N/A) rests on memory

### src/docs/pages/deeper/iso-lnk-delivery.md, src/docs/pages/deeper/dll-sideloading.md, src/docs/pages/deeper/com-hijacking.md, src/docs/pages/deeper/run-keys.md

- com-hijacking image: the HKLM InprocServer32 of CLSID {B5F8350B-0548-48B1-A6EE-88BD00B4A5E7} shown as REG_EXPAND_SZ %SystemRoot%\System32\oleacc.dll with ThreadingModel Both (from memory)
- iso-lnk-delivery image: the shortcut's Start in field is shown blank and Run as Minimized; the page does not state either
- dll-sideloading image: file sizes, timestamps and the tab list of the DLL Properties dialog are illustrative

### src/docs/pages/deeper/clickfix.md, src/docs/pages/deeper/device-code-phishing.md, src/docs/pages/deeper/mfa-fatigue.md, src/docs/pages/deeper/oauth-consent.md

- Entra device code confirmation wording 'Are you trying to sign in to <app>? Only continue if you downloaded the app from a store or website that you trust.' is from memory
- Consent prompt wording ('Permissions requested', 'This app would like to', scope descriptions such as 'Maintain access to data you have given it access to') is from memory
- Okta Verify push text 'Did you just try to sign in?' and the location line are approximations from memory
- Run dialog scrolling to the end of pasted text so only the lure comment shows is from memory

### src/docs/pages/sources/github.md

- The 'Common rule failures' broken rule is SigmaHQ github_push_protection_disabled.yml detection verbatim; the fix adds repository_secret_scanning_push_protection.disable and the two bypass_list.add actions (names from github/docs enterprise.json)
- CIS: a GitHub benchmark exists under CIS Software Supply Chain Security (search summary says current version 1.2.0); the page claims only that it covers most listed controls, not checked against the PDF
- tj-actions: NVD CVE text ('before 46 allows remote attackers to discover secrets by reading actions logs') seen in search results only; the March 2025 date and the 'moved tag' wording rest on SecurityWeek/SentinelOne summaries
- Elastic field names github.hashed_token, github.programmatic_access_type, github.repo, github.visibility, github.previous_visibility are assumed to pass through unrenamed (only renames checked in the ingest pipeline)
- Bot actors appear as 'name[bot]' in the actor field (from memory)
- Splunk add-on sourcetype not named on the page on purpose (not verified)
- The ACSC/ASD has no GitHub-specific guidance cited; the hardening table rests on GitHub docs

### src/docs/pages/sources/entra-id.md

- Microsoft docs list CA activities with capitals ('Update Conditional Access policy'). The page uses SigmaHQ's lowercase form, which matches without case on Splunk, ES|QL to_lower and Kusto in~. Not checked against a live tenant
- SessionId staying the same across interactive and non-interactive sign-ins in one session (from memory)
- Splunk Microsoft Cloud Services add-on reading Entra logs from Event Hubs. Only the sourcetype azure:monitor:aad was confirmed, in splunk/security_content
- Elastic data stream names logs-azure.auditlogs-* and logs-azure.signinlogs-* follow the naming convention. Field names were checked in fields.yml
- 'Update authorization policy' covering consent, app registration and guest settings, and the PermissionGrantPolicyIdsAssignedToDefaultUserRole property name (from memory)
- Conditional Access report-only state value enabledForReportingButNotEnforced appearing in modifiedProperties (from memory)
- ASD Blueprint Conditional Access design page: seen only in search results (blueprint.asd.gov.au is blocked). Cited but not quoted
- ResultType 50126 as the invalid-password error (from memory)
- Defender XDR advanced hunting retention and table details were not fetched (defender-docs raw paths 404). The page links to /docs/sentinel instead

### src/docs/pages/sources/aws.md

- CloudTrail prices ($2.00 per 100,000 extra management event copies, $0.10 per 100,000 data events) came only from search summaries, so the page doesn't quote the figures. The pricing link in the references wasn't opened (aws.amazon.com is blocked).
- The event names PutAccountPublicAccessBlock and DeleteAccountPublicAccessBlock come from search summaries of the AWS S3 docs and Datadog. DeleteBucketPublicAccessBlock is inferred from SigmaHQ's PutBucketPublicAccessBlock naming. The requestParameters shape for the account-level put is assumed to match the bucket-level one.
- Security Hub FSBP control mappings other than EC2.8 (CloudTrail, GuardDuty, root, S3 Block Public Access, Config) and the CIS mappings (90-day key rotation, flow logs) are from memory. The page names the standards but no control numbers, apart from EC2.8.
- ModifyInstanceMetadataOptions with HttpTokens set to optional: the API semantics are from search summaries. The exact CloudTrail field path was not seen.
- These CloudTrail event names are from memory: DisassociateFromAdministratorAccount, DeleteResolverQueryLogConfig, DisassociateResolverQueryLogConfig, ModifyInstanceMetadataDefaults, DeactivateMFADevice, and Organizations DetachPolicy/UpdatePolicy/DeletePolicy/LeaveOrganization.
- Collectors per SIEM (Splunk Add-on for AWS SQS-based S3 input, the Sentinel 'Amazon Web Services S3' connector name), GuardDuty billing by log volume, Config billing per configuration item, CloudTrail Lake billing, and the AKIA/ASIA key prefixes are from memory.
- The ASD event logging recommendation (log control plane operations, including reads, writes, admin changes and sign-ins) comes from a search summary. cyber.gov.au is blocked.
- Live blocks have not been run in the rsigma evaluator. The events use JSON booleans against YAML `false` values, and errorCode|exists. Check them with docs-check.cjs.

### src/docs/pages/sources/google-workspace.md

- Retention of about six months for most audit events, and Admin near real time with OAuth up to a few hours: seen only in search summaries of knowledge.workspace.google.com/admin/reports/data-retention-and-lag-times (the host is blocked here)
- Which logs reach Cloud Logging when you share data with Google Cloud (Admin, Enterprise Groups, Login, OAuth Token and SAML), and how long they are kept: from search summaries only. The same list appears in the CISA SCuBA 14.1 text
- BigQuery export available only on some Workspace editions: from memory, and stated vaguely on the page
- _SEED_ADMIN_ROLE as the super admin role name: from search summaries of Google's Directory API manage-roles guide and of Datadog's rule. The Datadog link cited is the /ja/ URL seen in search
- The claim that role assignment in the Admin console writes ASSIGN_ROLE: inferred from Elastic's and Datadog's rules, not from Google's docs
- The protoPayload.metadata.event.eventName shape for Cloud Logging copies of Workspace logs: taken from SigmaHQ's rule text only
- Splunk add-on sourcetypes beyond gws:reports:login
- No ASD/ACSC or CIS guidance specific to Google Workspace was opened, so the hardening table cites CISA SCuBA (ScubaGoggles baselines, verified) only

## Hardening guides sections (2026-12-19)

- okta: every card and bullet URL came from search results (stigviewer, sec.okta.com, help.okta.com, cisa.gov, cyber.trackr.live), none opened. The STIG's 2025 date, version 1.1 adding network and non-human identity checks, V-273187's 15-minute idle time and the 3-in-15-minutes lockout rest on search summaries.
- entra-id: the three blueprint.asd.gov.au URLs and cisecurity.org/benchmark/microsoft_365 from search results. CIS's Entra admin center section, and "Assignment required" on the Graph CLI and Azure PowerShell apps, from memory.
- google-workspace: knowledge.workspace.google.com, cisecurity.org and both developers.google.com links from search results only. Only the SCuBA file was opened.
- github: the CIS supply chain benchmark page and its five-section structure from a search summary.
- aws: docs.aws.amazon.com, cisecurity.org and cyber.gov.au URLs from search results. Only the SRA README was opened.

## Methodology merge and Advanced pages (2026-12-19)

### method/start.md

- The Red Canary 2026 report URL comes from search results only (redcanary.com is blocked).
- The SpecterOps "Detection Spectrum" and "Detection in Depth" URLs come from search results only.
- The Detection Engineering Weekly substack URL comes from search results only.
- The claim that most intrusions start with a stolen session or phished login rests on memory.
- The rule counts, tier numbers and retirement thresholds are my opinions.

### method/index.md

- Splunk's PEAK post suggests baselining groups of similar systems separately (splunk.com is blocked here).
- The 35-day hunt window.
- ES|QL wraps values in `to_lower`: the local backend is 2.2.1, the app pins 2.3.0.

### method/scoring.md

- SigmaHQ has a `rules-threat-hunting` folder (memory).
- `asset_criticality` is an example lookup name, not a Splunk default.

### advanced/esxi-ransomware.md

- The cisa.gov and Broadcom KB pages were blocked. CISA's DragonForce claim and the Broadcom reference titles come from search results only.
- The vCenter event message wording ("Service SSH started", "Ruleset sshServer enabled"). The page tells readers to check it.
- shell.log and auth.log join on process ID (secondary source).
- The exact title of the GTIG post.
- Audit record exit status 126 (from a WebFetch summary).

### advanced/sccm-abuse.md

- Enhanced HTTP replaces the network access account.
- The Run Scripts command line in the example event, and that it runs from `C:\Windows\CCM\ScriptStore\`.
- Which process starts an attacker's UNC-path deployment (`CcmExec.exe` or `Ccm32BitLauncher.exe`).
- The `addcomputer.py` syntax in the lab table.
- That SCCMVNC's settings changes are visible as client remote control changes.
- The real-world case (Mandiant UNC1549) covers SCCM remote control only. I found no intrusion report of theft of the network access account or relay of client push.

### advanced/delegation-abuse.md

- The 4769 field shapes for S4U2Self and S4U2Proxy: TargetUserName as the impersonated user, and the TransmittedServices format.
- Unconstrained hosts caching TGTs.
- 4738 or 4742 when msDS-AllowedToDelegateTo changes.
- The flags for Impacket addcomputer.py, rbcd.py and getST.py.
- The RBCD SDDL value format.
- KrbRelayUp coming out in 2022 (search summary). Netwrix and GuidePoint references come from search results only.
- learn.microsoft.com and shenaniganslabs.io are blocked.

### advanced/volt-typhoon.md

- That WMIC wrapped ntdsutil (lab step 5) rests on a search summary of the ACSC page.
- That ntdsutil IFM writes ESENT 216/325/326/327 rests only on the SigmaHQ rule.
- I never opened the CISA, ACSC and DOJ reference URLs.
- The sms_client TriggerSchedule command line comes from memory.

### advanced/midnight-blizzard.md

- Detection date of 12 January 2024 and the late 2023 start (search summary only, msrc.microsoft.com was blocked)
- Which app `ServicePrincipal.ObjectID`/`DisplayName` names in the app role event (the grantee is assumed), so the filter key rests on that
- `MailboxOwnerUPN`, `ClientIPAddress` and `AppId`/`ClientAppId` in raw `MailItemsAccessed` (memory, plus Splunk's search)
- Which audit operation `az ad app credential reset` writes
- Error 50126 for the lab spray
- What `ClientInfoString` value the lab's EWS client produces

## Quality pass (2026-12-19)

- method/start: that pySigma `custom_attributes` reach the Atomic runner in `tests/atomics.yml`; the 30-minute alert window is the writer's own figure.
- method/index: CTID's claim that most benign LSASS access uses `0x1fffff`; the Elastic Platinum requirement for anomaly scoring.
- late-events: the ES|QL query for documents missing `event.ingested` was never run.
- packs/managing: the deprecation loop was tested on a mock repository only.
- sources/aws: the organization trail `create-trail` and `start-logging` flags are from memory.
- deeper/iam-persistence: credential report columns `access_key_1_active` and `access_key_2_active`, and the CLI returning `Content` base64-encoded.
- deeper/asrep-roasting: which `ServiceName` a Rubeus `/nopreauth` event 4768 carries.
- advanced/delegation-abuse: LDAPS channel binding stopping the relay. advanced/sccm-abuse: status message IDs 30152, 30226 and 40800.
- why: the ES|QL counts 469, 700 and 891 were checked against backend 2.2.1, not 2.3.0. A recount of the correlation gave 433 against the page's 438.
- References kinds (vendor docs, research, rule repositories) are guessed from the domain.
- advanced/ntsvcs-lateral-movement: the technique itself rests on one author's report (no public code). From memory: Zeek's `dce_rpc.log` `endpoint` comes from the bound interface UUID, so it reads `svcctl` over `ntsvcs`; raw 5145 XML holds `%%4417` for WriteData; `CIM_DataFile.Rename` runs in `WmiPrvSE.exe`; Defender `PreviousFileName` is set only on `FileRenamed` rows.

## Blog gathering round 2 (2026-12-20)

Files: deeper/clickfix, iso-lnk-delivery, office-child-processes, lolbin-downloads, encoded, obfuscation, windash, renamed, masquerading

- The 32 reference links added to these nine pages were seen verbatim in search results and not opened (the hosts are blocked in the container). The exception is the Google Cloud post on obfuscated command lines, which returned HTTP 200.
- iso-lnk-delivery: the FIELD callout (event ID 12 in `Microsoft-Windows-VHDMP-Operational`, `document.lnk` and a hidden DLL run by `rundll32.exe` in The DFIR Report's Quantum ransomware case) rests on a search snippet.
- Link titles taken from URL slugs, as the search result showed no title: The DFIR Report "Quantum Ransomware", ConnectWise "Reviewing Qakbot loader sequences, part 4", PowerShell Team "Em dash, en dash, dash dash dash". The Rapid7, MITRE DET and Splunk analytic story titles were shortened.
- The other seven page groups (persistence, lateral movement, AD credentials, evasion and impact, identity and cloud, network and Linux, agent-driven) are not done: the web search quota ran out.

Files: deeper/run-keys, scheduled-tasks, bits-jobs, dll-sideloading, accessibility-features, cron-persistence, ld-preload, ssh-keys

- The 13 reference links added to these pages were seen in search results and not opened. The Intel 471 title was truncated in the result and the Sophos title came from the URL slug.
- bits-jobs: the Secureworks account (antivirus removed the files, alerts continued while the jobs stayed queued) and the 90-day default job lifetime rest on a search summary.
- ssh-keys: the FIELD callout (`chattr +ai` on `authorized_keys` after a weak root password login on a Cowrie honeypot) rests on search snippets. Attributing it to ISC diary 32024 is an inference from the author and date.
- wmi-subscriptions and com-hijacking got no new links: searches returned only rule catalogues and reposts.

Files: deeper/remote-services, wmi-execution, named-pipes, rdp-tunnelling, pass-the-hash, coercion, advanced/ntsvcs-lateral-movement, sccm-abuse, delegation-abuse

- The 24 reference links added to these pages were seen in search results and not opened. Titles rebuilt from lowercased result text or URL slugs: Praetorian, TrustedSec (both), Sophos, Netwrix (both), NetWitness, Blumira, CERT-EU and Stephan Wolfert.
- Body facts from search summaries: the `__<epoch>` file left in `C:\Windows` by an interrupted wmiexec (CrowdStrike), loopback logon types 3 and 7 as tunnel evidence (CYE), the type 9 `seclogo` logon paired with Sysmon event 10 and event 4776 (Netwrix), and SCShell's `OpenServiceA`, `ChangeServiceConfigA` and `StartServiceA` calls (NetWitness).

Files: deeper/kerberoasting, asrep-roasting, dcsync, ntds, hive-dumps, adcs-abuse, shadow-credentials, ldap-recon, honeytokens, spraying

- The 34 reference links added to these pages were seen in search results and not opened. Title casing was rebuilt for Red Canary, NCC Group (both), Semperis, Praetorian, Blumira, Pen Test Partners and Securonix. Huntress parts 2 and 3 carry shortened titles. The Speaker Deck author name (Teymur Kheirkhabarov) comes from the handle.
- spraying: the Proofpoint FIELD callout (80,000 accounts, about 100 tenants, one AWS region per wave) rests on snippets, and the four to five quiet days come from secondary coverage. The weekly count is this site's advice.
- ldap-recon: event 1644 showing `[::1]` for ADWS and SOAPHound queries (Huntress part 4, snippet).
- dcsync: the DRSUAPI bind and `DsGetNCChanges` in separate packets, with NVISO's Suricata flowbit (snippet).

Files: deeper/defender-tampering, byovd, uac-bypass, shadow-copies, log-tampering, ntp-hijacking, silent-hosts, advanced/esxi-ransomware

- The 16 reference links added to these pages were seen in search results and not opened. Titles re-cased from slugs: the three Sophos posts, SentinelOne, Cisco Talos, TrustedSec, Intel 471 (Medusa), Pentestlab and GIAC. The GIAC URL has a double slash as the search result gave it.
- Body facts from search snippets: `Set-MpPreference` setting default threat actions to Allow (Huntress), Terminator loading `zam64.sys` or `zamguard64.sys` (Sophos), Kasseika abusing `viragt64.sys` against 991 processes in January 2024 (Cisco Talos), and `CMLUA.dll` loaded outside `CMSTP.exe` and `CMMGR32.exe` (Quick Heal). The Sysmon event 7 hunt is this site's advice.
- edr-silencing and time-tampering got no new links.

Files: deeper/device-code-phishing, mfa-fatigue, oauth-consent, inbox-rules, golden-saml, saas-hunting, iam-persistence, cloudtrail-stopped, metadata-credentials, advanced/midnight-blizzard

- Of the 27 reference links added to these pages, five were opened (the two Mandiant posts on cloud.google.com and the two Datadog Security Labs posts among them). The other 22 were seen in search results only.
- The "Part 1" title of the AWS CloudTrail investigation guide is inferred from the Part 2 result. The LevelBlue title was seen on the cybersecurity.att.com result for the same post.
- metadata-credentials: the Mandiant FIELD callout was written from the fetched page. The page names CVE-2021-21311 and the SSRF in adjacent timeline entries, so calling the CVE the SSRF is a reading of it.

Files: deeper/dns-tunnelling, reverse-shells, container-escape, kubernetes-exec, secrets-sweeps, advanced/volt-typhoon

- The 20 reference links added to these pages were seen in search results and not opened, apart from the Datadog Security Labs Dirty Pipe post, which returned HTTP 200 with its text unread. Titles taken from URL slugs: the four Unit 42 posts, Sysdig (reverse shells, SCARLETEEL 2.0), Snyk and Datadog.
- egress got no new links.

Files: deeper/agent-banners, hallucinations, identity-grouping, lineage, machine-speed

- Opened: Datadog Security Labs (ARTEX, Bedrock key testing), Google Threat Intelligence (ARTEX and Friends) and Google Cloud (files AI coding agents trust). Seen in search results only: Sysdig "8 minutes", Elastic "Living off the coding agent", Wiz s1ngularity, Snyk Nx (a `/jp/` URL) and arXiv 2611.12386. The GTIG "Distillation" post and Anthropic's August 2025 report returned HTTP 200 with their text unread.
- Facts from snippets only: the nonexistent and digit-sequence account IDs in Sysdig's AWS case (hallucinations), and the `--dangerously-skip-permissions`, `--yolo` and `--trust-all-tools` flags in the Nx payload (lineage). The closing hunt sentence on hallucinations, identity-grouping and lineage is this site's advice.
- Several post titles across this round were shortened to pass the prose lint (Proofpoint, Okta, CrowdStrike, Splunk, Virus Bulletin, Huntress, arXiv).
