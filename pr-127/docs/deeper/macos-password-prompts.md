# Fake macOS password prompts

> Catch stealers that ask for the login password in an AppleScript dialog and check it with dscl before they use it.

Source: https://detection.studio/docs/deeper/macos-password-prompts

> [!TIP] Page summary
> - Alert at high severity on `dscl` with `authonly`, and exclude your device management agent by its full path.
> - Alert at medium on `osascript` with `display dialog` and `hidden answer` in its command line, which covers lures that don't pipe the script.
> - Restrict who can read these alerts, as the `dscl` command line can hold the user's password in clear text.

A Mac user mistypes their password. When a prompt that looks like System Settings immediately asks them to try again, the second prompt can be a clue that a stealer is checking the answer.

Even running as the user, the stealer needs their login password to access the keychain and gain root privileges. In the [ClickFix](https://detection.studio/docs/deeper/clickfix#macos-terminal-pastes) campaigns that deliver SHub and AMOS, the same script displays the dialog and checks the password against the Mac's directory service.

<Flow title="From the lure to the login password" :steps="[
  { label: 'Pasted command', kind: 'action' },
  { label: 'osascript', sub: 'Script on stdin', kind: 'process' },
  { label: 'Password dialog', sub: 'No log event', kind: 'action' },
  { label: 'dscl authonly', sub: 'Process event', kind: 'process', accent: true }
]" />

## Logs to collect

| Log | Written when | Setting |
| --- | --- | --- |
| [macOS process creation](https://detection.studio/docs/sources/linux-macos#macos-process-creation) | A Mac process starts a program through `execve` or `posix_spawn` while a sensor subscribes to Endpoint Security exec events | An EDR sensor that reads Apple's Endpoint Security events |

## Common rule failures

A rule on the dialog's text looks natural, and it works on the examples in most write-ups, where the script follows `osascript -e`. Datadog's [analysis of MacSync and SHub](https://securitylabs.datadoghq.com/articles/tech-impersonators-clickfix-and-macos-infostealers/) shows `curl ... | osascript` instead. Compare the command lines of the stealer's two processes with the one from the help desk's script.

```sigma live exercise focus="6-13"
title: Password dialog from osascript
logsource:
  product: macos
  category: process_creation
detection:
  selection:
    Image|endswith: '/osascript'
    CommandLine|contains|all:
      - 'display dialog'
      - 'password'
  condition: selection
level: high
```
```json events
[
  {"_expect": false, "_note": "The stealer's AppleScript arrives on stdin, so this event has no dialog text to match", "Image": "/usr/bin/osascript", "ParentImage": "/bin/zsh", "CommandLine": "osascript", "User": "jdoe"},
  {"_expect": true, "_note": "The same script checks the password it collected", "Image": "/usr/bin/dscl", "ParentImage": "/usr/bin/osascript", "CommandLine": "dscl . authonly jdoe Example-Passw0rd", "User": "jdoe"},
  {"_expect": false, "_note": "The help desk's script tells the user that a password expires soon", "Image": "/usr/bin/osascript", "ParentImage": "/bin/bash", "CommandLine": "osascript -e display dialog \"Your Contoso password expires in 3 days\" buttons {\"OK\"}", "User": "jdoe"}
]
```

Before reading on, try to write a rule that alerts on the stealer and leaves the help desk alone. The first event carries no script text, so the signal has to come from the second.

## Matching the password check

> [!SUCCESS]- Show the answer
> Match the check that follows the dialog. `dscl . authonly <user> <password>` tests a login without starting a session. Both spellings are in use: Datadog quotes `authonly` from SHub's script, and [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers/) reports `-authonly`. A `contains` on `authonly` matches either one.

```sigma live focus="7-10"
title: Password checked with dscl
id: 0b7e5c1d-6f42-4a8e-9d35-2c81f0a4e697
logsource:
  product: macos
  category: process_creation
detection:
  selection:
    Image|endswith: '/dscl'
    CommandLine|contains: 'authonly'
  condition: selection
level: high
```
```json events
[
  {"_expect": true, "_note": "A stealer's AppleScript checks the typed password", "Image": "/usr/bin/dscl", "ParentImage": "/usr/bin/osascript", "CommandLine": "dscl . authonly jdoe Example-Passw0rd", "User": "jdoe"},
  {"_expect": true, "_note": "A shell script uses the other spelling", "Image": "/usr/bin/dscl", "ParentImage": "/bin/zsh", "CommandLine": "dscl . -authonly jdoe Example-Passw0rd", "User": "jdoe"},
  {"_expect": false, "_note": "An inventory script reads the user's record", "Image": "/usr/bin/dscl", "ParentImage": "/bin/bash", "CommandLine": "dscl . -read /Users/jdoe UserShell", "User": "root"},
  {"_expect": false, "_note": "The device management agent checks a password that it is about to sync", "Image": "/usr/bin/dscl", "ParentImage": "/usr/local/jamf/bin/jamf", "CommandLine": "dscl . -authonly jdoe Example-Passw0rd", "User": "root"}
]
```
```yaml filter focus="8-11"
title: Device management checks local passwords
logsource:
  product: macos
  category: process_creation
filter:
  rules:
    - 0b7e5c1d-6f42-4a8e-9d35-2c81f0a4e697 # Password checked with dscl
  selection:
    ParentImage: '/usr/local/jamf/bin/jamf'
    User: 'root'
  condition: not selection
```

Check your management software first. If a device management or identity agent is checking passwords on your Macs, look up its path in Elastic's [endpoint rule for the same command](https://github.com/elastic/protections-artifacts/blob/main/behavior/rules/macos/execution_suspicious_dscl_auth_validation.toml) and copy the exclusion for that agent from the dozen listed there. The list includes Jamf, Intune, JumpCloud and Kandji.

If the agent starts `dscl` through a shell, `ParentImage` names the shell, so you'll need your sensor's grandparent or responsible-process field to tell which agent asked for the check. Leave shells out of the filter.

> [!WARNING] The alert can contain a password
> An endpoint sensor records the whole command line. AppleScript's `do shell script` passes the command through `sh -c`, so the shell's own event can hold the password too. Mask both before they reach a ticket or a chat channel, and reset the user's password even if the malware was blocked.

## Prompts on the command line

Some scripts do pass the dialog as an argument, and a second rule covers those. `hidden answer` turns the text box into a password field, so the pair separates a prompt from an ordinary message box.

```sigma live focus="6-13"
title: osascript asks for hidden input
logsource:
  product: macos
  category: process_creation
detection:
  selection:
    Image|endswith: '/osascript'
    CommandLine|contains|all:
      - 'display dialog'
      - 'hidden answer'
  condition: selection
level: medium
```
```json events
[
  {"_expect": true, "_note": "The Atomic Red Team prompt", "Image": "/usr/bin/osascript", "ParentImage": "/bin/bash", "CommandLine": "osascript -e display dialog \"To perform a security update MacOS needs your passphrase.\" with title \"MacOS Security Update\" default answer \"\" with icon stop with hidden answer", "User": "jdoe"},
  {"_expect": false, "_note": "The help desk's reminder has no input field", "Image": "/usr/bin/osascript", "ParentImage": "/bin/bash", "CommandLine": "osascript -e display dialog \"Your Contoso password expires in 3 days\" buttons {\"OK\"}", "User": "jdoe"}
]
```

Medium is the right level. Enrolment and disk encryption scripts ask for the password the same way, and each needs a filter on its full parent path.

## Stealers that skip the check

The MacSync samples that Datadog analysed take whatever was typed, without a `dscl` call. [Huntress](https://www.huntress.com/blog/macsync-stealer-rat-reverse-engineering) describes a MacSync build that does run `dscl . authonly`, so expect both. The [ClickFix rule for piped shells](https://detection.studio/docs/deeper/clickfix#macos-terminal-pastes) sees its `curl` and bare `osascript`.

A stealer can also keep the check out of the `dscl` command line. `dscl` accepts its commands on stdin, `sudo -S` tests a password that arrives through a pipe, and compiled malware can call Apple's Open Directory framework without starting a process. A dialog in a compiled app is no guarantee of that: Microsoft tells defenders to search for `dscl -authonly` from the fake `systemupdate.app` that [Sapphire Sleet](https://www.microsoft.com/en-us/security/blog/2026/04/16/dissecting-sapphire-sleets-macos-intrusion-from-lure-to-compromise/) used. When the check stays hidden, look for the persistence that follows.

- [Launch agents and daemons](https://detection.studio/docs/deeper/launch-agents): The property lists that SHub, AMOS and Sapphire Sleet wrote after they had the password.

## Hunting tips

- Count `dscl` checks per user. Datadog found that SHub allows ten attempts, so a run of them within a few minutes shows a user retyping the password, and the last one is probably right.
- Look at what the parent of `dscl` started next. A `curl` upload or an archive tool in the same process tree means the theft is finished and the [saved credentials](https://detection.studio/docs/deeper/secrets-sweeps) on that Mac need rotating.
- Search for `osascript` with no arguments whose parent is a shell. Developers rarely pipe AppleScript by hand.

## Testing the rules

These rules pass on the events shown here. They haven't run on a real Mac yet.

Run both commands on a test Mac. The password is wrong on purpose, and `dscl` still writes the process event. A managed Mac may count it toward the account's lockout policy.

```bash
dscl . -authonly "$USER" not-my-password
```

```bash
osascript -e 'display dialog "Detection test" default answer "" with hidden answer'
```

[Atomic Red Team](https://detection.studio/docs/detection-as-code/deployment#run-one-atomic-by-hand) has two macOS prompts under T1056.002. Neither one calls `dscl`, so they test the medium rule only.

## Sigma rules on GitHub

| Rule | Repository | Covers |
| --- | --- | --- |
| [GUI Input Capture - macOS](https://github.com/SigmaHQ/sigma/blob/master/rules/macos/process_creation/proc_creation_macos_gui_input_capture.yml) | SigmaHQ/sigma | `osascript -e` dialogs with an answer field and words such as `password` or `admin`, at low |
| [Password Validation via dscl -authonly](https://github.com/Karib0u/rustinel-rules/blob/main/rules/sigma/macos/proc_creation_macos_dscl_authonly.yml) | Karib0u/rustinel-rules | The `dscl` check |
| [osascript Hidden-Answer Password Prompt](https://github.com/Karib0u/rustinel-rules/blob/main/rules/sigma/macos/proc_creation_macos_osascript_admin_prompt.yml) | Karib0u/rustinel-rules | Hidden input on the `osascript` command line |
| [sudo Password from Stdin or JXA Objective-C Import](https://github.com/Karib0u/rustinel-rules/blob/main/rules/sigma/macos/proc_creation_macos_stealer_execution.yml) | Karib0u/rustinel-rules | `sudo -S` and its long form |

## References

- [Huntress: Analysis of the MacSync stealer and RAT](https://www.huntress.com/blog/macsync-stealer-rat-reverse-engineering)
- [Datadog Security Labs: Tech impersonators, ClickFix and macOS infostealers](https://securitylabs.datadoghq.com/articles/tech-impersonators-clickfix-and-macos-infostealers/)
- [Microsoft: ClickFix campaign uses fake macOS utilities lures to deliver infostealers](https://www.microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers/)
- [Microsoft: Dissecting Sapphire Sleet's macOS intrusion](https://www.microsoft.com/en-us/security/blog/2026/04/16/dissecting-sapphire-sleets-macos-intrusion-from-lure-to-compromise/)
- [Elastic: Suspicious Dscl Auth Validation](https://github.com/elastic/protections-artifacts/blob/main/behavior/rules/macos/execution_suspicious_dscl_auth_validation.toml)
- [Elastic: Prompt for Credentials with Osascript](https://github.com/elastic/detection-rules/blob/main/rules/macos/credential_access_promt_for_pwd_via_osascript.toml)
- [Atomic Red Team: T1056.002](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1056.002/T1056.002.yaml)
- [ATT&CK T1056.002: GUI Input Capture](https://attack.mitre.org/techniques/T1056/002/)
