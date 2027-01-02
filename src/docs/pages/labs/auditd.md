---
icon: database
title: auditd for daily use
description: Load a tested set of auditd rules that logs program starts and the files attackers change, and know what it still can't see.
---

A shell can change a file on a Linux server without starting another program. If you only collect process starts, the last entry you see might be the shell opening, with nothing to tell you which file changed afterwards.

An auditd watch lets you record activity on the file itself. The question is where to put those watches so you pick up the changes you need to see without filling the log with routine writes.

On Ubuntu 24.04, the watches below caught 18 of the 31 attacks a shorter list had missed. They added 3% to the event volume.

```mermaid [Two ways to add a cron job]
flowchart TD
  A[Attacker adds a job] --> B[crontab -e]
  A --> C[echo into /etc/cron.d]
  B --> D[Program start logged]
  C --> E[No program starts]
  E --> F[File watch logs it]
```

## Load the rules

[Download labs-daily.rules](/downloads/labs/labs-daily.rules), under the MIT licence.

```bash [As root]
cp labs-daily.rules /etc/audit/rules.d/
augenrules --load
auditctl -l | wc -l    # compare with the number of rules in the file
```

If the counts differ, check which rules auditd loaded even if the service looks healthy. If auditd refuses a line, it can stop there and leave the rest of the file unread. Check that the parent directories for your watches exist before loading the file. Run `auditctl -c -R /etc/audit/rules.d/labs-daily.rules` to continue past a line it refuses.

## Files it watches

Read the list with a change you want to investigate in mind. The useful entry is often the one that records the effect on a file when the process log gives you little to go on.

| Watch | Shows |
| --- | --- |
| `/etc/passwd`, `/etc/shadow`, `/etc/sudoers` | Accounts and rights changed |
| `/etc/cron.*`, `/etc/systemd/system`, `/etc/init.d` | Jobs and services added |
| `/etc/profile`, `/etc/profile.d`, root's `.bashrc` | Commands that run at every sign-in |
| `/etc/pam.d`, `/etc/security` | Sign-in rules changed |
| `/etc/ufw`, `/etc/nftables.conf`, `/etc/hosts` | Firewall opened or names redirected |
| `/etc/ld.so.preload`, `/etc/modules-load.d` | Libraries and kernel modules added |
| `/var/log`, only when a file is emptied | A log wiped with `>`, which starts no program |
| `/var/www`, `/srv/www` | A page added to the web server |
| Reads of `/root/.ssh` and `/etc/ssl/private` | Keys collected by an unexpected program |

Watching every write to `/var/log` would also record each new log line. To spot a log wipe, the rule below checks for the flag that truncates the file.

```text [labs-daily.rules]
-a always,exit -F arch=b64 -S openat -F dir=/var/log -F a2&512 -k logs_emptied
```

## Before you roll it out

- Installing packages sets off most of the watches. Filter out `dpkg` and `rpm` in your Sigma rules with a [filter file](/docs/filtering), and keep the events.
- If a backup program regularly reads keys, check how it runs before adding an exception for it.
- Add each user's home folder separately because a watch can't use a wildcard.
- Create `/var/www` before you load the rules. If it is missing, auditd watches for the name and misses what happens inside.
- Run one reader of the audit log. Elastic's Auditd Manager removes the rules that auditd loaded.

The measurements below came from a small server. Before you roll out the same set of watches, measure the volume on a busier machine of your own, where program starts can account for much of the extra traffic.

## Attacks it can't see

| Attack | Reason |
| --- | --- |
| Writing into another process through `/proc/<pid>/mem` | File watches don't work there |
| Keystrokes read from a terminal | Only ordinary programs such as `cat` start |
| A file written through io_uring | A watch sees ordinary calls. io_uring needs a rule of its own |
| `history -c` or `export` | The shell does it in its own memory |
| Python reading and decoding a secret | No second program starts. A read watch on the secret's file still shows who opened it |

<Cards>
<Card href="/docs/sources/linux-macos#auditd-records">The records behind one program start, and the fields they fill.</Card>
<Card href="/docs/deeper/log-tampering">Rules for logs that are cleared or stopped.</Card>
</Cards>

## References

- [Linux Audit: auditctl manual](https://github.com/linux-audit/audit-userspace/blob/master/docs/auditctl.8)
- [Neo23x0: auditd best practice rules](https://github.com/Neo23x0/auditd)
