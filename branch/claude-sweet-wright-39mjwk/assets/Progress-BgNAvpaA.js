import{$i as e,G as t,Gr as n,Oi as r,Ri as i,Tt as a,Vi as o,Xi as s,Zi as c,_a as l,bi as u,ct as d,et as f,fi as p,ga as m,mi as h,ui as g,vi as _,wt as v,ya as y}from"./app-B6dNSKWS.js";import{r as b}from"./FieldRoot-DCbz-TRC.js";import{f as x}from"./offline-C3ZYuWbf.js";var S=100,[C,w]=v(`ProgressRoot`),T=e=>typeof e==`number`,E=u({__name:`ProgressRoot`,props:{modelValue:{type:[Number,null],required:!1},max:{type:Number,required:!1,default:S},getValueLabel:{type:Function,required:!1,default:(e,t)=>T(e)?`${Math.round(e/t*S)}%`:void 0},getValueText:{type:Function,required:!1},asChild:{type:Boolean,required:!1},as:{type:[String,Object,Function],required:!1}},emits:[`update:modelValue`,`update:max`],setup(n,{emit:r}){let a=n,l=r;f();let u=d(a,`modelValue`,l),h=g(()=>{var e=a.max;return T(e)&&!Number.isNaN(e)&&e>0?e:(console.error(`Invalid prop \`max\` of value \`${e}\` supplied to \`ProgressRoot\`. Only numbers greater than 0 are valid max values. Defaulting to \`${S}\`.`),S)}),_=g(()=>function(e,t){return b(e)||T(e)&&!Number.isNaN(e)&&e<=t&&e>=0?e:(console.error(`Invalid prop \`value\` of value \`${e}\` supplied to \`ProgressRoot\`. The \`value\` prop must be:
  - a positive number
  - less than the value passed to \`max\` (or ${S} if no \`max\` prop is set)
  - \`null\`  or \`undefined\` if the progress is indeterminate.

Defaulting to \`null\`.`),null)}(u.value,h.value));s(()=>{h.value!==a.max&&l(`update:max`,h.value)}),c(()=>{_.value!==u.value&&(u.value=_.value)});let v=g(()=>b(_.value)?`indeterminate`:_.value===h.value?`complete`:`loading`);return w({modelValue:_,max:h,progressState:v}),(r,a)=>(i(),p(m(t),{"as-child":n.asChild,as:n.as,"aria-valuemax":h.value,"aria-valuemin":0,"aria-valuenow":T(_.value)?_.value:void 0,"aria-valuetext":n.getValueText?.(_.value,h.value),"aria-label":n.getValueLabel(_.value,h.value),role:`progressbar`,"data-state":v.value,"data-value":_.value??void 0,"data-max":h.value},{default:e(()=>[o(r.$slots,`default`,{modelValue:_.value})]),_:3},8,[`as-child`,`as`,`aria-valuemax`,`aria-valuenow`,`aria-valuetext`,`aria-label`,`data-state`,`data-value`,`data-max`]))}}),D=u({__name:`ProgressIndicator`,props:{asChild:{type:Boolean,required:!1},as:{type:[String,Object,Function],required:!1}},setup(n){let a=n,s=C();return f(),(n,c)=>(i(),p(m(t),r(a,{"data-state":m(s).progressState.value,"data-value":m(s).modelValue?.value??void 0,"data-max":m(s).max.value}),{default:e(()=>[o(n.$slots,`default`)]),_:3},16,[`data-state`,`data-value`,`data-max`]))}}),O=u({__name:`Card`,props:{class:{type:[Boolean,null,String,Object,Array]}},setup(e){let t=e;return(e,n)=>(i(),h(`div`,{class:l(m(a)(`rounded-lg bg-card text-card-foreground flex flex-col gap-6 border py-6 overflow-hidden dark:shadow-sm`,t.class))},[o(e.$slots,`default`)],2))}}),k=()=>new Date().toISOString().slice(0,10),A=(e,t,n,r,i=``)=>a=>`title: ${e}
id: ${x()}
${i&&`name: ${i}
`}status: experimental
description: ${t}
author: ${a||`Your Name`}
date: ${k()}
tags:
${n.map(e=>`  - ${e}
`).join(``)}${r.trim()}
`,j=(...e)=>t=>e.map(e=>e(t)).join(`---
`),M=[{id:`process_creation`,type:`sigma`,title:`Blank rule`,log:`Process creation`,product:`windows`,content:function(e=``){return`title: Example Sigma Rule
id: ${x()}
description: Detects suspicious activity
status: experimental
author: ${e||`Your Name`}
date: 2023-10-01
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    EventID: 4688
    CommandLine|contains:
      - "suspicious_command"
  condition: selection
falsepositives:
  - Legitimate administrative activity
level: high
tags:
  - attack.execution
  - attack.t1059
`}},{id:`windows_download`,type:`sigma`,title:`PowerShell download and run`,log:`Process creation`,product:`windows`,content:A(`PowerShell Downloads and Runs a Script`,`PowerShell fetches a script from the web and runs it from memory`,[`attack.execution`,`attack.t1059.001`,`attack.command-and-control`,`attack.t1105`],`
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith:
        - '\\powershell.exe'
        - '\\pwsh.exe'
    - OriginalFileName:
        - 'PowerShell.EXE'
        - 'pwsh.dll'
  selection_download:
    CommandLine|contains:
      - 'DownloadString'
      - 'DownloadData'
      - 'Invoke-WebRequest'
      - 'Invoke-RestMethod'
      - 'iwr '
      - 'irm '
  selection_run:
    CommandLine|contains:
      - 'iex'
      - 'Invoke-Expression'
      - '.Invoke('
  filter_main_deployment: # replace with your own deployment tool
    ParentImage: 'C:\\Program Files\\Contoso\\Deploy\\agent.exe'
  condition: all of selection_* and not 1 of filter_main_*
falsepositives:
  - Installers that administrators start from a one-line command
level: high`)},{id:`registry_event`,type:`sigma`,title:`Registry event`,log:`Registry`,product:`windows`,content:function(e=``){return`title: Example Registry Event Rule
id: ${x()}
description: Detects suspicious registry modifications
status: experimental
author: ${e||`Your Name`}
date: 2023-10-01
logsource:
  category: registry_event
  product: windows
detection:
  selection:
    TargetObject|contains:
      - '\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'
      - '\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce'
    Details|contains:
      - '.exe'
  condition: selection
falsepositives:
  - Legitimate software installations
level: medium
tags:
  - attack.persistence
  - attack.t1547.001
`}},{id:`file_event`,type:`sigma`,title:`File event`,log:`File`,product:`windows`,content:function(e=``){return`title: Example File Event Rule
id: ${x()}
description: Detects suspicious file creation or modification
status: experimental
author: ${e||`Your Name`}
date: 2023-10-01
logsource:
  category: file_event
  product: windows
detection:
  selection:
    TargetFilename|endswith:
      - '.exe'
      - '.dll'
      - '.bat'
    TargetFilename|contains:
      - '\\Temp\\'
      - '\\AppData\\Roaming\\'
  condition: selection
falsepositives:
  - Legitimate software installations
level: medium
tags:
  - attack.defense_evasion
  - attack.t1036
`}},{id:`network_connection`,type:`sigma`,title:`Network connection`,log:`Network`,product:`windows`,content:function(e=``){return`title: Example Network Connection Rule
id: ${x()}
description: Detects suspicious network connections
status: experimental
author: ${e||`Your Name`}
date: 2023-10-01
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    DestinationPort:
      - 4444
      - 1337
    Initiated: 'true'
  condition: selection
falsepositives:
  - Legitimate administrative tools
level: medium
tags:
  - attack.command_and_control
  - attack.t1071
`}},{id:`linux_pipe_shell`,type:`sigma`,title:`Download piped to a shell`,log:`Process creation`,product:`linux`,content:A(`Download Piped to a Shell`,`A shell command downloads a script and hands it to another shell without saving it`,[`attack.execution`,`attack.t1059.004`,`attack.command-and-control`,`attack.t1105`],`
logsource:
  product: linux
  category: process_creation
detection:
  selection_shell:
    Image|endswith:
      - '/bash'
      - '/dash'
      - '/sh'
  selection_download:
    CommandLine|contains:
      - 'curl '
      - 'wget '
  selection_pipe:
    CommandLine|contains:
      - '| bash'
      - '|bash'
      - '| sh'
      - '|sh'
      - '| sudo '
      - '|sudo '
  filter_optional_build: # build agents run vendors' install scripts
    User: 'ci-runner'
  condition: all of selection_* and not 1 of filter_optional_*
falsepositives:
  - Install scripts of developer tools
level: medium`)},{id:`aws_access_key`,type:`sigma`,title:`Access key for another user`,log:`CloudTrail`,product:`aws`,content:A(`AWS Access Key Created for Another User`,`An identity creates an access key for a user other than itself, which gives lasting access to that user's permissions`,[`attack.persistence`,`attack.privilege-escalation`,`attack.t1098.001`],`
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: CreateAccessKey
    requestParameters.userName|exists: true
  filter_main_failed:
    errorCode|exists: true
  filter_main_iac: # infrastructure code sends the same call for users it manages
    userAgent|contains:
      - Terraform
      - Pulumi
      - cloudformation.amazonaws.com
  condition: selection and not 1 of filter_main_*
falsepositives:
  - Administrators who rotate keys for service users
level: medium`)},{id:`entra_device_code`,type:`sigma`,title:`Device code sign-in`,log:`Entra sign-ins`,product:`azure`,content:A(`Entra ID Sign-In With a Device Code`,`A sign-in is completed with a device code, which phishing kits send to victims to take over the session`,[`attack.initial-access`,`attack.t1566.002`,`attack.credential-access`,`attack.t1528`],`
logsource:
  product: azure
  service: signinlogs
detection:
  selection:
    AuthenticationProtocol: deviceCode
    ResultType: 0
  filter_optional_rooms: # meeting room devices sign in this way
    UserPrincipalName|startswith: 'room-'
  condition: selection and not 1 of filter_optional_*
falsepositives:
  - Command line tools and devices without a browser
level: medium`)},{id:`okta_mfa_reset`,type:`sigma`,title:`Sign-in factors reset`,log:`Okta system log`,product:`okta`,content:A(`Okta Sign-In Factors Reset by an Administrator`,`An administrator removes a user's sign-in factors, which help desk fraud asks for before a takeover`,[`attack.persistence`,`attack.credential-access`,`attack.t1556.006`],`
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType:
      - user.mfa.factor.deactivate
      - user.mfa.factor.reset_all
    outcome.result: SUCCESS
  filter_optional_helpdesk: # the account of your help desk tool
    actor.alternateId: helpdesk-automation@example.com
  condition: selection and not 1 of filter_optional_*
falsepositives:
  - Help desk resets for a lost or replaced phone
level: medium`)},{id:`kubernetes_exec`,type:`sigma`,title:`Shell in a running pod`,log:`Audit log`,product:`kubernetes`,content:A(`Kubernetes Exec Into a Pod`,`Somebody runs a command in a pod through the API server`,[`attack.execution`,`attack.t1609`],`
logsource:
  product: kubernetes
  category: application
  service: audit
detection:
  selection:
    verb:
      - create
      - get
    objectRef.resource: pods
    objectRef.subresource: exec
  filter_main_denied:
    responseStatus.code: 403
  filter_optional_debug: # namespaces where developers may do this
    objectRef.namespace:
      - dev
      - staging
  condition: selection and not 1 of filter_*
falsepositives:
  - Debugging by the platform team
level: medium`)},{id:`proxy_raw_ip`,type:`sigma`,title:`Program from an IP address`,log:`Web proxy`,product:``,content:A(`Program Downloaded From an IP Address`,`A client downloads a program or script from a web server addressed by IP address instead of a name`,[`attack.command-and-control`,`attack.t1105`],`
logsource:
  category: proxy
detection:
  selection_host:
    cs-host|re: '^\\d{1,3}(\\.\\d{1,3}){3}(:\\d+)?$'
  selection_file:
    c-uri|endswith:
      - '.exe'
      - '.dll'
      - '.msi'
      - '.ps1'
      - '.hta'
      - '.sh'
  filter_main_internal:
    cs-host|startswith:
      - '10.'
      - '192.168.'
  condition: all of selection_* and not 1 of filter_main_*
falsepositives:
  - Network appliances that fetch their updates by address
level: medium`)},{id:`eventCount`,type:`correlation`,title:`Failed logons per user`,log:`Event count`,product:`windows`,content:function(){return`title: Windows Failed Logon Event
id: ${x()}
name: failed_logon # Rule Reference
description: Detects failed logon events on Windows systems.
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4625
    condition: selection
---
title: Multiple failed logons for a single user (possible brute force attack)
id: ${x()}
correlation:
    type: event_count
    rules:
        - failed_logon # Referenced here
    group-by:
        - TargetUserName
        - TargetDomainName
    timespan: 5m
    condition:
        gte: 10
`}},{id:`valueCount`,type:`correlation`,title:`Many privileged groups listed`,log:`Value count`,product:`windows`,content:function(){return`title: High-privilege group enumeration
name: privileged_group_enumeration
id: ${x()}
status: stable
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4799
    CallerProcessId: 0x0
    TargetUserName:
      - Administrators
      - Remote Desktop Users
      - Remote Management Users
      - Distributed COM Users
  condition: selection
level: informational
falsepositives:
  - Administrative activity
  - Directory assessment tools
---
title: Enumeration of multiple high-privilege groups by tools like BloodHound
id: ${x()}
status: stable
correlation:
  type: value_count
  rules:
    - privileged_group_enumeration
  group-by:
    - SubjectUserName
  timespan: 15m
  condition:
    gte: 4
    field: TargetUserName
level: high
falsepositives:
  - Administrative activity
  - Directory assessment tools
`}},{id:`temporal`,type:`correlation`,title:`Scheduled task, then a SYSTEM shell`,log:`Temporal`,product:`windows`,content:function(){return`
title: Suspicious Scheduled Task Creation
id: ${x()}
name: suspicious_schtask_creation
description: Detects the creation of a scheduled task with suspicious parameters
status: experimental
logsource:
  product: windows
  service: security
  category: process_creation
detection:
  selection:
    Image|endswith: 
      - '\\schtasks.exe'
    CommandLine|contains: 
      - ' /create '
      - ' /sc '
    CommandLine|contains|all:
      - '.exe'
  filter:
    User: 'NT AUTHORITY\\SYSTEM'
  condition: selection and not filter
falsepositives:
  - Legitimate task scheduling by administrators
  - Software installation and updates
tags:
  - attack.persistence
  - attack.t1053.005
---
title: Suspicious Process with System Privileges
id: ${x()}
name: suspicious_system_process
description: Detects execution of suspicious processes with SYSTEM privileges
status: experimental
logsource:
  product: windows
  service: security
  category: process_creation
detection:
  selection:
    User: 'NT AUTHORITY\\SYSTEM'
    Image|endswith:
      - '\\powershell.exe'
      - '\\cmd.exe'
      - '\\wscript.exe'
      - '\\cscript.exe'
      - '\\rundll32.exe'
      - '\\regsvr32.exe'
    CommandLine|contains:
      - 'iex'
      - 'Invoke-Expression'
      - 'Invoke-WebRequest'
      - 'wget'
      - 'curl'
      - 'DownloadString'
      - 'DownloadFile'
      - 'WebClient'
      - 'hidden'
      - '-enc'
      - '-encoded'
      - '-e '
      - 'base64'
  condition: selection
falsepositives:
  - Administrative scripts
  - Software updates
tags:
  - attack.execution
  - attack.t1059
---
title: Potential Privilege Escalation via Scheduled Task Chain
id: ${x()}
description: Detects a suspicious scheduled task creation followed by execution of suspicious process with SYSTEM privileges
status: experimental
correlation:
  type: temporal
  rules:
    - suspicious_schtask_creation
    - suspicious_system_process
  group-by:
    - Hostname
  timespan: 2m
level: high
tags:
  - attack.privilege_escalation
  - attack.persistence
  - attack.t1053.005
  - attack.execution
  - attack.t1059
falsepositives:
  - Legitimate administrative activity
  - Some automated software updates
references:
  - https://attack.mitre.org/techniques/T1053/005/
  - https://attack.mitre.org/techniques/T1059/
`}},{id:`entra_spray`,type:`correlation`,title:`Password spray on Entra ID`,log:`Value count`,product:`azure`,content:j(A(`Entra ID Sign-In With a Wrong Password`,`A sign-in fails because of a wrong password`,[`attack.credential-access`,`attack.t1110.003`],`
logsource:
  product: azure
  service: signinlogs
detection:
  selection:
    ResultType: 50126
  condition: selection
level: informational`,`entra_wrong_password`),A(`Password Spray on Entra ID`,`One address fails to sign in to many accounts`,[`attack.credential-access`,`attack.t1110.003`],`
correlation:
  type: value_count
  rules:
    - entra_wrong_password
  group-by:
    - IPAddress
  timespan: 1h
  condition:
    field: UserPrincipalName
    gte: 20
falsepositives:
  - Offices that share one public address
level: high`))},{id:`okta_push`,type:`correlation`,title:`Push fatigue in Okta`,log:`Event count`,product:`okta`,content:j(A(`Okta Push Sent`,`Okta sends a push notification to approve a sign-in`,[`attack.credential-access`,`attack.t1621`],`
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType: system.push.send_factor_verify_push
  condition: selection
level: informational`,`okta_push_sent`),A(`Repeated Okta Pushes to One User`,`A user gets many push notifications in a short time, until one is approved by mistake`,[`attack.credential-access`,`attack.t1621`],`
correlation:
  type: event_count
  rules:
    - okta_push_sent
  group-by:
    - actor.alternateId
  timespan: 10m
  condition:
    gte: 10
falsepositives:
  - An application that signs in again and again with an old session
level: high`))},{id:`aws_new_admin`,type:`correlation`,title:`New AWS user made administrator`,log:`Temporal`,product:`aws`,content:j(A(`AWS User Created`,`An IAM user is created`,[`attack.persistence`,`attack.t1136.003`],`
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: CreateUser
  filter_main_failed:
    errorCode|exists: true
  condition: selection and not 1 of filter_main_*
level: low`,`aws_user_created`),A(`AWS Administrator Policy Attached to a User`,`The AdministratorAccess policy is attached to an IAM user`,[`attack.privilege-escalation`,`attack.t1098.003`],`
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: AttachUserPolicy
    requestParameters.policyArn|endswith: ':aws:policy/AdministratorAccess'
  filter_main_failed:
    errorCode|exists: true
  condition: selection and not 1 of filter_main_*
level: medium`,`aws_admin_attached`),A(`New AWS User Made Administrator`,`A user is created and gets full administrator rights within the hour`,[`attack.persistence`,`attack.privilege-escalation`,`attack.t1136.003`,`attack.t1098.003`],`
correlation:
  type: temporal
  rules:
    - aws_user_created
    - aws_admin_attached
  group-by:
    - recipientAccountId
    - requestParameters.userName
  timespan: 1h
falsepositives:
  - A new account that is set up by hand
level: high`))}],N=u({__name:`Progress`,props:{modelValue:{default:0},max:{},getValueLabel:{},getValueText:{},asChild:{type:Boolean},as:{},class:{type:[Boolean,null,String,Object,Array]}},setup(t){let o=t,s=n(o,`class`);return(t,n)=>(i(),p(m(E),r({"data-slot":`progress`},m(s),{class:m(a)(`bg-primary/20 relative h-2 w-full overflow-hidden rounded-full`,o.class)}),{default:e(()=>[_(m(D),{"data-slot":`progress-indicator`,class:`bg-primary h-full w-full flex-1 transition-all`,style:y(`transform: translateX(-${100-(o.modelValue??0)}%);`)},null,8,[`style`])]),_:1},16,[`class`]))}});export{M as n,O as r,N as t};
//# sourceMappingURL=Progress-BgNAvpaA.js.map