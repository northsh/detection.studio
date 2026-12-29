/** The rules a new file can start from, for the "+" menu, the ⌘K palette and the settings */
import { v4 as uuid } from "uuid";
import eventCountTemplate from "@/templates/CorrelationRules/EventCountTemplate";
import temporalTemplate from "@/templates/CorrelationRules/TemporalTemplate";
import valueCountTemplate from "@/templates/CorrelationRules/ValueCountTemplate";
import fileEventTemplate from "@/templates/SigmaFileEventTemplate";
import networkTemplate from "@/templates/SigmaNetworkTemplate";
import registryTemplate from "@/templates/SigmaRegistryTemplate";
import blankTemplate from "@/templates/SigmaRuleTemplate";

export interface RuleTemplate {
  id: string;
  type: "sigma" | "correlation";
  title: string;
  /** The log it reads, or how a correlation counts */
  log: string;
  product: string;
  content: (author: string) => string;
}

const today = () => new Date().toISOString().slice(0, 10);

/** What a published rule carries around its detection. `body` holds the rest, from `logsource` on */
const rule =
  (title: string, description: string, tags: string[], body: string, name = "") =>
  (author: string) =>
    `title: ${title}
id: ${uuid()}
${name && `name: ${name}\n`}status: experimental
description: ${description}
author: ${author || "Your Name"}
date: ${today()}
tags:
${tags.map((t) => `  - ${t}\n`).join("")}${body.trim()}
`;
const chain =
  (...parts: ((author: string) => string)[]) =>
  (author: string) =>
    parts.map((part) => part(author)).join("---\n");

export const RULE_TEMPLATES: RuleTemplate[] = [
  { id: "process_creation", type: "sigma", title: "Blank rule", log: "Process creation", product: "windows", content: blankTemplate },
  {
    id: "windows_download",
    type: "sigma",
    title: "PowerShell download and run",
    log: "Process creation",
    product: "windows",
    content: rule(
      "PowerShell Downloads and Runs a Script",
      "PowerShell fetches a script from the web and runs it from memory",
      ["attack.execution", "attack.t1059.001", "attack.command-and-control", "attack.t1105"],
      `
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
level: high`,
    ),
  },
  { id: "registry_event", type: "sigma", title: "Registry event", log: "Registry", product: "windows", content: registryTemplate },
  { id: "file_event", type: "sigma", title: "File event", log: "File", product: "windows", content: fileEventTemplate },
  { id: "network_connection", type: "sigma", title: "Network connection", log: "Network", product: "windows", content: networkTemplate },
  {
    id: "linux_pipe_shell",
    type: "sigma",
    title: "Download piped to a shell",
    log: "Process creation",
    product: "linux",
    content: rule(
      "Download Piped to a Shell",
      "A shell command downloads a script and hands it to another shell without saving it",
      ["attack.execution", "attack.t1059.004", "attack.command-and-control", "attack.t1105"],
      `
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
level: medium`,
    ),
  },
  {
    id: "aws_access_key",
    type: "sigma",
    title: "Access key for another user",
    log: "CloudTrail",
    product: "aws",
    content: rule(
      "AWS Access Key Created for Another User",
      "An identity creates an access key for a user other than itself, which gives lasting access to that user's permissions",
      ["attack.persistence", "attack.privilege-escalation", "attack.t1098.001"],
      `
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
level: medium`,
    ),
  },
  {
    id: "entra_device_code",
    type: "sigma",
    title: "Device code sign-in",
    log: "Entra sign-ins",
    product: "azure",
    content: rule(
      "Entra ID Sign-In With a Device Code",
      "A sign-in is completed with a device code, which phishing kits send to victims to take over the session",
      ["attack.initial-access", "attack.t1566.002", "attack.credential-access", "attack.t1528"],
      `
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
level: medium`,
    ),
  },
  {
    id: "okta_mfa_reset",
    type: "sigma",
    title: "Sign-in factors reset",
    log: "Okta system log",
    product: "okta",
    content: rule(
      "Okta Sign-In Factors Reset by an Administrator",
      "An administrator removes a user's sign-in factors, which help desk fraud asks for before a takeover",
      ["attack.persistence", "attack.credential-access", "attack.t1556.006"],
      `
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
level: medium`,
    ),
  },
  {
    id: "kubernetes_exec",
    type: "sigma",
    title: "Shell in a running pod",
    log: "Audit log",
    product: "kubernetes",
    content: rule(
      "Kubernetes Exec Into a Pod",
      "Somebody runs a command in a pod through the API server",
      ["attack.execution", "attack.t1609"],
      `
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
level: medium`,
    ),
  },
  {
    id: "proxy_raw_ip",
    type: "sigma",
    title: "Program from an IP address",
    log: "Web proxy",
    product: "",
    content: rule(
      "Program Downloaded From an IP Address",
      "A client downloads a program or script from a web server addressed by IP address instead of a name",
      ["attack.command-and-control", "attack.t1105"],
      `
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
level: medium`,
    ),
  },

  { id: "eventCount", type: "correlation", title: "Failed logons per user", log: "Event count", product: "windows", content: eventCountTemplate },
  { id: "valueCount", type: "correlation", title: "Many privileged groups listed", log: "Value count", product: "windows", content: valueCountTemplate },
  { id: "temporal", type: "correlation", title: "Scheduled task, then a SYSTEM shell", log: "Temporal", product: "windows", content: temporalTemplate },
  {
    id: "entra_spray",
    type: "correlation",
    title: "Password spray on Entra ID",
    log: "Value count",
    product: "azure",
    content: chain(
      rule(
        "Entra ID Sign-In With a Wrong Password",
        "A sign-in fails because of a wrong password",
        ["attack.credential-access", "attack.t1110.003"],
        `
logsource:
  product: azure
  service: signinlogs
detection:
  selection:
    ResultType: 50126
  condition: selection
level: informational`,
        "entra_wrong_password",
      ),
      rule(
        "Password Spray on Entra ID",
        "One address fails to sign in to many accounts",
        ["attack.credential-access", "attack.t1110.003"],
        `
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
level: high`,
      ),
    ),
  },
  {
    id: "okta_push",
    type: "correlation",
    title: "Push fatigue in Okta",
    log: "Event count",
    product: "okta",
    content: chain(
      rule(
        "Okta Push Sent",
        "Okta sends a push notification to approve a sign-in",
        ["attack.credential-access", "attack.t1621"],
        `
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType: system.push.send_factor_verify_push
  condition: selection
level: informational`,
        "okta_push_sent",
      ),
      rule(
        "Repeated Okta Pushes to One User",
        "A user gets many push notifications in a short time, until one is approved by mistake",
        ["attack.credential-access", "attack.t1621"],
        `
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
level: high`,
      ),
    ),
  },
  {
    id: "aws_new_admin",
    type: "correlation",
    title: "New AWS user made administrator",
    log: "Temporal",
    product: "aws",
    content: chain(
      rule(
        "AWS User Created",
        "An IAM user is created",
        ["attack.persistence", "attack.t1136.003"],
        `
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
level: low`,
        "aws_user_created",
      ),
      rule(
        "AWS Administrator Policy Attached to a User",
        "The AdministratorAccess policy is attached to an IAM user",
        ["attack.privilege-escalation", "attack.t1098.003"],
        `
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
level: medium`,
        "aws_admin_attached",
      ),
      rule(
        "New AWS User Made Administrator",
        "A user is created and gets full administrator rights within the hour",
        ["attack.persistence", "attack.privilege-escalation", "attack.t1136.003", "attack.t1098.003"],
        `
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
level: high`,
      ),
    ),
  },
];
