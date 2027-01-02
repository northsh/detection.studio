var e=`---
icon: okta
title: Suspicious sign-in locations
description: Find stolen SaaS sessions by network, distance and first use, with Splunk and ES|QL queries that also work without a GeoIP lookup.
badges: ["impossible travel", "ASN", "sessions", "pipelines"]
---

> [!TIP] Page summary
> - Alert first on one session used from two networks. The network's autonomous system number (ASN) is in the Okta and Entra ID logs.
> - Compute travel over a fixed hour, and use it to raise the priority of other alerts.
> - If a log only has an address, look for a network that is new to the user and to the company.
> - Treat a familiar location as no proof of safety, as attackers rent residential proxies.

Two sign-ins minutes apart can place the same person in different countries when they use a VPN or a phone network. An impossible travel check compares the distance with the time available, so it can flag those sign-ins and miss an attacker using an address near the victim.

In the [Midnight Blizzard](/docs/advanced/midnight-blizzard) intrusion, the password spray came from residential proxies. A stronger signal is a change of network within one session, since a browser cookie should stay on the device it was issued to.

> [!NOTE] Test the queries on your own data
> The Splunk and ES|QL queries on this page haven't been run on a live system. Try each one over a week of sign-ins before you schedule it.

## Location fields in SaaS logs

Before adding a location lookup, inspect a sign-in event. Okta and Entra ID already resolve the address for you.

| Log | Address | Network | Coordinates | Session or credential |
| --- | --- | --- | --- | --- |
| [Okta System Log](/docs/sources/okta) | \`client.ipAddress\` | \`securityContext.asNumber\` | \`client.geographicalContext.geolocation\` | \`authenticationContext.externalSessionId\` |
| [Entra ID](/docs/sources/entra-id) \`SigninLogs\` | \`IPAddress\` | \`AutonomousSystemNumber\` | In \`LocationDetails\` | \`SessionId\` |
| [GitHub audit log](/docs/sources/github) | \`actor_ip\`, once IP disclosure is on | None | Country in \`actor_location.country_code\` | \`hashed_token\` |
| [AWS CloudTrail](/docs/sources/aws) | \`sourceIPAddress\` | None | None | \`userIdentity.accessKeyId\` |

An identity provider sees its own session. A cookie stolen from Slack or GitHub shows up in that app's log, so collect those logs too.

## One session on two networks

A replayed Okta cookie keeps its session ID and arrives from the attacker's network. The rule below tries to catch that by counting addresses per user. Before reading on, try to change the count and the group so that all three runs come out right.

\`\`\`sigma live exercise focus="19-30"
title: Okta session activity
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
\`\`\`
\`\`\`json replay
[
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
\`\`\`
\`\`\`yaml pipeline target="esql"
name: Okta in Elastic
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
\`\`\`

> [!SUCCESS]- Show the answer
> Count \`securityContext.asNumber\` and group by \`authenticationContext.externalSessionId\`. A phone can change address all day inside one carrier's ASN, and a second device has a session of its own.
>
> A laptop that moves from home Wi-Fi to a phone hotspot still alerts. Keep the rule at medium, and raise it when the second network belongs to a hosting provider or the session opens the Okta Admin Console.

The filter file leaves out traffic from the company VPN's ASN. A session that moves onto the VPN then has one network left to count.

\`\`\`sigma live focus="19-31"
title: Okta session activity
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
\`\`\`
\`\`\`json replay
[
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
\`\`\`
\`\`\`yaml pipeline target="esql"
name: Okta in Elastic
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
\`\`\`
\`\`\`yaml filter focus="8-10"
title: Company VPN exits
logsource:
  product: okta
  service: okta
filter:
  rules:
    - 6b0d3c1e-52a7-4f0e-9c48-1d7e5a2f9b36 # Okta session activity
  company_vpn:
    securityContext.asNumber: 64500
  condition: not company_vpn
\`\`\`

Exclude an ASN when your company owns it. If the VPN runs on a cloud provider, filter on its exact addresses, as the attacker can rent a server in the same ASN.

<Cards>
<Card href="/docs/deeper/saas-hunting">Okta's own event for an admin session that changes network.</Card>
<Card href="/docs/deeper/identity-grouping">Group cloud API calls by credential.</Card>
</Cards>

## Distance between sign-ins

Sigma can pick the sign-ins, but it has no way to compare the coordinates of two events. Add that part with a [pipeline](/docs/data-quality/field-mapping) that appends it to the converted query. Edit the pipeline tab and the query follows.

\`\`\`sigma live targets="splunk,esql" focus="7-10" open="pipeline"
title: Okta sign-ins faster than a plane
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
\`\`\`
\`\`\`yaml pipeline target="splunk" focus="7-27"
name: Travel speed in Splunk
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
\`\`\`
\`\`\`yaml pipeline target="esql" focus="17-31"
name: Travel distance in ES|QL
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
\`\`\`

Splunk sorts each user's sign-ins, copies the previous one onto the next with \`streamstats\`, and works out the speed. \`global=f\` keeps one user's last sign-in from landing on another's row. The one-minute floor on \`hours\` avoids a division by zero.

The ES|QL query leaves speed out. It looks at one hour, so two sign-ins 1,000 km apart are faster than a plane whatever the minutes between them. Schedule it every 15 minutes, and suppress repeats per user, as each pair stays in view for an hour. With three or more places, the two corners can be further apart than any real pair, so read \`addresses\` before you act.

### Coordinates from an address

For CloudTrail and other logs without coordinates, resolve the address first and feed \`lat\` and \`lon\` into the same steps.

\`\`\`spl [Hand-written: Splunk]
| rename sourceIPAddress AS src
| iplocation src
| where isnotnull(lat) AND isnotnull(lon)
\`\`\`

\`\`\`esql [Hand-written: ES|QL]
| IP_LOCATION geo = source.ip
| EVAL lat = ST_Y(geo.location), lon = ST_X(geo.location)
\`\`\`

\`IP_LOCATION\` is a preview command from Elastic Stack 9.5. On earlier versions, use the \`source.geo.location\` field that Elastic's integrations add at ingest.

### Sign-ins to leave out

| Sign-in | Effect on the distance | What to do |
| --- | --- | --- |
| VPN or secure web gateway | The user appears at the exit | Leave out your own exits by address |
| Phone network | The address can resolve to a regional hub | Require a different ASN as well as the distance |
| Token refresh by a cloud service | The provider's region appears | Keep to interactive sign-ins, \`IsInteractive\` in Entra ID |
| Satellite and in-flight internet | The address resolves to a ground station | Leave out the provider's ASN |

Elastic's [Entra ID travel rule](https://github.com/elastic/detection-rules/blob/main/rules/integrations/azure/initial_access_entra_id_signin_impossible_travel.toml) uses 500 km and 800 km/h, and drops pairs that share a country and a network provider. Those numbers are a fair start for your own data.

## Without a GeoIP lookup

An address tells you which network it came from, even when nothing says where that network is. Cut it to a prefix and ask who has used that prefix before. The queries below search 30 days. They keep a prefix that one user has, first seen in the last day.

\`\`\`spl [Hand-written: Splunk]
index=saas action=success earliest=-30d
| eval net=if(match(src, ":"),
    mvjoin(mvindex(split(src, ":"), 0, 1), ":"),
    mvjoin(mvindex(split(src, "."), 0, 1), "."))
| stats min(_time) AS first_seen values(src) AS src values(sourcetype) AS logs by user net
| eventstats dc(user) AS users by net
| where users=1 AND first_seen>=relative_time(now(), "-1d")
\`\`\`

\`\`\`esql [Hand-written: ES|QL]
FROM logs-okta.system-*, logs-azure.signinlogs-*, logs-github.audit-*
| WHERE @timestamp >= NOW() - 30 days AND source.ip IS NOT NULL AND user.name IS NOT NULL
| EVAL net = IP_PREFIX(source.ip, 16, 32)
| STATS first_seen = MIN(@timestamp), addresses = VALUES(source.ip), logs = VALUES(data_stream.dataset)
    BY user.name, net
| INLINE STATS users = COUNT_DISTINCT(user.name) BY net
| WHERE users == 1 AND first_seen >= NOW() - 1 day
\`\`\`

Both need each person under one user name in all of the logs. The Splunk search also expects \`src\` and \`action\`, the names in Splunk's Authentication data model. \`INLINE STATS\` needs Elastic Stack 9.2 or later. A new starter matches on the first day, so leave out accounts younger than your look-back.

A /16 for IPv4 and a /32 for IPv6 are a rough substitute for the provider. Large carriers own many of them. Unrelated customers of a cloud share one. Treat a match as a hunt or a [weak signal](/docs/correlation#chaining-weak-signals). Pair it with something the attacker does next, such as an MFA reset, a new inbox rule or a new access key.

### Credentials that shouldn't move

Temporary AWS keys start with \`ASIA\` and belong to one session, so two networks on one key within an hour deserve a look. This search needs no history.

\`\`\`spl [Hand-written: Splunk]
index=aws sourcetype=aws:cloudtrail userIdentity.accessKeyId="ASIA*" earliest=-1h
| rex field=sourceIPAddress "^(?<net>\\d+\\.\\d+)\\.\\d+\\.\\d+$"
| stats dc(net) AS networks values(sourceIPAddress) AS addresses by userIdentity.accessKeyId
| where networks>1
\`\`\`

\`\`\`esql [Hand-written: ES|QL]
FROM logs-aws.cloudtrail-*
| WHERE @timestamp >= NOW() - 1 hour AND source.ip IS NOT NULL
    AND aws.cloudtrail.user_identity.access_key_id LIKE "ASIA*"
| EVAL net = IP_PREFIX(source.ip, 16, 32)
| STATS networks = COUNT_DISTINCT(net), addresses = VALUES(source.ip)
    BY aws.cloudtrail.user_identity.access_key_id
| WHERE networks > 1
\`\`\`

Calls that an AWS service makes for the user carry a service name in \`sourceIPAddress\`, and both searches skip them. Calls through a VPC endpoint can show a private address, so leave out your own ranges.

### An ASN table of your own

A table of prefixes and their ASN gives CloudTrail the field Okta already has. MaxMind's GeoLite2 ASN data comes as a CSV with a \`network\` column, which Splunk can match by range:

\`\`\`ini [transforms.conf (hand-written)]
[asn_by_cidr]
filename = asn_by_cidr.csv
match_type = CIDR(network)
max_matches = 1
\`\`\`

Sort the file with the most specific prefixes first, as Splunk takes matches in file order. Elastic's integrations look the ASN up at ingest and store it in \`source.as.number\`. For a log you ship yourself, a [\`range\` enrich policy](https://www.elastic.co/docs/manage-data/ingest/transform-enrich/example-enrich-data-by-matching-value-to-range) on an \`ip_range\` field returns the ASN for each address. Address blocks change hands, so watch the [age of the table](/docs/enrichment#checking-the-lookup).

## Detections you already pay for

Identity providers score location with history you don't have, so collect their verdicts and correlate them with your own. Microsoft's [risk detections](https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-risks) include these, all part of its Premium tier:

| \`riskEventType\` | Raised when |
| --- | --- |
| \`unlikelyTravel\` | Two sign-ins are too far apart for the time between them, and one place is unusual for the user |
| \`mcasImpossibleTravel\` | Defender for Cloud Apps sees activity from two distant places |
| \`newCountry\` | Activity comes from a place the user hasn't been before |
| \`anomalousToken\` | A token has an odd lifetime or arrives from an unfamiliar place |

## Triage

1. Check whether the second address belongs to your VPN, web gateway or a hosting provider.
2. Compare the device: user agent, device ID, and whether the device is managed.
3. Read what the session did next, by session ID and not by user.
4. If the sign-in isn't the user's, revoke the sessions as well as the password. A stolen cookie can keep working after a password reset.

## References

- [Elastic: Entra ID impossible travel rule](https://github.com/elastic/detection-rules/blob/main/rules/integrations/azure/initial_access_entra_id_signin_impossible_travel.toml)
- [Elastic: Okta session cookie replay rule](https://github.com/elastic/detection-rules/blob/main/rules/integrations/okta/credential_access_okta_aitm_session_cookie_replay.toml)
- [Splunk: Geographic Improbable Location](https://github.com/splunk/security_content/blob/develop/detections/cloud/geographic_improbable_location.yml)
- [Panther: Impossible travel login rule](https://github.com/panther-labs/panther-analysis/blob/main/rules/standard_rules/impossible_travel_login.py)
- [Elastic: ES|QL spatial functions](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/spatial-functions)
- [Elastic: ES|QL IP_LOCATION](https://www.elastic.co/docs/reference/query-languages/esql/commands/ip-location)
- [Microsoft: Risk detections in Entra ID Protection](https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-risks)
- [Okta: System Log API](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/SystemLog/)
`;export{e as default};
//# sourceMappingURL=sign-in-locations-DCwmiyLH.js.map