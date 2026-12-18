# pysigma-backend-cloudflare

A [pySigma](https://github.com/SigmaHQ/pySigma) backend that converts
[Sigma](https://sigmahq.io/) rules into the
[Cloudflare Rules language](https://developers.cloudflare.com/ruleset-engine/rules-language/),
the expression syntax of WAF custom rules, rate limiting rules and the other
phases of Cloudflare's Ruleset Engine.

```yaml
title: Path traversal in the query string
logsource:
    category: webserver
detection:
    selection:
        cs-uri-query|contains:
            - '../'
            - '%2e%2e%2f'
        cs-method: GET
    filter:
        c-ip|cidr: 10.0.0.0/8
    condition: selection and not filter
```

```text
(lower(http.request.uri.query) contains "../" or lower(http.request.uri.query) contains "%2e%2e%2f")
and lower(http.request.method) eq "get" and not ip.src in {10.0.0.0/8}
```

It works with pySigma 1.x and 2.x and is bundled in
[detection.studio](https://detection.studio) as the **Cloudflare** target.

## Installation

```sh
pip install ./packages/pysigma-backend-cloudflare   # from this repository
```

```python
from sigma.collection import SigmaCollection
from sigma.backends.cloudflare import CloudflareBackend

rules = SigmaCollection.from_yaml(open("rule.yml").read())
print(CloudflareBackend().convert(rules))
```

With `sigma-cli`: `sigma convert -t cloudflare rule.yml`.

## How Sigma maps to the Rules language

| Sigma | Cloudflare |
| --- | --- |
| `field: value` | `lower(field) eq "value"` |
| `field\|contains: value` | `lower(field) contains "value"` |
| `field\|startswith` / `endswith` | `starts_with(lower(field), "…")` / `ends_with(…)` |
| `field: 'a*b'` (other wildcards) | `field wildcard "a*b"` (case-insensitive) |
| `field: 'a?b'` (`?` wildcard) | `field matches "(?i)^a.b$"` |
| `field\|cased: …` | `eq`, `contains`, `strict wildcard` without `lower()` |
| `field: [a, b]` | `lower(field) in {"a" "b"}` |
| `field\|re: …` (`\|i`, `\|m`, `\|s`) | `field matches "(?i)…"` |
| `field\|cidr: 10.0.0.0/8` | `ip.src in {10.0.0.0/8}` |
| `field\|gt: 5` (`lt`, `gte`, `lte`) | `field gt 5` (`lt`, `ge`, `le`) |
| `field: null` / `field\|exists` | `field eq ""` / `field ne ""`; `len(…)` for headers |
| keywords | `lower(http.request.full_uri) contains "…"` |
| `and`, `or`, `not` | `and`, `or`, `not` |

Sigma matches case-insensitively; the Rules language is case-sensitive, so plain
values are compared with `lower(field)` and a lower-cased literal.

**Typed fields.** Integer fields (`http.response.code`, `cf.waf.score`, …), IP
fields (`ip.src`) and Boolean fields (`ssl`, `cf.client.bot`) are written
without quotes. `sc-status: '404'` becomes `http.response.code eq 404`.

**Arrays and maps.** Headers, query arguments, cookies and form fields are
arrays, matched with `any()`:

```yaml
http.request.headers["X-Api-Key"]|contains: test   # or cs(X-Api-Key)
```

```text
any(lower(http.request.headers["x-api-key"][*])[*] contains "test")
```

Header names are lower-cased, as in Cloudflare's header map. The W3C form
`cs(Header-Name)` is accepted for any request header.

## Field mapping

The backend applies the `cloudflare_waf` pipeline to every rule. It maps the
field names of Sigma's `webserver` and `proxy` rules, and common ECS names, to
Cloudflare fields:

| Sigma | Cloudflare |
| --- | --- |
| `cs-uri-query`, `c-uri-query`, `url.query` | `http.request.uri.query` |
| `cs-uri-stem`, `c-uri-stem`, `url.path` | `http.request.uri.path` |
| `cs-uri` | `http.request.uri` |
| `c-uri`, `url`, `url.full` | `http.request.full_uri` |
| `c-uri-extension`, `cs-uri-extension` | `http.request.uri.path.extension` |
| `cs-method` | `http.request.method` |
| `cs-version` | `http.request.version` |
| `cs-host`, `r-dns`, `url.domain` | `http.host` |
| `c-useragent`, `cs-user-agent`, `cs(User-Agent)` | `http.user_agent` |
| `cs-referrer`, `cs-referer`, `cs(Referer)` | `http.referer` |
| `cs-cookie`, `cs(Cookie)` | `http.cookie` |
| `cs-content-type` | `http.request.headers["content-type"]` |
| `c-ip`, `src_ip`, `source.ip`, `client.ip` | `ip.src` |
| `sc-status` | `http.response.code` |
| `sc-content-type` | `http.response.content_type.media_type` |

Cloudflare field names can also be used directly in rules. A field that is
neither mapped nor a Cloudflare field (for example `Image` in a Windows rule)
fails the conversion with an error, rather than producing an expression
Cloudflare would reject. Add your own mappings with a processing pipeline.

## Options

| Backend option | Default | Effect |
| --- | --- | --- |
| `keyword_field` | `http.request.full_uri` | Field searched by keywords (values without a field). |
| `rule_action` | `log` | Action of the custom rule in the `rule` output format. |

## Output formats

- `default`: the expression, ready to paste into the expression editor.
- `rule`: a custom rule as JSON for the
  [Rulesets API](https://developers.cloudflare.com/waf/custom-rules/create-api/):

  ```json
  {
    "action": "log",
    "description": "Path traversal in the query string",
    "enabled": true,
    "expression": "…"
  }
  ```

## Limitations

- `matches` (regular expressions) needs a Business or Enterprise plan, and the
  `log` action an Enterprise plan. Use `rule_action` to choose another action.
- Response fields such as `http.response.code` exist only in response phases,
  not in WAF custom rules on the request.
- Cloudflare limits an expression to 4,096 characters.
- Field references (`fieldref`) and correlation rules are not supported.

## Development

```sh
pip install -e '.[test]'
pytest
```

detection.studio bundles the built wheel in
`packages/pysigma-node/src/wheels/`. After changing the source, rebuild it:

```sh
pip wheel --no-deps -w ../pysigma-node/src/wheels .
```

`tests/test_bundled_wheel.py` fails while the bundled wheel is out of date.
