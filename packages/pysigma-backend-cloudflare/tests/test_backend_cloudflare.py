import json

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.cloudflare import CloudflareBackend


@pytest.fixture
def backend():
    return CloudflareBackend()


def convert(backend, detection: str, logsource: str = "category: webserver", **kwargs):
    rule = f"""
title: Test
status: test
logsource:
    {logsource}
detection:
{detection}
"""
    return backend.convert(SigmaCollection.from_yaml(rule), **kwargs)


def one(backend, detection: str, **kwargs) -> str:
    queries = convert(backend, detection, **kwargs)
    assert len(queries) == 1
    return queries[0]


# ── Strings: case-insensitive by default ─────────────────────────────────────


def test_eq_lowercases(backend):
    assert one(backend, "  sel:\n    http.host: Example.COM\n  condition: sel") == (
        'lower(http.host) eq "example.com"'
    )


def test_contains(backend):
    assert one(backend, "  sel:\n    cs-uri-query|contains: 'UNION SELECT'\n  condition: sel") == (
        'lower(http.request.uri.query) contains "union select"'
    )


def test_startswith_endswith(backend):
    assert one(
        backend,
        "  sel:\n    c-useragent|startswith: sqlmap\n    cs-uri-stem|endswith: .PHP\n  condition: sel",
    ) == (
        'starts_with(lower(http.user_agent), "sqlmap") and '
        'ends_with(lower(http.request.uri.path), ".php")'
    )


def test_inner_wildcard_uses_wildcard_operator(backend):
    assert one(backend, "  sel:\n    cs-uri-stem: '/admin/*/config*'\n  condition: sel") == (
        'http.request.uri.path wildcard "/admin/*/config*"'
    )


def test_wildcard_escapes_literal_asterisk_and_backslash(backend):
    assert one(backend, r"""  sel:
    cs-uri-query: 'a\*b*c\\d'
  condition: sel""") == r'http.request.uri.query wildcard "a\\*b*c\\\\d"'


def test_single_char_wildcard_falls_back_to_regex(backend):
    assert one(backend, "  sel:\n    cs-uri-stem: '/v?/api'\n  condition: sel") == (
        'http.request.uri.path matches "(?i)^/v./api$"'
    )


def test_any_value_and_empty_value(backend):
    assert one(backend, "  sel:\n    http.referer: '*'\n  condition: sel") == (
        'http.referer wildcard "*"'
    )
    assert one(backend, "  sel:\n    http.referer: ''\n  condition: sel") == 'http.referer eq ""'


def test_string_escaping(backend):
    assert one(backend, r"""  sel:
    cs-uri-query|contains: 'a"b\c'
  condition: sel""") == r'lower(http.request.uri.query) contains "a\"b\\c"'


def test_control_characters_are_hex_escaped(backend):
    assert one(backend, '  sel:\n    cs-uri-query|contains: "a\\tb"\n  condition: sel') == (
        'lower(http.request.uri.query) contains "a\\x09b"'
    )


def test_cased_modifier(backend):
    assert one(
        backend,
        "  sel:\n    c-useragent|cased|contains: Nikto\n    cs-uri-stem|cased: '/A*b'\n  condition: sel",
    ) == ('http.user_agent contains "Nikto" and http.request.uri.path strict wildcard "/A*b"')


def test_or_of_values_becomes_in_list(backend):
    assert one(backend, "  sel:\n    cs-method: [PUT, DELETE]\n  condition: sel") == (
        'lower(http.request.method) in {"put" "delete"}'
    )


def test_or_with_wildcards_is_not_an_in_list(backend):
    assert one(backend, "  sel:\n    cs-uri-stem|endswith: [.bak, .old]\n  condition: sel") == (
        'ends_with(lower(http.request.uri.path), ".bak") or '
        'ends_with(lower(http.request.uri.path), ".old")'
    )


def test_all_modifier(backend):
    assert one(
        backend, "  sel:\n    cs-uri-query|contains|all: [cmd, exec]\n  condition: sel"
    ) == (
        'lower(http.request.uri.query) contains "cmd" and '
        'lower(http.request.uri.query) contains "exec"'
    )


# ── Arrays: headers, arguments, cookies ──────────────────────────────────────


def test_header_lookup_uses_any_and_lowercase_key(backend):
    assert one(
        backend, '  sel:\n    http.request.headers["X-Api-Key"]|contains: test\n  condition: sel'
    ) == 'any(lower(http.request.headers["x-api-key"][*])[*] contains "test")'


def test_w3c_custom_header_field(backend):
    assert one(backend, "  sel:\n    cs(X-Forwarded-For): 1.2.3.4\n  condition: sel") == (
        'any(lower(http.request.headers["x-forwarded-for"][*])[*] eq "1.2.3.4")'
    )


def test_array_prefix_uses_wildcard(backend):
    assert one(
        backend, "  sel:\n    http.request.uri.args.names|startswith: debug\n  condition: sel"
    ) == 'any(http.request.uri.args.names[*] wildcard "debug*")'


def test_array_values_are_not_in_lists(backend):
    assert one(backend, '  sel:\n    http.request.cookies["role"]: [admin, root]\n  condition: sel') == (
        'any(lower(http.request.cookies["role"][*])[*] eq "admin") or '
        'any(lower(http.request.cookies["role"][*])[*] eq "root")'
    )


def test_array_regex(backend):
    assert one(
        backend, '  sel:\n    http.request.headers["accept"]|re: "^\\\\w+$"\n  condition: sel'
    ) == 'any(http.request.headers["accept"][*] matches "^\\w+$")'


def test_array_exists_and_null(backend):
    assert one(backend, '  sel:\n    cs(X-Debug)|exists: true\n  condition: sel') == (
        'len(http.request.headers["x-debug"]) gt 0'
    )
    assert one(backend, '  sel:\n    cs(X-Debug): null\n  condition: sel') == (
        'len(http.request.headers["x-debug"]) eq 0'
    )


# ── Typed fields ─────────────────────────────────────────────────────────────


def test_integer_field(backend):
    assert one(backend, "  sel:\n    sc-status: 404\n  condition: sel") == "http.response.code eq 404"
    # Quoted numbers in YAML are strings in Sigma; the field type decides.
    assert one(backend, "  sel:\n    sc-status: '500'\n  condition: sel") == (
        "http.response.code eq 500"
    )
    assert one(backend, "  sel:\n    sc-status: [401, 403]\n  condition: sel") == (
        "http.response.code in {401 403}"
    )


def test_number_on_string_field_is_text(backend):
    assert one(backend, "  sel:\n    cs-uri-query: 1\n  condition: sel") == (
        'lower(http.request.uri.query) eq "1"'
    )


def test_compare_operators(backend):
    assert one(backend, "  sel:\n    cf.waf.score|lt: 20\n  condition: sel") == "cf.waf.score lt 20"
    assert one(backend, "  sel:\n    cf.bot_management.score|gte: 30\n  condition: sel") == (
        "cf.bot_management.score ge 30"
    )


def test_compare_on_string_field_fails(backend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Integer"):
        one(backend, "  sel:\n    http.host|gt: 3\n  condition: sel")


def test_ip_fields(backend):
    assert one(backend, "  sel:\n    c-ip: 192.0.2.1\n  condition: sel") == "ip.src eq 192.0.2.1"
    assert one(backend, "  sel:\n    c-ip|cidr: 192.0.2.0/24\n  condition: sel") == (
        "ip.src in {192.0.2.0/24}"
    )
    assert one(backend, "  sel:\n    c-ip: [192.0.2.1, 2001:db8::/32]\n  condition: sel") == (
        "ip.src in {192.0.2.1 2001:db8::/32}"
    )


def test_cidr_on_string_field_fails(backend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="IP field"):
        one(backend, "  sel:\n    http.host|cidr: 10.0.0.0/8\n  condition: sel")


def test_boolean_fields(backend):
    assert one(backend, "  sel:\n    cf.client.bot: true\n  condition: sel") == "cf.client.bot"
    assert one(backend, "  sel:\n    ssl: false\n  condition: sel") == "not ssl"


# ── Regular expressions ──────────────────────────────────────────────────────


def test_regex_keeps_backslashes_and_escapes_quotes(backend):
    assert one(
        backend, """  sel:\n    cs-uri-query|re: '(?:\\.\\./){2,}"'\n  condition: sel"""
    ) == 'http.request.uri.query matches "(?:\\.\\./){2,}\\""'


def test_regex_flags(backend):
    assert one(backend, "  sel:\n    c-useragent|re|i|s: 'curl.*'\n  condition: sel") == (
        'http.user_agent matches "(?is)curl.*"'
    )


# ── Conditions ───────────────────────────────────────────────────────────────


def test_precedence_and_not(backend):
    assert one(
        backend,
        """  a:
    cs-method: POST
  b:
    cs-uri-stem|contains: /login
  c:
    c-ip|cidr: 10.0.0.0/8
  condition: (a or b) and not c""",
    ) == (
        '(lower(http.request.method) eq "post" or lower(http.request.uri.path) contains "/login")'
        " and not ip.src in {10.0.0.0/8}"
    )


def test_keywords_search_full_uri(backend):
    assert one(backend, "  kw:\n    - '/etc/passwd'\n    - 'win.ini'\n  condition: kw") == (
        'lower(http.request.full_uri) contains "/etc/passwd" or '
        'lower(http.request.full_uri) contains "win.ini"'
    )


def test_keyword_field_option():
    backend = CloudflareBackend(keyword_field="http.request.uri.query")
    assert one(backend, "  kw:\n    - 'select'\n  condition: kw") == (
        'lower(http.request.uri.query) contains "select"'
    )


# ── Errors ───────────────────────────────────────────────────────────────────


def test_unknown_field_fails_with_hint(backend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="processing pipeline"):
        one(
            backend,
            "  sel:\n    Image|endswith: '\\\\cmd.exe'\n  condition: sel",
            logsource="category: process_creation\n    product: windows",
        )


def test_lookup_on_non_map_fails(backend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="not a map"):
        one(backend, '  sel:\n    http.host["x"]: a\n  condition: sel')


def test_field_reference_unsupported(backend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="fieldref"):
        one(backend, "  sel:\n    http.host|fieldref: http.referer\n  condition: sel")


# ── Output formats ───────────────────────────────────────────────────────────


def test_rule_output_format():
    backend = CloudflareBackend(rule_action="block")
    output = backend.convert(
        SigmaCollection.from_yaml(
            """
title: Block sqlmap
logsource:
    category: webserver
detection:
    sel:
        c-useragent|contains: sqlmap
    condition: sel
"""
        ),
        "rule",
    )
    assert json.loads(output) == {
        "action": "block",
        "description": "Block sqlmap",
        "enabled": True,
        "expression": 'lower(http.user_agent) contains "sqlmap"',
    }


def test_plugin_registration():
    from sigma.plugins import InstalledSigmaPlugins

    plugins = InstalledSigmaPlugins.autodiscover()
    assert plugins.backends["cloudflare"] is CloudflareBackend
    assert "cloudflare_waf" in plugins.pipelines
