"""pySigma backend for the Cloudflare Rules language.

The Rules language (also called the "wirefilter" syntax) is the expression
language used by Cloudflare WAF custom rules, rate limiting rules, transform
rules and the other phases of the Ruleset Engine, e.g.::

    lower(http.request.uri.path) contains "/wp-admin" and not ip.src in {10.0.0.0/8}

Sigma matches strings case-insensitively, the Rules language case-sensitively,
so plain values are compared against ``lower(field)`` with a lower-cased
literal, and patterns use the case-insensitive ``wildcard`` operator. Values
with the ``cased`` modifier keep the case-sensitive operators.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, ClassVar, Dict, List, Optional, Tuple, Union

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.conversion.state import ConversionState
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.cloudflare import cloudflare_waf_pipeline
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)

# ── Field typing ──────────────────────────────────────────────────────────────
#
# The Rules language is typed: integers, IP addresses and booleans are written
# without quotes, and array fields must be unpacked with ``[*]`` inside
# ``any()``. Every field not listed below is treated as a String.

INTEGER_FIELDS = frozenset(
    {
        "http.response.code",
        "http.request.body.size",
        "http.request.timestamp.sec",
        "http.request.timestamp.msec",
        "ip.src.asnum",
        "ip.geoip.asnum",
        "cf.edge.server_port",
        "cf.threat_score",
        "cf.bot_management.score",
        "cf.waf.score",
        "cf.waf.score.sqli",
        "cf.waf.score.xss",
        "cf.waf.score.rce",
        "cf.waf.content_scan.num_obj",
        "cf.waf.content_scan.num_malicious_obj",
        "tcp.dstport",
        "tcp.srcport",
        "udp.dstport",
        "udp.srcport",
    }
)

IP_FIELDS = frozenset({"ip.src", "ip.dst", "cf.edge.server_ip"})

BOOLEAN_FIELDS = frozenset(
    {
        "ssl",
        "cf.client.bot",
        "cf.bot_management.verified_bot",
        "cf.bot_management.static_resource",
        "cf.bot_management.js_detection.passed",
        "cf.tls_client_auth.cert_presented",
        "cf.tls_client_auth.cert_verified",
        "cf.waf.credential_check.password_leaked",
        "cf.waf.credential_check.username_and_password_leaked",
        "cf.waf.content_scan.has_obj",
        "cf.waf.content_scan.has_malicious_obj",
        "http.request.body.truncated",
        "http.request.headers.truncated",
    }
)

ARRAY_FIELDS = frozenset(
    {
        "http.request.headers.names",
        "http.request.headers.values",
        "http.request.uri.args.names",
        "http.request.uri.args.values",
        "raw.http.request.uri.args.names",
        "raw.http.request.uri.args.values",
        "http.request.body.form.names",
        "http.request.body.form.values",
        "http.request.accepted_languages",
        "http.response.headers.names",
        "http.response.headers.values",
    }
)

# Maps whose lookups (``map["key"]``) return Array<String>.
ARRAY_MAPS = frozenset(
    {
        "http.request.headers",
        "http.request.uri.args",
        "raw.http.request.uri.args",
        "http.request.cookies",
        "http.request.body.form",
        "http.response.headers",
    }
)

# Header maps are keyed by lower-cased header name.
LOWERCASE_KEY_MAPS = frozenset({"http.request.headers", "http.response.headers"})

_FIELD_RE = re.compile(
    r"""^(?P<name>(?:raw\.)?(?:http|ip|cf|ssl|tcp|udp|icmp)(?:\.[a-z0-9_]+)*)"""
    r"""(?:\[\s*"(?P<key>(?:[^"\\]|\\.)*)"\s*\]|\[(?P<index>\d+)\])?$"""
)
# W3C extended log format custom header fields, e.g. cs(X-Forwarded-For).
_W3C_HEADER_RE = re.compile(r"^cs\((?P<header>[A-Za-z0-9_-]+)\)$")

STRING, ARRAY, INTEGER, IP, BOOLEAN = "string", "array", "integer", "ip", "boolean"


def escape_string(value: str) -> str:
    """Escape a value for a double-quoted Rules language string literal.

    Only ``\\"``, ``\\\\``, ``\\xHH`` and octal escapes exist, so control
    characters are written as ``\\xHH``.
    """
    out = []
    for c in value:
        if c in '"\\':
            out.append("\\" + c)
        elif ord(c) < 0x20 or ord(c) == 0x7F:
            out.append(f"\\x{ord(c):02x}")
        else:
            out.append(c)
    return "".join(out)


def quote(value: str) -> str:
    return '"' + escape_string(value) + '"'


def quote_regex(regex: str) -> str:
    """Quote a regular expression literal.

    Regex literals keep backslashes as written (``"\\d+"`` is the regex
    ``\\d+``); only a double quote must be escaped.
    """
    return '"' + regex.replace('"', '\\"') + '"'


class CloudflareBackend(TextQueryBackend):
    """Convert Sigma rules into Cloudflare Rules language expressions."""

    name: ClassVar[str] = "Cloudflare Rules language"
    identifier: ClassVar[str] = "cloudflare"
    formats: ClassVar[Dict[str, str]] = {
        "default": "Plain Rules language expression",
        "rule": "Custom rule as JSON, ready for the Rulesets API",
    }
    requires_pipeline: ClassVar[bool] = False
    # Maps Sigma web log fields (cs-uri-query, c-useragent, …) to Cloudflare fields.
    backend_processing_pipeline: ClassVar[ProcessingPipeline] = cloudflare_waf_pipeline()

    # Precedence in the Rules language: not > and > xor > or.
    precedence: ClassVar[Tuple[type, type, type]] = (ConditionNOT, ConditionAND, ConditionOR)
    group_expression: ClassVar[str] = "({expr})"
    token_separator: ClassVar[str] = " "
    or_token: ClassVar[str] = "or"
    and_token: ClassVar[str] = "and"
    not_token: ClassVar[str] = "not"
    eq_token: ClassVar[str] = " eq "

    str_quote: ClassVar[str] = '"'
    escape_char: ClassVar[str] = "\\"
    wildcard_multi: ClassVar[str] = "*"
    wildcard_single: ClassVar[str] = "?"

    re_expression: ClassVar[str] = "{field} matches {regex}"
    re_flag_prefix: ClassVar[bool] = True
    re_flags: ClassVar[Dict[SigmaRegularExpressionFlag, str]] = {
        SigmaRegularExpressionFlag.IGNORECASE: "i",
        SigmaRegularExpressionFlag.MULTILINE: "m",
        SigmaRegularExpressionFlag.DOTALL: "s",
    }

    compare_operators: ClassVar[Dict[CompareOperators, str]] = {
        CompareOperators.LT: "lt",
        CompareOperators.LTE: "le",
        CompareOperators.GT: "gt",
        CompareOperators.GTE: "ge",
    }

    # "a or b or c" on one field becomes "field in {a b c}".
    convert_or_as_in: ClassVar[bool] = True
    convert_and_as_in: ClassVar[bool] = False
    in_expressions_allow_wildcards: ClassVar[bool] = False
    field_in_list_expression: ClassVar[str] = "{field} {op} {{{list}}}"
    or_in_operator: ClassVar[str] = "in"
    list_separator: ClassVar[str] = " "

    def __init__(
        self,
        processing_pipeline: Optional[ProcessingPipeline] = None,
        collect_errors: bool = False,
        **backend_options: Any,
    ):
        super().__init__(processing_pipeline, collect_errors, **backend_options)
        # Field searched by keywords (values not bound to a field). Sigma web rules
        # use keywords for strings anywhere in the request line, which Cloudflare
        # exposes as the full URI.
        self.keyword_field: str = backend_options.get("keyword_field", "http.request.full_uri")
        # Action of the custom rule emitted by the "rule" output format.
        self.rule_action: str = backend_options.get("rule_action", "log")

    # ── Fields ────────────────────────────────────────────────────────────────

    def resolve_field(self, field: Optional[str]) -> Tuple[str, str]:
        """Return the Rules language spelling of a field and its type.

        Raises an error for names that are not Cloudflare fields, which usually
        means the rule needs a processing pipeline mapping its fields.
        """
        if field is None:
            raise SigmaFeatureNotSupportedByBackendError(
                "Values not bound to a field are only supported as keywords."
            )
        w3c = _W3C_HEADER_RE.match(field)
        if w3c:
            return f'http.request.headers["{w3c.group("header").lower()}"]', ARRAY

        match = _FIELD_RE.match(field)
        if not match:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Field '{field}' is not a Cloudflare Rules language field. Map it with a"
                " processing pipeline (e.g. to http.request.uri.path or"
                ' http.request.headers["x-custom"]).'
            )
        name, key, index = match.group("name", "key", "index")
        if key is not None:
            if name not in ARRAY_MAPS:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Field '{name}' is not a map and can't be looked up by key."
                )
            if name in LOWERCASE_KEY_MAPS:
                key = key.lower()
            return f'{name}["{key}"]', ARRAY
        if index is not None:
            # Indexed array element, e.g. http.request.headers.names[0].
            return f"{name}[{index}]", STRING
        if name in ARRAY_FIELDS:
            return name, ARRAY
        if name in INTEGER_FIELDS:
            return name, INTEGER
        if name in IP_FIELDS:
            return name, IP
        if name in BOOLEAN_FIELDS:
            return name, BOOLEAN
        return name, STRING

    @staticmethod
    def _lhs(field: str, kind: str, func: Optional[str] = None) -> str:
        """Left-hand side of a comparison, optionally wrapped in a function.

        Array elements are unpacked: ``lower(f[*])[*]``, to be used in ``any()``.
        """
        if kind == ARRAY:
            return f"{func}({field}[*])[*]" if func else f"{field}[*]"
        return f"{func}({field})" if func else field

    @staticmethod
    def _wrap(expr: str, kind: str) -> str:
        return f"any({expr})" if kind == ARRAY else expr

    # ── Strings ───────────────────────────────────────────────────────────────

    @staticmethod
    def _plain(value: SigmaString) -> Optional[str]:
        """The value as plain text, or None if it contains wildcards."""
        return None if value.contains_special() else str(value)

    def _string_condition(self, field: Optional[str], value: SigmaString, cased: bool) -> str:
        name, kind = self.resolve_field(field)
        if kind in (INTEGER, IP, BOOLEAN):
            return self._typed_condition(name, kind, str(value), value)

        # Strip leading/trailing "*" to detect contains/startswith/endswith.
        starts = value.startswith(SpecialChars.WILDCARD_MULTI)
        ends = value.endswith(SpecialChars.WILDCARD_MULTI) and len(value) > 1
        inner = value[1 if starts else 0 : len(value) - (1 if ends else 0)]
        plain = self._plain(inner)

        lhs_lower = self._lhs(name, kind, None if cased else "lower")
        literal = (lambda s: quote(s)) if cased else (lambda s: quote(s.lower()))

        if plain is not None and plain != "":
            if starts and ends:
                expr = f"{lhs_lower} contains {literal(plain)}"
            elif not starts and not ends:
                expr = f"{lhs_lower} eq {literal(plain)}"
            elif kind == STRING:
                func = "starts_with" if ends else "ends_with"
                expr = f"{func}({lhs_lower}, {literal(plain)})"
            else:
                expr = self._wildcard(name, kind, value, cased)
        elif plain == "":
            # "" is an empty value, "*" any value.
            expr = (
                f'{self._lhs(name, kind)} wildcard "*"'
                if starts or ends
                else f'{self._lhs(name, kind)} eq ""'
            )
        elif any(part is SpecialChars.WILDCARD_SINGLE for part in value.s):
            expr = self._regex_from_string(name, kind, value, cased)
        else:
            expr = self._wildcard(name, kind, value, cased)
        return self._wrap(expr, kind)

    def _wildcard(self, name: str, kind: str, value: SigmaString, cased: bool) -> str:
        """``wildcard`` (case-insensitive) or ``strict wildcard`` match on the whole value."""
        pattern = []
        for part in value.s:
            if part is SpecialChars.WILDCARD_MULTI:
                pattern.append("*")
            elif isinstance(part, str):
                pattern.append(part.replace("\\", "\\\\").replace("*", "\\*"))
            else:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Value part {part!r} is not supported by the Cloudflare backend."
                )
        op = "strict wildcard" if cased else "wildcard"
        return f"{self._lhs(name, kind)} {op} {quote(''.join(pattern))}"

    def _regex_from_string(self, name: str, kind: str, value: SigmaString, cased: bool) -> str:
        """Fallback for ``?`` wildcards, which ``wildcard`` does not support."""
        regex = str(value.to_regex().regexp)
        prefix = "" if cased else "(?i)"
        return f"{self._lhs(name, kind)} matches {quote_regex(prefix + '^' + regex + '$')}"

    def _typed_condition(self, name: str, kind: str, raw: str, original: Any) -> str:
        """Equality on an Integer, IP or Boolean field."""
        raw = raw.strip()
        if kind == INTEGER:
            if not re.fullmatch(r"-?\d+", raw):
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Field '{name}' is an Integer, '{original}' is not a whole number."
                )
            return f"{name} eq {int(raw)}"
        if kind == IP:
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Field '{name}' is an IP address, '{original}' is not an IP address or CIDR."
                )
            if "/" not in raw:
                return f"{name} eq {network.network_address}"
            return f"{name} in {{{network}}}"
        # Boolean
        lowered = raw.lower()
        if lowered in ("true", "1", "yes"):
            return name
        if lowered in ("false", "0", "no"):
            return f"not {name}"
        raise SigmaFeatureNotSupportedByBackendError(
            f"Field '{name}' is a Boolean, '{original}' is not true or false."
        )

    @staticmethod
    def _ip_literal(raw: str) -> str:
        """An address as written, or a CIDR range normalised to its network."""
        network = ipaddress.ip_network(raw, strict=False)
        return str(network) if "/" in raw else str(network.network_address)

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        return self._string_condition(cond.field, cond.value, cased=False)

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        return self._string_condition(cond.field, cond.value, cased=True)

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Keywords: search the configured keyword field (default: the full URI)."""
        value = cond.value
        # Keywords match anywhere in the event, so they are "contains" matches.
        if not value.startswith(SpecialChars.WILDCARD_MULTI):
            value = SpecialChars.WILDCARD_MULTI + value
        if not value.endswith(SpecialChars.WILDCARD_MULTI):
            value = value + SpecialChars.WILDCARD_MULTI
        return self._string_condition(
            self.keyword_field, value, cased=isinstance(cond.value, SigmaCasedString)
        )

    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        value = SigmaString("*" + str(cond.value) + "*")
        return self._string_condition(self.keyword_field, value, cased=False)

    # ── Numbers, booleans, IPs ────────────────────────────────────────────────

    def convert_condition_field_eq_val_num(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        name, kind = self.resolve_field(cond.field)
        if kind == INTEGER:
            return f"{name} eq {cond.value}"
        if kind in (IP, BOOLEAN):
            return self._typed_condition(name, kind, str(cond.value), cond.value)
        # Numbers on string fields (e.g. a query parameter) are compared as text.
        return self._string_condition(cond.field, SigmaString(str(cond.value)), cased=False)

    def convert_condition_field_eq_val_bool(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        name, kind = self.resolve_field(cond.field)
        if kind != BOOLEAN:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Field '{name}' is not a Boolean field and can't be compared to {cond.value}."
            )
        return name if cond.value.boolean else f"not {name}"

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        name, kind = self.resolve_field(cond.field)
        if kind != IP:
            raise SigmaFeatureNotSupportedByBackendError(
                f"The cidr modifier needs an IP field such as ip.src, not '{name}'."
            )
        return f"{name} in {{{cond.value.network}}}"

    def convert_condition_field_compare_op_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        name, kind = self.resolve_field(cond.field)
        if kind != INTEGER:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Comparison operators need an Integer field, '{name}' is not one."
            )
        value: SigmaCompareExpression = cond.value
        op = self.compare_operators.get(value.op)
        if op is None:  # NEQ
            return f"{name} ne {value.number}"
        return f"{name} {op} {value.number}"

    # ── Regular expressions ───────────────────────────────────────────────────

    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        name, kind = self.resolve_field(cond.field)
        if kind not in (STRING, ARRAY):
            raise SigmaFeatureNotSupportedByBackendError(
                f"Regular expressions need a String field, '{name}' is not one."
            )
        regex: SigmaRegularExpression = cond.value
        flags = "".join(sorted(self.re_flags[f] for f in regex.flags))
        pattern = (f"(?{flags})" if flags else "") + str(regex.regexp)
        return self._wrap(f"{self._lhs(name, kind)} matches {quote_regex(pattern)}", kind)

    convert_condition_field_eq_val_re_contains = convert_condition_field_eq_val_re

    def convert_condition_val_re(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        return self.convert_condition_field_eq_val_re(
            ConditionFieldEqualsValueExpression(self.keyword_field, cond.value), state
        )

    # ── Null / exists / field references ──────────────────────────────────────

    def convert_condition_field_eq_val_null(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        name, kind = self.resolve_field(cond.field)
        if kind == ARRAY:
            # No values for this header/argument/cookie.
            return f"len({name}) eq 0"
        if kind == STRING:
            return f'{name} eq ""'
        raise SigmaFeatureNotSupportedByBackendError(
            f"Field '{name}' always has a value, null can't be matched."
        )

    def convert_condition_field_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        name, kind = self.resolve_field(cond.field)
        if kind == ARRAY:
            return f"len({name}) gt 0"
        if kind == STRING:
            return f'{name} ne ""'
        raise SigmaFeatureNotSupportedByBackendError(
            f"Field '{name}' always exists, the exists modifier can't be applied."
        )

    def convert_condition_field_not_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        return self.convert_condition_field_eq_val_null(cond, state)

    def convert_condition_field_eq_field(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        raise SigmaFeatureNotSupportedByBackendError(
            "Comparing two fields (fieldref modifier) is not supported by the Cloudflare backend."
        )

    # ── In-lists ──────────────────────────────────────────────────────────────

    def decide_convert_condition_as_in_expression(
        self, cond: Union[ConditionOR, ConditionAND], state: ConversionState
    ) -> bool:
        if not super().decide_convert_condition_as_in_expression(cond, state):
            return False
        args = cond.args
        name, kind = self.resolve_field(args[0].field)
        if kind == ARRAY or kind == BOOLEAN:
            return False
        values = [arg.value for arg in args]
        if kind == STRING:
            # One casing for the whole list, and no empty strings (eq "" is clearer).
            cased = {isinstance(v, SigmaCasedString) for v in values}
            return len(cased) == 1 and all(str(v) != "" for v in values)
        if kind == INTEGER:
            return all(re.fullmatch(r"-?\d+", str(v).strip()) for v in values)
        try:  # IP
            for v in values:
                ipaddress.ip_network(str(v).strip(), strict=False)
        except ValueError:
            return False
        return True

    def convert_condition_group(self, cond: Any, state: ConversionState) -> Any:
        # An in-list is a single comparison: no parentheses needed.
        if isinstance(cond, (ConditionOR, ConditionAND)) and (
            self.decide_convert_condition_as_in_expression(cond, state)
        ):
            return self.convert_condition(cond, state)
        return super().convert_condition_group(cond, state)

    def convert_condition_as_in_expression(
        self, cond: Union[ConditionOR, ConditionAND], state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        name, kind = self.resolve_field(cond.args[0].field)
        values = [arg.value for arg in cond.args]
        if kind == INTEGER:
            items = [str(int(str(v).strip())) for v in values]
            lhs = name
        elif kind == IP:
            items = [self._ip_literal(str(v).strip()) for v in values]
            lhs = name
        else:
            cased = isinstance(values[0], SigmaCasedString)
            items = [quote(str(v) if cased else str(v).lower()) for v in values]
            lhs = name if cased else f"lower({name})"
        return f"{lhs} in {{{' '.join(items)}}}"

    # ── Output ────────────────────────────────────────────────────────────────

    def finalize_query_rule(
        self,
        rule: Union[SigmaRule, SigmaCorrelationRule],
        query: str,
        index: int,
        state: ConversionState,
    ) -> Dict[str, Any]:
        description = rule.title or str(rule.id or "Sigma rule")
        return {
            "action": self.rule_action,
            "description": description[:500],
            "enabled": True,
            "expression": query,
        }

    def finalize_output_rule(self, queries: List[Dict[str, Any]]) -> str:
        return "\n".join(json.dumps(q, indent=2) for q in queries)
