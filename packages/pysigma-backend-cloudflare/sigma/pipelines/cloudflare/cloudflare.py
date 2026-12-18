"""Field mapping from Sigma web log fields to Cloudflare Rules language fields.

Sigma's webserver and proxy rules use W3C extended log format names
(``cs-uri-query``, ``c-useragent``, ``sc-status`` …). This pipeline renames them
to the fields Cloudflare evaluates for each request. The Cloudflare backend
applies it to every rule; it is also registered as ``cloudflare_waf`` so it can
be inspected and extended.
"""

from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

# Sigma field (webserver/proxy taxonomy and common aliases) -> Cloudflare field.
WEB_FIELD_MAPPING = {
    # Request URI
    "cs-uri": "http.request.uri",
    "cs-uri-stem": "http.request.uri.path",
    "cs-uri-query": "http.request.uri.query",
    "c-uri": "http.request.full_uri",
    "c-uri-stem": "http.request.uri.path",
    "c-uri-query": "http.request.uri.query",
    "c-uri-extension": "http.request.uri.path.extension",
    "cs-uri-extension": "http.request.uri.path.extension",
    "url": "http.request.full_uri",
    "url.full": "http.request.full_uri",
    "url.path": "http.request.uri.path",
    "url.query": "http.request.uri.query",
    "url.extension": "http.request.uri.path.extension",
    # Request line and headers
    "cs-method": "http.request.method",
    "cs-version": "http.request.version",
    "cs-host": "http.host",
    "r-dns": "http.host",
    "url.domain": "http.host",
    "cs-user-agent": "http.user_agent",
    "c-useragent": "http.user_agent",
    "cs(User-Agent)": "http.user_agent",
    "user_agent.original": "http.user_agent",
    "cs-referrer": "http.referer",
    "cs-referer": "http.referer",
    "cs(Referer)": "http.referer",
    "http.request.referrer": "http.referer",
    "cs-cookie": "http.cookie",
    "cs(Cookie)": "http.cookie",
    "cs-content-type": 'http.request.headers["content-type"]',
    "cs(Content-Type)": 'http.request.headers["content-type"]',
    # Client
    "c-ip": "ip.src",
    "src_ip": "ip.src",
    "source.ip": "ip.src",
    "client.ip": "ip.src",
    # Response (available in response phases only, e.g. http_response_firewall_managed)
    "sc-status": "http.response.code",
    "http.response.status_code": "http.response.code",
    "sc-content-type": "http.response.content_type.media_type",
}


def cloudflare_waf_pipeline() -> ProcessingPipeline:
    return ProcessingPipeline(
        name="Cloudflare WAF: map Sigma web fields to Cloudflare fields",
        priority=20,
        allowed_backends=frozenset({"cloudflare"}),
        items=[
            ProcessingItem(
                identifier="cloudflare_web_field_mapping",
                transformation=FieldMappingTransformation(WEB_FIELD_MAPPING),
            ),
        ],
    )
