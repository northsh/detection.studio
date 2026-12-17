"""Sigma rule conversion entry points executed inside Pyodide.

This is the single source of truth for the Python that runs in the engine.
`sigmaConverter.ts` is generated from this file by `scripts/generate-python.mjs`
(run automatically before build) — do not edit the generated file by hand.
"""

from typing import List, Dict, Any, Union, Optional

import yaml

from sigma.collection import SigmaCollection
from sigma.conversion.base import Backend
from sigma.exceptions import SigmaError
from sigma.processing.pipeline import ProcessingPipeline

# Pyodide compatibility: mock MITRE ATT&CK data loading BEFORE importing plugins.
# Some backends load MITRE ATT&CK data via urllib, which doesn't work in Pyodide.
import sigma.data.mitre_attack


def _mock_load_mitre_attack_data():
    return {"techniques": {}, "tactics": {}, "groups": {}, "software": {}}


sigma.data.mitre_attack._load_mitre_attack_data = _mock_load_mitre_attack_data
sigma.data.mitre_attack._cached_data = None  # reset cache so the mock is used
# Module-level attributes some backends import directly.
sigma.data.mitre_attack.mitre_attack_tactics = {}
sigma.data.mitre_attack.mitre_attack_techniques = {}
sigma.data.mitre_attack.mitre_attack_groups = {}
sigma.data.mitre_attack.mitre_attack_software = {}

from sigma.plugins import InstalledSigmaPlugins
from sigma.processing.resolver import ProcessingPipelineResolver

# Discover plugins at module level (like sigma-cli does).
plugins = InstalledSigmaPlugins.autodiscover()
backends = plugins.backends


def get_available_pipelines(backend: str = ""):
    """Return available pipeline names, optionally filtered by backend."""
    try:
        available_pipelines = ProcessingPipelineResolver(
            InstalledSigmaPlugins.autodiscover().pipelines
        ).list_pipelines()

        if not backend:
            return [name for name, _ in available_pipelines]

        # Each entry is (name, pipeline); pipeline.allowed_backends is a frozenset.
        return [
            name
            for name, pipeline in available_pipelines
            if not pipeline.allowed_backends or backend in pipeline.allowed_backends
        ]
    except Exception as e:
        import sys
        import traceback

        print(f"Error getting pipelines: {e}")
        traceback.print_exc(file=sys.stderr)
        return []


def pipeline_allows_target(
    pipeline_yml: str, target: str, target_id: Optional[str] = None
) -> bool:
    """Whether a custom pipeline applies to *target*.

    pySigma parses a pipeline's ``allowed_backends`` but does not enforce it for
    pipelines handed to a backend directly. A pipeline written for one backend
    (a Splunk ``| stats`` postprocessing step, say) would otherwise corrupt the
    query of every other backend. Pipelines without the key, and ones that do
    not parse, always apply; the latter so conversion reports the parse error.
    *target_id* is the converter's own id for the target when it differs from
    the backend's plugin name (``opensearch`` vs ``opensearch_lucene``).
    """
    try:
        definition = yaml.safe_load(pipeline_yml)
    except yaml.YAMLError:
        return True
    if not isinstance(definition, dict):
        return True
    allowed = definition.get("allowed_backends")
    if not allowed:
        return True
    if isinstance(allowed, str):
        allowed = [allowed]
    return target in allowed or (target_id is not None and target_id in allowed)


def convert_rule(
    rule_yaml: str,
    target: str,
    pipeline_names: Optional[List[str]] = None,
    pipeline_ymls: Optional[List[str]] = None,
    filter_yml: Optional[str] = None,
    format: str = "default",
    correlation_method: Optional[str] = None,
    backend_options: Optional[Dict[str, Any]] = None,
    skip_unsupported: bool = False,
    target_id: Optional[str] = None,
) -> Union[str, List[str], List[Dict], Dict, bytes]:
    """Convert a Sigma rule to the target format with optional pipelines.

    Args:
        rule_yaml: YAML string containing the Sigma rule.
        target: Target backend identifier.
        pipeline_names: Built-in pipeline names to resolve from plugins.
        pipeline_ymls: Custom pipeline definitions as YAML strings.
        filter_yml: Optional Sigma filter definition as YAML.
        format: Backend output format.
        correlation_method: Optional correlation method.
        backend_options: Optional backend-specific options.
        skip_unsupported: Collect (rather than raise) unsupported-rule errors.
        target_id: The caller's id for the target, also matched against a
            custom pipeline's ``allowed_backends``.

    Returns:
        The converted rule in the backend's output format.
    """
    # Parse the rule (optionally prepending a filter document).
    if filter_yml:
        try:
            rule_yaml = filter_yml + "\n---\n" + rule_yaml
            rule_collection = SigmaCollection.from_yaml(rule_yaml)
        except Exception as e:
            raise SigmaError(f"Filter processing error: {str(e)}")
    else:
        rule_collection = SigmaCollection.from_yaml(rule_yaml)

    processing_pipeline = None

    # Resolve built-in pipelines by name.
    if pipeline_names:
        try:
            if isinstance(pipeline_names, str):
                pipeline_names = [pipeline_names]
            processing_pipeline = ProcessingPipelineResolver(plugins.pipelines).resolve(
                pipeline_names
            )
        except Exception as e:
            raise SigmaError(
                f"Error loading built-in pipelines {pipeline_names}: {str(e)}"
            )

    # Chain any custom YAML pipelines.
    if pipeline_ymls:
        try:
            for pipeline_yml in pipeline_ymls:
                if not pipeline_yml or not pipeline_allows_target(
                    pipeline_yml, target, target_id
                ):
                    continue
                custom_pipeline = ProcessingPipeline.from_yaml(pipeline_yml)
                if processing_pipeline is None:
                    processing_pipeline = custom_pipeline
                else:
                    processing_pipeline = processing_pipeline + custom_pipeline
        except Exception as e:
            raise SigmaError(f"Error processing custom pipeline: {str(e)}")

    # Resolve and instantiate the backend.
    try:
        backend_class = backends[target]
    except KeyError:
        raise SigmaError(f"Backend '{target}' is not installed or does not exist.")

    try:
        backend: Backend = backend_class(
            processing_pipeline=processing_pipeline,
            collect_errors=skip_unsupported,
            **(backend_options or {}),
        )
    except TypeError as e:
        param = str(e).split("'")[1]
        raise SigmaError(f"Parameter '{param}' is not supported by backend '{target}'.")

    # Validate format and correlation method.
    if format not in backend_class.formats.keys():
        raise SigmaError(f"Output format '{format}' is not supported by backend '{target}'.")

    if correlation_method is not None:
        correlation_methods = backend.correlation_methods
        if correlation_methods is None:
            raise SigmaError(f"Backend '{target}' does not support correlations.")
        if correlation_method not in correlation_methods.keys():
            raise SigmaError(
                f"Correlation method '{correlation_method}' is not supported by backend '{target}'."
            )

    # Convert.
    result = backend.convert(rule_collection, format, correlation_method)

    # Surface collected errors unless explicitly skipping unsupported rules.
    if backend.errors and not skip_unsupported:
        error_list = [f"{str(rule.source)}: {str(error)}" for rule, error in backend.errors]
        if error_list:
            raise SigmaError("\n".join(error_list))

    return render_result(result, format)


def render_result(result: Any, format: str = "default") -> str:
    """Render a backend's output as text.

    Backends return a string, a list of strings (one per rule) or structured
    data for formats such as ``kibana_ndjson``. Structured output is rendered as
    JSON: one compact object per line for ``*ndjson`` formats, pretty-printed
    otherwise. Everything comes back as a string so it crosses the
    Pyodide/worker boundary as plain text.
    """
    import json

    if isinstance(result, bytes):
        return result.decode("utf-8", errors="replace")
    if isinstance(result, str):
        return result
    if isinstance(result, list) and all(isinstance(item, str) for item in result):
        return "\n\n".join(result)
    if isinstance(result, (list, dict)):
        if format.endswith("ndjson"):
            items = result if isinstance(result, list) else [result]
            return "\n".join(json.dumps(item, default=str) for item in items)
        if isinstance(result, list) and len(result) == 1:
            result = result[0]
        return json.dumps(result, indent=2, default=str)
    return str(result)


def _option_type(value: Any) -> Optional[str]:
    """JSON-friendly type name of an option default, or None if not editable."""
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
        return "string[]"
    return None


def describe_backend(target: str) -> Dict[str, Any]:
    """Describe what a backend offers: output formats, correlation methods and
    the options its constructor accepts.

    Options come from two places: keyword parameters of the backend's
    ``__init__`` (with their defaults), and ``backend_options.get("name")``
    lookups in the backend's modules, which many backends use instead. Only
    options with a simple type (bool, number, string, list of strings) are
    reported, since those are the ones a form can edit.
    """
    import inspect
    import re
    import sys as _sys

    try:
        backend_class = backends[target]
    except KeyError:
        raise SigmaError(f"Backend '{target}' is not installed or does not exist.")

    base_params = set(inspect.signature(Backend.__init__).parameters)
    options: Dict[str, Dict[str, Any]] = {}

    for cls in backend_class.__mro__:
        if cls is Backend or not issubclass(cls, Backend):
            continue
        try:
            params = inspect.signature(cls.__init__).parameters
        except (TypeError, ValueError):
            continue
        for name, param in params.items():
            if name in base_params or name in options or name.startswith("_"):
                continue
            if param.kind in (param.VAR_KEYWORD, param.VAR_POSITIONAL):
                continue
            default = None if param.default is inspect.Parameter.empty else param.default
            kind = _option_type(default) if default is not None else "string"
            if kind is not None:
                options[name] = {"name": name, "type": kind, "default": default}

    lookup = re.compile(r"backend_options\.get\(\s*[\"'](\w+)[\"']\s*(?:,\s*([^)]+))?\)")
    for cls in backend_class.__mro__:
        module = _sys.modules.get(cls.__module__)
        if module is None or not cls.__module__.startswith("sigma.backends"):
            continue
        try:
            source = inspect.getsource(module)
        except (OSError, TypeError):
            continue
        for name, default_src in lookup.findall(source):
            if name in options:
                continue
            default: Any = None
            if default_src:
                try:
                    import ast

                    default = ast.literal_eval(default_src.strip())
                except (ValueError, SyntaxError):
                    default = None
            kind = _option_type(default) if default is not None else "string"
            if kind is not None:
                options[name] = {"name": name, "type": kind, "default": default}

    correlation_methods = getattr(backend_class, "correlation_methods", None) or {}
    return {
        "formats": {name: str(desc) for name, desc in backend_class.formats.items()},
        "correlation_methods": {name: str(desc) for name, desc in correlation_methods.items()},
        "options": list(options.values()),
    }
