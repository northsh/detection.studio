"""Sigma rule conversion entry points executed inside Pyodide.

This is the single source of truth for the Python that runs in the engine.
`sigmaConverter.ts` is generated from this file by `scripts/generate-python.mjs`
(run automatically before build) — do not edit the generated file by hand.
"""

import dataclasses
import enum
import importlib.util
import inspect
import re
import sys


def _import_lazily(name: str) -> None:
    """Register `name` so it is only executed when an attribute is first used.

    sigma.plugins imports `requests` at load time, only to fetch the online
    plugin directory, which never happens here. Importing it costs about half
    a second of every engine start in Pyodide.
    """
    if name in sys.modules:
        return
    spec = importlib.util.find_spec(name)
    if spec is None or spec.loader is None:
        return
    loader = importlib.util.LazyLoader(spec.loader)
    spec.loader = loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)


_import_lazily("requests")
from collections.abc import Iterable, Mapping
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


def _correct_athena_literals(backend_class: type) -> type:
    r"""Write string literals the way Athena reads them.

    pysigma-backend-athena (0.2.0 and 0.3.0) escapes backslashes and quotes with
    a backslash everywhere. Athena only reads a backslash as an escape in a
    ``LIKE ... ESCAPE '\'`` pattern, and it writes a quote as ``''``. Exact paths,
    ``IN`` lists and regexes such as ``\d`` therefore matched nothing, and a value
    with a quote in it was a syntax error. Remove this once a release fixes it:
    https://github.com/northsh/detection.studio/issues/130
    """
    from sigma.types import SigmaCasedString

    class CorrectedAthenaBackend(backend_class):
        def _match(self, cond, field: str, cased: bool) -> str:
            if not cond.value.contains_special():
                return f"{field} = {self._literal(cond.value, cased)}"
            pattern = cond.value.convert("\\", "%", "_", "\\")
            pattern = (pattern if cased else pattern.casefold()).replace("'", "''")
            return f"{field} LIKE '{pattern}' ESCAPE '\\'"

        def _literal(self, value, cased: bool) -> str:
            text = value.convert(None, "", "")
            return "'" + (text if cased else text.casefold()).replace("'", "''") + "'"

        def convert_condition_field_eq_val_str(self, cond, state):
            field = self.escape_and_quote_field(cond.field)
            return self._match(cond, f"LOWER({field})", False)

        def convert_condition_field_eq_val_str_case_sensitive(self, cond, state):
            return self._match(cond, self.escape_and_quote_field(cond.field), True)

        # Used by IN lists, whose values have no wildcards.
        def convert_value_str(self, s, state):
            return self._literal(s, isinstance(s, SigmaCasedString))

        def convert_value_re(self, r, state):
            return str(r.regexp).replace("'", "''")

    return CorrectedAthenaBackend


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

    # Built-in pipelines by name and custom YAML pipelines, merged in priority
    # order (lowest first, stable) as sigma-cli's resolver does.
    pipelines = []
    if pipeline_names:
        try:
            if isinstance(pipeline_names, str):
                pipeline_names = [pipeline_names]
            resolver = ProcessingPipelineResolver(plugins.pipelines)
            pipelines.extend(resolver.resolve_pipeline(name) for name in pipeline_names)
        except Exception as e:
            raise SigmaError(
                f"Error loading built-in pipelines {pipeline_names}: {str(e)}"
            )

    if pipeline_ymls:
        try:
            for pipeline_yml in pipeline_ymls:
                if not pipeline_yml or not pipeline_allows_target(
                    pipeline_yml, target, target_id
                ):
                    continue
                pipelines.append(ProcessingPipeline.from_yaml(pipeline_yml))
        except Exception as e:
            raise SigmaError(f"Error processing custom pipeline: {str(e)}")

    processing_pipeline = None
    for pipeline in sorted(pipelines, key=lambda p: p.priority):
        processing_pipeline = (
            pipeline if processing_pipeline is None else processing_pipeline + pipeline
        )

    # Resolve and instantiate the backend.
    try:
        backend_class = backends[target]
    except KeyError:
        raise SigmaError(f"Backend '{target}' is not installed or does not exist.")

    if target == "athena":
        backend_class = _correct_athena_literals(backend_class)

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
    _record_fields(rule_yaml, backend)

    # Surface collected errors unless explicitly skipping unsupported rules.
    if backend.errors and not skip_unsupported:
        error_list = [f"{str(rule.source)}: {str(error)}" for rule, error in backend.errors]
        if error_list:
            raise SigmaError("\n".join(error_list))

    return render_result(result, format)


# Fields of the last converted rule and the names they have in the output,
# read by the engine right after convert_rule (see last_fields).
_last_fields: List[Dict[str, Any]] = []


def _rule_fields(rule_yaml: str) -> List[str]:
    """Field names a rule's detections use, as written in the rule."""
    from sigma.rule import SigmaDetection, SigmaDetectionItem

    fields: List[str] = []

    def walk(item: Any) -> None:
        if isinstance(item, SigmaDetection):
            for sub in item.detection_items:
                walk(sub)
        elif isinstance(item, SigmaDetectionItem) and item.field and item.field not in fields:
            fields.append(item.field)

    try:
        collection = SigmaCollection.from_yaml(rule_yaml)
    except Exception:
        return fields
    for rule in collection.rules:
        detection = getattr(rule, "detection", None)
        for det in getattr(detection, "detections", {}).values():
            walk(det)
    return fields


def _record_fields(rule_yaml: str, backend: Backend) -> None:
    global _last_fields
    mappings: Dict[str, Any] = {}
    pipeline = getattr(backend, "last_processing_pipeline", None)
    if pipeline is not None:
        try:
            mappings = dict(getattr(pipeline, "field_mappings", {}) or {})
        except Exception:
            mappings = {}
    _last_fields = [
        {"field": f, "outputs": sorted(mappings.get(f) or [f])} for f in _rule_fields(rule_yaml)
    ]


def last_fields() -> List[Dict[str, Any]]:
    """Fields of the last conversion: each rule field and its output names."""
    return _last_fields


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


# ── Ejecting built-in pipelines ─────────────────────────────────────────────

def _reverse(registry):
    out = {}
    for name, cls in registry.items():
        out.setdefault(cls, name)
    return out

_SKIP = {"policy", "processing_item", "pipeline", "processing_item_applied", "_pipeline"}

class Unexpressible(Exception):
    """A pipeline step that only exists as Python code."""

def _plain(value, warnings, where):
    """Turn a pySigma value back into YAML-friendly data."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if callable(value) and not hasattr(value, "to_plain"):
        raise Unexpressible(f"{where} uses a Python function")
    if isinstance(value, enum.Enum):
        return value.name.lower() if not isinstance(value.value, (str, int)) else value.value
    if isinstance(value, re.Pattern):
        return value.pattern
    if isinstance(value, Mapping):
        return {str(k): _plain(v, warnings, where) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted((_plain(v, warnings, where) for v in value), key=str)
    if isinstance(value, Iterable) and not hasattr(value, "to_plain"):
        return [_plain(v, warnings, where) for v in value]
    # Sigma types (SigmaString, SigmaNumber, ...) know their own plain value
    for attr in ("to_plain", "plain"):
        fn = getattr(value, attr, None)
        if callable(fn):
            try:
                return fn()
            except Exception:
                pass
    raise Unexpressible(f"{where} holds a {type(value).__name__} value")

def _params(obj, warnings, where):
    """Constructor arguments of a transformation, condition or finalizer that
    differ from their defaults. Arguments that are not stored under their own
    name (dataclass InitVars) are looked up as ``sigma_<name>`` or ``_<name>``."""
    params = {}
    try:
        signature = inspect.signature(type(obj).__init__)
    except (TypeError, ValueError):
        return params
    for name, param in list(signature.parameters.items())[1:]:
        if name in _SKIP or name.startswith("_") or param.kind in (param.VAR_KEYWORD, param.VAR_POSITIONAL):
            continue
        for attr in (name, f"sigma_{name}", f"_{name}"):
            if hasattr(obj, attr):
                value = getattr(obj, attr)
                break
        else:
            if param.default is inspect.Parameter.empty:
                raise Unexpressible(f"{where}: cannot read '{name}' back")
            continue
        if name == "name" and isinstance(value, str) and value.startswith("_cond_"):
            continue  # add_condition's generated identifier
        if param.default is not inspect.Parameter.empty:
            try:
                if value == param.default:
                    continue
            except Exception:
                pass
        params[name] = _plain(value, warnings, where)
    return params

def _conditions(conds, registry, warnings, where):
    rev = _reverse(registry)
    def one(c):
        name = rev.get(type(c))
        if name is None:
            raise Unexpressible(f"{where} uses the Python-only condition {type(c).__name__}")
        return {"type": name, **_params(c, warnings, where)}
    if isinstance(conds, dict):
        return {k: one(c) for k, c in conds.items()}
    return [one(c) for c in conds]

def _linking(fn):
    return {any: "or", all: "and"}.get(fn)

def _expr(e):
    return None if e is None else str(getattr(e, "expression", e))

def pipeline_to_dict(pipeline: ProcessingPipeline) -> Dict[str, Any]:
    from sigma.processing.transformations import transformations
    from sigma.processing.conditions import rule_conditions, detection_item_conditions, field_name_conditions
    try:
        from sigma.processing.postprocessing import query_postprocessing_transformations as post_t
    except ImportError:
        post_t = {}
    try:
        from sigma.processing.finalization import finalizers
    except ImportError:
        finalizers = {}
    """Write a pipeline back out as the YAML structure ``from_dict`` reads.

    Steps that only exist as Python code (custom transformation classes,
    callables) have no YAML form: they are left out and listed in
    ``skipped`` so the caller can say so.
    """
    warnings: list = []
    rev_t = _reverse(transformations)
    rev_post = _reverse(post_t)

    def item(pi, i, rev, kind):
        where = f"{kind} {i + 1}"
        t = pi.transformation
        name = rev.get(type(t))
        if name is None:
            raise Unexpressible(f"{where} uses the Python-only transformation {type(t).__name__}")
        d: dict[str, Any] = {}
        if pi.identifier:
            d["id"] = pi.identifier
        d["type"] = name
        d.update(_params(t, warnings, where))
        for prefix, registry in (("rule", rule_conditions), ("detection_item", detection_item_conditions), ("field_name", field_name_conditions)):
            conds = getattr(pi, f"{prefix}_conditions", None)
            if conds:
                d[f"{prefix}_conditions"] = _conditions(conds, registry, warnings, where)
            op = _linking(getattr(pi, f"{prefix}_condition_linking", None))
            if op and conds and len(conds) > 1:
                d[f"{prefix}_cond_op"] = op
            if getattr(pi, f"{prefix}_condition_negation", False):
                d[f"{prefix}_cond_not"] = True
            ex = _expr(getattr(pi, f"{prefix}_condition_expression", None))
            if ex:
                d[f"{prefix}_cond_expr"] = ex
        return d

    out: dict[str, Any] = {}
    if pipeline.name:
        out["name"] = pipeline.name
    out["priority"] = pipeline.priority
    if pipeline.allowed_backends:
        out["allowed_backends"] = sorted(pipeline.allowed_backends)
    if pipeline.vars:
        out["vars"] = _plain(pipeline.vars, warnings, "vars")
    def items(seq, rev, kind):
        result = []
        for i, pi in enumerate(seq):
            try:
                result.append(item(pi, i, rev, kind))
            except Unexpressible as e:
                skipped.append(str(e))
        return result

    skipped: list = []
    out["transformations"] = items(pipeline.items, rev_t, "transformation")
    if pipeline.postprocessing_items:
        out["postprocessing"] = items(pipeline.postprocessing_items, rev_post, "postprocessing")
    if pipeline.finalizers:
        rev_f = _reverse(finalizers)
        fl = []
        for i, f in enumerate(pipeline.finalizers):
            name = rev_f.get(type(f))
            try:
                if name is None:
                    raise Unexpressible(f"finalizer {i + 1} uses the Python-only finalizer {type(f).__name__}")
                fl.append({"type": name, **_params(f, warnings, f"finalizer {i + 1}")})
            except Unexpressible as e:
                skipped.append(str(e))
        if fl:
            out["finalizers"] = fl
    return {"pipeline": out, "skipped": skipped, "warnings": warnings}


def export_pipeline(name: str) -> Dict[str, Any]:
    """Resolve a built-in pipeline by name and return it as editable YAML,
    plus the steps that could not be written out."""
    pipeline = ProcessingPipelineResolver(plugins.pipelines).resolve_pipeline(name)
    exported = pipeline_to_dict(pipeline)
    data = exported["pipeline"]
    data["name"] = data.get("name") or name
    header = [f"# Ejected from the built-in '{name}' pipeline.", "# Edit freely: this copy is used instead of the built-in one."]
    if exported["skipped"]:
        header.append("# Some steps are written in Python and could not be copied:")
        header += [f"#   - {s}" for s in exported["skipped"]]
    text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=120)
    return {"yaml": "\n".join(header) + "\n" + text, "skipped": exported["skipped"]}
