"""XML entity guard: scan, normalize, expand, sanitize, audit."""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid xml document"
STAGES = ("scan", "normalize", "expand", "sanitize", "audit")
MAX_DOC = 8192
MAX_ENTITIES = 32
MAX_ENTITY_VALUE = 512
MAX_TOTAL = 4096
MAX_DEPTH = 3
MAX_OUTPUT = 8192
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
REF = re.compile(r"&([A-Za-z_][A-Za-z0-9_.-]{0,31});")
NCR = re.compile(r"&#(x[0-9A-Fa-f]{1,6}|[0-9]{1,7});")
LIMIT_KEYS = ("max_total", "max_depth")
BUNDLE_KEYS = ("document", "limits")
UNSAFE = ("<", "&")
DEFAULT_LIMITS = {"max_total": MAX_TOTAL, "max_depth": MAX_DEPTH}

__all__ = (
    "STAGES",
    "profile",
    "scan_markup",
    "normalize",
    "expand",
    "sanitize",
    "finalize",
    "run_document",
)


class _Rejection(Exception):
    def __init__(self, stage, reason):
        self.stage = stage
        self.reason = reason


def _fail():
    raise ValueError(ERROR)


def _rejected(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "audit": [],
    }


def profile():
    """Report the stage vocabulary and the hard budgets."""
    return {
        "stages": list(STAGES),
        "max_doc": MAX_DOC,
        "max_entities": MAX_ENTITIES,
        "max_entity_value": MAX_ENTITY_VALUE,
        "max_total": MAX_TOTAL,
        "max_depth": MAX_DEPTH,
        "max_output": MAX_OUTPUT,
    }


def _limits(limits):
    if not isinstance(limits, dict) or set(limits) != set(LIMIT_KEYS):
        _fail()
    total = limits["max_total"]
    depth = limits["max_depth"]
    if not isinstance(total, int) or isinstance(total, bool) or not 1 <= total <= MAX_TOTAL:
        _fail()
    if not isinstance(depth, int) or isinstance(depth, bool) or not 1 <= depth <= MAX_DEPTH:
        _fail()
    return {"max_total": total, "max_depth": depth}


def _declaration(raw):
    parameter = False
    if raw.startswith("%"):
        parameter = True
        raw = raw[1:].strip()
    if not raw:
        _fail()
    pieces = raw.split(None, 1)
    name = pieces[0]
    if not NAME.match(name):
        _fail()
    if len(pieces) == 1:
        _fail()
    rest = pieces[1].strip()
    if parameter:
        return ("parameter", name, "")
    if rest[0] in "\"'":
        quote = rest[0]
        if len(rest) < 2 or rest[-1] != quote:
            _fail()
        value = rest[1:-1]
        if quote in value:
            _fail()
        return ("internal", name, value)
    keyword = rest.split(None, 1)[0]
    if keyword.lower() in ("system", "public"):
        return ("external", name, "")
    _fail()


def _declaration_end(chunk, start):
    quote = ""
    index = start
    while index < len(chunk):
        char = chunk[index]
        if quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == ">":
            return index
        index += 1
    _fail()


def _declarations(chunk):
    found = []
    low = chunk.lower()
    index = 0
    while True:
        pos = low.find("<!entity", index)
        if pos < 0:
            break
        end = _declaration_end(chunk, pos)
        if end < 0:
            _fail()
        found.append(_declaration(chunk[pos + 8 : end].strip()))
        index = end + 1
    return found


def scan_markup(document):
    """Split the document into an internal subset and a body."""
    if not isinstance(document, str) or not 1 <= len(document) <= MAX_DOC or "\x00" in document:
        _fail()
    text = document[1:] if document.startswith("\ufeff") else document
    index = 0
    while index < len(text) and text[index] in " \t\r\n":
        index += 1
    marker = text[index : index + 9]
    doctype = False
    header = ""
    body = text
    if marker.lower() == "<!doctype":
        close = text.find("]>", index)
        if close < 0:
            _fail()
        header = text[index + 9 : close]
        body = text[close + 2 :]
        doctype = True
    declarations = _declarations(header)
    entities = []
    external = False
    parameter = False
    for kind, name, value in declarations:
        if kind == "external":
            external = True
        elif kind == "parameter":
            parameter = True
        else:
            entities.append((name, value))
    return {
        "state": "scanned",
        "stage": "scan",
        "stages": list(STAGES[:1]),
        "document": document,
        "text": text,
        "doctype": doctype,
        "body": body,
        "entities": entities,
        "external": external,
        "parameter": parameter,
        "audit": [],
    }


def _decode_ncr(token):
    if token.startswith("x"):
        code = int(token[1:], 16)
    else:
        code = int(token)
    if code < 1 or code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
        return None
    return chr(code)


def normalize(scanned):
    """Reject external and parameter entities and freeze the entity table."""
    if scanned.get("stage") != "scan":
        return scanned
    if scanned["external"]:
        return _rejected("normalize", "external_entity")
    if scanned["parameter"]:
        return _rejected("normalize", "parameter_entity")
    if len(scanned["entities"]) > MAX_ENTITIES:
        _fail()
    entities = []
    seen = set()
    for name, value in scanned["entities"]:
        if not NAME.match(name) or len(value) > MAX_ENTITY_VALUE:
            _fail()
        if name in seen:
            continue
        seen.add(name)
        entities.append((name, value))
    for found in NCR.finditer(scanned["body"]):
        decoded = _decode_ncr(found.group(1))
        if decoded is not None and decoded in UNSAFE:
            return _rejected("normalize", "escaped_markup")
    return {
        "state": "normalized",
        "stage": "normalize",
        "stages": list(STAGES[:2]),
        "document": scanned["document"],
        "text": scanned["text"],
        "body": scanned["body"],
        "mapping": dict(entities),
        "entities": entities,
        "audit": [],
    }


def _escape(text):
    out = []
    for char in text:
        if char == "&":
            out.append("&amp;")
        elif char == "<":
            out.append("&lt;")
        elif char == ">":
            out.append("&gt;")
        else:
            out.append(char)
    return "".join(out)


def _entity_value(name, mapping, budget, counter, stack):
    if name in stack:
        raise _Rejection("expand", "entity_cycle")
    if len(stack) >= budget["max_depth"]:
        raise _Rejection("expand", "expansion_budget")
    value, _ = _expand_body(mapping[name], mapping, budget, counter, stack + (name,), False)
    counter[0] += len(value)
    if counter[0] > budget["max_total"]:
        raise _Rejection("expand", "expansion_budget")
    return value


def _expand_body(text, mapping, budget, counter, stack=(), escape=False):
    out = []
    references = []
    index = 0
    size = len(text)
    while index < size:
        char = text[index]
        if char == "&":
            ref = REF.match(text, index)
            if ref is not None:
                name = ref.group(1)
                if name not in mapping:
                    raise _Rejection("expand", "unknown_entity")
                references.append(name)
                value = _entity_value(name, mapping, budget, counter, stack)
                out.append(_escape(value) if escape else value)
                index = ref.end()
                continue
            literal = NCR.match(text, index)
            if literal is not None:
                decoded = _decode_ncr(literal.group(1))
                out.append(literal.group(0) if decoded is None else decoded)
                index = literal.end()
                continue
        out.append(char)
        index += 1
    return "".join(out), references


def expand(normalized, limits=None):
    """Resolve every reference under the depth and total expansion budgets."""
    if normalized.get("stage") != "normalize":
        return normalized
    budget = _limits(DEFAULT_LIMITS if limits is None else limits)
    counter = [0]
    try:
        output, references = _expand_body(
            normalized["body"], normalized["mapping"], budget, counter, (), True
        )
    except _Rejection as exc:
        return _rejected(exc.stage, exc.reason)
    return {
        "state": "expanded",
        "stage": "expand",
        "stages": list(STAGES[:3]),
        "document": normalized["document"],
        "output_text": output,
        "references": references,
        "expanded_chars": counter[0],
        "entities": [name for name, _ in normalized["entities"]],
        "audit": [],
    }


def sanitize(expanded):
    """Freeze the plain text output and enforce the output budget."""
    if expanded.get("state") != "expanded":
        return expanded
    output = expanded["output_text"]
    if len(output) > MAX_OUTPUT:
        return _rejected("sanitize", "output_too_large")
    return {
        "state": "sanitized",
        "stage": "sanitize",
        "stages": list(STAGES[:4]),
        "document": expanded["document"],
        "output": output,
        "references": expanded["references"],
        "expanded_chars": expanded["expanded_chars"],
        "entities": expanded["entities"],
        "audit": [],
    }


def finalize(sanitized):
    """Emit the audit record for an accepted document."""
    if sanitized.get("state") != "sanitized":
        return sanitized
    state = dict(sanitized)
    state["state"] = "valid"
    state["stage"] = "audit"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "document_digest": hashlib.sha256(sanitized["document"].encode("utf-8")).hexdigest()[:16],
            "output_digest": hashlib.sha256(sanitized["output"].encode("utf-8")).hexdigest()[:16],
            "entity_count": len(sanitized["entities"]),
            "references": list(sanitized["references"]),
            "expanded_chars": sanitized["expanded_chars"],
            "output_len": len(sanitized["output"]),
        }
    ]
    return state


def run_document(bundle):
    """Drive scan, normalize, expand, sanitize and audit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("scan", "malformed_bundle")
    try:
        limits = _limits(bundle["limits"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("scan", "malformed_limits")
    try:
        scanned = scan_markup(bundle["document"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("scan", "malformed_document")
    try:
        normalized = normalize(scanned)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("normalize", "malformed_declaration")
    if normalized.get("state") == "rejected":
        return normalized
    try:
        expanded = expand(normalized, limits)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("expand", "malformed_entity")
    if expanded.get("state") == "rejected":
        return expanded
    try:
        sanitized = sanitize(expanded)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("sanitize", "malformed_output")
    if sanitized.get("state") == "rejected":
        return sanitized
    return finalize(sanitized)