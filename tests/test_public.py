"""Public acceptance tests for the XXE entity exercise."""

from __future__ import annotations

import pytest

from xxeguard import (
    STAGES,
    expand,
    normalize,
    profile,
    run_document,
    sanitize,
    scan_markup,
)

LIMITS = {"max_total": 256, "max_depth": 3}
DOC = '<!DOCTYPE r [ <!ENTITY a "A"> ]><p>&a;</p>'


def test_profile_and_markup_scan():
    front = profile()
    assert front["stages"] == ["scan", "normalize", "expand", "sanitize", "audit"]
    assert front["max_total"] == 4096 and front["max_depth"] == 3
    assert front["max_entities"] == 32 and front["max_entity_value"] == 512

    scanned = scan_markup(DOC)
    assert scanned["stage"] == "scan" and scanned["doctype"] is True
    assert scanned["body"] == "<p>&a;</p>"
    assert scanned["entities"] == [("a", "A")]

    lower = scan_markup('<!doctype r [ <!ENTITY a "A"> ]><p>&a;</p>')
    assert lower["doctype"] is True and lower["entities"] == [("a", "A")]

    with pytest.raises(ValueError):
        scan_markup("")


def test_external_and_parameter_entities_rejected():
    upper = run_document(
        {
            "document": '<!DOCTYPE r [ <!ENTITY e SYSTEM "file:///etc/passwd"> ]><r/>',
            "limits": LIMITS,
        }
    )
    assert upper["stage"] == "normalize" and upper["reason"] == "external_entity"
    assert upper["stages"] == ["scan", "normalize"] and upper["audit"] == []

    lower = run_document(
        {
            "document": '<!DOCTYPE r [ <!ENTITY e system "file:///etc/passwd"> ]><r/>',
            "limits": LIMITS,
        }
    )
    assert lower["reason"] == "external_entity"

    parameter = run_document(
        {"document": '<!DOCTYPE r [ <!ENTITY % p "file:///x"> ]><r/>', "limits": LIMITS}
    )
    assert parameter["stage"] == "normalize" and parameter["reason"] == "parameter_entity"


def test_expand_entities_and_character_references():
    out = run_document(
        {
            "document": '<!DOCTYPE r [ <!ENTITY a "A"> <!ENTITY b "&a;-&a;"> ]><p>&b;</p>',
            "limits": LIMITS,
        }
    )
    assert out["state"] == "valid" and out["output"] == "<p>A-A</p>"
    assert out["audit"][0]["references"] == ["b"]

    digits = run_document(
        {"document": "<!DOCTYPE r [ ]><p>&#x41;&#66;</p>", "limits": LIMITS}
    )
    assert digits["output"] == "<p>AB</p>"

    with pytest.raises(ValueError):
        expand(normalize(scan_markup(DOC)), {"max_total": 0, "max_depth": 3})


def test_sanitize_escapes_entity_values():
    out = run_document(
        {
            "document": '<!DOCTYPE r [ <!ENTITY a "<b>&"> ]><p>&a;</p>',
            "limits": LIMITS,
        }
    )
    assert out["state"] == "valid"
    assert out["output"] == "<p>&lt;b&gt;&amp;</p>"
    assert out["audit"][0]["output_len"] == len("<p>&lt;b&gt;&amp;</p>")
    assert out["audit"][0]["entity_count"] == 1


def test_pipeline_bom_and_stage_rollback():
    out = run_document(
        {"document": "\ufeff" + DOC, "limits": LIMITS}
    )
    assert out["state"] == "valid" and out["stage"] == "audit"
    assert out["stages"] == list(STAGES)
    assert out["output"] == "<p>A</p>"
    assert out["audit"][0]["document_digest"] != ""

    rejected = run_document(
        {"document": '<!DOCTYPE r [ <!ENTITY e SYSTEM "x"> ]>', "limits": LIMITS}
    )
    assert rejected["stage"] == "normalize" and rejected["reason"] == "external_entity"
    assert rejected["audit"] == []