"""scripts/mutation_gate.py: survivors keyed by what they change, not by mutmut's number (#61)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "mutation_gate", ROOT / "scripts" / "mutation_gate.py"
)
assert _spec is not None
assert _spec.loader is not None
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

DIFF = """\
--- nse/streams.py
+++ nse/streams.py
@@ -10,7 +10,7 @@
 def _after(a, b):
-    return a   >= b
+    return a > b
"""


def test_a_key_survives_renumbering_and_moved_lines() -> None:
    moved = DIFF.replace("@@ -10,7 +10,7 @@", "@@ -40,7 +40,7 @@")
    assert gate.key("nse.streams.x__after__mutmut_11", DIFF) == gate.key(
        "nse.streams.x__after__mutmut_12", moved
    )
    assert gate.key("nse.streams.x__after__mutmut_11", DIFF) == (
        "nse.streams.x__after :: return a >= b => return a > b"
    )


def test_a_deleted_line_has_an_empty_side() -> None:
    diff = "--- f\n+++ f\n-    timeout=10.0,\n"
    assert gate.key("m.x_f__mutmut_3", diff) == "m.x_f :: timeout=10.0, => "


def test_the_committed_list_has_no_stale_header_or_blank_entries() -> None:
    entries = gate.reviewed()
    assert entries
    assert all(" :: " in entry and " => " in entry for entry in entries)
