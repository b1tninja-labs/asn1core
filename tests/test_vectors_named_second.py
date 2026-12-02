"""Guard for the case ids in the SECOND column of ``VECTORS.md``.

Some corpus rows start with an empty cell and carry the id in the second one. The first-column
guard in ``test_vectors_named.py`` cannot see them, so this file reads exactly those rows: the
first cell must be empty and the second holds the backticked id. The guard stays text-level; the
rows are asserted by the cases that name them (``test_oid_corpus.py``, ``test_time_corpus.py``,
``test_name_corpus.py``, ``test_lenient_values.py``, ``test_structure_corpus.py``), each of which
was checked on 2026-12-02 against the clause the row cites (X.680 02/2021 47.3 for the UTCTime
alphabet, RFC 5280 4.1.2.5.1 and 7.1, RFC 4518 2.6.1, X.690 8.19) and not against this code.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# First cell empty, second cell a backticked id.
_SECOND_COLUMN_ROW = re.compile(r"^\|\s*\|\s*`([a-z0-9][a-z0-9-]*)`\s*\|")


def test_every_second_column_vector_id_is_named_by_a_test() -> None:
    """Every id in the second column of VECTORS.md appears in some tests/test_*.py file."""
    ids: list[str] = []
    for line in (ROOT / "VECTORS.md").read_text(encoding="utf-8").splitlines():
        found = _SECOND_COLUMN_ROW.match(line)
        if found:
            ids.append(found.group(1))
    assert len(ids) >= 14, "the second-column rows were not parsed"

    haystack = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted((ROOT / "tests").glob("test_*.py"))
        if path.name != Path(__file__).name
    )
    missing = [case_id for case_id in ids if case_id not in haystack]
    assert not missing, f"VECTORS.md second-column ids named by no test: {missing}"
