"""pipeline.run_all: step order, --from / --skip-tests, and stopping on failure.

The real steps are swapped for stubs, so these tests need no database or network.
"""

from __future__ import annotations

import pytest

from pipeline import run_all


@pytest.fixture
def calls(monkeypatch):
    seen: list[str] = []

    def stub(name, code=0):
        def step():
            seen.append(name)
            return code
        return step

    monkeypatch.setattr(run_all, "STEPS", [(n, t, stub(n)) for n, t, _ in run_all.STEPS])
    monkeypatch.setattr(run_all, "summary", lambda: None)
    monkeypatch.setattr(run_all, "_stub", stub, raising=False)
    return seen


def test_runs_every_step_in_order(calls):
    assert run_all.main([]) == 0
    assert calls == ["download", "bronze", "build", "test"]


def test_from_and_skip_tests(calls):
    assert run_all.main(["--from", "build", "--skip-tests"]) == 0
    assert calls == ["build"]


def test_stops_at_first_failure(calls, monkeypatch):
    steps = list(run_all.STEPS)
    name, title, _ = steps[1]
    steps[1] = (name, title, run_all._stub(name, code=3))
    monkeypatch.setattr(run_all, "STEPS", steps)
    assert run_all.main([]) == 3
    assert calls == ["download", "bronze"]   # build and test never ran
