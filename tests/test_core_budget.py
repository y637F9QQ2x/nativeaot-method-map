"""Work accounting: polling by work done, per-entry and per-analysis limits, and the bounded cache."""

from __future__ import annotations

import pytest

from nativeaot_method_map.core import budget
from nativeaot_method_map.core.budget import BoundedCache, EntryLimitError, WorkLimitError, WorkMeter
from nativeaot_method_map.core.errors import ParseError


def test_meter_polls_the_callback_by_work_not_by_calls():
    seen = []
    meter = WorkMeter(seen.append)
    meter.status = "busy"
    meter.charge(budget.POLL_UNITS - 1)
    assert seen == []
    meter.charge(1)
    assert seen == ["busy"]
    for _ in range(budget.POLL_UNITS - 1):
        meter.charge(1)
    assert seen == ["busy"]
    meter.charge(3 * budget.POLL_UNITS)  # one large step polls once
    assert seen == ["busy", "busy"] and meter.used == 5 * budget.POLL_UNITS - 1


def test_meter_without_a_callback_or_limit_never_raises():
    meter = WorkMeter()
    meter.charge(budget.BASE_UNITS * 4)
    assert meter.used == budget.BASE_UNITS * 4


def test_entry_limit_applies_only_inside_an_entry(monkeypatch):
    monkeypatch.setattr(budget, "MAX_ENTRY_UNITS", 10)
    meter = WorkMeter()
    meter.charge(50)
    meter.begin_entry()
    meter.charge(10)
    with pytest.raises(EntryLimitError) as raised:
        meter.charge(1)
    assert isinstance(raised.value, ParseError) and not isinstance(raised.value, WorkLimitError)
    meter.charge(100)  # the failed entry's allowance is gone; work outside entries is not capped
    meter.begin_entry()
    meter.charge(5)
    meter.end_entry()
    meter.charge(100)


def test_total_limit_scales_with_the_input(monkeypatch):
    monkeypatch.setattr(budget, "BASE_UNITS", 100)
    monkeypatch.setattr(budget, "UNITS_PER_BYTE", 2)
    meter = WorkMeter.for_input(50)
    assert meter.limit == 200
    assert WorkMeter.for_input(-5).limit == 100
    meter.charge(200)
    with pytest.raises(WorkLimitError):
        meter.charge(1)
    with pytest.raises(WorkLimitError):  # stays exhausted
        meter.charge(1)


def test_cancellation_from_the_callback_propagates():
    class Stop(Exception):
        pass

    def check(_message):
        raise Stop

    meter = WorkMeter(check)
    with pytest.raises(Stop):
        meter.charge(budget.POLL_UNITS)


def test_bounded_cache_keeps_its_weight_limit():
    cache = BoundedCache(limit=10)
    cache.put("a", 1, weight=4)
    cache.put("b", 2, weight=4)
    assert cache.get("a") == 1 and cache.get("b") == 2 and len(cache) == 2
    cache.put("c", 3, weight=4)  # over the limit: the cache starts over
    assert cache.get("a") is None and cache.get("c") == 3 and len(cache) == 1
    cache.put("huge", 4, weight=11)  # larger than the whole cache: not kept
    assert cache.get("huge") is None and cache.get("c") == 3
    cache.put("zero", 5, weight=0)  # every entry weighs at least one
    assert cache.get("zero") == 5
    assert BoundedCache()._limit == budget.MAX_CACHE_WEIGHT


def test_bounded_cache_property_never_exceeds_its_limit():
    cache = BoundedCache(limit=64)
    for index in range(2000):
        cache.put(index, index, weight=(index * 7919) % 70)
        assert cache._weight <= 64
