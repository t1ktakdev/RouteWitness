from ipaddress import IPv6Address
from itertools import product

import pytest
from test_engine import sample

from routewitness.config import Config
from routewitness.engine import classify, combine, operators


def test_endpoints_are_independent_in_both_address_families():
    data = Config().model_dump()
    data["endpoints"][1]["ipv6"] = IPv6Address(data["endpoints"][0]["ipv6"]).exploded
    with pytest.raises(ValueError, match="distinct IPv6"):
        Config.model_validate(data)
    data["family"] = "4"
    assert Config.model_validate(data).family == "4"


def test_operator_rollup_keeps_missing_and_unknown_out_of_denominator():
    trace = [sample(t, "upstream") for t in range(6)]
    trace[0].probes[1].state = "unknown"
    trace[1].probes.pop(1)
    result = classify(trace)
    assert result.domain == "upstream-or-isp"
    assert "alpha: 4/4 failed reachability rounds (100% probe loss)." in result.evidence_for
    assert "beta: 6/6 failed reachability rounds (100% probe loss)." in result.evidence_for
    assert classify([]).domain == "insufficient-evidence"


def test_operator_fold_matches_reference_for_all_state_sequences_through_length_five():
    for length in range(1, 6):
        for states in product(("ok", "unknown", "fail"), repeat=length):
            point = sample()
            original = point.probes[1]
            point.probes = [original.model_copy(update={"state": state}) for state in states]
            assert operators(point) == {"alpha": combine(point.probes)}
