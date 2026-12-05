from __future__ import annotations

import pytest

from secscan.scanner.ports import TOP_100_PORTS, parse_port_spec
from secscan.scanner.services import identify_service


def test_parse_single_and_list():
    assert parse_port_spec("80") == [80]
    assert parse_port_spec("22,80,443") == [22, 80, 443]


def test_parse_deduplicates_and_sorts():
    assert parse_port_spec("443,80,80,22") == [22, 80, 443]


def test_parse_range():
    assert parse_port_spec("20-25") == [20, 21, 22, 23, 24, 25]


def test_parse_mixed_range_and_list():
    assert parse_port_spec("80,443,8000-8002") == [80, 443, 8000, 8001, 8002]


def test_parse_top100_shorthand():
    assert parse_port_spec("top100") == sorted(set(TOP_100_PORTS))
    assert parse_port_spec(" TOP100 ") == sorted(set(TOP_100_PORTS))


@pytest.mark.parametrize("spec", ["", "   ", "abc", "0", "70000", "10-5", "80,-"])
def test_parse_invalid_specs(spec):
    with pytest.raises(ValueError):
        parse_port_spec(spec)


def test_identify_service_by_port():
    assert identify_service(22, None) == "ssh"
    assert identify_service(443, None) == "https"


def test_identify_service_by_banner():
    assert identify_service(4242, "SSH-2.0-OpenSSH_9.6") == "ssh"
    assert identify_service(5555, "redis_version:7.2") == "redis"


def test_identify_service_unknown():
    assert identify_service(4242, "garbled") is None
    assert identify_service(4242, None) is None
