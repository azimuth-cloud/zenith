import pytest

from zenith.sync.store.crd.store import _lease_target


@pytest.mark.parametrize(
    ("lease_name", "expected"),
    [
        ("demo-abcde", ("demo", "abcde")),
        ("e2e-test-5rpjh", ("e2e-test", "5rpjh")),
        ("a-b-c-xyz12", ("a-b-c", "xyz12")),
    ],
)
def test_lease_target(lease_name: str, expected: tuple[str, str]) -> None:
    assert _lease_target(lease_name) == expected


@pytest.mark.parametrize("lease_name", ["demo", "-abcde", "demo-", ""])
def test_lease_target_rejects_invalid_names(lease_name: str) -> None:
    with pytest.raises(ValueError):
        _lease_target(lease_name)
