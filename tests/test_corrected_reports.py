"""Tests for percentile calculations used in corrected dataset reports."""

from scripts.generate_corrected_reports import percentile
from scripts.statistical_analysis import (
    bootstrap_ci,
    cliffs_delta,
    holm_adjust,
)


def test_percentile_uses_nearest_rank_for_small_samples():
    values = list(range(1, 51))

    assert percentile(values, 0.95) == 48
    assert percentile(values, 0.99) == 50


def test_bootstrap_ci_is_returned_for_mean():
    low, high = bootstrap_ci(
        [1.0, 2.0, 3.0, 4.0],
        lambda values: float(values.mean()),
        seed=123,
        resamples=500,
    )

    assert 1.0 <= low <= 2.5
    assert 2.5 <= high <= 4.0


def test_cliffs_delta_is_bounded():
    assert cliffs_delta([1, 2, 3], [1, 2, 3]) == 0.0
    assert cliffs_delta([3, 3], [1, 1]) == 1.0


def test_holm_adjustment_is_monotonic_and_bounded():
    adjusted = holm_adjust([0.01, 0.04, 0.001])

    assert all(0.0 <= value <= 1.0 for value in adjusted)
    assert adjusted[2] <= adjusted[0] <= adjusted[1]
