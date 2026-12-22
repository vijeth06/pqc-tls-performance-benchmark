"""Tests for percentile calculations used in corrected dataset reports."""

from scripts.generate_corrected_reports import percentile


def test_percentile_uses_nearest_rank_for_small_samples():
    values = list(range(1, 51))

    assert percentile(values, 0.95) == 48
    assert percentile(values, 0.99) == 50
