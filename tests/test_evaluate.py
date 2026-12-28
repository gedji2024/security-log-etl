import numpy as np
import pytest

from securitylog.evaluate import average_precision, best_threshold, metrics_at

LABEL = np.array([1, 0, 1, 0])


def test_average_precision_by_hand():
    assert average_precision(LABEL, np.array([4, 3, 2, 1])) == pytest.approx((1 / 1 + 2 / 3) / 2)


def test_ties_give_the_prevalence():
    assert average_precision(LABEL, np.ones(4)) == pytest.approx(0.5)


def test_weights_equal_repeated_rows():
    score = np.array([4, 3, 2, 1])
    repeat = np.array([1, 3, 2, 0])
    expected = average_precision(np.repeat(LABEL, repeat), np.repeat(score, repeat))
    assert average_precision(LABEL, score, repeat.astype(float)) == pytest.approx(expected)


def test_threshold_and_metrics():
    score = np.array([9, 1, 8, 2])
    assert best_threshold(LABEL, score) == 8
    assert metrics_at(LABEL, score, 8) == {"precision": 1, "recall": 1, "f1": 1, "false_alerts": 0}
