
import pytest

from security.spam_detection import SpamDetector


@pytest.fixture
def detector():
    return SpamDetector()


def test_normal_message(detector):
    result = detector.scan_message("Hello, how are you?")

    assert result["risk_level"] == "LOW"
    assert result["status"] == "NO_SPAM_INDICATORS"
    assert result["findings"] == []


def test_single_spam_pattern(detector):
    result = detector.scan_message("Claim your prize")

    assert result["risk_level"] == "MEDIUM"
    assert result["status"] == "SUSPICIOUS"
    assert len(result["findings"]) == 1


def test_multiple_spam_patterns(detector):
    result = detector.scan_message(
        "Congratulations! You have won a free gift"
    )

    assert result["risk_level"] == "HIGH"
    assert result["status"] == "SPAM_DETECTED"
    assert len(result["findings"]) >= 2


def test_empty_message(detector):
    result = detector.scan_message("")

    assert result["risk_level"] == "UNKNOWN"
    assert result["status"] == "INVALID_INPUT"


def test_invalid_input(detector):
    result = detector.scan_message(None)

    assert result["risk_level"] == "UNKNOWN"
    assert result["status"] == "INVALID_INPUT"


def test_case_insensitive_detection(detector):
    result = detector.scan_message("CLAIM YOUR PRIZE")

    assert result["risk_level"] == "MEDIUM"
    assert result["status"] == "SUSPICIOUS"


def test_whitespace_message(detector):
    result = detector.scan_message("   ")

    assert result["risk_level"] == "UNKNOWN"
    assert result["status"] == "INVALID_INPUT"

