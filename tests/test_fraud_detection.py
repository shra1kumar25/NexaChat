import pytest

from security.fraud_detection import FraudDetector


@pytest.fixture
def detector():
    return FraudDetector()


def test_normal_message(detector):
    result = detector.scan_message("Our meeting is tomorrow")

    assert result["risk_level"] == "LOW"
    assert result["status"] == "NO_FRAUD_INDICATORS"
    assert result["findings"] == []


def test_upi_pin_theft(detector):
    result = detector.scan_message("Please share your UPI PIN")

    assert result["risk_level"] == "HIGH"
    assert result["status"] == "POTENTIAL_FRAUD_DETECTED"
    assert result["findings"][0]["threat_type"] == "UPI_PIN_THEFT"


def test_otp_theft(detector):
    result = detector.scan_message("Send OTP to verify your account")

    assert result["findings"][0]["threat_type"] == "OTP_THEFT"


def test_bank_kyc_fraud(detector):
    result = detector.scan_message("Your KYC will expire")

    assert result["findings"][0]["threat_type"] == "BANK_KYC_FRAUD"


def test_fake_payment(detector):
    result = detector.scan_message("Your payment is pending, verify now")

    assert result["findings"][0]["threat_type"] == "FAKE_PAYMENT"


def test_bank_credential_theft(detector):
    result = detector.scan_message("Share your bank password")

    assert result["findings"][0]["threat_type"] == "BANK_CREDENTIAL_THEFT"


def test_case_insensitive_detection(detector):
    result = detector.scan_message("SHARE YOUR UPI PIN")

    assert result["risk_level"] == "HIGH"


def test_empty_message(detector):
    result = detector.scan_message("")

    assert result["risk_level"] == "UNKNOWN"
    assert result["status"] == "INVALID_INPUT"


def test_invalid_input(detector):
    result = detector.scan_message(None)

    assert result["risk_level"] == "UNKNOWN"
    assert result["status"] == "INVALID_INPUT"


def test_whitespace_message(detector):
    result = detector.scan_message("   ")

    assert result["status"] == "INVALID_INPUT"
