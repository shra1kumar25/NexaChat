
import re


class FraudDetector:

    def __init__(self):

        self.fraud_patterns = {
            "UPI_PIN_THEFT": [
                r"share.*upi pin",
                r"send.*upi pin",
                r"enter.*upi pin to receive"
            ],

            "OTP_THEFT": [
                r"share.*otp",
                r"send.*otp",
                r"tell me.*otp"
            ],

            "BANK_KYC_FRAUD": [
                r"kyc.*expire",
                r"update.*bank kyc",
                r"account.*blocked.*kyc"
            ],

            "FAKE_PAYMENT": [
                r"payment.*failed.*refund",
                r"receive.*money.*click",
                r"payment.*pending.*verify"
            ],

            "BANK_CREDENTIAL_THEFT": [
                r"share.*bank password",
                r"send.*bank credentials",
                r"verify.*internet banking password"
            ]
        }

    def scan_message(self, message):

        if not isinstance(message, str) or not message.strip():
            return {
                "category": "financial_fraud",
                "risk_level": "UNKNOWN",
                "status": "INVALID_INPUT",
                "findings": []
            }

        findings = []

        for category, patterns in self.fraud_patterns.items():

            for pattern in patterns:

                if re.search(pattern, message, re.IGNORECASE):

                    findings.append({
                        "threat_type": category,
                        "matched_pattern": pattern
                    })

        if findings:
            risk_level = "HIGH"
            status = "POTENTIAL_FRAUD_DETECTED"
        else:
            risk_level = "LOW"
            status = "NO_FRAUD_INDICATORS"

        return {
            "category": "financial_fraud",
            "risk_level": risk_level,
            "status": status,
            "findings": findings
        }


if __name__ == "__main__":

    detector = FraudDetector()

    test_messages = [
        "Please share your UPI PIN to receive money",
        "Send OTP to verify your bank account",
        "Your bank KYC will expire, update it immediately",
        "Your payment is pending, click to verify",
        "Your meeting is scheduled for tomorrow"
    ]

    for message in test_messages:

        print("\nMessage:", message)
        print("Result:", detector.scan_message(message))
