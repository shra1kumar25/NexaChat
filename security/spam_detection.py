
import re


class SpamDetector:

    def __init__(self):
        self.spam_patterns = [
            r"you have won",
            r"claim your prize",
            r"free gift",
            r"limited time offer",
            r"click here",
            r"urgent action required",
            r"verify your account",
            r"send.*otp",
            r"share.*password",
            r"congratulations.*winner"
        ]

    def scan_message(self, message):

        if not isinstance(message, str) or not message.strip():
            return {
                "category": "spam",
                "risk_level": "UNKNOWN",
                "status": "INVALID_INPUT",
                "findings": ["Message is empty or invalid"]
            }

        findings = []

        for pattern in self.spam_patterns:
            if re.search(pattern, message, re.IGNORECASE):
                findings.append(
                    f"Suspicious message pattern detected: {pattern}"
                )

        if len(findings) >= 2:
            risk_level = "HIGH"
            status = "SPAM_DETECTED"
        elif len(findings) == 1:
            risk_level = "MEDIUM"
            status = "SUSPICIOUS"
        else:
            risk_level = "LOW"
            status = "NO_SPAM_INDICATORS"

        return {
            "category": "spam",
            "risk_level": risk_level,
            "status": status,
            "findings": findings
        }


if __name__ == "__main__":

    detector = SpamDetector()

    test_messages = [
        "Hello, how are you?",
        "Congratulations! You have won a free gift",
        "Urgent action required! Verify your account and send OTP",
        "Let's join the meeting tomorrow"
    ]

    for message in test_messages:
        print("\nMessage:", message)
        print("Result:", detector.scan_message(message))
