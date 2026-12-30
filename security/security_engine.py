
from datetime import datetime, timezone

from logging_config import security_logger

from security.spam_detection import SpamDetector
from security.fraud_detection import FraudDetector
from security.url_scanner import URLScanner
from security.apk_scanner import APKScanner
from security.file_scanner import FileScanner


class SecurityEngine:

    def __init__(self):
        self.engine_name = "Nexa Shield"
        self.version = "1.0.0"

        self.spam_detector = SpamDetector()
        self.fraud_detector = FraudDetector()
        self.url_scanner = URLScanner()
        self.apk_scanner = APKScanner()
        self.file_scanner = FileScanner()

        security_logger.info("Nexa Shield initialized")

    def get_status(self):
        return {
            "engine": self.engine_name,
            "version": self.version,
            "status": "ACTIVE",
            "modules": [
                "spam_detection",
                "fraud_detection",
                "url_scanner",
                "apk_scanner",
                "file_scanner",
            ],
        }

    def combine_results(self, category, results):

        severity = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "UNKNOWN": 0}

        valid_levels = [
            result["risk_level"]
            for result in results
            if result["risk_level"] != "UNKNOWN"
        ]

        if not valid_levels:
            risk_level = "UNKNOWN"
        else:
            risk_level = max(valid_levels, key=lambda level: severity[level])

        findings = []

        for result in results:
            findings.extend(result.get("findings", []))

        result = {
            "engine": self.engine_name,
            "version": self.version,
            "category": category,
            "risk_level": risk_level,
            "status": (
                "THREAT_INDICATORS_DETECTED"
                if risk_level in ["HIGH", "MEDIUM"]
                else (
                    "NO_SUSPICIOUS_INDICATORS"
                    if risk_level == "LOW"
                    else "SCAN_INCOMPLETE"
                )
            ),
            "scans": results,
            "findings": findings,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
        }

        if risk_level in ["HIGH", "MEDIUM"]:
            security_logger.warning(
                "%s scan detected suspicious indicators: %s",
                category,
                findings,
            )
        elif risk_level == "UNKNOWN":
            security_logger.error(
                "%s scan could not be completed",
                category,
            )
        else:
            security_logger.info(
                "%s scan completed successfully",
                category,
            )

        return result

    def scan_message(self, message):

        security_logger.info("Message security scan started")

        spam_result = self.spam_detector.scan_message(message)
        fraud_result = self.fraud_detector.scan_message(message)

        return self.combine_results("message", [spam_result, fraud_result])

    def scan_url(self, url):

        security_logger.info("URL security scan started")

        result = self.url_scanner.scan_url(url)

        return self.combine_results("url", [result])

    def scan_apk(self, file_path):

        security_logger.info("APK security scan started")

        result = self.apk_scanner.scan_apk(file_path)

        return self.combine_results("apk", [result])

    def scan_file(self, file_path):

        security_logger.info("File security scan started")

        result = self.file_scanner.scan_file(file_path)

        return self.combine_results("file", [result])


if __name__ == "__main__":

    engine = SecurityEngine()

    print("Nexa Shield Security Engine")
    print(engine.get_status())

    print("\nMessage Security Test:")
    print(engine.scan_message("Congratulations! You have won a free gift. Send OTP."))

    print("\nURL Security Test:")
    print(engine.scan_url("http://example.com/login"))

    print("\nFile Security Test:")
    print(engine.scan_file("invoice.pdf.exe"))