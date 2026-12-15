
import re
from urllib.parse import urlparse


class URLScanner:

    def __init__(self):
        self.suspicious_patterns = [
            r"login",
            r"verify",
            r"secure",
            r"account",
            r"banking",
            r"update",
            r"wallet",
            r"password",
            r"otp",
            r"claim"
        ]

        self.shorteners = [
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "cutt.ly",
            "is.gd",
            "shorturl.at"
        ]

    def scan_url(self, url):

        if not isinstance(url, str) or not url.strip():
            return {
                "category": "url_security",
                "risk_level": "UNKNOWN",
                "status": "INVALID_INPUT",
                "findings": ["URL is empty or invalid"]
            }

        url = url.strip()

        if not re.match(r"^https?://", url, re.IGNORECASE):
            url = "https://" + url

        parsed = urlparse(url)
        findings = []

        if parsed.scheme != "https":
            findings.append("URL does not use HTTPS")

        hostname = parsed.hostname or ""

        if not hostname:
            findings.append("Invalid or missing hostname")

        if hostname in self.shorteners:
            findings.append("Shortened URL detected")

        if "@" in parsed.netloc:
            findings.append("URL contains misleading @ symbol")

        if re.search(r"\d+\.\d+\.\d+\.\d+", hostname):
            findings.append("URL uses an IP address instead of a domain")

        for pattern in self.suspicious_patterns:
            if re.search(pattern, parsed.path + "?" + parsed.query, re.IGNORECASE):
                findings.append(
                    f"Suspicious URL keyword detected: {pattern}"
                )

        if len(findings) >= 2:
            risk_level = "HIGH"
            status = "POTENTIAL_PHISHING"
        elif findings:
            risk_level = "MEDIUM"
            status = "SUSPICIOUS_URL"
        else:
            risk_level = "LOW"
            status = "NO_SUSPICIOUS_INDICATORS"

        return {
            "category": "url_security",
            "risk_level": risk_level,
            "status": status,
            "url": url,
            "findings": findings
        }


if __name__ == "__main__":

    scanner = URLScanner()

    test_urls = [
        "https://www.google.com",
        "http://example.com/login",
        "https://bit.ly/verify-account",
        "http://192.168.1.10/secure-login"
    ]

    for url in test_urls:
        print("\nURL:", url)
        print("Result:", scanner.scan_url(url))

