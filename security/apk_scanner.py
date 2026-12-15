
import hashlib
import os

from androguard.core.apk import APK


class APKScanner:

    def __init__(self):
        self.suspicious_permissions = {
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS",
            "android.permission.READ_CALL_LOG",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_CONTACTS",
            "android.permission.READ_PHONE_STATE",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.BIND_ACCESSIBILITY_SERVICE"
        }

    def scan_apk(self, file_path):

        if not os.path.isfile(file_path):
            return {
                "category": "apk_security",
                "risk_level": "UNKNOWN",
                "status": "FILE_NOT_FOUND",
                "findings": ["APK file does not exist"]
            }

        if not file_path.lower().endswith(".apk"):
            return {
                "category": "apk_security",
                "risk_level": "UNKNOWN",
                "status": "INVALID_FILE",
                "findings": ["File must have an .apk extension"]
            }

        try:
            with open(file_path, "rb") as apk_file:
                file_hash = hashlib.sha256(apk_file.read()).hexdigest()

            apk = APK(file_path)

            if not apk.is_valid_APK():
                return {
                    "category": "apk_security",
                    "risk_level": "UNKNOWN",
                    "status": "INVALID_APK",
                    "findings": ["APK structure is invalid"]
                }

            permissions = set(apk.get_permissions() or [])

            suspicious = sorted(
                permissions.intersection(self.suspicious_permissions)
            )

            findings = [
                f"Sensitive Android permission detected: {permission}"
                for permission in suspicious
            ]

            risk_level = "MEDIUM" if suspicious else "LOW"

            return {
                "category": "apk_security",
                "risk_level": risk_level,
                "status": (
                    "SUSPICIOUS_PERMISSIONS_DETECTED"
                    if suspicious else "NO_FLAGGED_PERMISSIONS"
                ),
                "app_name": apk.get_app_name(),
                "package_name": apk.get_package(),
                "sha256": file_hash,
                "permissions": sorted(permissions),
                "suspicious_permissions": suspicious,
                "findings": findings
            }

        except Exception as error:
            return {
                "category": "apk_security",
                "risk_level": "UNKNOWN",
                "status": "SCAN_ERROR",
                "findings": [str(error)]
            }


if __name__ == "__main__":

    scanner = APKScanner()

    result = scanner.scan_apk("sample.apk")

    print("Nexa Shield APK Scan Result:")
    print(result)

