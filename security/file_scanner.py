import hashlib
import os


class FileScanner:

    def __init__(self):
        self.dangerous_extensions = {
            ".exe",
            ".bat",
            ".cmd",
            ".scr",
            ".ps1",
            ".vbs",
            ".js",
            ".jar",
        }

        self.max_file_size = 100 * 1024 * 1024  # 100 MB

    def scan_file(self, file_path):

        if not os.path.isfile(file_path):
            return {
                "category": "file_security",
                "risk_level": "UNKNOWN",
                "status": "FILE_NOT_FOUND",
                "findings": ["File does not exist"],
            }

        findings = []
        filename = os.path.basename(file_path)
        extension = os.path.splitext(filename)[1].lower()
        file_size = os.path.getsize(file_path)

        if extension in self.dangerous_extensions:
            findings.append("Potentially risky executable file type")

        parts = filename.lower().split(".")

        if len(parts) >= 3 and parts[-2] in {
            "pdf",
            "jpg",
            "jpeg",
            "png",
            "doc",
            "docx",
        }:
            findings.append("Possible double file extension detected")

        if file_size > self.max_file_size:
            findings.append("File exceeds 100 MB size limit")

        sha256 = hashlib.sha256()

        with open(file_path, "rb") as file:
            for chunk in iter(lambda: file.read(8192), b""):
                sha256.update(chunk)

        if findings:
            risk_level = "MEDIUM"
            status = "SUSPICIOUS_FILE"
        else:
            risk_level = "LOW"
            status = "NO_SUSPICIOUS_INDICATORS"

        return {
            "category": "file_security",
            "filename": filename,
            "file_size": file_size,
            "sha256": sha256.hexdigest(),
            "risk_level": risk_level,
            "status": status,
            "findings": findings,
        }


if __name__ == "__main__":

    scanner = FileScanner()

    result = scanner.scan_file("sample.txt")

    print("Nexa Shield File Scan Result:")
    print(result)
