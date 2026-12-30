
import hashlib
import os


class FileScanner:

    def __init__(self):
        self.dangerous_extensions = {
            ".exe", ".bat", ".cmd", ".scr", ".ps1", ".vbs", ".js", ".jar",
        }

        self.max_file_size = 100 * 1024 * 1024

        self.file_signatures = {
            ".pdf": [b"%PDF-"],
            ".png": [b"\x89PNG\r\n\x1a\n"],
            ".jpg": [b"\xff\xd8\xff"],
            ".jpeg": [b"\xff\xd8\xff"],
            ".gif": [b"GIF87a", b"GIF89a"],
            ".exe": [b"MZ"],
        }

    def scan_file(self, file_path):
        try:
            if not os.path.isfile(file_path):
                return {
                    "category": "file_security",
                    "risk_level": "UNKNOWN",
                    "status": "FILE_NOT_FOUND",
                    "findings": ["File does not exist"],
                }

            filename = os.path.basename(file_path)
            extension = os.path.splitext(filename)[1].lower()
            file_size = os.path.getsize(file_path)
            findings = []

            if extension in self.dangerous_extensions:
                findings.append("Potentially risky executable file type")

            parts = filename.lower().split(".")

            if len(parts) >= 3 and parts[-2] in {
                "pdf", "jpg", "jpeg", "png", "doc", "docx"
            }:
                findings.append("Possible double file extension detected")

            if file_size > self.max_file_size:
                findings.append("File exceeds 100 MB size limit")

            sha256 = hashlib.sha256()
            first_chunk = b""

            with open(file_path, "rb") as file:
                first_chunk = file.read(8192)
                sha256.update(first_chunk)

                for chunk in iter(lambda: file.read(8192), b""):
                    sha256.update(chunk)

            expected_signatures = self.file_signatures.get(extension)

            if expected_signatures and not any(
                first_chunk.startswith(signature)
                for signature in expected_signatures
            ):
                findings.append(
                    "File content does not match its extension"
                )

            return {
                "category": "file_security",
                "filename": filename,
                "file_size": file_size,
                "sha256": sha256.hexdigest(),
                "risk_level": "MEDIUM" if findings else "LOW",
                "status": (
                    "SUSPICIOUS_FILE"
                    if findings
                    else "NO_SUSPICIOUS_INDICATORS"
                ),
                "findings": findings,
            }

        except PermissionError:
            return self._error_result(
                "FILE_ACCESS_DENIED",
                "Permission denied while accessing file",
            )

        except OSError:
            return self._error_result(
                "FILE_READ_ERROR",
                "Unable to read file",
            )

        except Exception:
            return self._error_result(
                "SCAN_ERROR",
                "Unexpected error occurred during file scanning",
            )

    @staticmethod
    def _error_result(status, finding):
        return {
            "category": "file_security",
            "risk_level": "UNKNOWN",
            "status": status,
            "findings": [finding],
        }


if __name__ == "__main__":
    scanner = FileScanner()
    result = scanner.scan_file("sample.txt")

    print("Nexa Shield File Scan Result:")
    print(result)
