
import pytest

from security.file_scanner import FileScanner


@pytest.fixture
def scanner():
    return FileScanner()


def test_normal_file(scanner, tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_text("Hello Nexa Shield")

    result = scanner.scan_file(str(file_path))

    assert result["risk_level"] == "LOW"
    assert result["status"] == "NO_SUSPICIOUS_INDICATORS"
    assert result["findings"] == []
    assert result["sha256"]


def test_executable_file(scanner, tmp_path):
    file_path = tmp_path / "malware.exe"
    file_path.write_text("Test executable placeholder")

    result = scanner.scan_file(str(file_path))

    assert result["risk_level"] == "MEDIUM"
    assert "Potentially risky executable file type" in result["findings"]


def test_double_extension(scanner, tmp_path):
    file_path = tmp_path / "invoice.pdf.exe"
    file_path.write_text("Test executable placeholder")

    result = scanner.scan_file(str(file_path))

    assert result["risk_level"] == "MEDIUM"
    assert any(
        "double file extension" in finding.lower()
        for finding in result["findings"]
    )


def test_missing_file(scanner, tmp_path):
    file_path = tmp_path / "missing.txt"

    result = scanner.scan_file(str(file_path))

    assert result["risk_level"] == "UNKNOWN"
    assert result["status"] == "FILE_NOT_FOUND"


def test_large_file(scanner, tmp_path):
    file_path = tmp_path / "large.txt"
    file_path.write_bytes(b"A" * 1024)

    scanner.max_file_size = 100

    result = scanner.scan_file(str(file_path))

    assert result["risk_level"] == "MEDIUM"
    assert "File exceeds 100 MB size limit" in result["findings"]


def test_empty_file(scanner, tmp_path):
    file_path = tmp_path / "empty.txt"
    file_path.write_text("")

    result = scanner.scan_file(str(file_path))

    assert result["risk_level"] == "LOW"
    assert result["file_size"] == 0
    assert result["sha256"]


def test_permission_error(scanner, tmp_path, monkeypatch):
    file_path = tmp_path / "restricted.txt"
    file_path.write_text("Test content")

    def mock_open(*args, **kwargs):
        raise PermissionError("Access denied")

    monkeypatch.setattr("builtins.open", mock_open)

    result = scanner.scan_file(str(file_path))

    assert result["risk_level"] == "UNKNOWN"
    assert result["status"] == "FILE_ACCESS_DENIED"


def test_file_read_error(scanner, tmp_path, monkeypatch):
    file_path = tmp_path / "unreadable.txt"
    file_path.write_text("Test content")

    def mock_open(*args, **kwargs):
        raise OSError("Read failure")

    monkeypatch.setattr("builtins.open", mock_open)

    result = scanner.scan_file(str(file_path))

    assert result["risk_level"] == "UNKNOWN"
    assert result["status"] == "FILE_READ_ERROR"


# File signature detection tests

def test_valid_pdf_signature(scanner, tmp_path):
    file_path = tmp_path / "document.pdf"
    file_path.write_bytes(b"%PDF-1.7 test document")

    result = scanner.scan_file(str(file_path))

    assert result["risk_level"] == "LOW"
    assert result["findings"] == []


def test_valid_png_signature(scanner, tmp_path):
    file_path = tmp_path / "image.png"
    file_path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"test image")

    result = scanner.scan_file(str(file_path))

    assert result["risk_level"] == "LOW"
    assert result["findings"] == []


def test_valid_jpeg_signature(scanner, tmp_path):
    file_path = tmp_path / "photo.jpg"
    file_path.write_bytes(b"\xff\xd8\xff" + b"test image")

    result = scanner.scan_file(str(file_path))

    assert result["risk_level"] == "LOW"
    assert result["findings"] == []


def test_file_signature_mismatch(scanner, tmp_path):
    file_path = tmp_path / "fake.pdf"
    file_path.write_text("This is not a PDF file")

    result = scanner.scan_file(str(file_path))

    assert result["risk_level"] == "MEDIUM"
    assert (
        "File content does not match its extension"
        in result["findings"]
    )
