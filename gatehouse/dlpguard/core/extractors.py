"""Text extraction from various file formats.

Extracts text content from files for classification analysis.
Supports plain text, PDF, DOCX, XLSX, CSV, JSON, YAML, and more.
"""
from __future__ import annotations

import logging
import mimetypes
import os

from gatehouse.dlpguard.core.config import env_setting

logger = logging.getLogger(__name__)

# Text-like extensions that can be read directly
TEXT_EXTENSIONS = {
    ".txt", ".md", ".rst", ".csv", ".tsv",
    ".json", ".yaml", ".yml", ".xml", ".html", ".htm",
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs", ".rb",
    ".c", ".cpp", ".h", ".hpp", ".cs", ".swift", ".kt",
    ".sh", ".bash", ".zsh", ".fish", ".ps1",
    ".sql", ".graphql", ".gql",
    ".cfg", ".ini", ".conf", ".properties", ".toml",
    ".env", ".envrc",
    ".log", ".gitignore", ".dockerignore",
    ".tf", ".hcl",  # Terraform/HCL
    ".dockerfile",
    ".makefile",
}

# Max file size default (50MB)
DEFAULT_MAX_FILE_SIZE = 52_428_800
# Max text sample default (1M chars)
DEFAULT_SAMPLE_SIZE = 1_000_000


def get_max_file_size() -> int:
    return int(env_setting("MAX_FILE_SIZE") or DEFAULT_MAX_FILE_SIZE)


def get_sample_size() -> int:
    return int(env_setting("SAMPLE_SIZE") or DEFAULT_SAMPLE_SIZE)


def extract_text(file_path: str) -> tuple[str, str]:
    """Extract text content from a file.

    Returns:
        tuple of (extracted_text, extraction_method)
        On failure, returns ("", error_description)
    """
    file_size = os.path.getsize(file_path)
    max_size = get_max_file_size()

    if file_size > max_size:
        logger.warning(
            "File exceeds max size (%d > %d bytes): %s",
            file_size, max_size, file_path,
        )

    ext = os.path.splitext(file_path)[1].lower()
    basename = os.path.basename(file_path).lower()

    # Handle dotfiles without extension (e.g., .env, .gitignore)
    if not ext and basename.startswith("."):
        ext = basename

    mime_type, _ = mimetypes.guess_type(file_path)

    try:
        if ext == ".pdf" or (mime_type and "pdf" in mime_type):
            return _extract_pdf(file_path)
        elif ext == ".docx" or (mime_type and "wordprocessingml" in (mime_type or "")):
            return _extract_docx(file_path)
        elif ext == ".xlsx" or (mime_type and "spreadsheetml" in (mime_type or "")):
            return _extract_xlsx(file_path)
        elif ext in TEXT_EXTENSIONS or _is_likely_text(file_path, mime_type):
            return _extract_text_file(file_path)
        else:
            logger.info(
                "Unsupported file type (%s), metadata-only classification: %s",
                ext or mime_type, file_path,
            )
            return "", "unsupported_format"
    except Exception as e:
        logger.error("Extraction failed for %s: %s", file_path, type(e).__name__)
        return "", f"extraction_error: {type(e).__name__}"


def _is_likely_text(file_path: str, mime_type: str | None) -> bool:
    """Heuristic check if a file is likely text-based."""
    if mime_type and mime_type.startswith("text/"):
        return True

    # Read first 8KB and check for null bytes
    try:
        with open(file_path, "rb") as f:
            chunk = f.read(8192)
        return b"\x00" not in chunk
    except Exception:
        return False


def _extract_text_file(file_path: str) -> tuple[str, str]:
    """Extract text from a plain text file with encoding detection."""
    sample_size = get_sample_size()

    # Try UTF-8 first (most common)
    try:
        with open(file_path, encoding="utf-8") as f:
            text = f.read(sample_size)
        return text, "text_utf8"
    except UnicodeDecodeError:
        pass

    # Try chardet for encoding detection
    try:
        import chardet
        with open(file_path, "rb") as f:
            raw = f.read(min(os.path.getsize(file_path), sample_size))
        detected = chardet.detect(raw)
        encoding = detected.get("encoding", "latin-1") or "latin-1"
        text = raw.decode(encoding, errors="replace")
        return text, f"text_{encoding}"
    except ImportError:
        pass

    # Fallback to latin-1 (never fails)
    with open(file_path, encoding="latin-1") as f:
        text = f.read(sample_size)
    return text, "text_latin1"


def _extract_pdf(file_path: str) -> tuple[str, str]:
    """Extract text from a PDF file."""
    try:
        import pdfplumber
    except ImportError:
        logger.warning("pdfplumber not installed, cannot extract PDF text: %s", file_path)
        return "", "pdf_no_library"

    texts = []
    with pdfplumber.open(file_path) as pdf:
        for page in pdf.pages:
            page_text = page.extract_text()
            if page_text:
                texts.append(page_text)

            # Check sample size limit
            total = sum(len(t) for t in texts)
            if total >= get_sample_size():
                break

    return "\n".join(texts), "pdf_pdfplumber"


def _extract_docx(file_path: str) -> tuple[str, str]:
    """Extract text from a DOCX file."""
    try:
        import docx
    except ImportError:
        logger.warning("python-docx not installed, cannot extract DOCX text: %s", file_path)
        return "", "docx_no_library"

    doc = docx.Document(file_path)
    texts = []

    # Extract paragraphs
    for para in doc.paragraphs:
        if para.text.strip():
            texts.append(para.text)

    # Extract tables
    for table in doc.tables:
        for row in table.rows:
            row_text = "\t".join(cell.text for cell in row.cells)
            if row_text.strip():
                texts.append(row_text)

    text = "\n".join(texts)
    return text[:get_sample_size()], "docx_python_docx"


def _extract_xlsx(file_path: str) -> tuple[str, str]:
    """Extract text from an XLSX file."""
    try:
        import openpyxl
    except ImportError:
        logger.warning("openpyxl not installed, cannot extract XLSX text: %s", file_path)
        return "", "xlsx_no_library"

    wb = openpyxl.load_workbook(file_path, read_only=True, data_only=True)
    texts = []
    sample_size = get_sample_size()
    total_len = 0

    for sheet in wb.worksheets:
        for row in sheet.iter_rows(values_only=True):
            row_text = "\t".join(str(cell) if cell is not None else "" for cell in row)
            if row_text.strip():
                texts.append(row_text)
                total_len += len(row_text)
                if total_len >= sample_size:
                    break
        if total_len >= sample_size:
            break

    wb.close()
    return "\n".join(texts), "xlsx_openpyxl"


def get_file_type(file_path: str) -> str:
    """Get MIME type for a file."""
    # Try python-magic first
    try:
        import magic
        return magic.from_file(file_path, mime=True)
    except (ImportError, Exception):
        pass

    # Fall back to mimetypes
    mime_type, _ = mimetypes.guess_type(file_path)
    return mime_type or "application/octet-stream"
