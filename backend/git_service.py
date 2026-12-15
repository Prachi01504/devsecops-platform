"""Safe ZIP extraction and public Git repository cloning utilities."""

import io
import os
import re
import subprocess
import zipfile
from urllib.parse import urlparse

from backend.config import settings


def extract_zip_safely(zip_bytes: bytes, dest_dir: str) -> None:
    """Extract a ZIP archive into dest_dir while blocking zip-slip path traversal."""
    if not zip_bytes:
        raise ValueError("Uploaded ZIP file is empty.")
    if len(zip_bytes) > settings.MAX_ZIP_BYTES:
        raise ValueError("ZIP file exceeds the 20 MB maximum size limit.")

    dest_real = os.path.realpath(dest_dir)
    extracted_files = 0

    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            members = zf.infolist()
            if not members:
                raise ValueError("Uploaded ZIP archive contains no files.")

            for member in members:
                # Reject absolute paths or .. traversal attempts (zip-slip)
                target_path = os.path.realpath(os.path.join(dest_real, member.filename))
                if target_path != dest_real and not target_path.startswith(dest_real + os.sep):
                    raise ValueError(f"Unsafe file path detected in ZIP: {member.filename}")

                if member.is_dir():
                    os.makedirs(target_path, exist_ok=True)
                else:
                    os.makedirs(os.path.dirname(target_path), exist_ok=True)
                    with zf.open(member, "r") as src, open(target_path, "wb") as dst:
                        dst.write(src.read())
                    extracted_files += 1
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid or corrupted ZIP archive.") from exc

    if extracted_files == 0:
        raise ValueError("Uploaded ZIP archive contains no files to scan.")


def validate_repo_url(repo_url: str) -> str:
    """Ensure the repository URL uses https:// and has a valid hostname."""
    cleaned = repo_url.strip()
    if not cleaned.startswith("https://"):
        raise ValueError("Repository URL must start with https://")

    parsed = urlparse(cleaned)
    if not parsed.netloc or re.search(r"[\s;&|`$<>]", cleaned):
        raise ValueError("Invalid repository URL format.")
    return cleaned


def clone_public_repo(repo_url: str, dest_dir: str) -> None:
    """Shallow-clone a public HTTPS Git repository into dest_dir."""
    safe_url = validate_repo_url(repo_url)
    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", safe_url, dest_dir],
            capture_output=True,
            text=True,
            timeout=45,
            shell=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            "Git CLI is not installed on this machine. Use ZIP upload or install Git."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Git clone timed out after 45 seconds.") from exc

    if result.returncode != 0:
        err_msg = (result.stderr or result.stdout or "Unknown git error").strip()
        raise ValueError(f"Failed to clone repository: {err_msg}")
