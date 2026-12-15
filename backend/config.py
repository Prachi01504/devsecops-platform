"""Application configuration loaded from environment variables."""

import os
from dotenv import load_dotenv

# Load variables from a .env file if present in the project root
load_dotenv()


class Settings:
    """Central settings object used across the backend."""

    APP_NAME: str = "AI-Driven DevSecOps & Automated Code Auditing Platform"
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./devsecops.db")
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.0-flash").strip()

    # Security Gate thresholds
    MAX_HIGH: int = int(os.getenv("MAX_HIGH", "3"))
    MAX_MEDIUM: int = int(os.getenv("MAX_MEDIUM", "5"))

    # Safety limits for uploads and scans
    MAX_ZIP_BYTES: int = 20 * 1024 * 1024  # 20 MB limit
    SCAN_TIMEOUT_SEC: int = 60
    AI_TOP_N_FINDINGS: int = 15
    AI_TIMEOUT_SEC: int = 15


settings = Settings()
