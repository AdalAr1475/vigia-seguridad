"""Application settings."""

from __future__ import annotations

import os

STORAGE_DIR = os.environ.get("VULNAPP_STORAGE", "/srv/data/files")
UPLOAD_DIR = os.path.join(STORAGE_DIR, "uploads")
TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "templates")

ADMIN_USER = "admin"
ADMIN_PASSWORD = "Adm1n!2024-store"
