"""Root Vercel WSGI entrypoint re-exporting api.index.app (single source of truth)."""

from api.index import app

__all__ = ["app"]
