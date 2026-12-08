"""Shared test setup: a known admin password so tests never rely on a secret in code."""

import os

os.environ.setdefault("SM_ADMIN_PASSWORD", "test-admin-password-1")
os.environ.setdefault("SM_LLM_PROVIDER", "template")
