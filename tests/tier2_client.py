"""Synthetic Tier 2 caller for endpoint tests that exercise logic after authentication."""
from __future__ import annotations

import os
from unittest.mock import patch

from fastapi.testclient import TestClient

from dashboard import tier2

TEST_KEY = "scanner-fixture-only-no-production-material"


class SignedTestClient(TestClient):
    def send(self, request, **kwargs):
        path = request.url.path
        if not tier2.is_tier2(request.method, path):
            return super().send(request, **kwargs)
        request.headers.update(tier2.sign(
            TEST_KEY.encode(), request.method, path, request.url.query.decode("ascii"), request.read()
        ))
        with patch.dict(os.environ, DRIVESCAN_TIER2_HMAC_KEY=TEST_KEY):
            return super().send(request, **kwargs)
