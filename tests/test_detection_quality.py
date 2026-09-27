from __future__ import annotations

import base64
import hashlib
import unittest

from secretsweep.detectors import (
    BearerTokenDetector,
    CredentialAssignmentDetector,
    DatabaseUrlDetector,
    EntropyDetector,
    KnownTokenDetector,
)
from secretsweep.models import Confidence


class DetectionQualityTests(unittest.TestCase):
    def test_labeled_synthetic_examples_keep_precision_and_value_spans(self) -> None:
        candidate = base64.urlsafe_b64encode(hashlib.sha256(b"synthetic fixture").digest()).decode().rstrip("=")
        padded = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCD=="
        overlength = padded * 6 + "WXY-01234567"
        checksum = hashlib.sha256(b"public fixture").hexdigest()
        exact_google = "AIza" + "A" * 35
        cases = (
            ("exact provider key", KnownTokenDetector(), exact_google,
             [("Google API key", Confidence.HIGH, exact_google)]),
            ("longer provider candidate", KnownTokenDetector(), exact_google + "-suffix", []),
            ("authorization header", BearerTokenDetector(), "Authorization: Bearer ActualTokenValue12345678",
             [("Bearer token", Confidence.HIGH, "ActualTokenValue12345678")]),
            ("example authorization header", BearerTokenDetector(), "Authorization: Bearer ExampleToken1234567890",
             [("Bearer token", Confidence.LOW, "ExampleToken1234567890")]),
            ("standalone bearer phrase", BearerTokenDetector(), "Bearer StandaloneValue12345678",
             [("Bearer token", Confidence.MEDIUM, "StandaloneValue12345678")]),
            ("placeholder URL password", DatabaseUrlDetector(), "postgres://user:password@db.example",
             [("Database connection password", Confidence.LOW, "password")]),
            ("compound credential field", CredentialAssignmentDetector(), "API_TOKEN=shortSynthetic123",
             [("Credential", Confidence.MEDIUM, "shortSynthetic123")]),
            ("hash field", EntropyDetector(), f"PASSWORD_HASH={checksum}", []),
            ("spaced hash field", EntropyDetector(), f"PASSWORD_HASH = {checksum}", []),
            ("quoted hash field", EntropyDetector(), f'PASSWORD_HASH = "{checksum}"', []),
            ("colon hash field", EntropyDetector(), f"secret_digest: {checksum}", []),
            ("spaced credential field", EntropyDetector(), f"SERVICE_CREDENTIAL_BLOB = {candidate}",
             [("Credential-like high-entropy value", Confidence.MEDIUM, candidate)]),
            ("fallback credential field", EntropyDetector(), f"SERVICE_CREDENTIAL_BLOB={candidate}",
             [("Credential-like high-entropy value", Confidence.MEDIUM, candidate)]),
            ("padded standalone value", EntropyDetector(), f"secret {padded}",
             [("Credential-like high-entropy value", Confidence.MEDIUM, padded)]),
            ("overlength token", EntropyDetector(), f"secret {overlength}", []),
        )
        for label, detector, text, expected in cases:
            with self.subTest(label=label):
                actual = [
                    (item.secret_type, item.confidence, text[item.start:item.end])
                    for item in detector.detect(text)
                ]
                self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()