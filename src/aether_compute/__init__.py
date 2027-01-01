"""
AETHER COMPUTE Official Zero-Dependency Python 3.9+ SDK (`aether_compute`)
==========================================================================
Provider : AETHER COMPUTE a series of AETHER Enterprises, LLC
Website  : https://www.aethercomputeseries.com
Docs     : https://www.aethercomputeseries.com/docs/
Support  : support@aethercomputeseries.com
"""
from __future__ import annotations

from .client import (
    AetherApiError,
    AetherComputeClient,
    AetherIntegrityError,
    DEFAULT_API_BASE_URL,
    MODEL_ID_ALIASES,
    verify_output_against_sla_receipt,
)

__version__ = "1.0.0"

__all__ = [
    "AetherApiError",
    "AetherComputeClient",
    "AetherIntegrityError",
    "DEFAULT_API_BASE_URL",
    "MODEL_ID_ALIASES",
    "__version__",
    "verify_output_against_sla_receipt",
]
