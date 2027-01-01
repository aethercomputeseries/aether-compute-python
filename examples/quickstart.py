#!/usr/bin/env python3
"""
AETHER COMPUTE Python SDK Quickstart Example (`examples/quickstart.py`)
=======================================================================
Demonstrates:
  1. Zero-charge public SKU catalog lookup (`get_catalog()`),
  2. Optional Bearer key connectivity & model discovery (`ping()`, `list_models()`),
  3. Local cryptographic verification of downloaded deliverables against signed
     SHA-256 SLA receipts (`verify_output_against_sla_receipt()`).

Run zero-key public catalog check:
  python3 -B examples/quickstart.py --catalog-only

Run authenticated check with an existing `AETHER_API_KEY`:
  AETHER_API_KEY=ak_live_... python3 -B examples/quickstart.py
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True

SDK_SRC = Path(__file__).resolve().parents[1] / "src"
if str(SDK_SRC) not in sys.path:
    sys.path.insert(0, str(SDK_SRC))

from aether_compute import AetherComputeClient, verify_output_against_sla_receipt


def run_local_receipt_verification_demo() -> dict:
    sample_output = json.dumps(
        {
            "object": "batch.job.output",
            "schema_version": "1.0",
            "status": "succeeded",
            "result": {"valid_pixels": 4, "mean_ndvi": 0.4911},
        },
        sort_keys=True,
    ).encode("utf-8")
    out_sha = hashlib.sha256(sample_output).hexdigest()
    sample_receipt = {
        "object": "batch.job.sla_receipt",
        "schema_version": "1.0",
        "status": "succeeded",
        "output_sha256": out_sha,
        "provider_domain": "https://aethercomputeseries.com",
    }
    sample_receipt["receipt_verification_sha256"] = hashlib.sha256(
        json.dumps(sample_receipt, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return verify_output_against_sla_receipt(sample_output, sample_receipt)


def main() -> int:
    ap = argparse.ArgumentParser(description="AETHER COMPUTE Python SDK Quickstart")
    ap.add_argument("--catalog-only", action="store_true", help="Run zero-key public catalog & local receipt demo")
    args = ap.parse_args()

    client = AetherComputeClient()
    catalog = client.get_catalog()
    skus = catalog.get("commercial_skus") or catalog.get("skus") or []
    local_check = run_local_receipt_verification_demo()

    summary = {
        "provider_domain": catalog.get("provider_domain", "https://aethercomputeseries.com"),
        "catalog_skus_count": len(skus),
        "local_sla_receipt_demo_verified": local_check["verified"],
    }

    if not args.catalog_only and os.environ.get("AETHER_API_KEY", "").strip():
        ping_doc = client.ping()
        models_doc = client.list_models()
        summary["authenticated_ping_status"] = ping_doc.get("status")
        summary["models_available"] = [m["id"] for m in models_doc.get("data", [])]

    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
