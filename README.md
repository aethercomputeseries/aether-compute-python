# `aether-compute` - Official Zero-Dependency Python 3.9+ SDK

Installable zero-dependency Python client for **AETHER COMPUTE** (`https://www.aethercomputeseries.com`) supporting OpenAI-compatible batch completions, presigned AES-256 S3 scientific & verification file workflows, and local cryptographic SHA-256 SLA receipt verification.

## Installation

```bash
pip install .
```

Zero third-party packages are required (`dependencies = []`, Python 3.9+ standard library only).

---

## Quickstart Usage

```python
from aether_compute import AetherComputeClient

client = AetherComputeClient()

# 1. Mint a free Developer Sandbox key (or pass api_key="ak_live_...")
sandbox = client.provision_sandbox_key(
    email="developer@yourcompany.com",
    company_name="Example Engineering Team",
)
print("Sandbox Account:", sandbox["account_id"])

# 2. Zero-charge connectivity & OpenAI-compatible model catalog check
print("Ping:", client.ping()["status"])
models = client.list_models()
print("Available Models:", [m["id"] for m in models["data"]])

# 3. OpenAI-compatible batch completion + automatic SHA-256 SLA receipt verification
completion = client.run_batch_chat_completion(
    model="aether-batch-llm-fast-v1",
    messages=[
        {"role": "user", "content": "Extract JSON key status='nominal' from batch queue log."}
    ],
)
print("Assistant Reply:", completion["choices"][0]["message"]["content"])
print("Receipt Verified:", completion["local_receipt_verification"]["verified"])

# 4. Presigned AES-256 S3 file workflow (NDVI, R1CS, STARK, RTL, VCF, Fine-Tune)
file_job = client.stage_and_submit_file(
    file_path="parcel_sample.csv",
    workload_type="GEOSPATIAL_NDVI_RASTER",
    cost_allocation_tags={"project": "earth-obs", "env": "staging"},
)
print("Mean NDVI:", file_job["output_report"]["result"]["mean_ndvi"])
print("Output SHA-256:", file_job["local_receipt_verification"]["output_sha256"])
```

---

## Supported Methods

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `client.get_catalog()` | `GET /v1/commercial/catalog` | Unauthenticated SKU rate card and AWS Marketplace dimensions (`$0.00`). |
| `client.provision_sandbox_key(email, company_name)` | `POST /v1/customer/sandbox/quickstart` | Instant free Developer Sandbox Bearer key (`$0.00`). |
| `client.ping()` | `GET /v1/customer/ping` | Verify Bearer token and account billing rail (`$0.00`). |
| `client.list_models()` | `GET /v1/customer/ai/models` | OpenAI-compatible batch and specialist model list (`$0.00`). |
| `client.run_batch_chat_completion(...)` | `POST /v1/customer/ai/chat/completions` | Async batch completion with automatic `202 -> 200` polling and SHA-256 receipt verification. |
| `client.stage_and_submit_file(...)` | `POST /v1/customer/jobs/stage` + S3 PUT + `/submit` | Presigned AES-256 S3 batch file submission, output download, and local SHA-256 receipt check. |
| `verify_output_against_sla_receipt(output_bytes, sla_receipt)` | Local CPU check | Verifies `output_sha256` and canonical `receipt_verification_sha256` seal locally. |

---

## Procurement & Enterprise Support

- **AWS Marketplace Pay-As-You-Go**: `ProductCode: ea4arh1wuducd136k5n5kgg2j` (Standard rate card & 50% Early-Adopter Charter Offer at `https://www.aethercomputeseries.com/pricing/`).
- **Documentation**: `https://www.aethercomputeseries.com/docs/`
- **Support**: `support@aethercomputeseries.com` | **Commercial**: `info@aethercomputeseries.com`
