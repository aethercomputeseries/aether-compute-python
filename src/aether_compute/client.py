"""
Zero-Dependency HTTPS Client & Cryptographic SLA Receipt Verifier for AETHER COMPUTE
(`aether_compute.client`)
====================================================================================
Supports Python 3.9+ using only the Python standard library (`urllib.request`, `ssl`,
`hashlib`, `json`, `pathlib`, `time`, `uuid`):
  - `provision_sandbox_key()`       -> `POST /v1/customer/sandbox/quickstart`
  - `get_catalog()`                 -> `GET  /v1/commercial/catalog`
  - `ping()`                        -> `GET  /v1/customer/ping`
  - `list_models()`                 -> `GET  /v1/customer/ai/models`
  - `run_batch_chat_completion()`   -> `POST /v1/customer/ai/chat/completions` + poll
  - `stage_and_submit_file()`       -> Presigned AES-256 S3 PUT + async batch poll
  - `verify_output_against_sla_receipt()` -> Local SHA-256 output & receipt seal check
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
import urllib.error
import urllib.request
import uuid

sys.dont_write_bytecode = True

DEFAULT_API_BASE_URL = "https://lrve9eb946.execute-api.us-east-1.amazonaws.com"

MODEL_ID_ALIASES: Dict[str, str] = {
    "aether-code-rtl-specialist-v1": "aether-specialist-code-rtl-v1",
}

TransportFn = Callable[
    [str, str, Dict[str, str], Optional[bytes], float],
    Tuple[int, Dict[str, str], bytes],
]


class AetherApiError(RuntimeError):
    """Raised when the AETHER COMPUTE API returns a non-success HTTP status code."""

    def __init__(self, status_code: int, message: str, payload: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = int(status_code)
        self.payload = payload or {}


class AetherIntegrityError(ValueError):
    """Raised when a downloaded deliverable fails SHA-256 verification against its SLA receipt."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_output_against_sla_receipt(
    output_data: Union[bytes, str],
    sla_receipt: Dict[str, Any],
    verify_canonical_seal: bool = True,
) -> Dict[str, Any]:
    """
    Locally verifies that `output_data` matches `sla_receipt['output_sha256']` and
    (when `receipt_verification_sha256` is present) verifies the canonical JSON seal.
    """
    raw_bytes = output_data.encode("utf-8") if isinstance(output_data, str) else bytes(output_data)
    computed_output_sha = _sha256_bytes(raw_bytes)
    expected_output_sha = str(sla_receipt.get("output_sha256") or "").strip().lower()
    if not expected_output_sha:
        raise AetherIntegrityError("SLA receipt is missing required 'output_sha256' field")
    if computed_output_sha != expected_output_sha:
        raise AetherIntegrityError(
            f"Output SHA-256 mismatch: expected {expected_output_sha}, computed {computed_output_sha}"
        )

    rec_copy = dict(sla_receipt)
    expected_seal = str(rec_copy.pop("receipt_verification_sha256", "") or "").strip().lower()
    seal_verified = False
    if verify_canonical_seal and expected_seal:
        computed_seal = _sha256_bytes(json.dumps(rec_copy, sort_keys=True).encode("utf-8"))
        if computed_seal != expected_seal:
            raise AetherIntegrityError(
                f"SLA receipt canonical seal mismatch: expected {expected_seal}, computed {computed_seal}"
            )
        seal_verified = True

    return {
        "verified": True,
        "output_bytes": len(raw_bytes),
        "output_sha256": computed_output_sha,
        "receipt_verification_sha256": expected_seal or None,
        "canonical_seal_verified": seal_verified,
    }


def _default_tls_transport(
    method: str,
    url: str,
    headers: Dict[str, str],
    body_bytes: Optional[bytes],
    timeout_val: float,
) -> Tuple[int, Dict[str, str], bytes]:
    ctx = ssl.create_default_context()
    req_headers = {"User-Agent": "aether-compute-python-sdk/1.0.0"}
    req_headers.update(headers)
    for attempt in range(3):
        req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=timeout_val) as resp:
                raw = resp.read()
                resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return int(resp.status), resp_hdrs, raw
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read()
                resp_hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
                code = int(exc.code)
            finally:
                exc.close()
            if code == 503 and attempt < 2:
                time.sleep(0.35 * (attempt + 1))
                continue
            return code, resp_hdrs, raw
    raise AetherApiError(503, f"Upstream service unavailable for {method} {url}")


class AetherComputeClient:
    """
    Official Python 3.9+ client for AETHER COMPUTE (`https://www.aethercomputeseries.com`).
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: str = DEFAULT_API_BASE_URL,
        timeout_val: float = 30.0,
        transport_fn: Optional[TransportFn] = None,
    ) -> None:
        env_key = os.environ.get("AETHER_API_KEY", "").strip()
        self.api_key: str = (api_key if api_key is not None else env_key).strip()
        self.base_url: str = base_url.rstrip("/")
        self.timeout_val: float = float(timeout_val)
        self._transport: TransportFn = transport_fn or _default_tls_transport

    def _auth_headers(self) -> Dict[str, str]:
        if not self.api_key:
            raise AetherApiError(
                401,
                "Missing AETHER_API_KEY; pass api_key=... or call client.provision_sandbox_key(email=...)",
            )
        token = self.api_key if self.api_key.startswith("Bearer ") else f"Bearer {self.api_key}"
        return {"Authorization": token, "Accept": "application/json"}

    def _request_json(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        require_auth: bool = True,
        accepted_statuses: Tuple[int, ...] = (200,),
    ) -> Tuple[int, Dict[str, Any]]:
        hdrs: Dict[str, str] = {"Accept": "application/json"}
        if require_auth:
            hdrs.update(self._auth_headers())
        body_bytes: Optional[bytes] = None
        if payload is not None:
            hdrs["Content-Type"] = "application/json"
            body_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        url = path if path.startswith("https://") or path.startswith("http://") else f"{self.base_url}{path}"
        code, _, raw = self._transport(method, url, hdrs, body_bytes, self.timeout_val)
        txt = raw.decode("utf-8", errors="replace")
        try:
            doc = json.loads(txt) if txt.strip() else {}
        except json.JSONDecodeError:
            doc = {"raw_body": txt}
        if code not in accepted_statuses:
            err_msg = str(doc.get("error") or doc.get("message") or txt[:240])
            raise AetherApiError(code, err_msg, payload=doc)
        return code, doc

    # ------------------------------------------------------------------
    # 1. Onboarding, Connectivity & Zero-Charge Discovery Endpoints
    # ------------------------------------------------------------------
    def get_catalog(self) -> Dict[str, Any]:
        """Fetches the live unauthenticated SKU & dimension rate card (`GET /v1/commercial/catalog`)."""
        _, doc = self._request_json("GET", "/v1/commercial/catalog", require_auth=False)
        return doc

    def provision_sandbox_key(
        self,
        email: str,
        company_name: str = "Developer Sandbox",
        activate: bool = True,
    ) -> Dict[str, Any]:
        """
        Mints a self-serve free Developer Sandbox API key (`POST /v1/customer/sandbox/quickstart`).
        When `activate=True`, binds the newly issued Bearer key onto this client instance.
        """
        _, doc = self._request_json(
            "POST",
            "/v1/customer/sandbox/quickstart",
            payload={"email": email.strip(), "company_name": company_name.strip()},
            require_auth=False,
        )
        minted = str(doc.get("api_key_plaintext_once") or "").strip()
        if activate and minted:
            self.api_key = minted
        return doc

    def ping(self) -> Dict[str, Any]:
        """Verifies Bearer key authentication & account readiness at $0.00 cost (`GET /v1/customer/ping`)."""
        _, doc = self._request_json("GET", "/v1/customer/ping", require_auth=True)
        return doc

    def list_models(self) -> Dict[str, Any]:
        """Lists OpenAI-compatible batch & specialist models (`GET /v1/customer/ai/models`)."""
        _, doc = self._request_json("GET", "/v1/customer/ai/models", require_auth=True)
        return doc

    def get_account(self) -> Dict[str, Any]:
        """Fetches current tenant billing rail, credit balance, and recent jobs (`GET /v1/customer/account`)."""
        _, doc = self._request_json("GET", "/v1/customer/account", require_auth=True)
        return doc

    def get_sla_receipt(self, job_id: str) -> Dict[str, Any]:
        """Fetches the signed SHA-256 SLA receipt for a completed job (`GET /v1/customer/jobs/{id}/sla-receipt`)."""
        _, doc = self._request_json("GET", f"/v1/customer/jobs/{job_id}/sla-receipt", require_auth=True)
        return doc

    # ------------------------------------------------------------------
    # 2. OpenAI-Compatible Async Batch Chat Completions
    # ------------------------------------------------------------------
    def run_batch_chat_completion(
        self,
        messages: List[Dict[str, str]],
        model: str = "aether-batch-llm-fast-v1",
        temperature: float = 0.0,
        max_tokens: int = 1024,
        job_id: Optional[str] = None,
        cost_allocation_tags: Optional[Dict[str, str]] = None,
        wait: bool = True,
        verify_receipt: bool = True,
        poll_limit: int = 45,
        poll_pause: float = 1.25,
    ) -> Dict[str, Any]:
        """
        Submits an OpenAI-compatible batch completion request (`POST /v1/customer/ai/chat/completions`),
        polls until completion when `wait=True`, and cryptographically verifies `output_sha256` against
        the returned `sla_receipt` when `verify_receipt=True`.
        """
        resolved_model = MODEL_ID_ALIASES.get(model.strip(), model.strip())
        req_body: Dict[str, Any] = {
            "model": resolved_model,
            "messages": messages,
            "temperature": float(temperature),
            "max_tokens": int(max_tokens),
            "stream": False,
        }
        if job_id:
            req_body["job_id"] = job_id.strip()
        if cost_allocation_tags:
            req_body["cost_allocation_tags"] = dict(cost_allocation_tags)

        code, queued = self._request_json(
            "POST",
            "/v1/customer/ai/chat/completions",
            payload=req_body,
            require_auth=True,
            accepted_statuses=(200, 202),
        )
        if not wait or (code == 200 and queued.get("object") == "chat.completion"):
            return queued

        jid = str(queued.get("job_id") or queued.get("id") or "").strip()
        for _ in range(max(1, int(poll_limit))):
            p_code, p_doc = self._request_json(
                "GET",
                f"/v1/customer/ai/chat/completions/{jid}",
                require_auth=True,
                accepted_statuses=(200, 202),
            )
            if p_code == 200:
                if verify_receipt and p_doc.get("presigned_output_get_url") and p_doc.get("sla_receipt"):
                    dl_code, _, dl_bytes = self._transport(
                        "GET",
                        str(p_doc["presigned_output_get_url"]),
                        {},
                        None,
                        self.timeout_val,
                    )
                    if dl_code != 200:
                        raise AetherApiError(dl_code, f"Presigned output download failed for {jid}")
                    p_doc["local_receipt_verification"] = verify_output_against_sla_receipt(
                        dl_bytes,
                        p_doc["sla_receipt"],
                    )
                return p_doc
            if poll_pause > 0:
                time.sleep(poll_pause)

        raise TimeoutError(f"Batch chat completion {jid} did not complete within polling window")

    # ------------------------------------------------------------------
    # 3. Presigned AES-256 S3 Async Batch File Workflow
    # ------------------------------------------------------------------
    def stage_and_submit_file(
        self,
        file_path: Union[str, Path],
        workload_type: str,
        job_id: Optional[str] = None,
        cost_allocation_tags: Optional[Dict[str, str]] = None,
        wait: bool = True,
        verify_receipt: bool = True,
        poll_limit: int = 45,
        poll_pause: float = 1.25,
    ) -> Dict[str, Any]:
        """
        Stages a local payload file (`POST /v1/customer/jobs/stage`), uploads directly to the
        presigned S3 URL with mandatory `x-amz-server-side-encryption: AES256`, submits for
        execution (`POST /v1/customer/jobs/submit`), and optionally polls, downloads `.output.json`,
        and verifies `output_sha256` + `receipt_verification_sha256` locally.
        """
        src_path = Path(file_path)
        payload_bytes = src_path.read_bytes()
        in_sha = _sha256_bytes(payload_bytes)
        jid = (job_id or f"sdk-{uuid.uuid4().hex[:16]}").strip()
        safe_filename = re.sub(r"[^A-Za-z0-9._-]", "_", src_path.name)[:96] or "payload.dat"

        _, stage_doc = self._request_json(
            "POST",
            "/v1/customer/jobs/stage",
            payload={
                "job_id": jid,
                "workload_type": workload_type.strip(),
                "filename": safe_filename,
                "input_bytes": len(payload_bytes),
                "input_sha256": in_sha,
            },
            require_auth=True,
        )

        put_code, _, put_raw = self._transport(
            "PUT",
            str(stage_doc["presigned_put_url"]),
            {"x-amz-server-side-encryption": "AES256"},
            payload_bytes,
            self.timeout_val,
        )
        if put_code not in (200, 204):
            raise AetherApiError(
                put_code,
                f"Presigned AES-256 S3 PUT failed: {put_raw.decode('utf-8', errors='replace')[:200]}",
            )

        submit_body: Dict[str, Any] = {"job_id": jid}
        if cost_allocation_tags:
            submit_body["cost_allocation_tags"] = dict(cost_allocation_tags)

        _, submit_doc = self._request_json(
            "POST",
            "/v1/customer/jobs/submit",
            payload=submit_body,
            require_auth=True,
        )
        if not wait:
            return {"job_id": jid, "staged": stage_doc, "submitted": submit_doc}

        for _ in range(max(1, int(poll_limit))):
            p_code, p_doc = self._request_json(
                "GET",
                f"/v1/customer/jobs/{jid}",
                require_auth=True,
                accepted_statuses=(200, 202),
            )
            if p_code == 200:
                dl_code, _, dl_bytes = self._transport(
                    "GET",
                    str(p_doc["presigned_output_get_url"]),
                    {},
                    None,
                    self.timeout_val,
                )
                if dl_code != 200:
                    raise AetherApiError(dl_code, f"Presigned output GET failed for {jid}")
                verification = (
                    verify_output_against_sla_receipt(dl_bytes, p_doc["sla_receipt"])
                    if verify_receipt and p_doc.get("sla_receipt")
                    else None
                )
                return {
                    "job_id": jid,
                    "status": p_doc.get("status"),
                    "job_status_response": p_doc,
                    "output_report": json.loads(dl_bytes.decode("utf-8")),
                    "local_receipt_verification": verification,
                }
            if poll_pause > 0:
                time.sleep(poll_pause)

        raise TimeoutError(f"Batch file job {jid} did not complete within polling window")
