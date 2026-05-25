"""
xApp SDK — RIC Client
======================
Synchronous HTTP client for interacting with a Near-RT RIC platform.

Designed to be portable: it speaks a pure REST API and has no coupling to
any specific RIC implementation.  Any RIC that exposes the expected endpoints
can be used as a back-end.

Retry strategy
--------------
Connection errors and 5xx responses are retried with exponential back-off
(up to *max_retries* attempts).  4xx errors are not retried — they represent
caller errors.

Thread safety
-------------
A single ``httpx.Client`` instance is kept alive for connection pooling.
The client is protected by a ``threading.Lock`` so that multiple threads
(e.g. the polling thread and the main thread) can share one ``RICClient``
instance safely.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from typing import Any, Dict, List, Optional

import httpx

try:
    from .sdk_types import ControlResult, Indication, SubscriptionInfo
except ImportError:
    from sdk_types import ControlResult, Indication, SubscriptionInfo  # type: ignore[no-redef]

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

DEFAULT_TIMEOUT_S: float = 10.0
DEFAULT_MAX_RETRIES: int = 4
DEFAULT_BACKOFF_BASE_S: float = 0.5   # first retry waits 0.5 s, then 1 s, 2 s …
DEFAULT_BACKOFF_MAX_S: float = 16.0


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _exponential_backoff(attempt: int, base: float, cap: float) -> float:
    """Return the wait time in seconds for *attempt* (0-indexed)."""
    return min(base * (2 ** attempt), cap)


def _is_retryable(exc: Exception) -> bool:
    """True if the exception warrants a retry."""
    return isinstance(exc, (httpx.ConnectError, httpx.TimeoutException, httpx.RemoteProtocolError))


# ---------------------------------------------------------------------------
# RICClient
# ---------------------------------------------------------------------------


class RICClient:
    """
    Synchronous HTTP client for a Near-RT RIC platform.

    Parameters
    ----------
    ric_base_url:
        Base URL of the RIC platform, e.g. ``http://ric-platform:8001``.
    xapp_id:
        Unique identifier of the calling xApp.
    api_token:
        Optional Bearer token inserted into every request's
        ``Authorization`` header.
    timeout:
        Per-request timeout in seconds.
    max_retries:
        Maximum number of retry attempts on transient errors.
    """

    def __init__(
        self,
        ric_base_url: str,
        xapp_id: str,
        api_token: str = "",
        timeout: float = DEFAULT_TIMEOUT_S,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> None:
        self._base_url = ric_base_url.rstrip("/")
        self._xapp_id = xapp_id
        self._timeout = timeout
        self._max_retries = max_retries
        self._lock = threading.Lock()

        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "X-xApp-ID": xapp_id,
        }
        if api_token:
            headers["Authorization"] = f"Bearer {api_token}"

        self._client = httpx.Client(
            base_url=self._base_url,
            headers=headers,
            timeout=timeout,
        )

        # Local cache of active subscriptions (subscription_id → SubscriptionInfo)
        self._subscriptions: Dict[str, SubscriptionInfo] = {}
        # Buffer of raw indication dicts fetched from the platform
        self._indication_buffer: List[dict] = []
        self._indication_lock = threading.Lock()

        logger.info(
            "RICClient initialised: ric=%s xapp_id=%s", self._base_url, xapp_id
        )

    # ------------------------------------------------------------------
    # Public API — Subscriptions
    # ------------------------------------------------------------------

    def subscribe_e2_report(
        self,
        node_id: str,
        service_model: str,
        period_ms: int,
    ) -> str:
        """
        Subscribe to periodic E2 reports from *node_id* for *service_model*.

        Parameters
        ----------
        node_id:
            Target E2 node (e.g. ``'gnb_001'``).
        service_model:
            One of ``'KPM'``, ``'RC'``, ``'CCC'``, ``'NI'``.
        period_ms:
            Reporting period in milliseconds.

        Returns
        -------
        str
            The subscription ID assigned by the RIC platform.
        """
        payload = {
            "xapp_id": self._xapp_id,
            "node_id": node_id,
            "service_model": service_model,
            "period_ms": period_ms,
        }
        resp = self._request("POST", "/subscriptions", json=payload)
        sub_id: str = resp.get("subscription_id", str(uuid.uuid4()))

        info = SubscriptionInfo(
            subscription_id=sub_id,
            node_id=node_id,
            service_model=service_model,
            period_ms=period_ms,
        )
        with self._lock:
            self._subscriptions[sub_id] = info

        logger.info(
            "Subscribed: node=%s sm=%s period=%d ms → sub_id=%s",
            node_id, service_model, period_ms, sub_id,
        )
        return sub_id

    def unsubscribe(self, sub_id: str) -> bool:
        """
        Cancel an existing subscription.

        Returns
        -------
        bool
            True if the subscription was successfully removed.
        """
        try:
            self._request("DELETE", f"/subscriptions/{sub_id}")
            with self._lock:
                if sub_id in self._subscriptions:
                    self._subscriptions[sub_id].active = False
            logger.info("Unsubscribed: sub_id=%s", sub_id)
            return True
        except RICClientError as exc:
            logger.warning("Unsubscribe failed for %s: %s", sub_id, exc)
            return False

    def list_subscriptions(self) -> List[SubscriptionInfo]:
        """Return a snapshot of all locally-tracked active subscriptions."""
        with self._lock:
            return list(self._subscriptions.values())

    # ------------------------------------------------------------------
    # Public API — Indications (polling)
    # ------------------------------------------------------------------

    def get_indications(self) -> List[dict]:
        """
        Poll the RIC platform for pending indications.

        The platform accumulates indications since the last poll and returns
        them as a batch.  This method drains that buffer and also flushes any
        locally buffered indications.

        Returns
        -------
        List[dict]
            Raw indication dicts.  Callers may pass each through
            ``Indication.from_dict()`` to get typed objects.
        """
        try:
            resp = self._request(
                "GET",
                f"/xapps/{self._xapp_id}/indications",
            )
            remote_items: List[dict] = resp if isinstance(resp, list) else resp.get("indications", [])
        except RICClientError as exc:
            logger.debug("get_indications: platform error — %s", exc)
            remote_items = []

        # Update subscription counters
        now = time.time()
        with self._lock:
            for raw in remote_items:
                sub_id = raw.get("subscription_id", "")
                if sub_id and sub_id in self._subscriptions:
                    self._subscriptions[sub_id].record_indication()
            # Drain local buffer
            local = list(self._indication_buffer)
            self._indication_buffer.clear()

        return remote_items + local

    def _buffer_indication(self, raw: dict) -> None:
        """Push a raw indication dict into the local buffer (thread-safe)."""
        with self._indication_lock:
            self._indication_buffer.append(raw)

    # ------------------------------------------------------------------
    # Public API — E2 Control
    # ------------------------------------------------------------------

    def send_e2_control(
        self,
        node_id: str,
        action_type: str,
        params: Dict[str, Any],
    ) -> ControlResult:
        """
        Send an E2 control message to *node_id*.

        The RIC platform forwards the message to the node and returns the
        outcome.

        Parameters
        ----------
        node_id:
            Target E2 node.
        action_type:
            Control action identifier (e.g. ``'SET_HO_THRESHOLD'``).
        params:
            Action-specific parameters.

        Returns
        -------
        ControlResult
            Structured result from the platform.
        """
        payload = {
            "xapp_id": self._xapp_id,
            "node_id": node_id,
            "action_type": action_type,
            "params": params,
        }
        try:
            resp = self._request("POST", f"/e2/nodes/{node_id}/control", json=payload)
            return ControlResult(
                node_id=node_id,
                action_type=action_type,
                success=resp.get("status") == "ok",
                status_code=resp.get("status_code", 200),
                message=resp.get("message", ""),
                applied_params=resp.get("applied_params", {}),
            )
        except RICClientError as exc:
            return ControlResult(
                node_id=node_id,
                action_type=action_type,
                success=False,
                status_code=getattr(exc, "status_code", 0),
                message=str(exc),
            )

    # ------------------------------------------------------------------
    # Public API — SDL (Shared Data Layer)
    # ------------------------------------------------------------------

    def sdl_read(self, namespace: str, key: str) -> Any:
        """
        Read a value from the Shared Data Layer.

        Returns
        -------
        Any
            The stored value, or ``None`` if the key does not exist.
        """
        try:
            resp = self._request("GET", f"/sdl/{namespace}/{key}")
            return resp.get("value")
        except RICClientError as exc:
            if getattr(exc, "status_code", None) == 404:
                return None
            logger.warning("sdl_read(%s, %s) error: %s", namespace, key, exc)
            return None

    def sdl_write(self, namespace: str, key: str, value: Any) -> bool:
        """
        Write a value to the Shared Data Layer.

        Returns
        -------
        bool
            True if the write was acknowledged by the platform.
        """
        payload = {"value": value}
        try:
            self._request("PUT", f"/sdl/{namespace}/{key}", json=payload)
            return True
        except RICClientError as exc:
            logger.warning("sdl_write(%s, %s) error: %s", namespace, key, exc)
            return False

    def sdl_delete(self, namespace: str, key: str) -> bool:
        """Delete a key from the SDL.  Returns True on success."""
        try:
            self._request("DELETE", f"/sdl/{namespace}/{key}")
            return True
        except RICClientError:
            return False

    # ------------------------------------------------------------------
    # Public API — Metrics reporting
    # ------------------------------------------------------------------

    def report_metric(self, name: str, value: Any) -> None:
        """
        Push a single named metric to the RIC platform's telemetry endpoint.

        Failures are logged at DEBUG level and silently swallowed so as not
        to interrupt the xApp's main loop.
        """
        payload = {
            "xapp_id": self._xapp_id,
            "metric_name": name,
            "value": value,
            "timestamp": time.time(),
        }
        try:
            self._request("POST", "/metrics", json=payload)
        except RICClientError as exc:
            logger.debug("report_metric(%s) failed: %s", name, exc)

    # ------------------------------------------------------------------
    # Public API — Node discovery
    # ------------------------------------------------------------------

    def get_e2_nodes(self) -> List[str]:
        """
        Return the list of E2 node IDs currently registered with the RIC.

        Returns
        -------
        List[str]
            Node IDs (e.g. ``['gnb_001', 'gnb_002', ...]``).
            Returns an empty list if the platform is unreachable.
        """
        try:
            resp = self._request("GET", "/e2/nodes")
            if isinstance(resp, list):
                return [str(n) for n in resp]
            return [str(n) for n in resp.get("nodes", [])]
        except RICClientError as exc:
            logger.warning("get_e2_nodes failed: %s", exc)
            return []

    # ------------------------------------------------------------------
    # Public API — xApp registration
    # ------------------------------------------------------------------

    def register_xapp(self, config: Dict[str, Any]) -> bool:
        """
        Register this xApp with the RIC platform.

        Parameters
        ----------
        config:
            Registration payload (xapp_id, name, version, role, endpoints …).

        Returns
        -------
        bool
            True if registration was accepted.
        """
        try:
            self._request("POST", "/xapps/register", json=config)
            logger.info("xApp %s registered with RIC.", self._xapp_id)
            return True
        except RICClientError as exc:
            if getattr(exc, "status_code", None) == 409:
                logger.info("xApp %s already registered (409).", self._xapp_id)
                return True
            logger.error("xApp registration failed: %s", exc)
            return False

    def deregister_xapp(self) -> bool:
        """Deregister this xApp from the RIC platform."""
        try:
            self._request("DELETE", f"/xapps/{self._xapp_id}")
            logger.info("xApp %s deregistered.", self._xapp_id)
            return True
        except RICClientError as exc:
            logger.warning("Deregistration failed: %s", exc)
            return False

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def close(self) -> None:
        """Close the underlying HTTP connection pool."""
        self._client.close()
        logger.debug("RICClient closed.")

    def __enter__(self) -> "RICClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Internal: request with retry
    # ------------------------------------------------------------------

    def _request(
        self,
        method: str,
        path: str,
        json: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Any:
        """
        Execute an HTTP request against the RIC platform with exponential
        back-off retries on transient failures.

        Returns
        -------
        Any
            Parsed JSON response body (dict or list).

        Raises
        ------
        RICClientError
            On unrecoverable errors (non-retryable HTTP status, or exhausted
            retries).
        """
        last_exc: Optional[Exception] = None

        for attempt in range(self._max_retries + 1):
            try:
                with self._lock:
                    response = self._client.request(
                        method,
                        path,
                        json=json,
                        params=params,
                    )

                if response.status_code >= 500:
                    # Server error — retry
                    raise RICServerError(
                        f"Server error {response.status_code}: {response.text[:200]}",
                        status_code=response.status_code,
                    )

                if response.status_code >= 400:
                    # Client error — do not retry
                    raise RICClientError(
                        f"Client error {response.status_code}: {response.text[:200]}",
                        status_code=response.status_code,
                    )

                # Success
                if response.content:
                    return response.json()
                return {}

            except RICClientError:
                # 4xx: propagate immediately
                raise

            except (RICServerError, httpx.ConnectError, httpx.TimeoutException,
                    httpx.RemoteProtocolError) as exc:
                last_exc = exc
                if attempt < self._max_retries:
                    wait = _exponential_backoff(
                        attempt, DEFAULT_BACKOFF_BASE_S, DEFAULT_BACKOFF_MAX_S
                    )
                    logger.warning(
                        "%s %s failed (attempt %d/%d): %s — retrying in %.1f s",
                        method, path, attempt + 1, self._max_retries + 1, exc, wait,
                    )
                    time.sleep(wait)
                else:
                    logger.error(
                        "%s %s exhausted retries: %s", method, path, exc
                    )

        raise RICClientError(f"Request failed after {self._max_retries + 1} attempts: {last_exc}")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class RICClientError(Exception):
    """Raised when the RIC client encounters an unrecoverable error."""

    def __init__(self, message: str, status_code: int = 0) -> None:
        super().__init__(message)
        self.status_code = status_code


class RICServerError(RICClientError):
    """Raised on 5xx responses — these are retried internally."""
    pass


__all__ = ["RICClient", "RICClientError", "RICServerError"]
