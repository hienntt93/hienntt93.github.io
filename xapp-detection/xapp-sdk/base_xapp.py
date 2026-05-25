"""
xApp SDK — BaseXApp
====================
Portable base class for O-RAN Near-RT RIC xApps.

Usage
-----
Subclass ``BaseXApp``, override ``on_indication`` and/or ``run_cycle``, then
call ``start()``.  The SDK handles registration, subscription management,
the polling loop, and graceful shutdown.

Example
-------
::

    from xapp_sdk import BaseXApp, XAppConfig

    class MyXApp(BaseXApp):
        def on_indication(self, indication: dict) -> None:
            print("Got indication:", indication["node_id"])

        def run_cycle(self) -> dict:
            nodes = self.ric.get_e2_nodes()
            self.metric("active_nodes", len(nodes))
            return {"active_nodes": len(nodes)}

    cfg = XAppConfig(xapp_id="my-xapp", name="My xApp", role="monitor")
    app = MyXApp(cfg)
    app.start()

Thread model
------------
``start()`` runs the polling loop on the **calling thread**.  The loop is:

1. Call ``run_cycle()`` (user logic).
2. Poll RIC for pending indications; dispatch each to ``on_indication()``.
3. Sleep for ``poll_interval_ms`` milliseconds.

Call ``stop()`` from a signal handler or another thread to break the loop.
"""

from __future__ import annotations

import logging
import signal
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

try:
    from .ric_client import RICClient, RICClientError
    from .sdk_types import ControlResult, Indication, SubscriptionInfo
except ImportError:
    from ric_client import RICClient, RICClientError                    # type: ignore[no-redef]
    from sdk_types import ControlResult, Indication, SubscriptionInfo  # type: ignore[no-redef]

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# XAppConfig
# ---------------------------------------------------------------------------


@dataclass
class XAppConfig:
    """
    Configuration for a BaseXApp instance.

    Attributes
    ----------
    xapp_id:
        Unique identifier for this xApp instance.  Used as the primary key
        when registering with the RIC platform.
    name:
        Human-readable display name.
    role:
        Functional role label (e.g. ``'monitor'``, ``'ho-optimizer'``).
    version:
        Semantic version string.
    ric_url:
        Base URL of the Near-RT RIC platform.
    api_token:
        Optional Bearer token for authenticated RIC endpoints.
    poll_interval_ms:
        How often the polling loop runs in milliseconds.
    http_timeout_s:
        Per-request HTTP timeout in seconds.
    max_retries:
        Maximum HTTP retry attempts on transient failures.
    auto_subscribe_nodes:
        If True, ``start()`` will discover all E2 nodes and subscribe to KPM
        reports automatically.
    default_service_model:
        Service model used for auto-subscriptions.
    default_period_ms:
        Reporting period used for auto-subscriptions.
    """

    xapp_id: str
    name: str
    role: str
    version: str = "1.0.0"
    ric_url: str = "http://localhost:8001"
    api_token: str = ""
    poll_interval_ms: int = 500
    http_timeout_s: float = 10.0
    max_retries: int = 4
    auto_subscribe_nodes: bool = False
    default_service_model: str = "KPM"
    default_period_ms: int = 1000

    def to_registration_payload(self) -> Dict[str, Any]:
        return {
            "xapp_id": self.xapp_id,
            "name": self.name,
            "role": self.role,
            "version": self.version,
        }


# ---------------------------------------------------------------------------
# BaseXApp
# ---------------------------------------------------------------------------


class BaseXApp:
    """
    Portable base class for an O-RAN Near-RT RIC xApp.

    Subclasses override :meth:`on_indication` to process incoming E2
    indications and :meth:`run_cycle` to perform periodic control logic.

    All RIC interactions are delegated to the :attr:`ric` ``RICClient``
    attribute which is thread-safe.
    """

    def __init__(self, config: XAppConfig) -> None:
        self.config = config

        # Public RIC client — subclasses may call it directly
        self.ric: RICClient = RICClient(
            ric_base_url=config.ric_url,
            xapp_id=config.xapp_id,
            api_token=config.api_token,
            timeout=config.http_timeout_s,
            max_retries=config.max_retries,
        )

        # Internal state
        self._running: bool = False
        self._stop_event: threading.Event = threading.Event()
        self._lock: threading.Lock = threading.Lock()

        # Subscription registry (subscription_id → SubscriptionInfo)
        self._subscriptions: Dict[str, SubscriptionInfo] = {}

        # Lifecycle statistics
        self._cycle_count: int = 0
        self._indication_count: int = 0
        self._start_time: Optional[float] = None
        self._last_cycle_result: Dict[str, Any] = {}

        logger.info(
            "BaseXApp created: id=%s name=%s role=%s ric=%s",
            config.xapp_id, config.name, config.role, config.ric_url,
        )

    # ------------------------------------------------------------------
    # Override points
    # ------------------------------------------------------------------

    def on_indication(self, indication: dict) -> None:
        """
        Called for every E2 indication received from the RIC platform.

        Override this method to process indications.  The default
        implementation logs at DEBUG level.

        Parameters
        ----------
        indication:
            Raw indication dict as returned by the RIC platform.  Use
            ``Indication.from_dict(indication)`` for a typed wrapper.
        """
        logger.debug(
            "Indication: node=%s cell=%s sm=%s",
            indication.get("node_id"),
            indication.get("cell_id"),
            indication.get("service_model"),
        )

    def run_cycle(self) -> dict:
        """
        Called once per polling interval **before** indication dispatch.

        Override this to implement periodic control logic (e.g. read SDL,
        compute decisions, send E2 control messages).

        Returns
        -------
        dict
            Arbitrary cycle result dict.  Stored in
            ``self._last_cycle_result`` for inspection.  Return an empty
            dict if there is nothing meaningful to report.
        """
        return {}

    def on_start(self) -> None:
        """Called once after registration and auto-subscriptions, before the loop."""

    def on_stop(self) -> None:
        """Called once after the loop exits, before the HTTP client is closed."""

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self, install_signal_handlers: bool = True) -> None:
        """
        Register with the RIC, set up subscriptions, and enter the polling
        loop.

        This method blocks until :meth:`stop` is called or a SIGINT/SIGTERM
        is received (if *install_signal_handlers* is True).
        """
        if self._running:
            raise RuntimeError("xApp is already running.")

        self._running = True
        self._stop_event.clear()
        self._start_time = time.time()

        if install_signal_handlers:
            self._install_signal_handlers()

        # 1. Register with the RIC platform
        self._register()

        # 2. Auto-subscribe to all discovered nodes if configured
        if self.config.auto_subscribe_nodes:
            self._auto_subscribe()

        # 3. User startup hook
        try:
            self.on_start()
        except Exception as exc:
            logger.warning("on_start() raised an exception: %s", exc)

        logger.info(
            "xApp %s entering polling loop (interval=%d ms).",
            self.config.xapp_id, self.config.poll_interval_ms,
        )

        # 4. Main polling loop
        try:
            self._polling_loop()
        finally:
            self._shutdown()

    def stop(self) -> None:
        """
        Signal the polling loop to exit gracefully.

        Safe to call from any thread or signal handler.
        """
        logger.info("xApp %s stopping…", self.config.xapp_id)
        self._stop_event.set()

    # ------------------------------------------------------------------
    # Subscription helpers (call from subclass or run_cycle)
    # ------------------------------------------------------------------

    def subscribe(
        self,
        node_id: str,
        service_model: str,
        period_ms: Optional[int] = None,
    ) -> str:
        """
        Subscribe to E2 reports for *node_id*.

        Parameters
        ----------
        node_id:
            Target E2 node.
        service_model:
            ``'KPM'``, ``'RC'``, ``'CCC'``, or ``'NI'``.
        period_ms:
            Reporting period.  Defaults to ``config.default_period_ms``.

        Returns
        -------
        str
            Subscription ID.
        """
        period = period_ms if period_ms is not None else self.config.default_period_ms
        sub_id = self.ric.subscribe_e2_report(node_id, service_model, period)

        with self._lock:
            self._subscriptions[sub_id] = SubscriptionInfo(
                subscription_id=sub_id,
                node_id=node_id,
                service_model=service_model,
                period_ms=period,
            )
        return sub_id

    def unsubscribe(self, sub_id: str) -> bool:
        """Cancel subscription *sub_id*."""
        ok = self.ric.unsubscribe(sub_id)
        if ok:
            with self._lock:
                if sub_id in self._subscriptions:
                    self._subscriptions[sub_id].active = False
        return ok

    def subscriptions(self) -> List[SubscriptionInfo]:
        """Return a snapshot of all currently active subscriptions."""
        with self._lock:
            return [s for s in self._subscriptions.values() if s.active]

    # ------------------------------------------------------------------
    # Control helpers
    # ------------------------------------------------------------------

    def control(
        self,
        node_id: str,
        action_type: str,
        params: Dict[str, Any],
    ) -> ControlResult:
        """
        Send an E2 control message to *node_id*.

        Returns
        -------
        ControlResult
            Outcome from the RIC platform.
        """
        result = self.ric.send_e2_control(node_id, action_type, params)
        if result.success:
            logger.info(
                "Control sent: node=%s action=%s params=%s",
                node_id, action_type, params,
            )
        else:
            logger.warning(
                "Control failed: node=%s action=%s message=%s",
                node_id, action_type, result.message,
            )
        return result

    # ------------------------------------------------------------------
    # SDL helpers
    # ------------------------------------------------------------------

    def sdl_read(self, namespace: str, key: str) -> Any:
        """Read a value from the Shared Data Layer."""
        return self.ric.sdl_read(namespace, key)

    def sdl_write(self, namespace: str, key: str, value: Any) -> bool:
        """Write a value to the Shared Data Layer."""
        return self.ric.sdl_write(namespace, key, value)

    # ------------------------------------------------------------------
    # Metrics helper
    # ------------------------------------------------------------------

    def metric(self, name: str, value: Any) -> None:
        """Report a named metric to the RIC telemetry endpoint."""
        self.ric.report_metric(name, value)

    # ------------------------------------------------------------------
    # Status / introspection
    # ------------------------------------------------------------------

    def status(self) -> Dict[str, Any]:
        """Return a snapshot of runtime statistics."""
        uptime = time.time() - self._start_time if self._start_time else 0.0
        with self._lock:
            active_subs = sum(1 for s in self._subscriptions.values() if s.active)
        return {
            "xapp_id": self.config.xapp_id,
            "name": self.config.name,
            "role": self.config.role,
            "version": self.config.version,
            "running": self._running,
            "uptime_seconds": round(uptime, 1),
            "cycle_count": self._cycle_count,
            "indication_count": self._indication_count,
            "active_subscriptions": active_subs,
            "last_cycle_result": self._last_cycle_result,
        }

    # ------------------------------------------------------------------
    # Internal: polling loop
    # ------------------------------------------------------------------

    def _polling_loop(self) -> None:
        interval_s = self.config.poll_interval_ms / 1000.0

        while not self._stop_event.is_set():
            loop_start = time.monotonic()

            # --- User cycle logic ---
            try:
                result = self.run_cycle()
                with self._lock:
                    self._last_cycle_result = result if isinstance(result, dict) else {}
                    self._cycle_count += 1
            except Exception as exc:
                logger.exception("run_cycle() raised an exception: %s", exc)

            # --- Poll and dispatch indications ---
            try:
                raw_indications = self.ric.get_indications()
                for raw in raw_indications:
                    with self._lock:
                        self._indication_count += 1
                    try:
                        self.on_indication(raw)
                    except Exception as exc:
                        logger.exception("on_indication() raised: %s", exc)
            except Exception as exc:
                logger.warning("Indication polling error: %s", exc)

            # --- Sleep for the remainder of the interval ---
            elapsed = time.monotonic() - loop_start
            sleep_s = max(0.0, interval_s - elapsed)
            if sleep_s > 0:
                self._stop_event.wait(timeout=sleep_s)

    # ------------------------------------------------------------------
    # Internal: registration
    # ------------------------------------------------------------------

    def _register(self) -> None:
        payload = self.config.to_registration_payload()
        ok = self.ric.register_xapp(payload)
        if not ok:
            logger.error(
                "Failed to register xApp %s — continuing anyway.",
                self.config.xapp_id,
            )

    # ------------------------------------------------------------------
    # Internal: auto-subscription
    # ------------------------------------------------------------------

    def _auto_subscribe(self) -> None:
        nodes = self.ric.get_e2_nodes()
        if not nodes:
            logger.warning("Auto-subscribe: no E2 nodes discovered.")
            return

        logger.info(
            "Auto-subscribing to %d nodes (sm=%s period=%d ms).",
            len(nodes),
            self.config.default_service_model,
            self.config.default_period_ms,
        )
        for node_id in nodes:
            try:
                sub_id = self.subscribe(
                    node_id,
                    self.config.default_service_model,
                    self.config.default_period_ms,
                )
                logger.debug("Auto-subscribed: node=%s sub_id=%s", node_id, sub_id)
            except RICClientError as exc:
                logger.warning(
                    "Auto-subscribe failed for node %s: %s", node_id, exc
                )

    # ------------------------------------------------------------------
    # Internal: shutdown
    # ------------------------------------------------------------------

    def _shutdown(self) -> None:
        logger.info("xApp %s shutting down…", self.config.xapp_id)
        self._running = False

        # Cancel all active subscriptions
        with self._lock:
            active_ids = [
                sid for sid, s in self._subscriptions.items() if s.active
            ]
        for sub_id in active_ids:
            try:
                self.ric.unsubscribe(sub_id)
            except Exception:
                pass

        # Deregister from the RIC platform
        try:
            self.ric.deregister_xapp()
        except Exception:
            pass

        # User teardown hook
        try:
            self.on_stop()
        except Exception as exc:
            logger.warning("on_stop() raised: %s", exc)

        # Close HTTP connection pool
        self.ric.close()
        logger.info("xApp %s shut down cleanly.", self.config.xapp_id)

    # ------------------------------------------------------------------
    # Internal: signal handling
    # ------------------------------------------------------------------

    def _install_signal_handlers(self) -> None:
        """Register SIGINT / SIGTERM handlers to call stop()."""
        def _handler(signum: int, frame: Any) -> None:
            logger.info("Signal %d received — stopping xApp.", signum)
            self.stop()

        try:
            signal.signal(signal.SIGINT, _handler)
            signal.signal(signal.SIGTERM, _handler)
        except (OSError, ValueError):
            # Not the main thread or unsupported platform
            logger.debug("Could not install signal handlers.")

    # ------------------------------------------------------------------
    # Context manager support
    # ------------------------------------------------------------------

    def __enter__(self) -> "BaseXApp":
        return self

    def __exit__(self, *args: Any) -> None:
        self.stop()
        self.ric.close()


__all__ = ["BaseXApp", "XAppConfig"]
