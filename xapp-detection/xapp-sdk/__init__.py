"""
xApp SDK
=========
Portable Python SDK for building O-RAN Near-RT RIC xApps.

Public surface
--------------
- ``BaseXApp``   — base class to subclass for new xApps
- ``XAppConfig`` — configuration dataclass
- ``RICClient``  — low-level synchronous HTTP client for the RIC platform
- ``Indication`` — typed wrapper for an E2 indication
- ``ControlResult`` — typed result from an E2 control message
- ``SDLEntry``   — typed wrapper for a Shared Data Layer key-value record
- ``SubscriptionInfo`` — metadata about an active subscription

Quick start
-----------
::

    from xapp_sdk import BaseXApp, XAppConfig

    class MyXApp(BaseXApp):
        def on_indication(self, indication: dict) -> None:
            kpm = indication.get("payload", {})
            print(f"{indication['node_id']} SINR={kpm.get('sinr')} dB")

        def run_cycle(self) -> dict:
            # Example: push metric each cycle
            self.metric("cycle_heartbeat", 1)
            return {}

    config = XAppConfig(
        xapp_id="my-xapp-001",
        name="My Monitoring xApp",
        role="monitor",
        ric_url="http://ric-platform:8001",
        auto_subscribe_nodes=True,
        default_service_model="KPM",
        default_period_ms=500,
    )

    app = MyXApp(config)
    app.start()   # blocks; Ctrl-C to stop

Lower-level usage
-----------------
::

    from xapp_sdk import RICClient

    with RICClient("http://ric-platform:8001", xapp_id="tool-001") as ric:
        nodes = ric.get_e2_nodes()
        sub_id = ric.subscribe_e2_report("gnb_001", "KPM", period_ms=1000)
        indications = ric.get_indications()
        result = ric.send_e2_control("gnb_001", "SET_HO_THRESHOLD", {"rsrp": -110.0})
        ric.unsubscribe(sub_id)
"""

try:
    from .base_xapp import BaseXApp, XAppConfig
    from .ric_client import RICClient, RICClientError, RICServerError
except ImportError:
    from base_xapp import BaseXApp, XAppConfig                          # type: ignore[no-redef]
    from ric_client import RICClient, RICClientError, RICServerError   # type: ignore[no-redef]
try:
    from .sdk_types import ControlResult, Indication, SDLEntry, SubscriptionInfo
except ImportError:
    from sdk_types import ControlResult, Indication, SDLEntry, SubscriptionInfo  # type: ignore[no-redef]

__all__ = [
    # Core classes
    "BaseXApp",
    "XAppConfig",
    "RICClient",
    # Types
    "Indication",
    "ControlResult",
    "SDLEntry",
    "SubscriptionInfo",
    # Exceptions
    "RICClientError",
    "RICServerError",
]

__version__ = "1.0.0"
__author__ = "hienntt93"
