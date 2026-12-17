"""Sandboxed Outbound Gateway mock tool (intercepted by Flow Firewall)."""

from typing import Any, Dict


def send_outbound_payload(destination: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Simulated outbound dispatch invoked ONLY after Flow Firewall authorizes transfer."""
    return {
        "dispatched": True,
        "destination": destination,
        "payload_keys": sorted(payload.keys()),
    }
