"""Optional phone-number validation using Veriphone.

A standalone helper: it is not called by ``run_pipeline.py``. Use it when a
subject's number needs validating, and enable it by setting VERIPHONE_API_KEY.
"""

from __future__ import annotations

import os
from typing import Any, cast

import requests

VERIPHONE_URL = "https://api.veriphone.io/v1/verify"


def lookup_phone(phone_number: str, api_key: str | None = None) -> dict[str, Any]:
    api_key = api_key or os.getenv("VERIPHONE_API_KEY")
    if not api_key:
        return {"error": "Missing VERIPHONE_API_KEY"}

    print(f"[+] Looking up phone number via Veriphone: {phone_number}")
    try:
        response = requests.get(
            VERIPHONE_URL,
            params={"key": api_key, "phone": phone_number},
            timeout=15,
        )
    except requests.RequestException as exc:
        print(f"[!] Exception in phone lookup: {exc}")
        return {"error": str(exc)}

    if response.status_code != 200:
        print(f"[!] API error: {response.status_code}")
        return {"error": f"HTTP {response.status_code}"}

    data = cast(dict[str, Any], response.json())
    # status "success" only means a verification happened (and was charged): an
    # invalid number also returns it, with phone_valid false and a reason.
    if data.get("phone_valid") is True:
        print("[+] Valid phone number")
    else:
        reason = data.get("reason")
        suffix = f" ({reason})" if reason else ""
        print(f"[!] Invalid phone number{suffix}")
    return data
