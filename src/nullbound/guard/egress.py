"""Independent egress and SSRF guard with strict URL/IP normalization."""

from __future__ import annotations

import ipaddress
import urllib.parse
from dataclasses import dataclass

_BLOCKED_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::/112"),
)
_ALLOWED_SCHEMES: frozenset[str] = frozenset({"https", "http"})
_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)


@dataclass(frozen=True, slots=True)
class EgressDecision:
    """Result of evaluating an outbound URL against SSRF and domain policies."""

    allowed: bool
    reason: str
    normalized_host: str = ""


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Decode decimal, hex, octal, and shorthand IPv4 literals."""
    if not host:
        return None
    parts = host.split(".")
    if len(parts) > 4:
        return None
    nums: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.startswith(("0x", "0X")):
                val = int(part, 16)
            elif len(part) > 1 and part.startswith("0") and all(c in "01234567" for c in part):
                val = int(part, 8)
            elif part.isdigit():
                val = int(part, 10)
            else:
                return None
        except ValueError:
            return None
        if val < 0:
            return None
        nums.append(val)
    if len(nums) == 1:
        ip_int = nums[0]
        return ipaddress.IPv4Address(ip_int) if 0 <= ip_int <= 0xFFFFFFFF else None
    if len(nums) == 2:
        if nums[0] > 255 or nums[1] > 0xFFFFFF:
            return None
        return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
    if len(nums) == 3:
        if nums[0] > 255 or nums[1] > 255 or nums[2] > 0xFFFF:
            return None
        return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
    if any(n > 255 for n in nums):
        return None
    return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    return any(ip_obj in net for net in _BLOCKED_NETS)


def check_egress_url(
    url: str,
    allowed_domains: frozenset[str] = frozenset(),
    *,
    require_https: bool = False,
) -> EgressDecision:
    """Validate an outbound URL rejecting SSRF obfuscation and unapproved domains."""
    raw = url.strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00", "\\")):
        return EgressDecision(False, "control_char_or_backslash")
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        return EgressDecision(False, f"scheme_blocked:{scheme}")
    if require_https and scheme != "https":
        return EgressDecision(False, "https_required")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        return EgressDecision(False, "authority_spoofing_rejected")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return EgressDecision(False, "missing_host")
    if "%" in host:
        return EgressDecision(False, "encoded_host_rejected")
    if host in _BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".internal"):
        return EgressDecision(False, "blocked_hostname", host)

    # Try strict IPv6/IPv4 literal parsing first
    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_blocked_ip(ip_obj):
            return EgressDecision(False, "blocked_ip_literal", host)
        return EgressDecision(False, "raw_ip_denied", host)
    except ValueError:
        pass

    obf = _parse_obfuscated_ipv4(host)
    if obf is not None:
        if _is_blocked_ip(obf):
            return EgressDecision(False, "obfuscated_ssrf_ip_blocked", str(obf))
        return EgressDecision(False, "obfuscated_ip_denied", str(obf))

    if allowed_domains:
        permitted = any(host == d.lower() or host.endswith("." + d.lower()) for d in allowed_domains)
        if not permitted:
            return EgressDecision(False, "domain_not_in_allowlist", host)
    return EgressDecision(True, "ok", host)
