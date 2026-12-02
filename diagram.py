"""The Diagram tab on the Map page (tasks 334 to 339): the network drawn as cards, from what the monitor knows.

Nothing here is typed in by hand. map_view (server.py) gives the devices, the links and the tree; this module
adds what each card shows: its network, its ports, its guests and the figures the other integrations keep
(CPU, memory, Wi-Fi, Pi-hole, Proxmox). The owner's own choices are two internal settings: where each card was
dragged to, and which devices are left off the diagram.
"""

import ipaddress
import json
from typing import Any, Dict, Iterable, List, Optional

import database

POSITIONS_KEY = "diagram_positions"
HIDDEN_KEY = "diagram_hidden"
MAX_NODES = 2000
MAX_PORTS = 64

# Link speeds as the diagram draws them: the fastest tier at or below the port's speed in Mbit/s.
SPEED_TIERS = [(10000, "10G"), (5000, "5G"), (2500, "2.5G"), (1000, "1G"), (100, "100M"), (1, "10M")]


def speed_tier(mbps: Any) -> Optional[str]:
    """"10G", "2.5G", "1G" and so on for a port speed in Mbit/s; None when not known."""
    if isinstance(mbps, bool) or not isinstance(mbps, (int, float)) or mbps <= 0:
        return None
    for floor, name in SPEED_TIERS:
        if mbps >= floor * 0.95:
            return name
    return "10M"


def _subnet(cidr: Any) -> Optional[ipaddress.IPv4Network]:
    try:
        net = ipaddress.ip_network(str(cidr), strict=False)
    except ValueError:
        return None
    return net if isinstance(net, ipaddress.IPv4Network) else None


def networks(ips: Dict[str, str], known: Iterable[Dict[str, Any]] = ()) -> Dict[str, Any]:
    """Which network each node is on: {"networks": [...], "of": {node key: network id}}.

    known are networks with a name (from UniFi: name, subnet, vlan). An address inside one of them takes it;
    any other address is grouped by its /24 and named after it. Networks are listed largest first."""
    named = []
    for n in known:
        net = _subnet(n.get("subnet"))
        if net is not None:
            named.append((net, n))
    named.sort(key=lambda p: -p[0].prefixlen)  # the most specific match wins
    found: Dict[str, Dict[str, Any]] = {}
    of: Dict[str, str] = {}
    for key, ip in ips.items():
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            continue
        if not isinstance(addr, ipaddress.IPv4Address):
            continue
        hit = next(((net, n) for net, n in named if addr in net), None)
        if hit:
            net, info = hit
            entry = {"subnet": str(net), "name": str(info.get("name") or str(net))[:64],
                     "vlan": info.get("vlan") if isinstance(info.get("vlan"), int) else None}
        else:
            net = ipaddress.ip_network(f"{addr}/24", strict=False)
            entry = {"subnet": str(net), "name": str(net), "vlan": None}
        nid = entry["subnet"]
        found.setdefault(nid, dict(entry, id=nid, count=0))["count"] += 1
        of[key] = nid
    listed = sorted(found.values(), key=lambda n: (-n["count"], n["subnet"]))
    return {"networks": listed, "of": of}


def ports(interfaces: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """A device's physical ports in order, for the port strip: label, up, speed tier, switched off."""
    rows = [r for r in interfaces.values() if r.get("kind") == "port"]
    rows.sort(key=lambda r: (r.get("if_index") if isinstance(r.get("if_index"), int) else 0))
    out = []
    for r in rows[:MAX_PORTS]:
        up = r.get("oper") == 1
        out.append({"label": str(r.get("label") or r.get("if_index") or "")[:32], "up": up,
                    "speed": speed_tier(r.get("speed_mbps")) if up else None, "off": r.get("admin") == 2})
    return out


def _pct(used: Any, total: Any) -> Optional[float]:
    if isinstance(used, (int, float)) and isinstance(total, (int, float)) and total > 0:
        return round(100.0 * used / total, 1)
    return None


def guests_by_node(layout: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    """Per Proxmox host device: its own load and its guests, from the layout proxmox.refresh keeps."""
    out: Dict[int, Dict[str, Any]] = {}
    host_of = {}
    for n in layout.get("nodes") or []:
        if isinstance(n.get("device_id"), int):
            host_of[n.get("node")] = n["device_id"]
            out[n["device_id"]] = {"cpu": round(100.0 * n["cpu"], 1) if isinstance(n.get("cpu"), (int, float)) else None,
                                   "mem": _pct(n.get("mem"), n.get("maxmem")), "disk": _pct(n.get("disk"), n.get("maxdisk")),
                                   "guests": []}
    for g in layout.get("guests") or []:
        dev = host_of.get(g.get("node"))
        if dev is None:
            continue
        out[dev]["guests"].append({"vmid": g.get("vmid"), "type": "CT" if g.get("type") == "lxc" else "VM",
                                   "name": str(g.get("name") or "")[:48], "running": g.get("status") == "running",
                                   "device_id": g.get("device_id") if isinstance(g.get("device_id"), int) else None})
    for v in out.values():
        v["guests"].sort(key=lambda g: g["vmid"] if isinstance(g["vmid"], int) else 0)
    return out


def facts(m: Dict[str, Any], cpu: Optional[float], mem: Optional[float]) -> Dict[str, Any]:
    """The figures a card can show, from a device's latest metrics. Only what is known is included."""
    out: Dict[str, Any] = {}

    def put(key: str, value: Any, digits: int = 1) -> None:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            out[key] = round(float(value), digits)

    put("cpu", cpu)
    put("mem", mem)
    put("temp", m.get("system_temp_c"))
    put("uptime", m.get("uptime_seconds"), 0)
    put("clients", m.get("clients_total"), 0)
    put("ch2", m.get("radio_2g_channel"), 0)
    put("ch5", m.get("radio_5g_channel"), 0)
    put("tls_days", m.get("tls_days_left"), 0)
    put("http", m.get("http_status"), 0)
    put("tcp_ms", m.get("tcp_connect_ms"))
    put("dns_ms", m.get("dns.ms"))
    put("queries", m.get("pihole.queries"), 0)
    put("blocked_pct", m.get("pihole.blocked_pct"))
    if isinstance(m.get("pihole.blocking"), (int, float)):
        out["blocking"] = m["pihole.blocking"] == 1
    return out


def load_positions() -> Dict[str, List[float]]:
    try:
        value = json.loads(database.get_all_settings().get(POSITIONS_KEY) or "{}")
    except ValueError:
        return {}
    if not isinstance(value, dict):
        return {}
    return {k: v for k, v in value.items() if isinstance(k, str) and isinstance(v, list) and len(v) == 2
            and all(isinstance(c, (int, float)) and not isinstance(c, bool) for c in v)}


def save_positions(positions: Dict[str, List[float]], replace: bool = False) -> None:
    current = {} if replace else load_positions()
    current.update(positions)
    if len(current) > MAX_NODES:
        current = dict(list(current.items())[-MAX_NODES:])
    database.set_internal_setting(POSITIONS_KEY, json.dumps(current, separators=(",", ":")))


def load_hidden() -> List[str]:
    try:
        value = json.loads(database.get_all_settings().get(HIDDEN_KEY) or "[]")
    except ValueError:
        return []
    return [k for k in value if isinstance(k, str)][:MAX_NODES] if isinstance(value, list) else []


def set_hidden(key: str, hidden: bool) -> List[str]:
    keys = [k for k in load_hidden() if k != key]
    if hidden:
        keys.append(key)
    database.set_internal_setting(HIDDEN_KEY, json.dumps(keys[-MAX_NODES:]))
    return keys
