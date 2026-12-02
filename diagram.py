"""The Diagram tab on the Map page (tasks 334 to 339): the network drawn as cards, from what the monitor knows.

Nothing here is typed in by hand. map_view (server.py) gives the devices, the links and the tree; this module
adds what each card shows: its network, its ports, its guests and the figures the other integrations keep
(CPU, memory, Wi-Fi, Pi-hole, Proxmox). The owner's own choices are two internal settings: where each card was
dragged to, and which devices are left off the diagram.
"""

import ipaddress
import json
import re
from typing import Any, Dict, Iterable, List, Optional

import database

POSITIONS_KEY = "diagram_positions"
HIDDEN_KEY = "diagram_hidden"
MAX_NODES = 2000
MAX_PORTS = 64

# Link speeds as the diagram draws them: the fastest tier at or below the port's speed in Mbit/s.
SPEED_TIERS = [(10000, "10G"), (5000, "5G"), (2500, "2.5G"), (1000, "1G"), (100, "100M"), (1, "10M")]

# Devices the monitor does not watch (task 342): found in the switches' address tables and UniFi's client list.
MAX_SEEN = 300
SEEN_KEY = re.compile(r"m:[0-9a-f]{12}")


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


def _port_for(labels: Dict[int, str], n: Any) -> str:
    """A UniFi port number as the switch's own label for it, when the switch is read over SNMP too."""
    n = str(n)
    for label in labels.values():
        if str(label).endswith(f"/{n}") or str(label) in (n, f"Port {n}"):
            return str(label)
    return f"Port {n}"


def seen(fdb_rows: List[Dict[str, Any]], inventory_rows: List[Dict[str, Any]], labels: Dict[int, Dict[int, str]],
         owner: Dict[tuple, str], visible: Iterable[str], wired: Iterable[Dict[str, Any]] = (),
         rates: Optional[Dict[tuple, Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Cards for devices on the network that the monitor does not watch, where it can tell they are plugged in.

    fdb_rows: the switches' address tables (device_id, row_key = MAC, if_index); a MAC is on the port of all those
    that learned it with the fewest addresses (an edge port), as in inventory.gather. wired: UniFi's wired clients
    as {mac, device_id, port}, for switches that are not read over SNMP. Only addresses in the Inventory without a
    monitored device and not on Wi-Fi (those are in the access point's Wi-Fi card) get a card. Several on one port
    (a small switch or hub behind it) share one card. owner: (switch key, port label) to the card already linked at
    that port; what else is on that port hangs below that card instead (the guests of a host, say).
    Returns nodes, links and parent in the map's form."""
    visible = set(visible)
    inv = {r["mac"]: r for r in inventory_rows if r.get("mac")}
    per_port: Dict[tuple, int] = {}
    for r in fdb_rows:
        per_port[(r["device_id"], r.get("if_index"))] = per_port.get((r["device_id"], r.get("if_index")), 0) + 1
    place: Dict[str, tuple] = {}
    best: Dict[str, int] = {}
    for r in fdb_rows:
        mac = str(r.get("row_key") or "").lower()
        if f"d:{r['device_id']}" not in visible or r.get("if_index") is None:
            continue
        count = per_port[(r["device_id"], r.get("if_index"))]
        if mac not in best or count < best[mac]:
            best[mac] = count
            place[mac] = (r["device_id"], str(labels.get(r["device_id"], {}).get(r["if_index"], r["if_index"])))
    for c in wired:
        mac = str(c.get("mac") or "").lower()
        if mac and mac not in place and c.get("device_id") and f"d:{c['device_id']}" in visible and c.get("port") is not None:
            place[mac] = (c["device_id"], _port_for(labels.get(c["device_id"], {}), c["port"]))
    groups: Dict[tuple, List[Dict[str, Any]]] = {}
    for mac, where in place.items():
        row = inv.get(mac)
        if not row or row.get("device_id") or row.get("via") == "wifi":
            continue
        groups.setdefault(where, []).append(row)
    nodes, links, parent = [], [], {}
    for (dev, port), rows in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        if len(nodes) >= MAX_SEEN:
            break
        rows.sort(key=lambda r: r["mac"])
        key = "m:" + rows[0]["mac"].replace(":", "")
        if not SEEN_KEY.fullmatch(key):
            continue
        name = lambda r: r.get("name") or r.get("seen_name") or (f"{r['vendor']} device" if r.get("vendor") else "Unknown device")
        one = len(rows) == 1
        node = {"key": key, "kind": "seen", "device_id": None, "status": None, "problems": 0, "clients": 0,
                "label": name(rows[0]) if one else f"{len(rows)} devices", "ip": rows[0].get("ip") or None if one else None,
                "seen": {"mac": rows[0]["mac"] if one else "", "vendor": rows[0].get("vendor") or "" if one else "",
                         "last": max(int(r.get("last_seen") or 0) for r in rows), "port": port,
                         "members": [] if one else [{"name": name(r), "ip": r.get("ip") or "", "mac": r["mac"]} for r in rows[:40]]}}
        up, link_port = owner.get((f"d:{dev}", port)), None
        if not up or up not in visible:
            up, link_port = f"d:{dev}", port
        pair = sorted((up, key))
        link = {"a": pair[0], "b": pair[1], "a_port": link_port if pair[0] == up else None,
                "b_port": link_port if pair[1] == up else None, "source": "seen", "hidden": False}
        if link_port and rates and (dev, link_port) in rates:
            link["rate"] = dict(rates[(dev, link_port)], at=up)
        nodes.append(node)
        links.append(link)
        parent[key] = up
    return {"nodes": nodes, "links": links, "parent": parent}
