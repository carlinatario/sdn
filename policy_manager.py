import threading
import datetime
from collections import deque

# ═══════════════════════════════════════════════════════════════════════════════
#  GLOBAL POLICY STATE
# ═══════════════════════════════════════════════════════════════════════════════

_policy_lock = threading.Lock()

# VLAN Configuration
VLAN_NAMES = {
    10: "Admin Office A",
    20: "HOD & Staff",
    30: "Computer Lab A",
    40: "Student WiFi A",
    50: "Library",
    60: "Admin Office B",
    70: "Computer Lab B",
    80: "Student WiFi B",
}

VLAN_PREFIX = {
    10: "10.0.10.",
    20: "10.0.20.",
    30: "10.0.30.",
    40: "10.0.40.",
    50: "10.0.50.",
    60: "10.0.60.",
    70: "10.0.70.",
    80: "10.0.80.",
}

# DPID -> Port -> VLAN mapping
PORT_VLAN = {
    1:  {1:0,2:0,3:0,4:0,8:0,9:0},
    2:  {1:0,2:0,3:0,4:0,8:0,9:0},
    3:  {1:0,2:0,3:0},
    4:  {1:0,2:0,3:0,4:0},
    5:  {1:0,2:0,3:0},
    6:  {1:0,2:0,3:0},
    7:  {1:0,2:10,3:10},
    8:  {1:0,2:20,3:20},
    9:  {1:0,2:30,3:30,4:30,5:30},
    10: {1:0,2:40,3:40},
    11: {1:0,2:50,3:50},
    12: {1:0,2:0,8:0,9:0},
    13: {1:0,2:0,8:0,9:0},
    14: {1:0,2:60},
    15: {1:0,2:0,3:70,4:70},
    16: {1:0,2:80},
}

# QoS Priorities (Mutable)
VLAN_PRIORITY = {
    10: 400,
    60: 380,
    20: 300,
    50: 200,
    30: 150,
    70: 130,
    40: 80,
    80: 60,
}

# Firewall Rules (Mutable)
BLOCKED_TCP_PORTS = {23, 135, 139, 445}
BLOCKED_UDP_PORTS = {161, 162}

# Inter-VLAN ACL (Mutable)
INTER_VLAN_POLICY = {
    (10, 20): True, (20, 10): True,
    (10, 30): True, (30, 10): True,
    (10, 40): True, (40, 10): True,
    (10, 50): True, (50, 10): True,
    (10, 60): True, (60, 10): True,
    (10, 70): True, (70, 10): True,
    (10, 80): True, (80, 10): True,
    (20, 30): True, (30, 20): True,
    (20, 50): True, (50, 20): True,
    (60, 70): True, (70, 60): True,
    (60, 80): True, (80, 60): True,
    (20, 70): True, (70, 20): True,
}

# Event Logging
FW_LOG = deque(maxlen=200)
_log_lock = threading.Lock()

# Statistics
STATS = {
    "packets_in":    0,
    "packets_drop":  0,
    "packets_fwd":   0,
    "flows_installed": 0,
}
_stats_lock = threading.Lock()


# ═══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

def log_event(action, src_ip, dst_ip, reason, vlan=None):
    """Log an event to the internal ring buffer."""
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    entry = {"time": ts, "action": action, "src": src_ip,
             "dst": dst_ip, "reason": reason, "vlan": vlan}
    with _log_lock:
        FW_LOG.appendleft(entry)

def update_stats(key, delta=1):
    """Thread-safe update of network statistics."""
    with _stats_lock:
        if key in STATS:
            STATS[key] += delta

def get_vlan_from_ip(ip_addr):
    """Infer VLAN ID from IP subnet prefix."""
    if not ip_addr:
        return None
    for vlan_id, prefix in VLAN_PREFIX.items():
        if ip_addr.startswith(prefix):
            return vlan_id
    return None

def get_port_vlan(dpid, port_no):
    """Get the VLAN ID assigned to a specific switch port."""
    return PORT_VLAN.get(dpid, {}).get(port_no, None)

def get_vlan_host_ports(dpid, vlan_id, exclude_port=None):
    """Get all access ports for a specific VLAN on a switch."""
    return [p for p, v in PORT_VLAN.get(dpid, {}).items()
            if v == vlan_id and p != exclude_port]

def get_all_vlan_host_ports(vlan_id):
    """Get all access ports for a specific VLAN across the entire network."""
    res = []
    for dpid, ports in PORT_VLAN.items():
        for port_no, v in ports.items():
            if v == vlan_id:
                res.append((dpid, port_no))
    return res

def check_acl(src_vlan, dst_vlan, tcp_pkt, udp_pkt):
    """Thread-safe check of ACL and Firewall policies. Returns (allowed, reason)."""
    with _policy_lock:
        b_tcp = set(BLOCKED_TCP_PORTS)
        b_udp = set(BLOCKED_UDP_PORTS)
        policy = dict(INTER_VLAN_POLICY)

    if tcp_pkt is not None:
        if tcp_pkt.dst_port in b_tcp or tcp_pkt.src_port in b_tcp:
            port = tcp_pkt.dst_port if tcp_pkt.dst_port in b_tcp else tcp_pkt.src_port
            return False, f"Blocked TCP port {port}"

    if udp_pkt is not None:
        if udp_pkt.dst_port in b_udp or udp_pkt.src_port in b_udp:
            port = udp_pkt.dst_port if udp_pkt.dst_port in b_udp else udp_pkt.src_port
            return False, f"Blocked UDP port {port}"

    if src_vlan is None or dst_vlan is None:
        return True, "Unknown VLAN"
    if src_vlan == dst_vlan:
        return True, "Same VLAN"

    if policy.get((src_vlan, dst_vlan), False):
        return True, f"ACL allow {src_vlan}→{dst_vlan}"

    return False, f"ACL block {src_vlan}→{dst_vlan}"

def get_vlan_priority(vlan_id):
    """Thread-safe read of VLAN priority."""
    with _policy_lock:
        return VLAN_PRIORITY.get(vlan_id, 100)
