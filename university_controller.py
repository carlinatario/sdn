#!/usr/bin/env python3
"""
University Campus SDN Controller — Ryu (OpenFlow 1.3)
=======================================================
Professional Refactored Version
"""

import networkx as nx
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, ether_types, arp
from ryu.topology import event as topo_event

import policy_manager as pm
import admin_server

class UniversityController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.topo      = nx.DiGraph()
        self.mac_table = {}     # dpid → vlan_id → mac → port
        self.datapaths = {}     # dpid → datapath

        # Start the professional admin server
        admin_server.start_admin_server(self, port=8080)
        self.logger.info("[INIT] University SDN Controller (Refactored) Active.")

    def refresh_network_flows(self):
        """
        Clears all flow tables on all connected switches.
        This forces immediate re-evaluation of policies (ACL/Firewall/QoS).
        """
        self.logger.info("[POLICY] Refreshing all network flows...")
        for dp in self.datapaths.values():
            self._clear_flows(dp)
            self._install_table_miss(dp)
        self.logger.info("[POLICY] Flow tables cleared. Policies enforced.")

    def _clear_flows(self, dp):
        ofproto = dp.ofproto
        parser = dp.ofproto_parser
        # Delete all flows (Table 0)
        mod = parser.OFPFlowMod(
            datapath=dp, command=ofproto.OFPFC_DELETE,
            out_port=ofproto.OFPP_ANY, out_group=ofproto.OFPG_ANY,
            table_id=ofproto.OFPTT_ALL, match=parser.OFPMatch())
        dp.send_msg(mod)

    # ── OpenFlow Events ───────────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        self.datapaths[dp.id] = dp
        self._install_table_miss(dp)

    def _install_table_miss(self, dp):
        parser  = dp.ofproto_parser
        ofproto = dp.ofproto
        match   = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                           ofproto.OFPCML_NO_BUFFER)]
        self._add_flow(dp, priority=0, match=match, actions=actions)

    # ── Topology Discovery & Dynamic Routing ──────────────────────────────────

    @set_ev_cls(topo_event.EventSwitchEnter)
    def on_switch_enter(self, ev):
        dpid = ev.switch.dp.id
        self.topo.add_node(dpid)

    @set_ev_cls(topo_event.EventLinkAdd)
    def on_link_add(self, ev):
        src, dst = ev.link.src, ev.link.dst
        # ALERT: Link recovery detection
        msg = f"Link Up: {src.dpid & 0xFF} <-> {dst.dpid & 0xFF}"
        pm.log_event('ALERT', None, None, msg)
        self.logger.info(f"[ALERT] {msg}")

        self.topo.add_edge(src.dpid, dst.dpid, port=src.port_no)
        self.topo.add_edge(dst.dpid, src.dpid, port=dst.port_no)

    @set_ev_cls(topo_event.EventLinkDelete)
    def on_link_delete(self, ev):
        src, dst = ev.link.src, ev.link.dst
        # ALERT: Link failure detection
        msg = f"Link Down: {src.dpid & 0xFF} <-> {dst.dpid & 0xFF}"
        pm.log_event('ALERT', None, None, msg)
        self.logger.error(f"[ALERT] {msg}")

        # Update topology for dynamic rerouting
        for a, b in [(src.dpid, dst.dpid), (dst.dpid, src.dpid)]:
            if self.topo.has_edge(a, b):
                self.topo.remove_edge(a, b)
        
        # Trigger immediate rerouting by clearing stale flows
        self.refresh_network_flows()

    def _shortest_path(self, src_dpid, dst_dpid):
        """Dynamic shortest-path calculation using Dijkstra (NetworkX)."""
        try:
            return nx.shortest_path(self.topo, src_dpid, dst_dpid)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    # ── Packet Handling Logic ────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg     = ev.msg
        dp      = msg.datapath
        dpid    = dp.id
        in_port = msg.match['in_port']
        pkt     = packet.Packet(msg.data)
        eth_pkt = pkt.get_protocols(ethernet.ethernet)[0]

        if eth_pkt.ethertype == ether_types.ETH_TYPE_LLDP: return
        pm.update_stats('packets_in')

        # 1. Identity & VLAN
        vlan_id = pm.get_port_vlan(dpid, in_port)
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        arp_pkt = pkt.get_protocol(arp.arp)

        if vlan_id == 0 or vlan_id is None: # Trunk or Unknown
            if ip_pkt:
                vlan_id = pm.get_vlan_from_ip(ip_pkt.src)
            elif arp_pkt:
                vlan_id = pm.get_vlan_from_ip(arp_pkt.src_ip)
            
            if not vlan_id: return

        # 2. Learning
        src_mac, dst_mac = eth_pkt.src, eth_pkt.dst
        self.mac_table.setdefault(dpid, {}).setdefault(vlan_id, {})[src_mac] = in_port

        # 3. Policy & Security Checks
        if ip_pkt:
            src_vlan = pm.get_vlan_from_ip(ip_pkt.src)
            dst_vlan = pm.get_vlan_from_ip(ip_pkt.dst)

            # Anti-Spoofing
            if src_vlan and src_vlan != vlan_id:
                pm.log_event('DROP', ip_pkt.src, ip_pkt.dst, f"Spoof: VLAN {src_vlan} on port V{vlan_id}", vlan=vlan_id)
                pm.update_stats('packets_drop')
                return

            # ACL & Firewall
            tcp_pkt, udp_pkt = pkt.get_protocol(tcp.tcp), pkt.get_protocol(udp.udp)
            allowed, reason = pm.check_acl(src_vlan, dst_vlan, tcp_pkt, udp_pkt)
            if not allowed:
                pm.log_event('DROP', ip_pkt.src, ip_pkt.dst, reason, vlan=vlan_id)
                pm.update_stats('packets_drop')
                return

        # 4. QoS & Forwarding
        flow_priority = pm.get_vlan_priority(vlan_id)
        pm.update_stats('packets_fwd')
        if ip_pkt: pm.log_event('FWD', ip_pkt.src, ip_pkt.dst, "Routed", vlan=vlan_id)

        # 4. Broadcast/Multicast handling
        if eth_pkt.dst == 'ff:ff:ff:ff:ff:ff' or eth_pkt.dst.startswith('33:33'):
            self._flood_in_vlan(vlan_id, dpid, in_port, msg.data)
            return

        # 5. Routing Engine
        tcp_pkt, udp_pkt = pkt.get_protocol(tcp.tcp), pkt.get_protocol(udp.udp)
        known_port = self.mac_table.get(dpid, {}).get(vlan_id, {}).get(dst_mac)
        if known_port:
            self._install_and_out(dp, msg, in_port, known_port, src_mac, dst_mac, ip_pkt, vlan_id, flow_priority, tcp_pkt, udp_pkt)
        else:
            # Check other switches for MAC
            target_dpid = self._find_mac_location(vlan_id, dst_mac)
            if target_dpid:
                path = self._shortest_path(dpid, target_dpid)
                if path and len(path) > 1:
                    out_port = self.topo.get_edge_data(dpid, path[1])['port']
                    self._install_path_flows(path, src_mac, dst_mac, vlan_id, ip_pkt, flow_priority, tcp_pkt, udp_pkt)
                    self._packet_out(dp, msg, in_port, [dp.ofproto_parser.OFPActionOutput(out_port)])
                    return
            
            # Flood in VLAN
            out_ports = pm.get_vlan_host_ports(dpid, vlan_id, exclude_port=in_port)
            if out_ports:
                actions = [dp.ofproto_parser.OFPActionOutput(p) for p in out_ports]
                self._packet_out(dp, msg, in_port, actions)

    # ── Routing Helpers ──────────────────────────────────────────────────────

    def _flood_in_vlan(self, vlan_id, src_dpid, src_port, data):
        """Flood broadcast traffic to all access ports in the VLAN across the fabric."""
        all_ports = pm.get_all_vlan_host_ports(vlan_id)
        for dpid, port_no in all_ports:
            # Avoid sending back to the originating access port
            if dpid == src_dpid and port_no == src_port:
                continue
            dp = self.datapaths.get(dpid)
            if dp:
                actions = [dp.ofproto_parser.OFPActionOutput(port_no)]
                out = dp.ofproto_parser.OFPPacketOut(
                    datapath=dp, buffer_id=dp.ofproto.OFP_NO_BUFFER,
                    in_port=dp.ofproto.OFPP_CONTROLLER, actions=actions, data=data)
                dp.send_msg(out)

    def _find_mac_location(self, vlan_id, mac):
        for dpid, v_map in self.mac_table.items():
            if mac in v_map.get(vlan_id, {}): return dpid
        return None

    def _install_path_flows(self, path, src_mac, dst_mac, vlan_id, ip_pkt, priority, tcp_pkt=None, udp_pkt=None):
        for i, dpid in enumerate(path):
            dp = self.datapaths.get(dpid)
            if not dp: continue
            
            if i == len(path) - 1:
                out_port = self.mac_table.get(dpid, {}).get(vlan_id, {}).get(dst_mac)
            else:
                out_port = self.topo.get_edge_data(dpid, path[i+1])['port']
            
            if out_port:
                match = self._build_match(dp, src_mac, dst_mac, ip_pkt, tcp_pkt, udp_pkt)
                self._add_flow(dp, priority, match, [dp.ofproto_parser.OFPActionOutput(out_port)], idle_timeout=60)
        pm.update_stats('flows_installed')

    def _install_and_out(self, dp, msg, in_p, out_p, smac, dmac, ip, vid, prio, tcp_p=None, udp_p=None):
        match = self._build_match(dp, smac, dmac, ip, tcp_p, udp_p)
        self._add_flow(dp, prio, match, [dp.ofproto_parser.OFPActionOutput(out_p)], idle_timeout=60)
        self._packet_out(dp, msg, in_p, [dp.ofproto_parser.OFPActionOutput(out_p)])
        pm.update_stats('flows_installed')

    def _build_match(self, dp, smac, dmac, ip, tcp_pkt=None, udp_pkt=None):
        parser = dp.ofproto_parser
        if ip:
            if tcp_pkt:
                return parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, eth_src=smac, eth_dst=dmac,
                                        ipv4_src=ip.src, ipv4_dst=ip.dst, ip_proto=6, tcp_dst=tcp_pkt.dst_port)
            if udp_pkt:
                return parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, eth_src=smac, eth_dst=dmac,
                                        ipv4_src=ip.src, ipv4_dst=ip.dst, ip_proto=17, udp_dst=udp_pkt.dst_port)
            # For other IP protocols (e.g. ICMP), match on the specific protocol
            return parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, eth_src=smac, eth_dst=dmac,
                                    ipv4_src=ip.src, ipv4_dst=ip.dst, ip_proto=ip.proto)
        return parser.OFPMatch(eth_src=smac, eth_dst=dmac)

    def _add_flow(self, dp, priority, match, actions, idle_timeout=0):
        ofproto, parser = dp.ofproto, dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(datapath=dp, priority=priority, match=match, instructions=inst, idle_timeout=idle_timeout)
        dp.send_msg(mod)

    def _packet_out(self, dp, msg, in_port, actions):
        ofproto, parser = dp.ofproto, dp.ofproto_parser
        out = parser.OFPPacketOut(datapath=dp, buffer_id=ofproto.OFP_NO_BUFFER, in_port=in_port, actions=actions, data=msg.data)
        dp.send_msg(out)
