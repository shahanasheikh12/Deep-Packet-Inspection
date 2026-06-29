import struct
import os

class DPIAnalyzer:
    def __init__(self):
        self.blocked_ips = set()
        self.blocked_apps = set()
        self.blocked_domains = []
        self.flows = {} # FiveTuple -> Flow dict
        
    def add_block_ip(self, ip):
        self.blocked_ips.add(ip)
        
    def remove_block_ip(self, ip):
        self.blocked_ips.discard(ip)
        
    def add_block_app(self, app):
        self.blocked_apps.add(app.upper())
        
    def remove_block_app(self, app):
        self.blocked_apps.discard(app.upper())
        
    def add_block_domain(self, domain):
        if domain not in self.blocked_domains:
            self.blocked_domains.append(domain.lower())
            
    def remove_block_domain(self, domain):
        if domain.lower() in self.blocked_domains:
            self.blocked_domains.remove(domain.lower())
            
    def clear_rules(self):
        self.blocked_ips.clear()
        self.blocked_apps.clear()
        self.blocked_domains.clear()

    @staticmethod
    def parse_ip(ip_bytes):
        return ".".join(map(str, ip_bytes))

    @staticmethod
    def extract_sni(payload):
        if len(payload) < 43:
            return None
        if payload[0] != 0x16:  # Handshake
            return None
        if payload[5] != 0x01:  # Client Hello
            return None
        
        try:
            offset = 43
            if offset >= len(payload): return None
            session_len = payload[offset]
            offset += 1 + session_len
            
            if offset + 2 > len(payload): return None
            cipher_len = int.from_bytes(payload[offset:offset+2], 'big')
            offset += 2 + cipher_len
            
            if offset >= len(payload): return None
            comp_len = payload[offset]
            offset += 1 + comp_len
            
            if offset + 2 > len(payload): return None
            ext_len = int.from_bytes(payload[offset:offset+2], 'big')
            offset += 2
            
            ext_end = offset + ext_len
            while offset + 4 <= ext_end and offset + 4 <= len(payload):
                ext_type = int.from_bytes(payload[offset:offset+2], 'big')
                ext_data_len = int.from_bytes(payload[offset+2:offset+4], 'big')
                offset += 4
                
                if ext_type == 0x0000:  # SNI
                    if offset + 5 <= len(payload):
                        sni_len = int.from_bytes(payload[offset+3:offset+5], 'big')
                        if offset + 5 + sni_len <= len(payload):
                            return payload[offset+5:offset+5+sni_len].decode('ascii', errors='ignore')
                offset += ext_data_len
        except Exception:
            pass
        return None

    @staticmethod
    def extract_http_host(payload):
        try:
            text = payload.decode('utf-8', errors='ignore')
            if text.startswith(('GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS')):
                for line in text.split('\r\n'):
                    if line.lower().startswith('host: '):
                        return line[6:].strip()
        except Exception:
            pass
        return None

    @staticmethod
    def sni_to_app_type(sni_or_host):
        s = sni_or_host.lower()
        if "youtube" in s: return "YOUTUBE"
        if "google" in s: return "GOOGLE"
        if "facebook" in s: return "FACEBOOK"
        if "instagram" in s: return "INSTAGRAM"
        if "twitter" in s or "x.com" in s: return "TWITTER"
        if "netflix" in s: return "NETFLIX"
        if "amazon" in s: return "AMAZON"
        if "microsoft" in s: return "MICROSOFT"
        if "apple" in s: return "APPLE"
        if "whatsapp" in s: return "WHATSAPP"
        if "telegram" in s: return "TELEGRAM"
        if "tiktok" in s: return "TIKTOK"
        if "spotify" in s: return "SPOTIFY"
        if "zoom" in s: return "ZOOM"
        if "discord" in s: return "DISCORD"
        if "github" in s: return "GITHUB"
        return "HTTPS" if "https" in s else "HTTP"

    def is_blocked(self, src_ip, app_type, sni):
        # Check IP blacklist
        if src_ip in self.blocked_ips:
            return True
        # Check App blacklist
        if app_type in self.blocked_apps:
            return True
        # Check Domain substring blacklist
        if sni:
            sni_lower = sni.lower()
            for dom in self.blocked_domains:
                if dom in sni_lower:
                    return True
        return False

    def process_pcap(self, input_file, output_file=None):
        if not os.path.exists(input_file):
            raise FileNotFoundError(f"Input PCAP file '{input_file}' not found.")
            
        packets_out = []
        stats = {
            "total_packets": 0,
            "total_bytes": 0,
            "tcp_packets": 0,
            "udp_packets": 0,
            "dns_packets": 0,
            "forwarded_packets": 0,
            "dropped_packets": 0,
            "app_stats": {},
            "protocol_stats": {"TCP": 0, "UDP": 0, "DNS": 0, "HTTP": 0, "HTTPS": 0, "OTHER": 0}
        }
        
        self.flows = {}
        
        out_f = None
        if output_file:
            out_f = open(output_file, 'wb')
            
        try:
            with open(input_file, 'rb') as f:
                global_header = f.read(24)
                if len(global_header) < 24:
                    raise ValueError("Invalid PCAP file header.")
                
                if out_f:
                    out_f.write(global_header)
                
                # Global header fields
                magic, ver_maj, ver_min, tz, flags, snaplen, linktype = struct.unpack('<IHHIIII', global_header)
                
                packet_id = 0
                while True:
                    pkt_header = f.read(16)
                    if len(pkt_header) < 16:
                        break
                    
                    ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', pkt_header)
                    data = f.read(incl_len)
                    if len(data) < incl_len:
                        break
                    
                    packet_id += 1
                    stats["total_packets"] += 1
                    stats["total_bytes"] += incl_len
                    
                    # Parse Ethernet
                    has_ip = False
                    src_mac = ""
                    dst_mac = ""
                    ethertype = 0
                    
                    if len(data) >= 14:
                        dst_mac = ":".join(f"{b:02x}" for b in data[0:6])
                        src_mac = ":".join(f"{b:02x}" for b in data[6:12])
                        ethertype = struct.unpack('>H', data[12:14])[0]
                        
                        if ethertype == 0x0800: # IPv4
                            has_ip = True
                            
                    # Parse IP
                    src_ip = ""
                    dst_ip = ""
                    protocol = 0
                    ttl = 0
                    has_tcp = False
                    has_udp = False
                    payload = b""
                    src_port = 0
                    dst_port = 0
                    tcp_flags_str = ""
                    
                    if has_ip and len(data) >= 34:
                        ip_header = data[14:34]
                        version_ihl = ip_header[0]
                        ihl = version_ihl & 0x0F
                        ttl = ip_header[8]
                        protocol = ip_header[9]
                        src_ip = self.parse_ip(ip_header[12:16])
                        dst_ip = self.parse_ip(ip_header[16:20])
                        
                        ip_header_len = ihl * 4
                        trans_offset = 14 + ip_header_len
                        
                        if protocol == 6: # TCP
                            has_tcp = True
                            stats["tcp_packets"] += 1
                            if len(data) >= trans_offset + 20:
                                tcp_header = data[trans_offset:trans_offset+20]
                                src_port, dst_port, seq, ack, data_offset_flags = struct.unpack('>HHIIH', tcp_header[:14])
                                flags = data_offset_flags & 0x3F
                                tcp_header_len = ((data_offset_flags >> 12) & 0x0F) * 4
                                payload_offset = trans_offset + tcp_header_len
                                payload = data[payload_offset:]
                                
                                # Read flags
                                flag_list = []
                                if flags & 0x01: flag_list.append("FIN")
                                if flags & 0x02: flag_list.append("SYN")
                                if flags & 0x04: flag_list.append("RST")
                                if flags & 0x08: flag_list.append("PSH")
                                if flags & 0x10: flag_list.append("ACK")
                                if flags & 0x20: flag_list.append("URG")
                                tcp_flags_str = "|".join(flag_list)
                                
                        elif protocol == 17: # UDP
                            has_udp = True
                            stats["udp_packets"] += 1
                            if len(data) >= trans_offset + 8:
                                udp_header = data[trans_offset:trans_offset+8]
                                src_port, dst_port, length, checksum = struct.unpack('>HHHH', udp_header)
                                payload = data[trans_offset+8:]
                                
                    # DPI Flow Classification
                    app_type = "UNKNOWN"
                    sni = ""
                    
                    if has_tcp or has_udp:
                        # 5-tuple key
                        five_tuple = (src_ip, dst_ip, src_port, dst_port, protocol)
                        # Bidirectional key check
                        rev_tuple = (dst_ip, src_ip, dst_port, src_port, protocol)
                        
                        if five_tuple in self.flows:
                            flow_key = five_tuple
                        elif rev_tuple in self.flows:
                            flow_key = rev_tuple
                        else:
                            flow_key = five_tuple
                            self.flows[flow_key] = {
                                "app_type": "UNKNOWN",
                                "sni": "",
                                "packets": 0,
                                "bytes": 0,
                                "blocked": False
                            }
                            
                        flow = self.flows[flow_key]
                        flow["packets"] += 1
                        flow["bytes"] += len(data)
                        
                        # Inspect for SNI or Host if flow is UNKNOWN or fallback
                        if flow["app_type"] in ["UNKNOWN", "HTTPS", "HTTP"]:
                            if dst_port == 443 and len(payload) > 5:
                                extracted_sni = self.extract_sni(payload)
                                if extracted_sni:
                                    flow["sni"] = extracted_sni
                                    flow["app_type"] = self.sni_to_app_type(extracted_sni)
                            elif dst_port == 80 and len(payload) > 10:
                                extracted_host = self.extract_http_host(payload)
                                if extracted_host:
                                    flow["sni"] = extracted_host
                                    flow["app_type"] = self.sni_to_app_type(extracted_host)
                            elif dst_port == 53 or src_port == 53:
                                flow["app_type"] = "DNS"
                                stats["dns_packets"] += 1
                                
                            # Fallback if no SNI but port based
                            if flow["app_type"] == "UNKNOWN":
                                if dst_port == 443:
                                    flow["app_type"] = "HTTPS"
                                elif dst_port == 80:
                                    flow["app_type"] = "HTTP"
                                    
                        app_type = flow["app_type"]
                        sni = flow["sni"]
                        
                        # Apply rules
                        if not flow["blocked"]:
                            flow["blocked"] = self.is_blocked(src_ip, app_type, sni)
                        
                        blocked = flow["blocked"]
                    else:
                        blocked = self.is_blocked(src_ip, "OTHER", "")
                        
                    # Protocol stats
                    if app_type in ["HTTP", "HTTPS", "DNS"]:
                        stats["protocol_stats"][app_type] += 1
                    elif app_type != "UNKNOWN" and app_type != "OTHER":
                        # If classified to specific app (like Youtube, Facebook), it's either HTTP/HTTPS based. 
                        # We increment both app count and protocol count (HTTPS for 443, HTTP for 80).
                        if dst_port == 443 or src_port == 443:
                            stats["protocol_stats"]["HTTPS"] += 1
                        elif dst_port == 80 or src_port == 80:
                            stats["protocol_stats"]["HTTP"] += 1
                        else:
                            stats["protocol_stats"]["OTHER"] += 1
                    else:
                        if has_tcp:
                            stats["protocol_stats"]["TCP"] += 1
                        elif has_udp:
                            if dst_port == 53 or src_port == 53:
                                stats["protocol_stats"]["DNS"] += 1
                            else:
                                stats["protocol_stats"]["UDP"] += 1
                        else:
                            stats["protocol_stats"]["OTHER"] += 1
                            
                    # App counts
                    if app_type != "UNKNOWN":
                        stats["app_stats"][app_type] = stats["app_stats"].get(app_type, 0) + 1
                        
                    status = "FORWARDED"
                    if blocked:
                        status = "BLOCKED"
                        stats["dropped_packets"] += 1
                    else:
                        stats["forwarded_packets"] += 1
                        if out_f:
                            out_f.write(pkt_header)
                            out_f.write(data)
                            
                    # Hex/ASCII preview of payload
                    payload_preview_hex = ""
                    payload_preview_ascii = ""
                    if len(payload) > 0:
                        preview_bytes = payload[:64]
                        payload_preview_hex = " ".join(f"{b:02x}" for b in preview_bytes)
                        payload_preview_ascii = "".join(chr(b) if 32 <= b <= 126 else "." for b in preview_bytes)
                        
                    packets_out.append({
                        "id": packet_id,
                        "time_sec": ts_sec,
                        "time_usec": ts_usec,
                        "length": incl_len,
                        "src_mac": src_mac,
                        "dst_mac": dst_mac,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "protocol": protocol,
                        "src_port": src_port,
                        "dst_port": dst_port,
                        "tcp_flags": tcp_flags_str,
                        "app_type": app_type,
                        "sni": sni,
                        "status": status,
                        "payload_len": len(payload),
                        "payload_hex": payload_preview_hex,
                        "payload_ascii": payload_preview_ascii
                    })
                    
        finally:
            if out_f:
                out_f.close()
                
        # Fill in active connection count
        stats["active_connections"] = len(self.flows)
        
        # Sort app stats descending
        stats["app_stats"] = dict(sorted(stats["app_stats"].items(), key=lambda item: item[1], reverse=True))
        
        return stats, packets_out

if __name__ == '__main__':
    # Quick CLI test
    analyzer = DPIAnalyzer()
    analyzer.add_block_app("YOUTUBE")
    analyzer.add_block_ip("192.168.1.50")
    print("Running Python DPI Analyzer on test_dpi.pcap...")
    stats, packets = analyzer.process_pcap("test_dpi.pcap", "output_py.pcap")
    print(f"Total Packets: {stats['total_packets']}")
    print(f"Forwarded: {stats['forwarded_packets']}")
    print(f"Dropped: {stats['dropped_packets']}")
    print("Apps detected:", stats['app_stats'])
    print("Protocols breakdown:", stats['protocol_stats'])
