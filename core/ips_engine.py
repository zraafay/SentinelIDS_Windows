import threading
import pydivert
from scapy.all import IP, Ether
from core.analyzer import PacketAnalyzer

class IPSEngine(threading.Thread):
    def __init__(self, gui_callback):
        super().__init__()
        self.daemon = True
        self.gui_callback = gui_callback
        self.analyzer = PacketAnalyzer()
        self.is_running = False
        self.blocked_count = 0
        self.divert_handle = None

    def run(self):
        self.is_running = True
        # WinDivert captures IPv4 and IPv6 traffic.
        # It operates at Layer 3, similar to Netfilter.
        filter_string = "ip or ipv6"
        
        try:
            with pydivert.WinDivert(filter_string) as w:
                self.divert_handle = w
                for packet in w:
                    if not self.is_running:
                        break
                        
                    # Extract raw bytes from the WinDivert packet and parse with Scapy
                    scapy_pkt = IP(packet.raw)
                    
                    # Run stateful analysis
                    meta = self.analyzer.analyze_packet(scapy_pkt)
                    
                    # Active Blocking Logic
                    drop_packet = False
                    
                    # 1. Whitelist Bypass
                    if meta["src_ip"] in self.analyzer.whitelist:
                        drop_packet = False
                    # 2. Block Blacklisted IPs or if Alerts were generated
                    elif meta["src_ip"] in self.analyzer.blacklist or len(meta["alerts"]) > 0:
                        drop_packet = True

                    if drop_packet:
                        meta["action"] = "DROPPED"
                        self.blocked_count += 1
                        # Dropping in WinDivert is achieved by NOT calling w.send(packet)
                    else:
                        meta["action"] = "ACCEPTED"
                        # Forward the packet back into the Windows network stack
                        w.send(packet) 

                    # Update GUI
                    self.gui_callback(meta)
                    
        except PermissionError:
            print("[!] CRITICAL ERROR: WinDivert requires Administrator privileges.")
            print("[!] Please restart your Command Prompt or IDE as Administrator.")
            self.is_running = False
        except Exception as e:
            print(f"[!] IPS Engine Error: {e}")

    def stop(self):
        self.is_running = False
        # To cleanly break the blocking WinDivert loop, we force close it.
        if self.divert_handle:
            try:
                self.divert_handle.close()
            except:
                pass