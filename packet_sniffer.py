import sys
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import socket
import struct
import threading
import queue
import csv
from datetime import datetime
import subprocess
import re

# Common Port Mapping for Info column and Details View
PORT_MAP = {
    20: "FTP-Data",
    21: "FTP-Control",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP-Server",
    68: "DHCP-Client",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    514: "Syslog",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    5060: "SIP",
    8080: "HTTP-Proxy"
}

# Helper to generate hex dump representation of binary data
def get_hex_dump(data):
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        # Add extra space at 8-byte boundary for readability
        if len(chunk) > 8:
            hex_part = hex_part[:23] + "  " + hex_part[23:]
        # Pad the hex part if chunk is less than 16 bytes
        if len(chunk) < 16:
            padding_needed = 48 - len(hex_part)
            if len(chunk) <= 8:
                padding_needed += 1  # Account for boundary double space not added
            hex_part += " " * padding_needed
        
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{i:04X}  {hex_part}  |{ascii_part}|")
    return "\n".join(lines)

# Packet Parser using struct
def parse_packet(data, num, timestamp):
    if len(data) < 20:
        return None
        
    version_ihl = data[0]
    version = version_ihl >> 4
    ihl = version_ihl & 0x0F
    iph_length = ihl * 4
    
    if len(data) < iph_length:
        return None
        
    ip_header = struct.unpack('!BBHHHBBH4s4s', data[:20])
    tos = ip_header[1]
    total_length = ip_header[2]
    identification = ip_header[3]
    flags_offset = ip_header[4]
    ttl = ip_header[5]
    protocol_num = ip_header[6]
    checksum = ip_header[7]
    src_ip = socket.inet_ntoa(ip_header[8])
    dst_ip = socket.inet_ntoa(ip_header[9])
    
    # Unpack flags and offset
    df = (flags_offset & 0x4000) >> 14
    mf = (flags_offset & 0x2000) >> 13
    frag_offset = flags_offset & 0x1FFF
    
    ip_details = {
        "version": version,
        "header_length": iph_length,
        "tos": tos,
        "total_length": total_length,
        "id": identification,
        "flags": {
            "DF": df,
            "MF": mf
        },
        "fragment_offset": frag_offset,
        "ttl": ttl,
        "protocol": protocol_num,
        "checksum": f"0x{checksum:04X}",
        "src_ip": src_ip,
        "dst_ip": dst_ip
    }
    
    protocol = "Other"
    info = ""
    proto_details = {}
    payload = data[iph_length:]
    
    if protocol_num == 6:  # TCP
        protocol = "TCP"
        if len(payload) >= 20:
            tcp_header = struct.unpack('!HHIIBBHHH', payload[:20])
            src_port = tcp_header[0]
            dst_port = tcp_header[1]
            seq = tcp_header[2]
            ack = tcp_header[3]
            offset_res = tcp_header[4]
            tcph_length = (offset_res >> 4) * 4
            flags = tcp_header[5]
            window = tcp_header[6]
            tcp_checksum = tcp_header[7]
            urg_ptr = tcp_header[8]
            
            # Flags breakdown
            flag_cwr = (flags & 0x80) >> 7
            flag_ece = (flags & 0x40) >> 6
            flag_urg = (flags & 0x20) >> 5
            flag_ack = (flags & 0x10) >> 4
            flag_psh = (flags & 0x08) >> 3
            flag_rst = (flags & 0x04) >> 2
            flag_syn = (flags & 0x02) >> 1
            flag_fin = flags & 0x01
            
            flag_list = []
            if flag_cwr: flag_list.append("CWR")
            if flag_ece: flag_list.append("ECE")
            if flag_urg: flag_list.append("URG")
            if flag_ack: flag_list.append("ACK")
            if flag_psh: flag_list.append("PSH")
            if flag_rst: flag_list.append("RST")
            if flag_syn: flag_list.append("SYN")
            if flag_fin: flag_list.append("FIN")
            
            flags_str = "|".join(flag_list) if flag_list else "None"
            
            # Format Info
            src_name = PORT_MAP.get(src_port, "")
            dst_name = PORT_MAP.get(dst_port, "")
            src_label = f"{src_port}({src_name})" if src_name else str(src_port)
            dst_label = f"{dst_port}({dst_name})" if dst_name else str(dst_port)
            
            info = f"{src_label} -> {dst_label} [{flags_str}] Seq={seq} Ack={ack}"
            
            proto_details = {
                "src_port": src_port,
                "dst_port": dst_port,
                "sequence": seq,
                "acknowledgement": ack,
                "header_length": tcph_length,
                "flags": {
                    "CWR": flag_cwr,
                    "ECE": flag_ece,
                    "URG": flag_urg,
                    "ACK": flag_ack,
                    "PSH": flag_psh,
                    "RST": flag_rst,
                    "SYN": flag_syn,
                    "FIN": flag_fin,
                    "value": f"0x{flags:02X}"
                },
                "window_size": window,
                "checksum": f"0x{tcp_checksum:04X}",
                "urgent_pointer": urg_ptr,
                "payload": payload[tcph_length:]
            }
        else:
            info = "TCP [Malformed Header]"
            proto_details = {"malformed": True}
            
    elif protocol_num == 17:  # UDP
        protocol = "UDP"
        if len(payload) >= 8:
            udp_header = struct.unpack('!HHHH', payload[:8])
            src_port = udp_header[0]
            dst_port = udp_header[1]
            udp_len = udp_header[2]
            udp_checksum = udp_header[3]
            
            src_name = PORT_MAP.get(src_port, "")
            dst_name = PORT_MAP.get(dst_port, "")
            src_label = f"{src_port}({src_name})" if src_name else str(src_port)
            dst_label = f"{dst_port}({dst_name})" if dst_name else str(dst_port)
            
            info = f"{src_label} -> {dst_label} Len={udp_len}"
            proto_details = {
                "src_port": src_port,
                "dst_port": dst_port,
                "length": udp_len,
                "checksum": f"0x{udp_checksum:04X}",
                "payload": payload[8:]
            }
        else:
            info = "UDP [Malformed Header]"
            proto_details = {"malformed": True}
            
    elif protocol_num == 1:  # ICMP
        protocol = "ICMP"
        if len(payload) >= 4:
            icmp_header = struct.unpack('!BBH', payload[:4])
            icmp_type = icmp_header[0]
            icmp_code = icmp_header[1]
            icmp_checksum = icmp_header[2]
            
            icmp_type_names = {
                0: "Echo Reply",
                3: "Destination Unreachable",
                4: "Source Quench",
                5: "Redirect",
                8: "Echo Request",
                11: "Time Exceeded",
                12: "Parameter Problem",
                13: "Timestamp Request",
                14: "Timestamp Reply"
            }
            type_name = icmp_type_names.get(icmp_type, f"Unknown ({icmp_type})")
            info = f"Type: {icmp_type} ({type_name}), Code: {icmp_code}"
            
            proto_details = {
                "type": icmp_type,
                "type_name": type_name,
                "code": icmp_code,
                "checksum": f"0x{icmp_checksum:04X}",
                "payload": payload[4:]
            }
        else:
            info = "ICMP [Malformed Header]"
            proto_details = {"malformed": True}
    else:
        protocol_name = "Protocol " + str(protocol_num)
        if protocol_num == 2: protocol_name = "IGMP"
        elif protocol_num == 41: protocol_name = "IPv6"
        elif protocol_num == 89: protocol_name = "OSPF"
        
        protocol = "Other"
        info = f"{protocol_name} Protocol"
        proto_details = {
            "protocol_number": protocol_num,
            "protocol_name": protocol_name,
            "payload": payload
        }

    return {
        "num": num,
        "time": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "protocol_num": protocol_num,
        "length": len(data),
        "info": info,
        "ip_details": ip_details,
        "proto_details": proto_details,
        "raw_data": data
    }


class PacketSnifferApp:
    def __init__(self, root):
        self.root = root
        self.root.title("APEX Packet Sniffer - Security Operations Center")
        self.root.geometry("1200x800")
        self.root.minsize(1000, 650)
        
        # State Variables
        self.sniffing = False
        self.all_packets = []  # Keep last 5000 packets in memory
        self.max_stored_packets = 5000
        
        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts = {
            "TCP": 0,
            "UDP": 0,
            "ICMP": 0,
            "Other": 0
        }
        
        self.packet_queue = queue.Queue()
        self.sock = None
        self.capture_thread = None
        
        # Setup Styles & UI Layout
        self.setup_styles()
        self.create_widgets()
        
        # Initialize interfaces dropdown
        self.populate_interfaces()
        
        # Window closing handler
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)

    def setup_styles(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        
        # Color Palette
        # Dark Theme Colors:
        # Base Bg: #1E1E24
        # Deep Panels: #121214
        # Accent Cyan: #00E5FF
        # Alert Red: #FF1744
        # Safe Green: #00E676
        # Text Light: #E2E2E2
        # Text Muted: #8A8A95
        # Highlight/Selected: #2D2D3C
        
        # General Styles
        style.configure(".", 
                        background="#1E1E24", 
                        foreground="#E2E2E2", 
                        fieldbackground="#121214",
                        troughcolor="#1E1E24",
                        font=("Segoe UI", 10))

        style.configure("TFrame", background="#1E1E24")
        
        # Label Styles
        style.configure("TLabel", background="#1E1E24", foreground="#E2E2E2")
        style.configure("Header.TLabel", background="#121214", foreground="#FFFFFF", font=("Segoe UI", 12, "bold"))
        style.configure("Title.TLabel", background="#121214", foreground="#00E5FF", font=("Segoe UI", 15, "bold"))
        style.configure("Subtitle.TLabel", background="#121214", foreground="#8A8A95", font=("Segoe UI", 9, "italic"))
        style.configure("SidebarHeader.TLabel", background="#1E1E24", foreground="#00E5FF", font=("Segoe UI", 11, "bold"))
        style.configure("StatsKey.TLabel", background="#1E1E24", foreground="#8A8A95", font=("Segoe UI", 10, "bold"))
        style.configure("StatsValue.TLabel", background="#1E1E24", foreground="#00E5FF", font=("Consolas", 12, "bold"))
        style.configure("Status.TLabel", background="#121214", foreground="#8A8A95", font=("Segoe UI", 9))

        # Checkbutton Style
        style.configure("TCheckbutton", background="#1E1E24", foreground="#E2E2E2")

        # Button Styles
        style.configure("TButton", 
                        background="#2A2A35", 
                        foreground="#E2E2E2", 
                        bordercolor="#121214",
                        lightcolor="#2A2A35",
                        darkcolor="#2A2A35",
                        font=("Segoe UI", 10, "bold"),
                        focuscolor="none")
        style.map("TButton",
                  background=[("active", "#3A3A4A"), ("disabled", "#1E1E20")],
                  foreground=[("disabled", "#55555A")])
                  
        # Custom button colors
        style.configure("Start.TButton", 
                        background="#00C853", 
                        foreground="#121214",
                        bordercolor="#121214")
        style.map("Start.TButton",
                  background=[("active", "#00E676"), ("disabled", "#1E1E20")],
                  foreground=[("disabled", "#55555A")])

        style.configure("Stop.TButton", 
                        background="#D50000", 
                        foreground="#FFFFFF",
                        bordercolor="#121214")
        style.map("Stop.TButton",
                  background=[("active", "#FF1744"), ("disabled", "#1E1E20")],
                  foreground=[("disabled", "#55555A")])

        # Combobox Styles
        style.configure("TCombobox", 
                        background="#2A2A35", 
                        foreground="#E2E2E2", 
                        fieldbackground="#121214", 
                        arrowcolor="#E2E2E2")
        style.map("TCombobox", 
                  fieldbackground=[("readonly", "#121214")],
                  foreground=[("readonly", "#E2E2E2")])

        # Treeview styles (Table)
        style.configure("Treeview",
                        background="#1E1E24",
                        foreground="#E2E2E2",
                        fieldbackground="#1E1E24",
                        rowheight=25,
                        gridcolor="#121214")
        style.map("Treeview",
                  background=[("selected", "#2D2D3C")],
                  foreground=[("selected", "#FFFFFF")])

        style.configure("Treeview.Heading",
                        background="#121214",
                        foreground="#E2E2E2",
                        font=("Segoe UI", 10, "bold"),
                        borderwidth=1,
                        relief="flat")
        style.map("Treeview.Heading",
                  background=[("active", "#2A2A35")])

        # Scrollbar styles
        style.configure("Vertical.TScrollbar", 
                        background="#2A2A35", 
                        troughcolor="#121214", 
                        arrowcolor="#E2E2E2",
                        bordercolor="#121214",
                        gripcount=0)
        style.configure("Horizontal.TScrollbar", 
                        background="#2A2A35", 
                        troughcolor="#121214", 
                        arrowcolor="#E2E2E2",
                        bordercolor="#121214",
                        gripcount=0)

    def create_widgets(self):
        # 1. Top Title Banner (SOC style)
        banner_frame = ttk.Frame(self.root, style="Header.TFrame")
        banner_frame.pack(fill="x", side="top")
        
        # Double-frame padding to make it stand out
        title_label = ttk.Label(banner_frame, text="▲ APEX PACKET SNIFFER", style="Title.TLabel")
        title_label.pack(side="left", padx=15, pady=5)
        
        subtitle_label = ttk.Label(banner_frame, text="[ Security Operations Center Console ]", style="Subtitle.TLabel")
        subtitle_label.pack(side="left", padx=5, pady=10)
        
        # Separator line at bottom of banner
        sep = tk.Frame(self.root, height=2, bg="#121214", bd=0)
        sep.pack(fill="x", side="top")

        # 2. Controls Frame
        controls_frame = ttk.Frame(self.root, padding=10)
        controls_frame.pack(fill="x", side="top")
        
        # Interface Selector
        ttk.Label(controls_frame, text="Interface:").pack(side="left", padx=(0, 5))
        self.cmb_interface = ttk.Combobox(controls_frame, width=40, state="readonly")
        self.cmb_interface.pack(side="left", padx=(0, 15))
        
        # Filter Selector
        ttk.Label(controls_frame, text="Filter:").pack(side="left", padx=(0, 5))
        self.filter_var = tk.StringVar(value="ALL")
        self.cmb_filter = ttk.Combobox(controls_frame, width=8, textvariable=self.filter_var, values=["ALL", "TCP", "UDP", "ICMP"], state="readonly")
        self.cmb_filter.pack(side="left", padx=(0, 15))
        self.cmb_filter.bind("<<ComboboxSelected>>", self.apply_filter)
        
        # Auto-Scroll Checkbox
        self.auto_scroll_var = tk.BooleanVar(value=True)
        self.chk_auto_scroll = ttk.Checkbutton(controls_frame, text="Auto-Scroll", variable=self.auto_scroll_var)
        self.chk_auto_scroll.pack(side="left", padx=(0, 15))
        
        # Action Buttons
        self.btn_start = ttk.Button(controls_frame, text="Start Sniffing", style="Start.TButton", command=self.start_sniffing)
        self.btn_start.pack(side="left", padx=5)
        
        self.btn_stop = ttk.Button(controls_frame, text="Stop", style="Stop.TButton", state="disabled", command=self.stop_sniffing)
        self.btn_stop.pack(side="left", padx=5)
        
        self.btn_clear = ttk.Button(controls_frame, text="Clear", command=self.clear_packets)
        self.btn_clear.pack(side="left", padx=5)
        
        self.btn_export = ttk.Button(controls_frame, text="Export CSV", state="disabled", command=self.export_to_csv)
        self.btn_export.pack(side="left", padx=5)
        
        # 3. Main Split Window (Paned Window)
        main_pane = ttk.Panedwindow(self.root, orient="horizontal")
        main_pane.pack(fill="both", expand=True, padx=10, pady=5)
        
        # Left container for Packet Grid and Details
        left_pane = ttk.Panedwindow(main_pane, orient="vertical")
        main_pane.add(left_pane, weight=4)
        
        # 3a. Packet Table Frame (Top of left pane)
        table_frame = ttk.Frame(left_pane)
        left_pane.add(table_frame, weight=3)
        
        # Scrollbars
        scrollbar_y = ttk.Scrollbar(table_frame, orient="vertical")
        scrollbar_y.pack(side="right", fill="y")
        
        scrollbar_x = ttk.Scrollbar(table_frame, orient="horizontal")
        scrollbar_x.pack(side="bottom", fill="x")
        
        # Treeview (Grid)
        self.tree = ttk.Treeview(
            table_frame, 
            columns=("no", "time", "src", "dst", "proto", "len", "info"),
            show="headings",
            selectmode="browse",
            yscrollcommand=scrollbar_y.set,
            xscrollcommand=scrollbar_x.set
        )
        self.tree.pack(fill="both", expand=True)
        
        scrollbar_y.config(command=self.tree.yview)
        scrollbar_x.config(command=self.tree.xview)
        
        # Grid Headers
        self.tree.heading("no", text="No.")
        self.tree.heading("time", text="Time")
        self.tree.heading("src", text="Source IP")
        self.tree.heading("dst", text="Destination IP")
        self.tree.heading("proto", text="Protocol")
        self.tree.heading("len", text="Length")
        self.tree.heading("info", text="Info")
        
        # Grid Columns Config
        self.tree.column("no", width=55, minwidth=40, anchor="center")
        self.tree.column("time", width=120, minwidth=100, anchor="center")
        self.tree.column("src", width=130, minwidth=110, anchor="w")
        self.tree.column("dst", width=130, minwidth=110, anchor="w")
        self.tree.column("proto", width=75, minwidth=60, anchor="center")
        self.tree.column("len", width=75, minwidth=60, anchor="e")
        self.tree.column("info", width=450, minwidth=250, anchor="w")
        
        # Configure tags for protocol coloring and alternating dark row backgrounds
        self.tree.tag_configure('TCP_even', foreground='#00E5FF', background='#1E1E24')
        self.tree.tag_configure('TCP_odd', foreground='#00E5FF', background='#24242C')
        
        self.tree.tag_configure('UDP_even', foreground='#FFC400', background='#1E1E24')
        self.tree.tag_configure('UDP_odd', foreground='#FFC400', background='#24242C')
        
        self.tree.tag_configure('ICMP_even', foreground='#FF3D00', background='#1E1E24')
        self.tree.tag_configure('ICMP_odd', foreground='#FF3D00', background='#24242C')
        
        self.tree.tag_configure('Other_even', foreground='#E2E2E2', background='#1E1E24')
        self.tree.tag_configure('Other_odd', foreground='#E2E2E2', background='#24242C')
        
        self.tree.bind("<<TreeviewSelect>>", self.on_packet_select)
        
        # 3b. Packet Details Frame (Bottom of left pane)
        details_frame = ttk.Frame(left_pane)
        left_pane.add(details_frame, weight=2)
        
        details_label = ttk.Label(details_frame, text="▲ PACKET DETAIL BREAKDOWN & HEX DUMP", font=("Segoe UI", 9, "bold"), foreground="#00E5FF")
        details_label.pack(fill="x", side="top", pady=(5, 2))
        
        details_scroll = ttk.Scrollbar(details_frame, orient="vertical")
        details_scroll.pack(side="right", fill="y")
        
        # Using a read-only monospace Text widget for breakdown alignment
        self.txt_details = tk.Text(
            details_frame, 
            wrap="none", 
            background="#121214", 
            foreground="#E2E2E2", 
            insertbackground="#FFFFFF", 
            state="disabled",
            font=("Consolas", 10),
            yscrollcommand=details_scroll.set
        )
        self.txt_details.pack(fill="both", expand=True)
        details_scroll.config(command=self.txt_details.yview)

        # 3c. Stats Sidebar (Right of main pane)
        sidebar_frame = ttk.Frame(main_pane, padding=10, relief="solid", borderwidth=1)
        sidebar_frame.configure(style="TFrame")
        main_pane.add(sidebar_frame, weight=1)
        
        # Title of sidebar
        ttk.Label(sidebar_frame, text="CAPTURED STATS", style="SidebarHeader.TLabel").pack(fill="x", pady=(0, 15))
        
        # Total Packets
        ttk.Label(sidebar_frame, text="TOTAL PACKETS", style="StatsKey.TLabel").pack(anchor="w")
        self.lbl_total_packets = ttk.Label(sidebar_frame, text="0", style="StatsValue.TLabel")
        self.lbl_total_packets.pack(anchor="w", pady=(0, 15))
        
        # Total Bytes
        ttk.Label(sidebar_frame, text="TOTAL VOLUME", style="StatsKey.TLabel").pack(anchor="w")
        self.lbl_total_bytes = ttk.Label(sidebar_frame, text="0 Bytes", style="StatsValue.TLabel")
        self.lbl_total_bytes.pack(anchor="w", pady=(0, 15))
        
        # Protocol Distribution
        ttk.Label(sidebar_frame, text="PROTOCOL DISTRIBUTION", style="SidebarHeader.TLabel").pack(fill="x", pady=(10, 5))
        
        # Stats Canvas for visual bar indicators
        self.stats_canvas = tk.Canvas(
            sidebar_frame, 
            width=260, 
            height=200, 
            bg="#1E1E24", 
            bd=0, 
            highlightthickness=0
        )
        self.stats_canvas.pack(fill="both", expand=True, pady=5)
        self.update_stats_canvas()
        
        # 4. Status Bar
        self.status_bar = ttk.Frame(self.root, style="Header.TFrame", padding=3)
        self.status_bar.pack(fill="x", side="bottom")
        
        self.lbl_status = ttk.Label(self.status_bar, text="Status: Stopped | Total Packets: 0", style="Status.TLabel")
        self.lbl_status.pack(side="left", padx=5)
        
        # Version tag
        lbl_ver = ttk.Label(self.status_bar, text="v1.0.0 (SOC Core)", style="Status.TLabel")
        lbl_ver.pack(side="right", padx=5)

    def populate_interfaces(self):
        # Auto-detect windows adapters
        adapters = self.get_windows_adapters()
        
        dropdown_vals = []
        for name, ip in adapters:
            dropdown_vals.append(f"{ip} - {name}")
            
        self.cmb_interface["values"] = dropdown_vals
        
        if dropdown_vals:
            # Pick a default interface IP
            default_index = 0
            for idx, (name, ip) in enumerate(adapters):
                # Prefer local network IPs (e.g. 192.168.x.x, 10.x.x.x) and skip loopback/APIPA by default
                if not ip.startswith("127.") and not ip.startswith("169.254."):
                    default_index = idx
                    break
            self.cmb_interface.current(default_index)

    def get_windows_adapters(self):
        adapters = []
        try:
            # Parse ipconfig stdout
            result = subprocess.run(['ipconfig'], capture_output=True, text=True, errors='ignore')
            lines = result.stdout.split('\n')
            current_adapter = None
            for line in lines:
                line_str = line.strip()
                if not line_str:
                    continue
                
                # Detect adapter blocks
                if (line.startswith("Ethernet adapter") or 
                    line.startswith("Wireless LAN adapter") or 
                    line.startswith("Adapter")):
                    current_adapter = line.split(":", 1)[0].strip()
                # Find IPv4 Address line
                elif "IPv4 Address" in line_str and current_adapter:
                    parts = line_str.split(":", 1)
                    if len(parts) == 2:
                        ip = parts[1].strip()
                        # Remove (Preferred) suffix sometimes appended by Windows
                        ip = ip.replace("(Preferred)", "").strip()
                        adapters.append((current_adapter, ip))
        except Exception:
            pass
            
        # Fallback using standard socket module
        if not adapters:
            try:
                hostname = socket.gethostname()
                ips = socket.gethostbyname_ex(hostname)[2]
                for ip in ips:
                    if not ip.startswith("127."):
                        adapters.append((f"Interface {ip}", ip))
            except Exception:
                pass
                
        # Always include loopback
        adapters.append(("Loopback Pseudo-Interface", "127.0.0.1"))
        
        # Remove duplicate interfaces
        seen_ips = set()
        unique_adapters = []
        for name, ip in adapters:
            if ip not in seen_ips:
                seen_ips.add(ip)
                unique_adapters.append((name, ip))
                
        return unique_adapters

    def format_bytes(self, size_bytes):
        if size_bytes == 0:
            return "0 Bytes"
        for unit in ['Bytes', 'KB', 'MB', 'GB', 'TB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:,.2f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:,.2f} PB"

    def update_stats_canvas(self):
        self.stats_canvas.delete("all")
        
        protocols = [
            ("TCP", self.protocol_counts["TCP"], "#00E5FF"),
            ("UDP", self.protocol_counts["UDP"], "#FFC400"),
            ("ICMP", self.protocol_counts["ICMP"], "#FF3D00"),
            ("Other", self.protocol_counts["Other"], "#9E9E9E")
        ]
        
        total = sum(count for _, count, _ in protocols)
        
        y = 15
        for proto_name, count, color in protocols:
            pct = (count / total * 100) if total > 0 else 0.0
            
            # Label Name (Left) and Count (Right)
            self.stats_canvas.create_text(10, y, anchor="w", text=proto_name, fill="#E2E2E2", font=("Segoe UI", 9, "bold"))
            self.stats_canvas.create_text(250, y, anchor="e", text=f"{count} ({pct:.1f}%)", fill="#8A8A95", font=("Segoe UI", 9))
            
            # Progress bar background track
            self.stats_canvas.create_rectangle(10, y+10, 250, y+18, fill="#121214", outline="")
            
            # Progress bar filled track
            if pct > 0:
                fill_width = int(pct / 100 * 240)
                if fill_width > 0:
                    self.stats_canvas.create_rectangle(10, y+10, 10+fill_width, y+18, fill=color, outline="")
                    
            y += 45

    def apply_filter(self, *args):
        # Clear packet tree list
        for item in self.tree.get_children():
            self.tree.delete(item)
            
        selected_filter = self.filter_var.get()
        
        # Populate with matching cached packets
        for pkt in self.all_packets:
            if selected_filter == "ALL" or pkt["protocol"] == selected_filter:
                parity = "even" if pkt["num"] % 2 == 0 else "odd"
                tag_name = f"{pkt['protocol']}_{parity}"
                self.tree.insert('', 'end', iid=pkt["num"], values=(
                    pkt["num"], pkt["time"], pkt["src_ip"], pkt["dst_ip"], 
                    pkt["protocol"], pkt["length"], pkt["info"]
                ), tags=(tag_name,))

    def start_sniffing(self):
        selected = self.cmb_interface.get()
        if not selected:
            messagebox.showwarning("Interface Selection", "Please select a valid network interface.")
            return
            
        ip = selected.split(" - ", 1)[0].strip()
        
        # Log session startup info
        try:
            with open("packet_log.txt", "a", encoding="utf-8") as f:
                f.write(f"\n--- Capture Session Started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} on interface {selected} ---\n")
        except Exception:
            pass
            
        # Try to initialize Raw Socket (Requires Admin rights on Windows)
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            self.sock.bind((ip, 0))
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            self.sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        except PermissionError:
            messagebox.showerror(
                "Access Denied", 
                "Administrator privileges required.\n\n"
                "Please run Command Prompt or PowerShell as Administrator to allow raw socket sniffing."
            )
            if self.sock:
                try:
                    self.sock.close()
                except:
                    pass
                self.sock = None
            return
        except Exception as e:
            messagebox.showerror(
                "Socket Initialization Error", 
                f"Failed to bind raw socket on IP {ip}.\n\nError details: {str(e)}"
            )
            if self.sock:
                try:
                    self.sock.close()
                except:
                    pass
                self.sock = None
            return
            
        # Toggle buttons state
        self.sniffing = True
        self.btn_start.config(state="disabled")
        self.cmb_interface.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.btn_clear.config(state="disabled")
        self.btn_export.config(state="disabled")
        
        self.lbl_status.config(text=f"Status: Sniffing on {ip}... | Total Packets: {self.total_packets}")
        
        # Spawn capture thread
        self.capture_thread = threading.Thread(target=self.sniffer_loop, args=(ip,), daemon=True)
        self.capture_thread.start()
        
        # Start GUI polling queue processing loop
        self.root.after(30, self.process_queue)

    def stop_sniffing(self):
        if not self.sniffing:
            return
            
        self.sniffing = False
        
        # Force raw socket closed to unblock recvfrom in background thread
        if self.sock:
            try:
                self.sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except:
                pass
            try:
                self.sock.close()
            except:
                pass
            self.sock = None
            
        # Log session stop
        try:
            with open("packet_log.txt", "a", encoding="utf-8") as f:
                f.write(f"--- Capture Session Stopped at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ---\n")
        except Exception:
            pass
            
        # Toggle buttons state back
        self.btn_start.config(state="normal")
        self.cmb_interface.config(state="readonly")
        self.btn_stop.config(state="disabled")
        self.btn_clear.config(state="normal")
        
        if self.all_packets:
            self.btn_export.config(state="normal")
            
        self.lbl_status.config(text=f"Status: Stopped | Total Packets: {self.total_packets}")

    def sniffer_loop(self, ip_address):
        pkt_num = self.total_packets
        
        log_file = None
        try:
            log_file = open("packet_log.txt", "a", encoding="utf-8")
            
            while self.sniffing:
                # recvfrom returns (data, sender_address)
                # Max packet size is 65535 bytes
                try:
                    raw_data, addr = self.sock.recvfrom(65535)
                except OSError:
                    # Occurs when socket is closed from another thread
                    break
                    
                if not self.sniffing:
                    break
                    
                pkt_num += 1
                timestamp = datetime.now().strftime("%H:%M:%S.%f")
                
                # Parse packet headers
                pkt = parse_packet(raw_data, pkt_num, timestamp)
                if pkt:
                    # Add to queue to update UI on main thread
                    self.packet_queue.put(pkt)
                    
                    # Log packet to file in real-time
                    log_line = f"[{pkt['time']}] #{pkt['num']} {pkt['src_ip']} -> {pkt['dst_ip']} | {pkt['protocol']} | Len: {pkt['length']} | Info: {pkt['info']}\n"
                    log_file.write(log_line)
                    log_file.flush()
        except Exception as e:
            # Let queue process other packets or log error
            pass
        finally:
            if log_file:
                try:
                    log_file.close()
                except:
                    pass

    def process_queue(self):
        # Process available packets from queue
        packets_processed = 0
        
        while not self.packet_queue.empty() and packets_processed < 150:
            pkt = self.packet_queue.get_nowait()
            self.add_packet_to_ui(pkt)
            packets_processed += 1
            
        # Re-schedule next queue check if sniffing or queue still has elements
        if self.sniffing or not self.packet_queue.empty():
            self.root.after(30, self.process_queue)

    def add_packet_to_ui(self, pkt):
        # Add to historical capture cache
        self.all_packets.append(pkt)
        if len(self.all_packets) > self.max_stored_packets:
            self.all_packets.pop(0)
            
        # Update metrics
        self.total_packets = pkt["num"]
        self.total_bytes += pkt["length"]
        
        proto = pkt["protocol"]
        if proto in self.protocol_counts:
            self.protocol_counts[proto] += 1
        else:
            self.protocol_counts["Other"] += 1
            
        # Update Labels
        self.lbl_total_packets.config(text=f"{self.total_packets:,}")
        self.lbl_total_bytes.config(text=self.format_bytes(self.total_bytes))
        self.lbl_status.config(text=f"Status: Sniffing... | Total Packets: {self.total_packets}")
        
        # Update statistics chart
        self.update_stats_canvas()
        
        # Check protocol filter
        selected_filter = self.filter_var.get()
        if selected_filter == "ALL" or proto == selected_filter:
            # Construct tag name based on alternating colors
            parity = "even" if pkt["num"] % 2 == 0 else "odd"
            tag_name = f"{proto}_{parity}"
            
            new_item = self.tree.insert('', 'end', iid=pkt["num"], values=(
                pkt["num"], pkt["time"], pkt["src_ip"], pkt["dst_ip"], 
                pkt["protocol"], pkt["length"], pkt["info"]
            ), tags=(tag_name,))
            
            # Prune treeview list if too many items to keep UI fast
            if len(self.tree.get_children()) > self.max_stored_packets:
                oldest_id = self.tree.get_children()[0]
                self.tree.delete(oldest_id)
                
            # Auto-scroll if enabled
            if self.auto_scroll_var.get():
                self.tree.see(new_item)

    def on_packet_select(self, event):
        selected_items = self.tree.selection()
        if not selected_items:
            return
            
        pkt_num = int(selected_items[0])
        
        # Look up packet in cache
        pkt = None
        for p in self.all_packets:
            if p["num"] == pkt_num:
                pkt = p
                break
                
        if not pkt:
            return
            
        # Update Details Area
        self.txt_details.config(state="normal")
        self.txt_details.delete("1.0", tk.END)
        
        lines = []
        lines.append("=" * 80)
        lines.append(f" PACKET SUMMARY (NO. {pkt['num']})")
        lines.append("=" * 80)
        lines.append(f"Timestamp:          {pkt['time']}")
        lines.append(f"Total Bytes:        {pkt['length']} bytes")
        lines.append(f"Protocol:           {pkt['protocol']} (Protocol ID: {pkt['protocol_num']})")
        lines.append("")
        
        # IPv4 Details
        ip = pkt["ip_details"]
        lines.append("-" * 80)
        lines.append(" INTERNET PROTOCOL (IPv4) HEADER")
        lines.append("-" * 80)
        lines.append(f"Version:            {ip['version']}")
        lines.append(f"Header Length:      {ip['header_length']} bytes")
        lines.append(f"Total IP Length:    {ip['total_length']} bytes")
        lines.append(f"Identification:     0x{ip['id']:04X} ({ip['id']})")
        lines.append(f"Time to Live (TTL): {ip['ttl']}")
        lines.append(f"Checksum:           {ip['checksum']}")
        lines.append(f"Source IP:          {ip['src_ip']}")
        lines.append(f"Destination IP:     {ip['dst_ip']}")
        
        flags_str = []
        if ip["flags"]["DF"]: flags_str.append("Don't Fragment (DF)")
        if ip["flags"]["MF"]: flags_str.append("More Fragments (MF)")
        lines.append(f"IP Flags:           {', '.join(flags_str) if flags_str else 'None'}")
        lines.append(f"Fragment Offset:    {ip['fragment_offset']}")
        lines.append("")
        
        # Layer 4 details
        pd = pkt["proto_details"]
        if pkt["protocol"] == "TCP" and "malformed" not in pd:
            lines.append("-" * 80)
            lines.append(" TRANSMISSION CONTROL PROTOCOL (TCP) HEADER")
            lines.append("-" * 80)
            lines.append(f"Source Port:        {pd['src_port']}")
            lines.append(f"Destination Port:   {pd['dst_port']}")
            lines.append(f"Sequence Number:    {pd['sequence']}")
            lines.append(f"Acknowledgment No:  {pd['acknowledgement']}")
            lines.append(f"Header Length:      {pd['header_length']} bytes")
            lines.append(f"Window Size:        {pd['window_size']}")
            lines.append(f"Checksum:           {pd['checksum']}")
            lines.append(f"Urgent Pointer:     {pd['urgent_pointer']}")
            lines.append(f"TCP Flags Byte:     {pd['flags']['value']}")
            
            # Print state of each TCP flag
            active_flags = []
            for fkey, fval in pd["flags"].items():
                if fkey != "value":
                    if fval: active_flags.append(fkey)
            lines.append(f"Active Flags:       {', '.join(active_flags) if active_flags else 'None'}")
            
            # Detail flags print
            flags_detail = [f"{k}={v}" for k, v in pd["flags"].items() if k != "value"]
            lines.append(f"Flags Breakdown:    {', '.join(flags_detail)}")
            
        elif pkt["protocol"] == "UDP" and "malformed" not in pd:
            lines.append("-" * 80)
            lines.append(" USER DATAGRAM PROTOCOL (UDP) HEADER")
            lines.append("-" * 80)
            lines.append(f"Source Port:        {pd['src_port']}")
            lines.append(f"Destination Port:   {pd['dst_port']}")
            lines.append(f"UDP Length:         {pd['length']} bytes")
            lines.append(f"Checksum:           {pd['checksum']}")
            
        elif pkt["protocol"] == "ICMP" and "malformed" not in pd:
            lines.append("-" * 80)
            lines.append(" INTERNET CONTROL MESSAGE PROTOCOL (ICMP) HEADER")
            lines.append("-" * 80)
            lines.append(f"Type:               {pd['type']} ({pd['type_name']})")
            lines.append(f"Code:               {pd['code']}")
            lines.append(f"Checksum:           {pd['checksum']}")
            
        elif pd.get("malformed"):
            lines.append("-" * 80)
            lines.append(" [!] MALFORMED L4 TRANSPORT HEADER")
            lines.append("-" * 80)
            
        lines.append("")
        
        # Hex Dump Header & Content
        lines.append("-" * 80)
        lines.append(f" PACKET RAW HEX & ASCII DUMP ({pkt['length']} bytes)")
        lines.append("-" * 80)
        lines.append(get_hex_dump(pkt["raw_data"]))
        lines.append("")
        
        self.txt_details.insert(tk.END, "\n".join(lines))
        self.txt_details.config(state="disabled")

    def clear_packets(self):
        if self.sniffing:
            return
            
        # Clear UI Tree
        for item in self.tree.get_children():
            self.tree.delete(item)
            
        # Clear details
        self.txt_details.config(state="normal")
        self.txt_details.delete("1.0", tk.END)
        self.txt_details.config(state="disabled")
        
        # Reset counters and state variables
        self.all_packets.clear()
        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}
        
        # Refresh widgets
        self.lbl_total_packets.config(text="0")
        self.lbl_total_bytes.config(text="0 Bytes")
        self.btn_export.config(state="disabled")
        self.lbl_status.config(text="Status: Stopped | Total Packets: 0")
        
        self.update_stats_canvas()

    def export_to_csv(self):
        if not self.all_packets:
            messagebox.showinfo("Export CSV", "No packet capture data found to export.")
            return
            
        filename = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv"), ("All Files", "*.*")],
            title="Export Captured Traffic Data"
        )
        
        if not filename:
            return
            
        try:
            with open(filename, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                # Write CSV header row
                writer.writerow(["No.", "Timestamp", "Source IP", "Destination IP", "Protocol", "Length (Bytes)", "Info Summary"])
                
                # Write packet rows
                for pkt in self.all_packets:
                    writer.writerow([
                        pkt["num"],
                        pkt["time"],
                        pkt["src_ip"],
                        pkt["dst_ip"],
                        pkt["protocol"],
                        pkt["length"],
                        pkt["info"]
                    ])
            messagebox.showinfo("Export Success", f"Successfully exported {len(self.all_packets)} packets to:\n{filename}")
        except Exception as e:
            messagebox.showerror("Export Failed", f"Failed to save CSV data.\n\nError: {str(e)}")

    def on_closing(self):
        # Stop sniffing socket if still capturing
        if self.sniffing:
            self.stop_sniffing()
            
        self.root.destroy()
        sys.exit(0)


if __name__ == "__main__":
    # Start the Tkinter App Loop
    root = tk.Tk()
    app = PacketSnifferApp(root)
    root.mainloop()
