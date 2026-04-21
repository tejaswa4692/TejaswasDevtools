import socket
import threading
import msvcrt
import concurrent.futures
from urllib.parse import urlparse
from scapy.all import sr1, IP, TCP


class PortscanCommands:
    """Mixin providing TCP SYN port scanning. Requires admin privileges."""

    def do_portscan(self, arg: str) -> None:
        """
        SYN scan ports 1-1024 on a target host. Press Q to abort.

        Usage: portscan <domain_or_ip>
               portscan http://example.com   (http:// is stripped automatically)
        """
        # Strip URL scheme if user pastes a full URL
        raw = arg.strip()
        if raw.startswith("http://") or raw.startswith("https://"):
            raw = urlparse(raw).hostname
        if not raw:
            print("Usage: portscan <domain_or_ip>")
            return

        # Scapy needs a numeric IP, not a hostname
        try:
            target_ip = socket.gethostbyname(raw)
        except socket.gaierror as e:
            print(f"[!] Could not resolve '{raw}': {e}")
            return

        print(f"[*] Target   : {raw}")
        print(f"[*] Resolved : {target_ip}")
        print(f"[*] SYN scanning ports 1-1024... (press Q to stop)\n")

        quit_flag = threading.Event()

        def listen_for_quit() -> None:
            """Polls for Q keypress in background and sets quit_flag."""
            while not quit_flag.is_set():
                if msvcrt.kbhit():
                    if msvcrt.getch().decode(errors="ignore").lower() == "q":
                        quit_flag.set()
                        print("\n[!] Q pressed — stopping scan...")

        threading.Thread(target=listen_for_quit, daemon=True).start()

        def syn_scan(port: int) -> int | None:
            """Send a SYN packet to port. Returns port if open, else None."""
            if quit_flag.is_set():
                return None
            resp = sr1(IP(dst=target_ip)/TCP(dport=port, flags="S"), timeout=0.5, verbose=0)
            # 0x12 = SYN-ACK, meaning the port is open
            if resp and resp.haslayer(TCP) and resp[TCP].flags == 0x12:
                return port
            return None

        open_ports = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
            for port in executor.map(syn_scan, range(1, 1025)):
                if quit_flag.is_set():
                    break
                if port:
                    print(f"  [+] Port {port} is OPEN")
                    open_ports.append(port)

        quit_flag.set()
        print(f"\n[*] Done. {len(open_ports)} open port(s) found.")