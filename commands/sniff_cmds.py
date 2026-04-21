import os
import shutil
from scapy.all import sniff, Raw, IP, TCP, UDP


class SniffCommands:
    """Mixin providing packet sniffing and logging commands. Requires admin privileges."""

    log_file = "sniff_log.txt"

    def _log_to_file(self, data: str) -> None:
        """Append a line of text to the log file."""
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(data + "\n")

    def _packet_callback(self, packet) -> None:
        """
        Format and log a captured packet.
        Extracts src/dst IP, protocol, and raw payload (if any).
        Output is truncated to terminal width before printing.
        """
        if packet.haslayer(IP):
            src = packet[IP].src
            dst = packet[IP].dst
            proto = "TCP" if packet.haslayer(TCP) else "UDP" if packet.haslayer(UDP) else "IP"
            payload = ""
            if packet.haslayer(Raw):
                payload = packet[Raw].load.decode(errors='ignore').replace('\n', ' ').strip()
            log_entry = f"[{proto:^5}] {src:<15} -> {dst:<15} | {payload}"
            print(log_entry[:shutil.get_terminal_size().columns])
            self._log_to_file(log_entry)

    def do_sniff(self, arg: str) -> None:
        """
        Capture a fixed number of packets and log them.

        Usage: sniff <count>   e.g. sniff 50
        """
        if arg.isdigit():
            count = int(arg)
            print(f"[*] Sniffing {count} packets...")
            sniff(count=count, prn=self._packet_callback, store=0)
        else:
            print("Error: sniff <number>")

    def do_sniffing(self, arg: str) -> None:
        """
        Capture packets continuously until Ctrl+C is pressed.

        Usage: sniffing
        """
        print("[*] Live capture started. Press Ctrl+C to stop.")
        try:
            sniff(prn=self._packet_callback, store=0)
        except KeyboardInterrupt:
            print("\n[*] Capture stopped.")

    def do_dump(self, arg: str) -> None:
        """
        Capture packets and write their full Scapy structure to the log file.

        Usage: dump          (captures 1 packet)
               dump <count>  (captures N packets)
        """
        count = int(arg) if arg.isdigit() else 1

        def dump_logic(pkt) -> None:
            """Write the full packet structure to the log file."""
            self._log_to_file(
                "\n" + "="*30 + " PACKET DUMP " + "="*30 + "\n" + pkt.show(dump=True)
            )

        sniff(count=count, prn=dump_logic)
        print("[+] Done.")

    def do_clear(self, arg: str) -> None:
        """
        Clear all contents of the log file.

        Usage: clear
        """
        open(self.log_file, 'w').close()
        print(f"[*] {self.log_file} cleared.")