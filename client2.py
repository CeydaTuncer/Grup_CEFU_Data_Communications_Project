"""
client2.py - IoT Monitoring Center (Receiver & Verifier)
Receives packets forwarded by the Server over TCP (port 5002), recalculates
2D Parity, CRC-16, and Hamming(12,8), compares them with received control info,
and reports detection (and Hamming correction) results in a clear table.
"""

import socket
import textwrap
from utils import (
    HOST,
    MONITOR_PORT,
    parse_packet,
    send_line,
    recv_line,
    verify_2d_parity,
    verify_crc16,
    verify_and_correct_hamming,
)

REPORT_WIDTH = 78


def _print_row(method: str, status: str, detail: str) -> None:
    """Prints one aligned table row followed by its wrapped technical detail."""
    print(f"  {method:<26} | {status}")
    print(
        textwrap.fill(
            detail,
            width=REPORT_WIDTH,
            initial_indent="      -> ",
            subsequent_indent="         ",
        )
    )


def display_verification_report(sensor_id: str, received_data: str, controls: dict) -> None:
    """Runs all 3 error detection algorithms and prints a comparative report."""
    p2d_ok, p2d_detail = verify_2d_parity(received_data, controls.get("2DPARITY", ""))
    crc_ok, crc_detail = verify_crc16(received_data, controls.get("CRC16", ""))
    # The transmitted CRC lets Hamming cross-check its own correction (miscorrection guard).
    ham_res = verify_and_correct_hamming(
        received_data, controls.get("HAMMING", ""), controls.get("CRC16")
    )

    p2d_status = "DATA OK" if p2d_ok else "DATA CORRUPTED"
    crc_status = "DATA OK" if crc_ok else "DATA CORRUPTED"
    ham_status = ham_res["status"]

    print("\n" + "=" * REPORT_WIDTH)
    print("  CLIENT 2 - MONITORING CENTER INTEGRITY REPORT")
    print("=" * REPORT_WIDTH)
    print(f"  Sensor ID     : {sensor_id}")
    print(f"  Received Data : {received_data!r} (len={len(received_data)} bytes)")
    print("-" * REPORT_WIDTH)
    print(f"  {'Error Detection Method':<26} | Status / Technical Detail")
    print("-" * REPORT_WIDTH)
    _print_row("1. 2D Parity", p2d_status, p2d_detail)
    _print_row("2. CRC-16 (CCITT)", crc_status, crc_detail)
    _print_row("3. Hamming(12,8) Detect", ham_status, ham_res["detection_detail"])
    print("-" * REPORT_WIDTH)
    _print_row("   Hamming Correction", ham_res["correction_status"], ham_res["correction_detail"])

    # Cross-check: every method has zero false positives, so any disagreement means
    # at least one method missed a real error (a blind spot worth pointing out).
    verdicts = {
        "2D Parity": p2d_ok,
        "CRC-16": crc_ok,
        "Hamming": not ham_res["detected"],
    }
    if len(set(verdicts.values())) > 1:
        missed = [name for name, ok in verdicts.items() if ok]
        caught = [name for name, ok in verdicts.items() if not ok]
        print("-" * REPORT_WIDTH)
        print(
            textwrap.fill(
                f"NOTE: {', '.join(missed)} reported no error while {', '.join(caught)} "
                "detected corruption -> undetected-error blind spot of the former.",
                width=REPORT_WIDTH,
                initial_indent="  ",
                subsequent_indent="        ",
            )
        )
    print("=" * REPORT_WIDTH)


def main() -> None:
    print("=" * REPORT_WIDTH)
    print("  CLIENT 2: IoT MONITORING CENTER")
    print("  Listening for forwarded packets from Server...")
    print("=" * REPORT_WIDTH)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as mon_sock:
        mon_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        mon_sock.bind((HOST, MONITOR_PORT))
        mon_sock.listen(5)
        # Short accept() timeout so Ctrl+C is honoured promptly (notably on Windows).
        mon_sock.settimeout(1.0)
        print(f"[CLIENT 2] Listening on {HOST}:{MONITOR_PORT}...")

        while True:
            try:
                try:
                    conn, addr = mon_sock.accept()
                except socket.timeout:
                    continue

                with conn:
                    # Accepted sockets must not inherit the 1 s accept() timeout.
                    conn.settimeout(30.0)
                    print(f"\n[SERVER -> CLIENT 2] Connection accepted from {addr}")
                    raw_packet = recv_line(conn)
                    if not raw_packet:
                        continue

                    sensor_id, received_data, controls = parse_packet(raw_packet)
                    display_verification_report(sensor_id, received_data, controls)
                    send_line(conn, "VERIFIED")

            except KeyboardInterrupt:
                print("\n[CLIENT 2] Shutting down.")
                break
            except Exception as exc:
                print(f"[ERROR] Client 2 error: {exc}")


if __name__ == "__main__":
    main()
