"""
server.py - IoT Gateway & Controlled Data Corruptor
Receives packets from Client 1 over TCP (port 5001), injects controlled errors into the
DATA field only (preserving original control metadata), and forwards to Client 2 (port 5002).
"""

import socket
import time
from utils import (
    HOST,
    SERVER_PORT,
    MONITOR_PORT,
    parse_packet,
    send_line,
    recv_line,
    inject_no_error,
    inject_char_substitution,
    inject_char_insertion,
    inject_multiple_bit_flips,
)


def apply_selected_corruption(data: str, mode: str):
    """Applies the chosen error injection mode to DATA."""
    if mode == "0":
        return inject_no_error(data)
    elif mode == "1":
        return inject_char_substitution(data)
    elif mode == "2":
        return inject_char_insertion(data)
    elif mode == "3":
        return inject_multiple_bit_flips(data, num_flips=3)
    else:
        return inject_no_error(data)


def forward_to_client2(forwarded_packet: str) -> bool:
    """Forwards the packet to Client 2 (Monitoring Center) over a separate TCP connection."""
    for attempt in range(3):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as out_sock:
                out_sock.settimeout(10.0)
                out_sock.connect((HOST, MONITOR_PORT))
                print(f"[SERVER -> CLIENT 2] Connected from {out_sock.getsockname()} to {HOST}:{MONITOR_PORT}")
                send_line(out_sock, forwarded_packet)
                ack = recv_line(out_sock)
                print(f"[SERVER -> CLIENT 2] Client 2 ACK: {ack}")
                return True
        except ConnectionRefusedError:
            print(f"[WARN] Client 2 not listening on {MONITOR_PORT} (attempt {attempt + 1}/3)...")
            time.sleep(1.0)
        except Exception as exc:
            print(f"[ERROR] Forwarding to Client 2 failed: {exc}")
            return False
    print("[ERROR] Could not reach Client 2. Ensure client2.py is running!")
    return False


def main() -> None:
    print("=" * 72)
    print("  SERVER: IoT GATEWAY & ERROR INJECTOR")
    print("  Error Injection Pool: No Error | Char Substitution | Char Insertion | Multi Bit Flips")
    print("=" * 72)
    print("\nSelect Server Operation Mode:")
    print("  [I] Interactive Mode (Choose error type for each incoming packet)")
    print("  [A] Auto-Cycle Mode  (Cycles 0:NoError -> 1:Subst -> 2:Insert -> 3:MultiBitFlip)")
    op_mode = input("Mode [I/A] (default I) > ").strip().upper() or "I"
    cycle_order = ["0", "1", "2", "3"]
    cycle_idx = 0

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv_sock:
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_sock.bind((HOST, SERVER_PORT))
        srv_sock.listen(5)
        # Short accept() timeout so Ctrl+C is honoured promptly (notably on Windows).
        srv_sock.settimeout(1.0)
        print(f"\n[SERVER] Listening for Client 1 on {HOST}:{SERVER_PORT}...")

        while True:
            try:
                try:
                    conn, addr = srv_sock.accept()
                except socket.timeout:
                    continue

                forwarded_packet = None
                with conn:
                    # Accepted sockets must not inherit the 1 s accept() timeout.
                    conn.settimeout(30.0)
                    print("\n" + "=" * 72)
                    print(f"[CLIENT 1 -> SERVER] Connection accepted from {addr}")
                    raw_packet = recv_line(conn)
                    if not raw_packet:
                        print("[SERVER] Empty packet received; closing connection.")
                        continue

                    try:
                        sensor_id, clean_data, _ = parse_packet(raw_packet)
                    except ValueError as exc:
                        print(f"[SERVER] {exc}")
                        send_line(conn, "ERR|Malformed packet")
                        continue

                    last_pipe = raw_packet.rfind("|")
                    original_control_str = raw_packet[last_pipe + 1 :]

                    print(f"[SERVER] Sensor ID     : {sensor_id}")
                    print(f"[SERVER] Original Data : {clean_data!r}")
                    print(f"[SERVER] Control Info  : {original_control_str}")

                    if op_mode == "A":
                        chosen = cycle_order[cycle_idx % len(cycle_order)]
                        cycle_idx += 1
                    else:
                        print("\nChoose Error Injection to apply on DATA:")
                        print("  [0] No Error (Clean forwarding)")
                        print("  [1] Character Substitution")
                        print("  [2] Character Insertion")
                        print("  [3] Multiple Bit Flips (3 random bits)")
                        chosen = input("Injection Choice [0-3] > ").strip()
                        if chosen not in ("0", "1", "2", "3"):
                            print("Invalid choice, defaulting to [0] No Error.")
                            chosen = "0"

                    corrupted_data, operation_log = apply_selected_corruption(clean_data, chosen)
                    forwarded_packet = f"{sensor_id}|{corrupted_data}|{original_control_str}"

                    print(f"[SERVER] Operation     : {operation_log}")
                    # repr() so control characters produced by bit flips cannot garble the terminal
                    print(f"[SERVER] Forwarded Data: {corrupted_data!r}")

                    # Acknowledge Client 1 (a vanished sender must not prevent forwarding)
                    try:
                        send_line(conn, f"OK|{operation_log}")
                    except OSError as exc:
                        print(f"[WARN] Could not ACK Client 1 ({exc}); forwarding anyway.")

                # Forward to Client 2 over separate TCP socket
                if forwarded_packet is not None:
                    forward_to_client2(forwarded_packet)

            except KeyboardInterrupt:
                print("\n[SERVER] Shutting down.")
                break
            except Exception as exc:
                print(f"[ERROR] Server loop error: {exc}")


if __name__ == "__main__":
    main()
