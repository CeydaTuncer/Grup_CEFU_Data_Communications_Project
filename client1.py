"""
client1.py - IoT Sensor Node (Transmitter)
Generates sensor readings, computes 2D Parity, CRC-16, and Hamming(12,8) control info,
and transmits formatted packets to the Server (IoT Gateway) over TCP.
"""

import socket
import random
import time
from utils import HOST, SERVER_PORT, build_packet, send_line, recv_line, find_non_latin1

CONNECT_TIMEOUT = 10.0
# In the Server's Interactive Mode the operator may take a while to choose an error
# type before the ACK is sent, so the ACK wait must be much longer than the connect wait.
ACK_TIMEOUT = 120.0


def generate_sensor_data() -> str:
    """Generates realistic IoT environmental sensor readings."""
    temp = round(random.uniform(20.0, 35.0), 1)
    hum = random.randint(40, 80)
    air = random.randint(25, 95)
    return f"TEMP={temp};HUM={hum};AIR={air}"


def validate_sensor_data(sensor_data: str) -> bool:
    """Returns True if the data can be sent (the protocol is Latin-1, 1 char = 1 byte)."""
    bad_idx = find_non_latin1(sensor_data)
    if bad_idx != -1:
        print(
            f"[ERROR] Character {sensor_data[bad_idx]!r} at position {bad_idx} is not supported "
            "(Latin-1 only). Replace it with a plain equivalent, e.g. 'İ'->'I', 'ş'->'s', 'ğ'->'g'."
        )
        return False
    return True


def transmit_packet(sensor_id: str, sensor_data: str) -> None:
    """Establishes a TCP connection to Server, sends one packet, and closes cleanly."""
    if not validate_sensor_data(sensor_data):
        return
    try:
        packet = build_packet(sensor_id, sensor_data)
    except UnicodeEncodeError as exc:
        print(f"[ERROR] Could not encode packet: {exc}")
        return

    print("\n" + "=" * 72)
    print(f"[CLIENT 1 - SENSOR NODE] Connecting to Server {HOST}:{SERVER_PORT}...")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(CONNECT_TIMEOUT)
            sock.connect((HOST, SERVER_PORT))
            sock.settimeout(ACK_TIMEOUT)
            print(f"[CLIENT 1] Connected! Local endpoint: {sock.getsockname()}")
            print(f"[CLIENT 1] Sensor Data : {sensor_data}")
            print(f"[CLIENT 1] Full Packet : {packet}")
            send_line(sock, packet)
            ack = recv_line(sock)
            print(f"[CLIENT 1] Server ACK  : {ack}")
    except ConnectionRefusedError:
        print("[ERROR] Could not connect to Server. Make sure server.py is running first!")
    except socket.timeout:
        print(f"[ERROR] Timed out waiting for the Server (limit {ACK_TIMEOUT:.0f}s).")
    except Exception as exc:
        print(f"[ERROR] Transmission failed: {exc}")


def main() -> None:
    sensor_id = "SENSOR01"
    default_sample = "TEMP=28.5;HUM=65;AIR=42"

    print("=" * 72)
    print("  CLIENT 1: IoT SENSOR NODE (2D Parity | CRC-16 | Hamming(12,8))")
    print("=" * 72)

    while True:
        print("\nSelect an action:")
        print(f"  [1] Send fixed benchmark data ({default_sample})")
        print("  [2] Send random sensor data")
        print("  [3] Enter custom sensor data manually")
        print("  [4] Run 4-packet batch (for testing all 4 Server scenarios in sequence)")
        print("  [0] Exit")

        choice = input("Choice > ").strip()
        if choice == "1":
            transmit_packet(sensor_id, default_sample)
        elif choice == "2":
            transmit_packet(sensor_id, generate_sensor_data())
        elif choice == "3":
            custom = input("Enter sensor data (e.g. TEMP=24.0;HUM=55;AIR=30): ").strip()
            if custom:
                transmit_packet(sensor_id, custom)
        elif choice == "4":
            print(f"\n[BATCH] Sending '{default_sample}' 4 times for the 4 test cases...")
            for i in range(1, 5):
                print(f"\n--- Batch Packet {i}/4 ---")
                transmit_packet(sensor_id, default_sample)
                time.sleep(0.5)
        elif choice == "0":
            print("Exiting Client 1.")
            break
        else:
            print("Invalid option. Please try again.")


if __name__ == "__main__":
    main()
