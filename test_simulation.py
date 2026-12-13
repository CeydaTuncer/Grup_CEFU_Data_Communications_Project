"""
test_simulation.py - Automated Unit & End-to-End Socket Verification Suite
Verifies all error detection & injection functions, edge cases (including '|' injection,
rectangular 4-bit flip blind spots, Hamming zero-syndrome / miscorrection blind spots,
Latin-1 input validation, injector argument validation, framing safety), and live TCP
socket communication across Client 1 -> Server -> Client 2.
"""

import random
import socket
import threading
import time
import utils
from client1 import validate_sensor_data
from client2 import display_verification_report


def _expect_value_error(func, *args, **kwargs):
    try:
        func(*args, **kwargs)
    except ValueError:
        return
    raise AssertionError(f"{func.__name__}{args}{kwargs} should have raised ValueError")


def run_unit_tests():
    sample = "TEMP=28.5;HUM=65;AIR=42"
    pkt = utils.build_packet("SENSOR01", sample)
    sid, data, ctrls = utils.parse_packet(pkt)
    assert sid == "SENSOR01"
    assert data == sample

    # 1. No Error
    clean, _ = utils.inject_no_error(sample)
    assert utils.verify_2d_parity(clean, ctrls["2DPARITY"])[0] is True
    assert utils.verify_crc16(clean, ctrls["CRC16"])[0] is True
    assert utils.verify_and_correct_hamming(clean, ctrls["HAMMING"])["detected"] is False

    # 2. Single-bit flip -> Hamming MUST detect AND perfectly recover original string
    single_flip, _ = utils.inject_multiple_bit_flips(sample, num_flips=1, bit_positions=[10])
    ham_single = utils.verify_and_correct_hamming(single_flip, ctrls["HAMMING"])
    assert ham_single["detected"] is True
    assert ham_single["corrected_data"] == sample
    # ...and with the CRC cross-check the correction is reported as VERIFIED
    ham_single_v = utils.verify_and_correct_hamming(single_flip, ctrls["HAMMING"], ctrls["CRC16"])
    assert ham_single_v["correction_status"] == "1-BIT CORRECTION VERIFIED"
    assert ham_single_v["corrected_data"] == sample

    # 2b. EVERY possible single-bit error (all 184 bit positions) is detected and corrected
    #     (positions whose flip would create '\n'/'\r', e.g. 'M' -> '\r', are refused by the
    #     injector on purpose, because they would break the TCP line framing)
    tested = 0
    for pos in range(len(sample) * 8):
        try:
            flipped, _ = utils.inject_multiple_bit_flips(sample, num_flips=1, bit_positions=[pos])
        except ValueError:
            continue
        res = utils.verify_and_correct_hamming(flipped, ctrls["HAMMING"], ctrls["CRC16"])
        assert res["detected"] is True and res["corrected_data"] == sample, f"bit {pos}"
        tested += 1
    assert tested == len(sample) * 8 - sample.count("M")

    # 3. Character Substitution (including injecting '|' delimiter to test parser resilience!)
    sub_pipe, _ = utils.inject_char_substitution(sample, index=5, new_char="|")
    corrupted_pkt = f"{sid}|{sub_pipe}|2DPARITY:{ctrls['2DPARITY']};CRC16:{ctrls['CRC16']};HAMMING:{ctrls['HAMMING']}"
    p_sid, p_data, p_ctrls = utils.parse_packet(corrupted_pkt)
    assert p_data == sub_pipe
    assert utils.verify_crc16(p_data, p_ctrls["CRC16"])[0] is False

    # 4. Character Insertion -> Length changes (+1 byte)
    ins, _ = utils.inject_char_insertion(sample, index=4, insert_char="X")
    assert utils.verify_2d_parity(ins, ctrls["2DPARITY"])[0] is False
    assert utils.verify_crc16(ins, ctrls["CRC16"])[0] is False
    ham_ins = utils.verify_and_correct_hamming(ins, ctrls["HAMMING"])
    assert ham_ins["detected"] is True
    assert ham_ins["correction_status"] == "CANNOT CORRECT"

    # 5. Multiple Bit Flips (3 bits).
    # 5a. Fixed positions in 3 different bytes: all three methods detect, Hamming corrects fully.
    mbf, _ = utils.inject_multiple_bit_flips(sample, num_flips=3, bit_positions=[2, 19, 45])
    assert utils.verify_2d_parity(mbf, ctrls["2DPARITY"])[0] is False
    assert utils.verify_crc16(mbf, ctrls["CRC16"])[0] is False
    ham_mbf = utils.verify_and_correct_hamming(mbf, ctrls["HAMMING"], ctrls["CRC16"])
    assert ham_mbf["detected"] is True
    assert ham_mbf["correction_status"] == "1-BIT CORRECTION VERIFIED"
    assert ham_mbf["corrected_data"] == sample
    # 5b. Random positions: 2D Parity (odd #flips) and CRC-16 (HD=4) are GUARANTEED to detect
    #     3-bit errors. Hamming is deliberately NOT asserted here, because 3 flips inside one
    #     byte can have syndrome 0 (see test 7), which would make a random test flaky.
    for _ in range(2000):
        rnd, _ = utils.inject_multiple_bit_flips(sample, num_flips=3)
        assert "\n" not in rnd and "\r" not in rnd
        assert utils.verify_2d_parity(rnd, ctrls["2DPARITY"])[0] is False
        assert utils.verify_crc16(rnd, ctrls["CRC16"])[0] is False

    # 6. Rectangular 4-bit flip edge case -> Demonstrates 2D Parity mathematical limitation!
    # Flip bit 0 and bit 1 in row 0 AND row 1 -> row and column parities cancel out!
    rect_flips, _ = utils.inject_multiple_bit_flips(sample, num_flips=4, bit_positions=[0, 1, 8, 9])
    p2d_rect_ok, _ = utils.verify_2d_parity(rect_flips, ctrls["2DPARITY"])
    crc_rect_ok, _ = utils.verify_crc16(rect_flips, ctrls["CRC16"])
    assert p2d_rect_ok is True   # 2D Parity misses rectangular 4-bit pattern!
    assert crc_rect_ok is False  # CRC-16 catches it!

    # 7. Hamming blind spot: 3 flips in ONE byte at data bits whose codeword positions XOR to 0
    #    (here d1,d2,d3 = positions 3,5,6) -> syndrome 0 -> Hamming says DATA OK, CRC/2D catch it.
    blind, _ = utils.inject_multiple_bit_flips(sample, num_flips=3, bit_positions=[0, 1, 2])
    assert utils.verify_and_correct_hamming(blind, ctrls["HAMMING"])["detected"] is False
    assert utils.verify_crc16(blind, ctrls["CRC16"])[0] is False
    assert utils.verify_2d_parity(blind, ctrls["2DPARITY"])[0] is False

    # 8. Hamming miscorrection: 2 flips in one byte -> SEC code "corrects" to a wrong value.
    #    Without the CRC it is indistinguishable from a good correction; with the CRC it is exposed.
    two_in_byte, _ = utils.inject_multiple_bit_flips(sample, num_flips=2, bit_positions=[0, 1])
    no_crc = utils.verify_and_correct_hamming(two_in_byte, ctrls["HAMMING"])
    assert no_crc["correction_status"] == "1-BIT CORRECTION APPLIED"
    assert no_crc["corrected_data"] != sample                      # silently wrong!
    with_crc = utils.verify_and_correct_hamming(two_in_byte, ctrls["HAMMING"], ctrls["CRC16"])
    assert with_crc["correction_status"] == "MISCORRECTION SUSPECTED"
    assert with_crc["corrected_data"] is None

    # 9. Latin-1 validation (Turkish characters used to crash Client 1)
    assert utils.find_non_latin1(sample) == -1
    assert utils.find_non_latin1("SEHIR=İzmir") == 6
    assert validate_sensor_data("TEMP=28.5;YER=Ankara") is True
    assert validate_sensor_data("YER=Ankara şehri") is False
    try:
        utils.build_packet("SENSOR01", "İzmir")
        raise AssertionError("build_packet should reject non-Latin-1 data")
    except UnicodeEncodeError:
        pass

    # 10. Injector argument validation (used to be raw IndexError or silent framing corruption)
    _expect_value_error(utils.inject_char_substitution, sample, index=99)
    _expect_value_error(utils.inject_char_substitution, sample, index=-1)
    _expect_value_error(utils.inject_char_substitution, sample, index=0, new_char="T")   # no-op
    _expect_value_error(utils.inject_char_substitution, sample, index=0, new_char="\n")
    _expect_value_error(utils.inject_char_insertion, sample, index=99)
    _expect_value_error(utils.inject_char_insertion, sample, index=0, insert_char="\r")
    _expect_value_error(utils.inject_char_insertion, sample, index=0, insert_char="ab")
    _expect_value_error(utils.inject_multiple_bit_flips, sample, bit_positions=[999])
    _expect_value_error(utils.inject_multiple_bit_flips, sample, bit_positions=[3, 3])
    _expect_value_error(utils.inject_multiple_bit_flips, "M", bit_positions=[1])  # 'M'^0x40 == '\r'
    _expect_value_error(utils.inject_multiple_bit_flips, "J", bit_positions=[1])  # 'J'^0x40 == '\n'

    # 11. recv_line must not silently return a truncated line
    a, b = socket.socketpair()
    with a, b:
        a.sendall(b"X" * 100)
        _expect_value_error(utils.recv_line, b, max_bytes=10)
    a, b = socket.socketpair()
    with a, b:
        utils.send_line(a, "hello")
        assert utils.recv_line(b) == "hello"

    print("[PASS] All 11 core unit & edge-case tests passed successfully!")


def run_live_socket_demo():
    """Spins up Client 2 and Server in background threads and runs all 4 scenarios over TCP."""
    test_port_srv = 15001
    test_port_mon = 15002
    results = []

    def mock_client2():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", test_port_mon))
            s.listen(5)
            for _ in range(4):
                conn, _ = s.accept()
                with conn:
                    pkt = utils.recv_line(conn)
                    sid, rdata, ctrls = utils.parse_packet(pkt)
                    display_verification_report(sid, rdata, ctrls)
                    results.append((rdata, ctrls))
                    utils.send_line(conn, "VERIFIED")

    def mock_server():
        modes = ["0", "1", "2", "3"]
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", test_port_srv))
            s.listen(5)
            for m in modes:
                conn, _ = s.accept()
                with conn:
                    pkt = utils.recv_line(conn)
                    sid, cdata, _ = utils.parse_packet(pkt)
                    ctrl_str = pkt[pkt.rfind("|") + 1 :]
                    if m == "0":
                        fdata, desc = utils.inject_no_error(cdata)
                    elif m == "1":
                        fdata, desc = utils.inject_char_substitution(cdata, index=14, new_char="8")
                    elif m == "2":
                        fdata, desc = utils.inject_char_insertion(cdata, index=10, insert_char="#")
                    else:
                        fdata, desc = utils.inject_multiple_bit_flips(cdata, num_flips=3, bit_positions=[2, 19, 45])
                    print(f"\n[SERVER LOG] Mode {m} -> {desc}")
                    utils.send_line(conn, f"OK|{desc}")

                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as out_s:
                    out_s.connect(("127.0.0.1", test_port_mon))
                    utils.send_line(out_s, f"{sid}|{fdata}|{ctrl_str}")
                    utils.recv_line(out_s)

    t2 = threading.Thread(target=mock_client2, daemon=True)
    ts = threading.Thread(target=mock_server, daemon=True)
    t2.start()
    ts.start()
    time.sleep(0.2)

    sample = "TEMP=28.5;HUM=65;AIR=42"
    for _ in range(4):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as c1:
            c1.connect(("127.0.0.1", test_port_srv))
            utils.send_line(c1, utils.build_packet("SENSOR01", sample))
            utils.recv_line(c1)

    t2.join(timeout=5)
    ts.join(timeout=5)
    assert len(results) == 4
    print("\n[PASS] Live 3-tier TCP socket simulation completed across all 4 scenarios!")


if __name__ == "__main__":
    random.seed()
    run_unit_tests()
    run_live_socket_demo()
