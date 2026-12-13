"""
utils.py - Error Detection & Error Injection Algorithms + TCP Framing Helpers
Data Communications Project: IoT Sensor Network Error Detection & Wireshark Analysis

Assigned Error Detection Methods:
  1. 2D Parity (Row & Column Even Parity over N x 8 bit matrix)
  2. CRC-16 (CRC-16-CCITT, Polynomial 0x1021, Init 0xFFFF)
  3. Hamming Code (Hamming(12,8) per byte: 8 data bits + 4 parity bits)

Assigned Error Injection Methods:
  0. No Error (Clean transmission)
  1. Character Substitution (Replaces 1 random character with a different printable ASCII char)
  2. Character Insertion (Inserts 1 random printable ASCII char at a random position)
  3. Multiple Bit Flips (Flips k independent bits across the payload without breaking framing)

Encoding note: the whole project works on Latin-1 (ISO-8859-1) bytes, i.e. one
character == one byte. Characters outside Latin-1 (e.g. Turkish 'İ', 'ş', 'ğ')
cannot be represented; use find_non_latin1() to validate user input beforehand.
"""

import random
import socket
from typing import Tuple, List, Dict, Any, Optional

# Network Configuration
HOST = "127.0.0.1"
SERVER_PORT = 5001      # Client 1 -> Server TCP Port
MONITOR_PORT = 5002     # Server -> Client 2 TCP Port

# Printable ASCII pool excluding delimiter '|' (124) and newline/carriage return
SAFE_PRINTABLE_CHARS = [
    chr(c) for c in range(32, 127) if chr(c) not in ("|", "\n", "\r")
]

# Bytes that would break the newline-delimited TCP framing
_FRAMING_BYTES = (0x0A, 0x0D)


# ==============================================================================
# 1. TCP FRAMING & PACKET PARSING HELPERS
# ==============================================================================

def find_non_latin1(text: str) -> int:
    """
    Returns the index of the first character that cannot be encoded as Latin-1,
    or -1 if the whole string is valid. Use this to validate user input.
    """
    for i, ch in enumerate(text):
        if ord(ch) > 255:
            return i
    return -1


def send_line(sock: socket.socket, message: str) -> None:
    """Sends a Latin-1 message terminated with a single newline delimiter."""
    clean_msg = message.replace("\r", "").replace("\n", "") + "\n"
    sock.sendall(clean_msg.encode("latin-1"))


def recv_line(sock: socket.socket, max_bytes: int = 65536) -> str:
    """
    Reads from a TCP socket byte-by-byte until '\\n' is encountered.
    Prevents TCP stream coalescing and partial recv() bugs.
    Returns the (possibly partial) text on clean EOF, and raises ValueError if
    max_bytes is reached without a newline terminator.
    """
    buffer = bytearray()
    while True:
        if len(buffer) >= max_bytes:
            raise ValueError(f"Line exceeds {max_bytes} bytes without a newline terminator")
        chunk = sock.recv(1)
        if not chunk:
            break
        if chunk == b"\n":
            break
        buffer.extend(chunk)
    return buffer.decode("latin-1")


def build_packet(sensor_id: str, data: str) -> str:
    """
    Computes control information for all 3 assigned error detection algorithms
    and formats the combined packet:
      SENSOR_ID|DATA|2DPARITY:<val>;CRC16:<val>;HAMMING:<val>
    Raises UnicodeEncodeError if data contains non-Latin-1 characters.
    """
    parity_2d = compute_2d_parity(data)
    crc16 = compute_crc16(data)
    hamming = compute_hamming(data)
    control_section = f"2DPARITY:{parity_2d};CRC16:{crc16};HAMMING:{hamming}"
    return f"{sensor_id}|{data}|{control_section}"


def parse_packet(packet: str) -> Tuple[str, str, Dict[str, str]]:
    """
    Safely parses SENSOR_ID|DATA|CONTROL_INFO using first and last '|' positions.
    Using find('|') and rfind('|') ensures that even if error injection introduces
    a '|' character inside DATA, parsing will NOT break.
    """
    first_pipe = packet.find("|")
    last_pipe = packet.rfind("|")
    if first_pipe == -1 or last_pipe == -1 or first_pipe == last_pipe:
        raise ValueError(f"Malformed packet structure: {packet!r}")

    sensor_id = packet[:first_pipe]
    data = packet[first_pipe + 1 : last_pipe]
    control_raw = packet[last_pipe + 1 :]

    controls: Dict[str, str] = {}
    for item in control_raw.split(";"):
        if ":" in item:
            k, v = item.split(":", 1)
            controls[k.strip()] = v.strip()

    return sensor_id, data, controls


# ==============================================================================
# 2. ERROR DETECTION ALGORITHMS (SENDER & RECEIVER)
# ==============================================================================

def _str_to_bit_matrix(data: str) -> List[List[int]]:
    """Converts a string (latin-1) into an N x 8 bit matrix (1 row per byte)."""
    raw_bytes = data.encode("latin-1")
    matrix: List[List[int]] = []
    for b in raw_bytes:
        row = [(b >> (7 - bit_idx)) & 1 for bit_idx in range(8)]
        matrix.append(row)
    return matrix


# --- Method 1: 2D Parity (Even Parity) ---

def compute_2d_parity(data: str) -> str:
    """
    Computes 2D Even Parity over an N x 8 bit matrix.
    Returns '<row_parities>_<col_parities>' as binary strings.
    """
    matrix = _str_to_bit_matrix(data)
    if not matrix:
        return "_00000000"

    row_parities = "".join(str(sum(row) % 2) for row in matrix)
    col_parities = "".join(
        str(sum(matrix[r][c] for r in range(len(matrix))) % 2)
        for c in range(8)
    )
    return f"{row_parities}_{col_parities}"


def verify_2d_parity(data: str, received_control: str) -> Tuple[bool, str]:
    """
    Verifies 2D Parity on the receiver side.
    Returns (is_ok, detail_message).
    """
    if "_" not in received_control:
        return False, "Invalid 2D Parity control format"

    exp_rows, exp_cols = received_control.split("_", 1)
    actual_control = compute_2d_parity(data)
    act_rows, act_cols = actual_control.split("_", 1)

    if len(act_rows) != len(exp_rows):
        return (
            False,
            f"Frame/matrix row mismatch (expected {len(exp_rows)} rows, got {len(act_rows)} rows)",
        )

    row_diffs = [i for i, (a, b) in enumerate(zip(act_rows, exp_rows)) if a != b]
    col_diffs = [j for j, (a, b) in enumerate(zip(act_cols, exp_cols)) if a != b]

    if not row_diffs and not col_diffs:
        return True, "Row & column parity bits match"

    return (
        False,
        f"Parity mismatch at row(s) {row_diffs} and col(s) {col_diffs}",
    )


# --- Method 2: CRC-16-CCITT ---

def compute_crc16(data: str, poly: int = 0x1021, init: int = 0xFFFF) -> str:
    """
    Computes 16-bit Cyclic Redundancy Check (CRC-16-CCITT) bit-by-bit.
    Returns 4-character uppercase hexadecimal string.
    """
    crc = init
    for byte in data.encode("latin-1"):
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ poly) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return f"{crc:04X}"


def verify_crc16(data: str, received_control: str) -> Tuple[bool, str]:
    """
    Verifies CRC-16 on the receiver side.
    Returns (is_ok, detail_message).
    """
    calculated_crc = compute_crc16(data)
    if calculated_crc.upper() == received_control.upper():
        return True, f"CRC match ({calculated_crc})"
    return (
        False,
        f"CRC mismatch (expected {received_control.upper()}, calculated {calculated_crc})",
    )


# --- Method 3: Hamming(12,8) Code ---
# Codeword positions (1-indexed, 1 to 12):
#   1: p1 (covers 1, 3, 5, 7, 9, 11)
#   2: p2 (covers 2, 3, 6, 7, 10, 11)
#   3: d1 (MSB of byte)
#   4: p4 (covers 4, 5, 6, 7, 12)
#   5: d2
#   6: d3
#   7: d4
#   8: p8 (covers 8, 9, 10, 11, 12)
#   9: d5
#  10: d6
#  11: d7
#  12: d8 (LSB of byte)

_DATA_POSITIONS = [3, 5, 6, 7, 9, 10, 11, 12]
_PARITY_POSITIONS = [1, 2, 4, 8]


def _encode_byte_hamming12_8(byte_val: int) -> str:
    """Computes the 4 even-parity check bits (p1, p2, p4, p8) for an 8-bit byte."""
    cw = [0] * 13  # 1-indexed 1..12
    for bit_idx, pos in enumerate(_DATA_POSITIONS):
        cw[pos] = (byte_val >> (7 - bit_idx)) & 1

    for p_pos in _PARITY_POSITIONS:
        parity = 0
        for pos in range(1, 13):
            if pos != p_pos and (pos & p_pos):
                parity ^= cw[pos]
        cw[p_pos] = parity

    return "".join(str(cw[p]) for p in _PARITY_POSITIONS)


def compute_hamming(data: str) -> str:
    """
    Generates Hamming(12,8) parity control bits for every byte in data.
    Each byte produces 4 parity bits (1 hex digit), keeping packets compact and readable.
    """
    hex_nibbles = []
    for byte in data.encode("latin-1"):
        p_bits = _encode_byte_hamming12_8(byte)
        hex_nibbles.append(f"{int(p_bits, 2):X}")
    return "".join(hex_nibbles)


def verify_and_correct_hamming(
    data: str, received_control: str, crc_control: Optional[str] = None
) -> Dict[str, Any]:
    """
    Performs both Error Detection and Single-Bit Error Correction using Hamming(12,8).
    Returns a structured dictionary with separate detection and correction statuses
    as strictly required by the assignment specification.

    Hamming(12,8) is a SEC code: if >= 2 bits flip inside the same byte it may
    "correct" to a wrong value (miscorrection), and some 3-bit patterns inside one
    byte have syndrome 0 and go completely undetected. If crc_control (the received
    CRC-16 value) is supplied, a candidate correction is cross-checked against it so
    that a miscorrection is reported as such instead of as a successful correction.
    """
    raw_bytes = data.encode("latin-1")
    expected_byte_count = len(received_control)
    actual_byte_count = len(raw_bytes)

    # Case 1: Length / frame mismatch (e.g., Character Insertion or Deletion)
    if actual_byte_count != expected_byte_count:
        return {
            "detected": True,
            "status": "ERROR DETECTED",
            "detection_detail": (
                f"Block count mismatch (expected {expected_byte_count} blocks, "
                f"received {actual_byte_count} blocks)"
            ),
            "correction_status": "CANNOT CORRECT",
            "correction_detail": (
                "Frame alignment shifted due to character insertion/deletion; "
                "Hamming block boundaries are invalid."
            ),
            "corrected_data": None,
        }

    error_blocks = []
    uncorrectable_blocks = []
    corrected_bytes = bytearray()

    for idx, (byte_val, hex_char) in enumerate(zip(raw_bytes, received_control)):
        try:
            p_val = int(hex_char, 16)
        except ValueError:
            return {
                "detected": True,
                "status": "ERROR DETECTED",
                "detection_detail": "Corrupted Hamming control metadata",
                "correction_status": "CANNOT CORRECT",
                "correction_detail": "Invalid parity nibble",
                "corrected_data": None,
            }

        # Reconstruct 12-bit codeword from received byte + transmitted parity bits
        cw = [0] * 13
        for p_idx, p_pos in enumerate(_PARITY_POSITIONS):
            cw[p_pos] = (p_val >> (3 - p_idx)) & 1
        for bit_idx, pos in enumerate(_DATA_POSITIONS):
            cw[pos] = (byte_val >> (7 - bit_idx)) & 1

        # Compute 4-bit syndrome
        syndrome = 0
        for p_pos in _PARITY_POSITIONS:
            check = 0
            for pos in range(1, 13):
                if pos & p_pos:
                    check ^= cw[pos]
            if check != 0:
                syndrome |= p_pos

        if syndrome == 0:
            corrected_bytes.append(byte_val)
        else:
            error_blocks.append((idx, syndrome))
            if 1 <= syndrome <= 12:
                # Attempt single-bit correction
                cw[syndrome] ^= 1
                reconstructed = 0
                for bit_idx, pos in enumerate(_DATA_POSITIONS):
                    reconstructed |= cw[pos] << (7 - bit_idx)
                corrected_bytes.append(reconstructed)
            else:
                # Syndrome 13, 14, or 15 proves >= 2 bits flipped in this codeword
                uncorrectable_blocks.append((idx, syndrome))
                corrected_bytes.append(byte_val)

    # Case 2: No errors detected in any block
    if not error_blocks:
        return {
            "detected": False,
            "status": "DATA OK",
            "detection_detail": "All Hamming syndromes equal 0",
            "correction_status": "NO CORRECTION NEEDED",
            "correction_detail": "Data is intact",
            "corrected_data": data,
        }

    # Case 3: Errors detected
    corrected_str = corrected_bytes.decode("latin-1")
    block_summary = ", ".join(f"byte[{i}](S={s})" for i, s in error_blocks)
    corrected_out: Optional[str] = corrected_str

    if uncorrectable_blocks:
        corr_status = "CORRECTION FAILED (MULTI-BIT)"
        corr_detail = (
            f"Syndrome > 12 detected in {len(uncorrectable_blocks)} block(s); "
            "multi-bit error within a single byte cannot be corrected."
        )
        corrected_out = None
    elif crc_control is None:
        corr_status = "1-BIT CORRECTION APPLIED"
        corr_detail = (
            f"Candidate output: {corrected_str!r} "
            "(Exact recovery if <=1 bit flipped per byte; miscorrects if >=2 bits flipped in same byte)"
        )
    elif compute_crc16(corrected_str).upper() == crc_control.upper():
        corr_status = "1-BIT CORRECTION VERIFIED"
        corr_detail = (
            f"Recovered {corrected_str!r}; CRC-16 of the recovered data matches "
            f"the transmitted CRC ({crc_control.upper()})."
        )
    else:
        corr_status = "MISCORRECTION SUSPECTED"
        corr_detail = (
            f"Candidate {corrected_str!r} fails the CRC-16 cross-check; >= 2 bits were "
            "most likely flipped in the same byte, so Hamming mis-corrected. "
            "Recovered data is NOT trustworthy."
        )
        corrected_out = None

    return {
        "detected": True,
        "status": "ERROR DETECTED",
        "detection_detail": f"Non-zero syndrome in {len(error_blocks)} block(s): {block_summary}",
        "correction_status": corr_status,
        "correction_detail": corr_detail,
        "corrected_data": corrected_out,
    }


# ==============================================================================
# 3. ERROR INJECTION ALGORITHMS (SERVER / GATEWAY)
# ==============================================================================

def _validate_injected_char(ch: str, param: str) -> None:
    """Rejects characters that cannot be carried safely in a Latin-1 line-framed packet."""
    if len(ch) != 1:
        raise ValueError(f"{param} must be exactly one character, got {ch!r}")
    if ord(ch) > 255:
        raise ValueError(f"{param} {ch!r} is not representable in Latin-1")
    if ord(ch) in _FRAMING_BYTES:
        raise ValueError(f"{param} must not be a newline/carriage-return (breaks TCP framing)")


def inject_no_error(data: str) -> Tuple[str, str]:
    """Mode 0: Forwards data without any modification."""
    return data, "No Error (Clean Transmission)"


def inject_char_substitution(data: str, index: int = None, new_char: str = None) -> Tuple[str, str]:
    """
    Mode 1: Replaces a single character in DATA with a different printable character.
    Raises ValueError for an out-of-range index, an unsafe new_char, or a no-op replacement.
    """
    if not data:
        return data, "Character Substitution skipped (empty data)"

    if index is not None and not 0 <= index < len(data):
        raise ValueError(f"index {index} out of range for data of length {len(data)}")
    if new_char is not None:
        _validate_injected_char(new_char, "new_char")

    idx = index if index is not None else random.randrange(len(data))
    orig_char = data[idx]
    if new_char is not None and new_char == orig_char:
        raise ValueError(f"new_char {new_char!r} equals the original character; nothing would change")

    candidates = [c for c in SAFE_PRINTABLE_CHARS if c != orig_char]
    replacement = new_char if new_char is not None else random.choice(candidates)

    corrupted = data[:idx] + replacement + data[idx + 1 :]
    desc = f"Character Substitution at index {idx}: '{orig_char}' -> '{replacement}'"
    return corrupted, desc


def inject_char_insertion(data: str, index: int = None, insert_char: str = None) -> Tuple[str, str]:
    """
    Mode 2: Inserts an extra character into DATA, increasing byte length by +1.
    Raises ValueError for an out-of-range index or an unsafe insert_char.
    """
    if index is not None and not 0 <= index <= len(data):
        raise ValueError(f"index {index} out of range for insertion into data of length {len(data)}")
    if insert_char is not None:
        _validate_injected_char(insert_char, "insert_char")

    idx = index if index is not None else random.randint(0, len(data))
    added = insert_char if insert_char is not None else random.choice(SAFE_PRINTABLE_CHARS)

    corrupted = data[:idx] + added + data[idx:]
    desc = f"Character Insertion at index {idx}: inserted '{added}' (length {len(data)} -> {len(corrupted)})"
    return corrupted, desc


def inject_multiple_bit_flips(data: str, num_flips: int = 3, bit_positions: List[int] = None) -> Tuple[str, str]:
    """
    Mode 3: Flips k independent bits across the bitstream of DATA.
    Random mode ensures flipped bytes do not become \\n (0x0A) or \\r (0x0D) so TCP line
    framing remains intact. Explicit bit_positions (bit 0 = MSB of byte 0) are validated
    with the same rule: ValueError is raised for out-of-range or duplicate positions and
    for any flip that would produce a newline/carriage-return byte.
    """
    if not data:
        return data, "Multiple Bit Flips skipped (empty data)"

    raw = bytearray(data.encode("latin-1"))
    total_bits = len(raw) * 8
    k = min(num_flips, total_bits)

    if bit_positions is not None:
        chosen_positions = list(bit_positions)
        if len(set(chosen_positions)) != len(chosen_positions):
            raise ValueError("bit_positions contains duplicates (a repeated flip would cancel itself)")
        for bit_pos in chosen_positions:
            if not 0 <= bit_pos < total_bits:
                raise ValueError(f"bit position {bit_pos} out of range (0..{total_bits - 1})")
        flipped = bytearray(raw)
        for bit_pos in chosen_positions:
            byte_i, bit_i = divmod(bit_pos, 8)
            flipped[byte_i] ^= 1 << (7 - bit_i)
        for byte_i in {p // 8 for p in chosen_positions}:
            if flipped[byte_i] in _FRAMING_BYTES:
                raise ValueError(
                    f"flipping the requested bits would turn byte[{byte_i}] into a "
                    "newline/carriage-return and break TCP framing"
                )
        raw = flipped
    else:
        chosen_positions = []
        attempts = 0
        while len(chosen_positions) < k and attempts < 500:
            attempts += 1
            candidate_pos = random.randrange(total_bits)
            if candidate_pos in chosen_positions:
                continue
            byte_i, bit_i = divmod(candidate_pos, 8)
            test_byte = raw[byte_i] ^ (1 << (7 - bit_i))
            # Prevent accidental newline/carriage-return injection that would split TCP frame
            if test_byte in _FRAMING_BYTES:
                continue
            raw[byte_i] = test_byte
            chosen_positions.append(candidate_pos)

    corrupted = raw.decode("latin-1")
    pos_details = [f"byte[{p // 8}]:bit[{7 - (p % 8)}]" for p in chosen_positions]
    desc = f"Multiple Bit Flips ({len(chosen_positions)} bits flipped at {', '.join(pos_details)})"
    return corrupted, desc
