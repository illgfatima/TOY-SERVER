# TOY-SERVER
A tiny, intentionally vulnerable TCP server that listens on 127.0.0.1:9999, parses a tiny length header, and intentionally crashes if it sees the magic string CRASHME. It’s made for safe local testing and fuzzing practice only.

# metrics_collector.py
# Simple local TCP service for development/testing.
# PURPOSE: educational lab service — accepts short messages with a 2-byte ASCII length header
# and echoes back the payload. Use this locally for fuzzing and input-parsing exercises only.

import socket
import logging
from datetime import datetime

HOST = '127.0.0.1'
PORT = 9999
MAX_READ = 4096

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)

def parse_and_respond(data: bytes) -> bytes:
    """
    Expected format: first 2 bytes -> ASCII decimal length (e.g. b'05'), rest -> payload.
    Replies with '200 OK' style response or '400 BAD' on parse error.
    This function intentionally is simple for teaching parsing & validation.
    """
    if not data:
        return b'400 BAD: empty\n'
    # benign sanity check: only printable first two bytes accepted
    header = data[:2]
    if not all(32 <= b < 127 for b in header):
        return b'400 BAD: invalid header\n'
    try:
        length = int(header.decode('ascii', errors='strict'))
    except Exception:
        return b'400 BAD: header not int\n'
    payload = data[2:2+length]
    # echo back payload length and content for visibility
    return b'200 OK: len=' + str(len(payload)).encode() + b' payload=' + payload + b'\n'

def handle_connection(conn: socket.socket, addr):
    logging.info("conn from %s", addr)
    try:
        data = conn.recv(MAX_READ)
        resp = parse_and_respond(data)
        # intentionally never crash; we log exceptional inputs for analysis
        if b'CRASHME' in data:
            logging.warning("suspicious marker seen from %s", addr)
        conn.sendall(resp)
    except Exception as e:
        logging.exception("error handling conn from %s: %s", addr, e)
    finally:
        conn.close()
        logging.info("closed %s", addr)

def run_server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR
