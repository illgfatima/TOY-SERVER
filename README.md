# TOY-SERVER
A tiny, intentionally vulnerable TCP server that listens on 127.0.0.1:9999, parses a tiny length header, and intentionally crashes if it sees the magic string CRASHME. It’s made for safe local testing and fuzzing practice only.
# run this on lab VM: python3 toy_server.py
import socket

def handle(conn):
    data = conn.recv(4096)
    # intentionally naive processing (do NOT use in production)
    if b'CRASHME' in data:
        raise Exception("crash triggered")
    # simulate parse of length header
    try:
        length = int(data[:2].decode(errors='ignore'))
        payload = data[2:2+length]
        conn.send(b"OK:"+payload)
    except:
        conn.send(b"ERR")

with socket.socket() as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.1', 9999))
    s.listen(1)
    print("toy server listening on 9999")
    while True:
        conn, _ = s.accept()
        try:
            handle(conn)
        except Exception as e:
            print("SERVER CRASH:", e)
        finally:
            conn.close()
