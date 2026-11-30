#!/usr/bin/env python3
# legitimate local development server - bind/listen, never connects outward
import socket, subprocess, threading

def serve():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 8080))
    srv.listen(5)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn,)).start()

def handle(conn):
    data = conn.recv(4096)
    out = subprocess.run(["uname", "-a"], capture_output=True, text=True)
    conn.sendall(out.stdout.encode())
    conn.close()

if __name__ == "__main__":
    serve()
