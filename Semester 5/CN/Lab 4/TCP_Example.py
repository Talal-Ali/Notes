import time
import threading
import socket
import string

HOST = 'localhost'
PORT = 99

def handle_req(data:string):
    commands = data.upper()
    if(',' in data):
        parts = data.split(',')
        commands = parts[0].upper()
    if commands == "TEST":
      return "Answering request: Hello World"
    return "Request Done"
def build_request():
    msg = input("Enter your command (write 'Quit' to quit)")
    if msg == "Quit":
        return None
    return msg
def handle_client(conn, addr):
    
    while True:
        data = conn.recv(1024).decode()
        if not data:
            break
        reply = handle_req(data)
        conn.send(reply.encode())
    conn.close()
def server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(5)
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
def client():
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.connect((HOST,PORT))
    while True:
        req = build_request()
        if req is None:
            break
        if req == "":
            continue
        c.send(req.encode())
        print(c.recv(1024).decode())
    c.close()

if __name__ == "__main__":
    threading.Thread(target=server, daemon=True).start()
    time.sleep(1)
    client()