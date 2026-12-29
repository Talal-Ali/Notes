import socket
import string
import threading
import time

HOST = 'localhost'
PORT = 99
def handle_req(data:string):
    parts = data.split(',')
    command= parts[0]
    try:
        if command == "ADD":
            return str(int(parts[1]) + int(parts[2]))
        elif command == "SUB":
            return str(int(parts[1]) - int(parts[2]))
        elif command == "MUL":
            return str(int(parts[1]) * int(parts[2]))
        elif command == "DIV":
            if(int(parts[2]) == 0):
                return "Cannot divide by zero"
            return str(int(parts[1])/int(parts[2]))
        else:
            return "Command Invalid"
    except(IndexError, ValueError):
        return "Usage error"

def handle_client(conn: socket.socket, addr: tuple[str, int]):
    print(f"Connect to client: {addr}")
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
        threading.Thread(target=handle_client,args=(conn, addr), daemon=True).start()
def build_request():
    msg = input("Send a msg to the server (or 'quit'): ")
    if msg == "quit":
        return None
    return msg

def client():
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.connect((HOST, PORT))
    while True:
        request = build_request()
        if request is None:
            break
        if request == "":
            continue
        c.send(request.encode())
        print("Client: " + c.recv(1024).decode())
    c.close()

if __name__ == "__main__":
    threading.Thread(target=server, daemon=True).start()
    time.sleep(1)
    client()