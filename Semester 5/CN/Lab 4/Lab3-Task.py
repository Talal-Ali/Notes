import socket
import threading
import time

def record(name, rollnum, marks):
    with open("student_record.txt", 'a', encoding="utf-8") as file:
        file.write(name + "," + rollnum + "," + str(marks) + "\n")

def student_data():
    name = str(input("Enter student name: "))
    rollno = str(input("Enter student roll number: "))
    marks = int(input("Enter student marks: "))
    return name, rollno, marks

def grading(marks):
    grade_scale = {
        (93, 100): ('A', 4.0),
        (90, 92): ('A-', 3.7),
        (87, 89): ('B+', 3.3),
        (83, 86): ('B', 3.0),
        (80, 82): ('B-', 2.7),
        (77, 79): ('C+', 2.3),
        (73, 76): ('C', 2.0),
        (70, 72): ('C-', 1.7),
        (67, 69): ('D+', 1.3),
        (65, 66): ('D', 1.0),
        (0, 64): ('F', 0.0)
    }
    for range_marks, (letter_grade, grade_points) in grade_scale.items():
        lower, upper = range_marks
        if lower <= marks <= upper:
            return letter_grade, grade_points
    return 'Invalid marks', None

def server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('localhost', 9999))
    s.listen(5)
    print("Server is listening on localhost:9999")

    while True:
        conn, addr = s.accept()
        print(f"Connected to client: {addr}")
        data = conn.recv(1024).decode()
        n, r, m = data.split(",")
        record(n, r, m)
        msg = "Student record saved"
        conn.send(msg.encode())
        conn.close()

def client():
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_socket.connect(('localhost', 9999))

    while True:
        print('1. Record student details')
        print('2. Get grade')
        print('3. Quit')
        choice = input('Enter your choice: ')

        if choice == '1':
            name, rollnum, marks = student_data()
            data = f'{name},{rollnum},{marks}'
            client_socket.send(data.encode())
            response = client_socket.recv(1024).decode()
            print(response)
        elif choice == '2':
            marks = int(input('Enter marks: '))
            letter_grade, grade_points = grading(marks)
            print(f'Letter Grade: {letter_grade}')
            print(f'Grade Points: {grade_points}')
        elif choice == '3':
            break
        else:
            print('Invalid choice')

    client_socket.close()

server_thread = threading.Thread(target=server)
server_thread.start()
time.sleep(1)
client()