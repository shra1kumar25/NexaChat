import socket

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(("0.0.0.0", 5000))
server.listen(1)

print("Waiting for a connection...")

connection, address = server.accept()
print("Connected to:", address)

while True:
    message = connection.recv(1024).decode()

    if not message:
        break

    print("Friend:", message)

connection.close()
server.close()