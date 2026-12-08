import socket

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

client.connect(("127.0.0.1", 5000))

print("Connected! Type messages below.")

while True:
    message = input("You: ")

    if message.lower() == "exit":
        break

    client.send(message.encode())

client.close()