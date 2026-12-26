"""Forwards the port of the REST API to the server in the namespace."""

import socket
import threading


def copy(a, b):
    while data := a.recv(65536):
        b.sendall(data)
    b.shutdown(socket.SHUT_WR)


listener = socket.create_server(("", 8444))
while True:
    client, _ = listener.accept()
    server = socket.create_connection(("169.254.141.6", 8444))
    for pair in (client, server), (server, client):
        threading.Thread(target=copy, args=pair, daemon=True).start()
