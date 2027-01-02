"""The network behind one VPN server for test/android.sh: NAME ADDRESS.
Port 80 tells the name and who asks, port 7 sends everything back, and the DNS server
answers every name with ADDRESS. Names with "large" do not fit into UDP."""
import socket, socketserver, struct, sys, threading

name, address = sys.argv[1:]


class Web(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        try:
            self.request.recv(4096)
        except TimeoutError:
            pass
        self.request.sendall(f"{name} sees {self.client_address[0]}\n".encode())


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


def answer(query, udp):
    end, labels = 12, []
    while query[end]:
        labels.append(query[end + 1:end + 1 + query[end]].decode())
        end += 1 + query[end]
    question = query[12:end + 5]
    kind, = struct.unpack(">H", question[-4:-2])
    print("dns:", ".".join(labels), "UDP" if udp else "TCP", flush=True)
    large = udp and any("large" in l for l in labels)
    found = kind == 1 and not large
    head = query[:2] + struct.pack(">HHHHH", 0x8580 | (0x200 if large else 0), 1, found, 0, 0)
    record = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 1, 4) + socket.inet_aton(address)
    return head + question + (record if found else b"")


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request[1].sendto(answer(self.request[0], True), self.client_address)


class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        while size := self.rfile.read(2):
            reply = answer(self.rfile.read(struct.unpack(">H", size)[0]), False)
            self.wfile.write(struct.pack(">H", len(reply)) + reply)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


servers = [Server((address, 80), Web), Server((address, 7), Echo), Server((address, 53), TCP),
           socketserver.ThreadingUDPServer((address, 53), UDP)]
for s in servers[1:]:
    threading.Thread(target=s.serve_forever, daemon=True).start()
servers[0].serve_forever()
