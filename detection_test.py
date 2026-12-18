"""Safely test that LIVE mode catches real attacks.

Open Network Monitor (live, not simulation), then run one of these:

    python3 detection_test.py            all three tests
    python3 detection_test.py hacking    connects to port 4444
    python3 detection_test.py password   connects to FTP, which is unencrypted
    python3 detection_test.py scan       tries 10 ports

The connections are real, but this Mac only connects to itself. No data is
sent, and nothing is attacked.
"""

import socket
import sys
import threading
import time


def my_address():
    """This Mac's address on the wifi. Connecting UDP sends no packets."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("192.0.2.1", 80))
        return s.getsockname()[0]


def accept_connections(server):
    """Answer this Mac, and hang up on anyone else."""
    held = []
    while True:
        try:
            connection, (ip, _) = server.accept()
        except OSError:
            return  # the test is over
        if ip == ADDRESS:
            held.append(connection)
        else:
            connection.close()


def connect(ports, seconds=3.0):
    """Open the ports on this Mac, then connect to them."""
    servers = []
    for port in ports:
        # macOS only lets normal programs use ports below 1024 this way.
        host = "" if port < 1024 else ADDRESS
        server = socket.create_server((host, port))
        servers.append(server)
        threading.Thread(target=accept_connections, args=(server,),
                         daemon=True).start()
    try:
        clients = [socket.create_connection((ADDRESS, port), timeout=5)
                   for port in ports]
        time.sleep(seconds)
        for client in clients:
            client.close()
    finally:
        for server in servers:
            server.close()


TESTS = {
    "hacking": ("Connection to a risky port",
                lambda: connect([4444])),
    "password": ("Unencrypted login protocol",
                 lambda: connect([21])),
    "scan": ("Possible port scan, and Someone is scanning your Mac",
             lambda: connect(range(801, 811), seconds=1.5)),
}

if __name__ == "__main__":
    ADDRESS = my_address()
    chosen = sys.argv[1:] or list(TESTS)
    for name in chosen:
        if name not in TESTS:
            sys.exit(f"Unknown test: {name}. Choose from: {', '.join(TESTS)}")
    for name in chosen:
        warning, run = TESTS[name]
        print(f"Testing {name}. Expect: {warning}")
        try:
            run()
        except OSError as error:
            print(f"  Could not run this test: {error}")
        time.sleep(3)
    print("Finished. All test connections are closed.")
