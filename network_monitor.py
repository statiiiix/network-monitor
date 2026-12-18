"""Simple Network Monitor (macOS)

Watches which apps on this Mac use the network, when, and with which protocol,
and checks each connection for anything suspicious.

This file does the watching. The window is the Mac app in the mac_app folder,
which runs this file in the background. They talk in JSON, one message per line.
To see the log without the window, run:  python3 network_monitor.py
"""

import ipaddress
import json
import os
import queue
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque, namedtuple

SCAN_EVERY = 1.0  # seconds between scans

# One network connection made by an app.
Connection = namedtuple("Connection", "app transport ip port local_port")

# A security warning: why it was raised, and what to do about it.
Alert = namedtuple("Alert", "title reasons advice is_new")


# ---------------------------------------------------------------- protocols

PROTOCOLS = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 123: "NTP", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 587: "SMTP", 853: "DNS (TLS)", 993: "IMAPS", 995: "POP3S",
    3306: "MySQL", 3389: "RDP", 5223: "Apple Push", 5353: "mDNS",
    5432: "PostgreSQL", 7000: "AirPlay",
}


def protocol_name(conn):
    """Guess the protocol from the port number (443 -> HTTPS)."""
    if conn.transport == "UDP" and conn.port == 443:
        return "HTTPS (QUIC)"
    # For incoming connections, the known port is the one on our side.
    return (PROTOCOLS.get(conn.port)
            or PROTOCOLS.get(conn.local_port)
            or conn.transport)


# -------------------------------------------------- reading real connections

def parse_lsof(text, app_names):
    """Turn the output of `lsof -F pcPn` into {key: Connection}.

    lsof prints one field per line. The first letter says what it is:
    p = process id, c = command, P = TCP/UDP, n = local->remote address.
    """
    found = {}
    pid = command = transport = ""
    for line in text.splitlines():
        kind, value = line[:1], line[1:]
        if kind == "p":
            pid = value
        elif kind == "c":
            command = value.replace("\\x20", " ")
        elif kind == "P":
            transport = value
        elif kind == "n" and "->" in value:
            local, remote = value.split("->")
            ip, port = remote.rsplit(":", 1)
            local_port = local.rsplit(":", 1)[1]
            ip = ip.strip("[]")
            if ip == "::1" or ip.startswith("127."):
                continue  # the Mac talking to itself, not the network
            if not (port.isdigit() and local_port.isdigit()):
                continue
            app = app_names.get(pid, command)
            found[(pid, transport, value)] = Connection(
                app, transport, ip, int(port), int(local_port))
    return found


# App name -> where it is, so the window can show its icon.
app_paths = {"Safari / WebKit": "/Applications/Safari.app",
             "Safari Safe Browsing": "/Applications/Safari.app"}


def get_app_names():
    """Map process id -> app name, e.g. '/Applications/Safari.app/..' -> Safari."""
    output = subprocess.run(["ps", "-axo", "pid=,comm="],
                            capture_output=True, text=True).stdout
    names = {}
    for line in output.splitlines():
        pid, _, path = line.strip().partition(" ")
        match = re.search(r"/([^/]+)\.app/", path)
        if match:
            names[pid] = match.group(1)
            app_paths[match.group(1)] = path[:match.end() - 1]
        elif "com.apple.WebKit.Networking" in path:
            names[pid] = "Safari / WebKit"  # Safari's network helper
        elif "com.apple.Safari.SafeBrowsing" in path:
            names[pid] = "Safari Safe Browsing"  # checks for unsafe websites
    return names


def get_connections():
    """Ask macOS which connections are open right now."""
    output = subprocess.run(["lsof", "-nP", "-i", "-F", "pcPn"],
                            capture_output=True, text=True).stdout
    return parse_lsof(output, get_app_names())


# ------------------------------------------- connections that lsof can't show

def flow(conn):
    """Identifies one connection, whichever tool noticed it."""
    return conn.ip, conn.port, conn.local_port


def without_app(ip, port, local_port):
    """A connection when we don't know the app."""
    incoming = local_port < 1024
    app = f"Device {ip}" if incoming and port >= 1024 else "Unknown app"
    return Connection(app, "TCP", ip, port, local_port)


def parse_netstat(text):
    """Turn the output of `netstat -anW -p tcp` into a set of Connections.

    netstat has no app names, but it also lists connections of macOS services
    (such as SSH) and connections that closed a moment ago.
    """
    found = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 6 or not parts[0].startswith("tcp") or parts[5] == "LISTEN":
            continue
        local_port = parts[3].rpartition(".")[2]
        ip, _, port = parts[4].rpartition(".")
        if not (port.isdigit() and local_port.isdigit()):
            continue
        if ip == "::1" or ip.startswith("127."):
            continue
        found.add(without_app(ip, int(port), int(local_port)))
    return found


def get_tcp_table():
    return parse_netstat(subprocess.run(
        ["netstat", "-anW", "-p", "tcp"], capture_output=True, text=True).stdout)


class PacketWatcher:
    """Full protection: sees every connection attempt, even refused ones.

    macOS only allows this with an admin password, which the user types into
    macOS's own window. It runs tcpdump and keeps only the first packet (SYN)
    of each connection, so it never sees what is inside the traffic.
    """

    FILTER = "(tcp[13] & 18 = 2) or (ip6[6] = 6 and ip6[53] & 18 = 2)"

    def __init__(self):
        self.attempts = queue.Queue()
        self.state = "off"  # off, asking or on

    def turn_on(self):
        if self.state == "off":
            self.state = "asking"
            threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        interface, _ = default_route()
        if not interface:  # not connected to a network
            self.state = "off"
            return
        folder = tempfile.mkdtemp()
        output = os.path.join(folder, "packets.txt")
        open(output, "w").close()
        # The second part stops tcpdump and tidies up when this app quits.
        command = (
            f"/usr/sbin/tcpdump -l -n -i {interface} '{self.FILTER}' "
            f"> '{output}' 2>/dev/null & T=$!; "
            f"(while kill -0 {os.getpid()} && kill -0 $T; do sleep 2; done; "
            f"kill $T; rm -f '{output}'; rmdir '{folder}') >/dev/null 2>&1 & "
            "sleep 1; kill -0 $T")
        script = ("on run argv\n"
                  "do shell script (item 1 of argv) with prompt \"Network "
                  "Monitor wants to watch every connection attempt.\" "
                  "with administrator privileges\n"
                  "end run")
        result = subprocess.run(["osascript", "-e", script, command],
                                capture_output=True)
        if result.returncode:  # cancelled, or tcpdump could not start
            self.state = "off"
            return
        self.state = "on"
        line = ""
        with open(output) as file:
            while os.path.exists(output):
                line += file.readline()
                if not line.endswith("\n"):
                    time.sleep(0.2)
                    continue
                self.attempts.put(line)
                line = ""
        self.state = "off"


def parse_packet(line, my_addresses):
    """Turn one tcpdump line into a Connection, seen from this Mac."""
    match = re.search(r"IP6? (\S+)\.(\d+) > (\S+)\.(\d+): ", line)
    if not match:
        return None
    source, source_port, target, target_port = match.groups()
    if source == "::1" or source.startswith("127."):
        return None
    if source in my_addresses:
        return without_app(target, int(target_port), int(source_port))
    return without_app(source, int(source_port), int(target_port))


def default_route():
    """Return (interface, router address), such as ("en0", "192.168.1.1")."""
    route = subprocess.run(["route", "-n", "get", "default"],
                           capture_output=True, text=True).stdout
    interface = re.search(r"interface: (\w+)", route)
    router = re.search(r"gateway: ([\d.]+)", route)
    return (interface.group(1) if interface else None,
            router.group(1) if router else None)


def get_my_addresses():
    text = subprocess.run(["ifconfig"], capture_output=True, text=True).stdout
    return set(re.findall(r"inet6? ([^\s%]+)", text))


# --------------------------------------------------------- devices on the wifi

DEVICE_SCAN_EVERY = 5    # seconds between checks for new devices
LEARNING_SECONDS = 12    # devices found this early were already here
AWAY_SECONDS = 180       # gone for this long = joining again is news


def parse_arp(text, network):
    """Turn the output of `arp -an` into {ip: hardware address}."""
    found = {}
    for ip, mac in re.findall(r"\(([\d.]+)\) at ([0-9a-f:]+) ", text):
        if ipaddress.ip_address(ip) in network:
            found[ip] = mac
    return found


def get_devices():
    """Return (this Mac's network, router ip, {ip: hardware address}).

    Sending a tiny empty message to every address makes macOS ask "who has
    this address?" (ARP). Every device that is on the wifi has to answer.
    """
    interface, router = default_route()
    if not interface:
        return None, None, {}  # not connected
    details = subprocess.run(["ifconfig", interface],
                             capture_output=True, text=True).stdout
    match = re.search(r"inet (\S+) netmask (0x\w+)", details)
    if not match:
        return None, None, {}
    my_ip = match.group(1)
    mask = ipaddress.ip_address(int(match.group(2), 16))
    network = ipaddress.ip_network(f"{my_ip}/{mask}", strict=False)
    if network.num_addresses > 256:  # on a huge network, check our part only
        network = ipaddress.ip_network(f"{my_ip}/24", strict=False)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        for address in network.hosts():
            if str(address) != my_ip:
                try:
                    sender.sendto(b"", (str(address), 9))
                except OSError:
                    pass  # nobody at this address
    time.sleep(1)  # give them time to answer
    table = subprocess.run(["arp", "-an"], capture_output=True, text=True).stdout
    devices = parse_arp(table, network)
    devices.pop(my_ip, None)
    return f"{my_ip} {network}", router, devices


class DeviceWatcher:
    """Remembers who is on the wifi and reports who is new."""

    def __init__(self):
        self.network = None
        self.last_seen = {}  # hardware address -> time

    def new_devices(self, network, devices, now):
        if network != self.network:  # we joined a different wifi: start again
            self.network, self.started, self.last_seen = network, now, {}
        learning = now - self.started < LEARNING_SECONDS
        new = {mac: ip for mac, ip in devices.items()
               if now - self.last_seen.get(mac, -AWAY_SECONDS) >= AWAY_SECONDS}
        self.last_seen.update({mac: now for mac in devices})
        return {} if learning else new


# ----------------------------------------------------------- website names

class NameFinder:
    """Finds the name behind an IP address, using reverse DNS.

    A lookup can take seconds, so helper threads do the waiting.
    """

    def __init__(self):
        self.names = {}  # ip -> name, "" if it has none, None if still looking
        self.waiting = queue.Queue()
        for _ in range(4):
            threading.Thread(target=self.look_up_names, daemon=True).start()

    def find(self, ip):
        """Return the name now if we have it. Otherwise start looking."""
        if ip not in self.names:
            self.names[ip] = None
            self.waiting.put(ip)
        return self.names[ip]

    def look_up_names(self):
        while True:
            ip = self.waiting.get()
            try:
                name = socket.gethostbyaddr(ip)[0]
            except (OSError, UnicodeError):
                name = ""
            self.names[ip] = "" if name == ip else name


def short_name(name):
    """server-1.lhr.cloudfront.net -> cloudfront.net"""
    parts = name.rstrip(".").split(".")
    # Names like bbc.co.uk need three parts, not two.
    size = 3 if (len(parts[-1]) == 2 and len(parts) > 2 and
                 parts[-2] in ("ac", "co", "com", "edu", "gov", "net", "org")) else 2
    return ".".join(parts[-size:])


# ---------------------------------------------------------- security checks

RISKY_PORTS = {
    1337: "a port often used by hacking tools",
    4444: "the default port of Metasploit, a well-known hacking tool",
    6667: "IRC chat, which some malware uses to receive commands",
    31337: "a port used by the Back Orifice backdoor",
}
UNENCRYPTED_PORTS = {21: "FTP", 23: "Telnet"}
WIFI_LOGIN = "Wi-Fi login"  # used instead of TCP/UDP for wifi join attempts
ARP = "ARP"                 # a device says "this address is mine"
ROUTER_ARP = "ARP (router)"  # the same, but for the router's address
WIFI_JOIN = "Wi-Fi join"    # used when a new device gets on the wifi
MAX_TRIES = 5         # this many tries...
TRY_SECONDS = 60      # ...within this many seconds looks like guessing
SCAN_PORT_COUNT = 8   # this many different ports...
SCAN_SECONDS = 10     # ...within this many seconds looks like a port scan


class SecurityChecker:
    """Checks every connection against seven simple rules."""

    def __init__(self):
        self.already_alerted = set()
        self.recent_ports = {}  # (direction, ip) -> {port: time}
        self.owners = {}        # ip -> device that says it owns it (ARP)
        self.recent_tries = {}  # who tried -> [time, time, ...]

    def check(self, conn, now):
        """Return an Alert if the connection looks suspicious, else None."""
        if conn.transport == WIFI_JOIN:
            return Alert(
                "New device joined your wifi",
                [f"{conn.app} just got on your wifi with the address {conn.ip}.",
                 "It was not here when the app started, or it was away.",
                 "If you don't know it, someone may have your password."],
                "If it is your own or a friend's device, ignore this. If not, "
                "change your wifi password.", True)

        if conn.transport in (ARP, ROUTER_ARP):
            return self.check_spoofing(conn)

        if conn.transport == WIFI_LOGIN:
            tries = self.count_tries(conn.app, now)
            if tries < MAX_TRIES:
                return None
            return self.make_alert(
                "wifi", conn, "Someone is guessing your wifi password",
                [f"An unknown device tried to join your wifi {tries} times "
                 f"within {TRY_SECONDS} seconds.",
                 "Every try used a wrong password, so it is probably guessing.",
                 "If it gets in, it will be on the same network as your Mac."],
                "Block the device in your router settings and use a long "
                "password. Only the router can see these attempts, so this "
                "warning appears in the simulation, not in live mode.")

        # Someone else trying many ports on this Mac.
        if conn.transport == "TCP" and conn.local_port < 1024 <= conn.port:
            tried = self.ports_tried("incoming", conn.ip, conn.local_port, now)
            if len(tried) >= SCAN_PORT_COUNT:
                return self.make_alert(
                    "incoming scan", conn._replace(app=""),
                    "Someone is scanning your Mac",
                    [f"{conn.ip} tried {len(tried)} different ports on this "
                     f"Mac within {SCAN_SECONDS} seconds.",
                     "Attackers do this to find a way in."],
                    "Turn on the firewall in System Settings > Network, and "
                    "turn off sharing you don't use.")

        # Always record the port, so the scan rule sees every connection.
        scanned = self.ports_tried("outgoing", conn.ip, conn.port, now)

        if conn.port in RISKY_PORTS:
            return self.make_alert(
                "risky port", conn, "Connection to a risky port",
                [f"{conn.app} connected to port {conn.port}.",
                 f"This is {RISKY_PORTS[conn.port]}.",
                 "Normal apps mostly use port 443 (HTTPS)."],
                "If you don't recognise this app, quit it and scan your Mac.")

        if len(scanned) >= SCAN_PORT_COUNT:
            return self.make_alert(
                "port scan", conn, "Possible port scan",
                [f"{conn.app} tried {len(scanned)} different ports on "
                 f"{conn.ip} within {SCAN_SECONDS} seconds.",
                 "Ports tried: " + ", ".join(map(str, sorted(scanned))) + ".",
                 "Normal apps use one or two ports. Attackers try many to "
                 "find a way in."],
                "Quit the app unless you are running a scan yourself.")

        if conn.port in UNENCRYPTED_PORTS:
            name = UNENCRYPTED_PORTS[conn.port]
            return self.make_alert(
                "unencrypted", conn, "Unencrypted login protocol",
                [f"{conn.app} is using {name} (port {conn.port}).",
                 f"{name} sends usernames and passwords as plain text.",
                 "Someone on the same network could read them."],
                "Use an encrypted option instead, such as SFTP or SSH.")
        return None

    def check_spoofing(self, conn):
        """Is another device suddenly answering for the router's address?"""
        if conn.transport == ARP:  # other devices may change address
            self.owners[conn.ip] = conn.app
            return None
        # Trust the first device that answered as the router.
        router = self.owners.setdefault(conn.ip, conn.app)
        if conn.app == router:
            return None
        reasons = [f"The router's address {conn.ip} belonged to {router}. "
                   f"Now {conn.app} says it owns it."]
        others = [ip for ip, owner in self.owners.items()
                  if owner == conn.app and ip != conn.ip]
        if others:
            reasons.append(f"{conn.app} also uses {others[0]}. One device with "
                           "both addresses is a sign of a fake router.")
        reasons.append("A fake router can read or change unencrypted traffic.")
        return self.make_alert(
            "spoofing", conn, "Possible fake router (spoofing)", reasons,
            "Leave this wifi and don't log in to anything. If you just "
            "changed your router or wifi, you can ignore this.")

    def count_tries(self, who, now):
        """How many times this has happened lately, including now."""
        recent = [t for t in self.recent_tries.get(who, [])
                  if now - t <= TRY_SECONDS]
        self.recent_tries[who] = recent + [now]
        return len(recent) + 1

    def ports_tried(self, direction, ip, new_port, now):
        """Standard ports (below 1024) tried lately, including this one."""
        ports = self.recent_ports.setdefault((direction, ip), {})
        if new_port < 1024:
            ports[new_port] = now
        for port in [p for p, t in ports.items() if now - t > SCAN_SECONDS]:
            del ports[port]
        return set(ports)

    def make_alert(self, rule, conn, title, reasons, advice):
        """is_new is False when this app and address already had this warning."""
        key = (rule, conn.app, conn.ip)
        is_new = key not in self.already_alerted
        self.already_alerted.add(key)
        return Alert(title, reasons, advice, is_new)


# --------------------------------------------------------------- simulation

# The fake router's name. Other fake addresses have no name.
SIMULATED_NAMES = {"192.168.1.1": "router.home"}


def outgoing(app, ip, port):
    return Connection(app, "TCP", ip, port, 50000)


# Each attack is a list of (delay in seconds, Connection).
ATTACKS = {
    "Guessing your wifi password":
        [(1.5, Connection("Unknown device", WIFI_LOGIN, "Your wifi", 0, 0))] * 6,
    "Fake router (spoofing)": [
        (1.5, Connection("Device 1a:2b", ROUTER_ARP, "192.0.2.1", 0, 0)),
        (1.5, Connection("Device 66:99", ARP, "192.0.2.66", 0, 0)),
        (2.0, Connection("Device 66:99", ROUTER_ARP, "192.0.2.1", 0, 0))],
    "Hacking tool": [
        (2.0, outgoing("FreeGameHack", "198.51.100.66", 443)),
        (1.5, outgoing("FreeGameHack", "198.51.100.66", 4444))],
    "Port scan":
        [(0.4, outgoing("NetworkProbe", "192.168.1.1", port))
         for port in (22, 25, 53, 80, 110, 139, 143, 445)],
    "Unencrypted login":
        [(2.0, outgoing("OldFileUploader", "198.51.100.20", 21))],
}
ALL_ATTACKS = "All attacks"


def simulation_steps(attack):
    """The fake connections for one attack, or for all of them in a row.

    Nothing is sent over the network. The public addresses come from ranges
    reserved for documentation, so they don't belong to anyone.
    """
    chosen = ATTACKS.values() if attack == ALL_ATTACKS else [ATTACKS[attack]]
    steps = []
    for attack_steps in chosen:
        delay, first = attack_steps[0]
        # Wait a little, so real traffic and the last warning can be seen.
        steps += [(delay + 3, first)] + attack_steps[1:]
    return steps


# --------------------------------------------------------------- monitoring

class Monitor:
    """Runs live mode and the simulation, and reports everything that happens.

    `report` is called with one dictionary for each thing the window must show.
    """

    def __init__(self, report):
        self.report = report
        self.name_finder = NameFinder()
        self.scans = queue.Queue()         # results from the scanning threads
        self.device_scans = queue.Queue()
        self.packets = PacketWatcher()
        self.watcher = DeviceWatcher()
        self.my_addresses = get_my_addresses()
        self.device_count = 0              # other devices on the wifi
        self.line_number = 0
        self.last_state = None
        self.start()

    # ---- modes

    def start(self, attack=None):
        """Start with an empty log. Real connections are always shown.

        If an attack is chosen, its fake connections are added to them.
        """
        self.attack = attack
        self.paused = False
        self.seen = None            # connections in the last scan
        self.table = None           # what netstat showed in the last scan
        self.flows = {}             # connections already handled -> time
        self.waiting = deque()      # (time, connection) without an app yet
        self.unnamed = set()        # addresses still without a name
        self.known_apps = set()     # apps we have already notified about
        self.checker = SecurityChecker()
        self.steps = simulation_steps(attack) if attack else []
        self.next_step_time = time.time() + (self.steps[0][0] if attack else 0)
        self.report({"type": "clear"})
        self.report_state()

    def obey(self, command):
        """Do what a button in the window asks for."""
        action = command.get("do")
        if action == "simulate" and command.get("attack") in [*ATTACKS, ALL_ATTACKS]:
            self.start(command["attack"])
        elif action == "live":
            self.start()
        elif action == "pause":
            self.paused = True
        elif action == "resume":
            self.paused = False
        elif action == "protect":
            self.packets.turn_on()
        self.report_state()

    def report_state(self):
        state = {"type": "state", "attack": self.attack, "paused": self.paused,
                 "finished": bool(self.attack) and not self.steps,
                 "devices": self.device_count, "protection": self.packets.state}
        if state != self.last_state:
            self.last_state = state
            self.report(state)

    def notify(self, title, message, warning=False):
        self.report({"type": "notify", "title": title, "message": message,
                     "warning": warning})

    # ---- background scanning

    def start_scanning(self):
        threading.Thread(target=self.scan_loop, daemon=True).start()
        threading.Thread(target=self.device_loop, daemon=True).start()

    def scan_loop(self):
        while True:
            if not self.paused:
                self.scans.put((get_connections(), get_tcp_table()))
            time.sleep(SCAN_EVERY)

    def device_loop(self):
        while True:
            if not self.paused:
                self.device_scans.put(get_devices())
            time.sleep(DEVICE_SCAN_EVERY)

    def tick(self):
        """Handle whatever has arrived. Called several times a second."""
        while not self.device_scans.empty():
            scan = self.device_scans.get()
            if not self.paused:
                self.handle_devices(*scan)
        while not self.scans.empty():
            scan, table = self.scans.get()
            if not self.paused:
                self.handle_scan(scan)
                self.handle_table(table)
        while not self.packets.attempts.empty():
            conn = parse_packet(self.packets.attempts.get(), self.my_addresses)
            if conn and not self.paused:
                self.waiting.append((time.time(), conn))
        self.check_waiting()
        self.run_simulation()
        self.report_names()
        self.report_state()

    def handle_scan(self, scan):
        now = time.time()
        self.flows = {f: t for f, t in self.flows.items() if now - t < 300}
        self.flows.update({flow(conn): now for conn in scan.values()})
        first_scan = self.seen is None
        old = self.seen or {}
        self.seen = scan
        shown = set()
        for key, conn in scan.items():
            if key in old:
                continue
            # An app often opens several identical connections: show one line.
            line = (conn.app, protocol_name(conn), conn.ip)
            self.handle_connection(conn, hide=line in shown,
                                   quiet=first_scan)
            shown.add(line)
        if first_scan and not self.attack:
            self.notify("Network Monitor started",
                        f"{len(self.known_apps)} apps are already online")

    def handle_table(self, table):
        if self.table is not None:
            for conn in table - self.table:
                self.waiting.append((time.time(), conn))
        self.table = table

    def check_waiting(self):
        """Check connections that lsof missed.

        Waiting a moment first gives lsof the chance to tell us the app.
        """
        now = time.time()
        while self.waiting and now - self.waiting[0][0] > 2.5:
            _, conn = self.waiting.popleft()
            if flow(conn) not in self.flows:
                self.flows[flow(conn)] = now
                self.handle_connection(conn, only_new_alerts=True)

    def handle_devices(self, network, router, owners):
        if network != self.watcher.network:  # a different wifi
            self.checker.owners.clear()
        for ip, mac in sorted(owners.items(), key=lambda item: item[0] == router):
            self.handle_connection(
                Connection(f"Device {mac[-5:]}",
                           ROUTER_ARP if ip == router else ARP, ip, 0, 0),
                only_new_alerts=True)
        # If a device has two addresses, prefer the one that isn't the router's.
        devices = {}
        for ip, mac in owners.items():
            if mac not in devices or ip != router:
                devices[mac] = ip
        self.device_count = len(devices)
        self.my_addresses = get_my_addresses()
        new = self.watcher.new_devices(network, devices, time.time())
        for mac, ip in new.items():
            # The end of the hardware address tells devices apart.
            self.handle_connection(
                Connection(f"Device {mac[-5:]}", WIFI_JOIN, ip, 0, 0))

    def run_simulation(self):
        """Add the next fake connection when its time has come."""
        if self.steps and not self.paused and time.time() >= self.next_step_time:
            _, conn = self.steps.pop(0)
            self.handle_connection(conn, simulated=True)
            if self.steps:
                self.next_step_time = time.time() + self.steps[0][0]

    # ---- shared by both modes

    def handle_connection(self, conn, hide=False, quiet=False,
                          simulated=False, only_new_alerts=False):
        """Check, report and notify about one new connection."""
        protocol = protocol_name(conn)
        alert = self.checker.check(conn, time.time())
        prefix = "[SIMULATION] " if simulated else ""

        new_alert = alert is not None and alert.is_new
        if only_new_alerts and not new_alert:
            return
        if new_alert:
            self.notify(f"{prefix}⚠️ {alert.title}",
                        " ".join(alert.reasons[:2]), warning=True)
        elif (conn.app in self.known_apps or quiet
              or conn.transport in (ARP, ROUTER_ARP)):
            pass
        elif conn.transport == WIFI_LOGIN:
            self.notify(f"{prefix}Failed wifi login",
                        "An unknown device tried to join your wifi")
        else:
            self.notify(f"{prefix}{conn.app} is online",
                        f"Using the network with {protocol}")
        self.known_apps.add(conn.app)
        if hide and not new_alert:
            return

        if simulated:
            name = SIMULATED_NAMES.get(conn.ip, "")
        else:
            name = self.name_finder.find(conn.ip)
            if name is None:
                self.unnamed.add(conn.ip)
        self.line_number += 1
        self.report({
            "type": "line", "id": self.line_number, "time": time.time(),
            "app": conn.app, "path": app_paths.get(conn.app, ""),
            "protocol": protocol, "ip": conn.ip, "port": conn.port,
            "site": short_name(name) if name else "", "name": name or "",
            "status": ("suspicious" if alert else
                       "failed" if conn.transport == WIFI_LOGIN else "ok"),
            "simulated": simulated, "new_alert": new_alert,
            "title": alert.title if alert else "",
            "reasons": alert.reasons if alert else [],
            "advice": alert.advice if alert else "",
            "about": "" if alert else explain(conn)})

    def report_names(self):
        """Report names that have been found since the line was shown."""
        for ip in list(self.unnamed):
            name = self.name_finder.find(ip)
            if name is not None:
                self.unnamed.remove(ip)
                if name:
                    self.report({"type": "name", "ip": ip, "name": name,
                                 "site": short_name(name)})


def explain(conn):
    """One or two sentences about a connection that looks normal."""
    if conn.transport == WIFI_LOGIN:
        return ("One or two wrong passwords are normal. Many in a row are "
                "suspicious.")
    if conn.transport in (ARP, ROUTER_ARP):
        return ("Devices use ARP to say which address is theirs. This is "
                "normal until two devices claim the same one.")
    protocol = protocol_name(conn)
    if protocol.startswith("HTTPS"):
        return "HTTPS is encrypted, so others on the wifi can't read it."
    if protocol == "HTTP":
        return ("HTTP is not encrypted. It is common for simple checks and "
                "updates, but never type a password on an HTTP page.")
    return "Nothing about this connection matches a security warning."


# ----------------------------------------------------------------- starting

def print_json(message):
    """For the Mac app."""
    print(json.dumps(message), flush=True)


def print_text(message):
    """For people running this file in Terminal."""
    if message["type"] == "line":
        clock = time.strftime("%H:%M:%S", time.localtime(message["time"]))
        print(f"{clock}  {message['app']:<22.22}  {message['protocol']:<13}  "
              f"{message['site'] or message['ip']:<28}  {message['status']}")
        for reason in message["reasons"]:
            print(f"          ! {reason}")


def read_commands(commands):
    """Buttons pressed in the Mac app arrive here, one JSON line each."""
    for line in sys.stdin:
        commands.put(json.loads(line))
    commands.put(None)  # the app has quit


def main():
    commands = queue.Queue()
    for_app = "--json" in sys.argv
    if for_app:
        threading.Thread(target=read_commands, args=(commands,),
                         daemon=True).start()
        print_json({"type": "attacks", "names": [*ATTACKS, ALL_ATTACKS]})
    monitor = Monitor(print_json if for_app else print_text)
    monitor.start_scanning()
    while True:
        while not commands.empty():
            command = commands.get()
            if command is None:
                return
            monitor.obey(command)
        monitor.tick()
        time.sleep(0.1)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, BrokenPipeError):
        pass
