# Network Monitor

A small Mac app that shows which apps are using the network, when, and with
which protocol. It also warns you about suspicious activity.

## Screenshots

**Live mode.** Every app that goes online gets a line in the log.

![Live mode with a list of apps, the log and a details panel](images/live.png)

**A warning.** The app says what looks wrong, why, and what to do.

![Warning about a connection to port 4444](images/warning.png)

**Simulation: guessing the wifi password.** A made-up device keeps trying wrong
passwords.

![Simulated wifi password attack](images/wifi-password.png)

**Simulation: fake router.** A made-up device pretends to be your router.

![Simulated fake router attack](images/fake-router.png)

## Run it

Download this project, open its folder in Terminal, and run:

    ./build_app.sh

Then open **Network Monitor** from Applications. The first time, click **Allow**
when macOS asks about notifications.

Closing the window keeps the app watching in the background. Click its Dock icon
to open the window again, or press Cmd-Q to quit.

After changing the code, quit the app and run `./build_app.sh` again.

This needs macOS 13 or later, Python 3 and Apple's Command Line Tools. The app
uses the Python on this Mac, so it won't run on a Mac without it. To see the log
in Terminal, without the window: `python3 network_monitor.py`

## What it does

- **Live mode** shows a line for each new connection: time, app, protocol,
  website or address, and status. You get a notification the first time each app goes online.
- **Simulate** lets you choose a fake attack, or play them all. Your real
  connections stay in the log, and the fake attack is added to them. Fake lines
  are tagged Simulated, and fake notifications start with [SIMULATION]. The
  attack sends nothing over the network.
- **Suspicious connections** have a red warning. The panel on the right says why,
  and what to do. Click any line to see its details.
- **The sidebar** lists every app, the most active first. Click one to see only
  its lines, or click Warnings. You can also search the log.
- **New device joined your wifi** is a live warning. The app checks every 5
  seconds which devices answer on the wifi.
- **Website names** replace IP addresses when a name can be found.
- **Most Active Apps** is a chart of the top five. It shows when no line is selected.

| Security check | Why it matters |
|---|---|
| Risky port (such as 4444) | Often used by hacking tools |
| FTP or Telnet | Passwords are sent as plain text |
| 8 or more standard ports on one address in 10 seconds | Looks like a port scan |
| Another device claims the router's address (ARP spoofing) | Your traffic may go through an attacker first |
| A new device on the wifi | Someone may have the wifi password |
| 5 failed wifi logins in 60 seconds (simulation only) | Someone may be guessing the wifi password |

No notifications? Open System Settings > Notifications, and allow them for
**Network Monitor**. Also check that Focus / Do Not Disturb is off.

## How it works

1. Every second, `lsof` (built into macOS) lists the open connections.
2. The app compares that list with the last one to find new connections.
3. The port number gives the protocol, for example 443 = HTTPS.
4. Each new connection goes through the security checks, then into the log.

`network_monitor.py` does all of this. The window is written in Swift, in the
`mac_app` folder. It runs the Python file in the background and shows what it
reports.

## Prove it works on real traffic

With the app open in live mode, run this in Terminal:

    python3 detection_test.py

It makes real connections from this Mac to itself, and live mode should warn about
each one: a risky port, unencrypted FTP and a port scan. Add
`hacking`, `password` or `scan` to run just one. No data is sent.

To test new devices, open the app, wait 15 seconds, then connect a phone to the
same wifi.

| Attack | Caught live? |
|---|---|
| Risky port, unencrypted login | Yes |
| Port scan | Yes if ports are open. Refused ports need Full Protection |
| New device on the wifi | Yes, if the network lets devices see each other |
| Fake router (spoofing) | Yes, if it starts after the app and reaches this Mac |
| Wrong wifi passwords | No. Only the router or hotspot knows, so simulation only |

**Spoofing** has two giveaways: the router's address moves to a different
device, and that device already has another address. The app trusts the first
router it sees, so it can't notice an attack that was already running.
`detection_test.py` doesn't test this, because a real test would mean attacking
the wifi. The unit tests and the simulation cover it instead.

**Full Protection** (click the shield at the bottom of the sidebar) asks for an admin password, then uses `tcpdump` to see every
connection attempt, even refused ones. It only reads the first packet of each
connection, never the contents, and stops when the app quits.

## Measure false alarms

    python3 measure_false_alarms.py

This runs for an hour while you use your Mac as normal (add a number to choose
the minutes). It then prints how many connections were checked and lists every
warning. Decide which warnings were wrong, and report the numbers. Don't run
`detection_test.py` at the same time, or its warning will be counted too.

## Limits

- Website names come from reverse DNS. Some addresses have no name, and others
  show the hosting company (such as cloudfront.net) instead of the website.
  Looking them up sends the addresses to your DNS server.
- It sees this Mac's connections only. For other devices, it can see that they
  joined the wifi, but not what they do. Some networks (such as university
  wifi) hide devices from each other, so joins can't be seen there.
- Failed attempts to join the wifi are only visible to the router or hotspot.
- It shows connections, not packets, and can miss ones shorter than a second.
- The protocol is a guess based on the port.
- Without admin rights, it doesn't know which macOS service made a connection.
- A warning is a hint, not proof. A clean log doesn't prove you are safe.

## Tests

    python3 -m unittest
