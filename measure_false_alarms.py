"""Count how many warnings appear during normal use.

Run it for an hour:    python3 measure_false_alarms.py
Or choose the minutes: python3 measure_false_alarms.py 10

Use your Mac as normal while it runs. Press Control-C to stop early.
"""

import sys
import time

from network_monitor import SCAN_EVERY, SecurityChecker, get_connections


def measure(minutes):
    checker = SecurityChecker()
    old, apps, warnings = {}, set(), []
    total = flagged = 0
    start = time.time()
    try:
        while time.time() - start < minutes * 60:
            scan = get_connections()
            for key in scan.keys() - old.keys():
                conn = scan[key]
                total += 1
                apps.add(conn.app)
                alert = checker.check(conn, time.time())
                if alert:
                    flagged += 1
                    if alert.is_new:
                        warnings.append((time.strftime("%H:%M:%S"), conn, alert))
            old = scan
            time.sleep(SCAN_EVERY)
    except KeyboardInterrupt:
        pass

    print(f"\nTime measured:        {(time.time() - start) / 60:.1f} minutes")
    print(f"Apps seen:            {len(apps)}")
    print(f"Connections checked:  {total}")
    print(f"Connections flagged:  {flagged}")
    print(f"Warnings shown:       {len(warnings)}")
    for clock, conn, alert in warnings:
        print(f"  {clock}  {conn.app}  {conn.ip}:{conn.port}  {alert.title}")
    if warnings:
        print("\nCheck each warning. If the app was doing something normal, "
              "it was a false alarm.")


if __name__ == "__main__":
    minutes = float(sys.argv[1]) if len(sys.argv) > 1 else 60
    print(f"Measuring for {minutes:g} minutes. Use your Mac as normal.")
    measure(minutes)
