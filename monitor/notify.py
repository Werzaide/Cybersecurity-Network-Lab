"""Best-effort local desktop notifications, independent of the browser."""
import os
import shutil
import subprocess
import sys
import time

_last = float("-inf")


def desktop_alert(count, engine, message):
    global _last
    if not count or os.getenv("MONITOR_DESKTOP_NOTIFY") != "1":
        return False
    command = shutil.which("notify-send")
    now = time.monotonic()
    if not command:
        print('Desktop notification unavailable: notify-send not found', file=sys.stderr, flush=True)
        return False
    if now - _last < 15:
        return False
    _last = now
    try:
        # No shell interpolation; notification failure must not discard alerts.
        subprocess.run([command, "--app-name=Network Lab", "--",
                        f"{engine}: {count} detection(s)", message[:240]],
                       timeout=3, check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, text=True)
        return True
    except (OSError, subprocess.SubprocessError) as error:
        print(f'Desktop notification failed: {error}', file=sys.stderr, flush=True)
        return False
