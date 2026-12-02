"""Wait for the ThreaSense dev server to accept connections, then open the browser.

Called by START.bat in the background so the browser only launches once Flask is
actually listening. Without the wait, the browser can open too early and show
"connection refused" (or a blank tab), which looks like the redirect failing.

The port and host honour the same environment variables as app.py so a custom
``THREASENSE_PORT`` (or a server bound to a specific interface) still opens the
correct address.
"""

import os
import socket
import sys
import time
import webbrowser

HOST = os.environ.get("THREASENSE_BROWSER_HOST", "127.0.0.1")
PORT = int(os.environ.get("THREASENSE_PORT", "5000") or 5000)
URL = f"http://{HOST}:{PORT}"
TIMEOUT_SECONDS = 90


def server_is_up():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((HOST, PORT)) == 0


def main():
    deadline = time.time() + TIMEOUT_SECONDS
    while time.time() < deadline:
        if server_is_up():
            webbrowser.open(URL)
            return 0
        time.sleep(0.5)
    return 1


if __name__ == "__main__":
    sys.exit(main())
