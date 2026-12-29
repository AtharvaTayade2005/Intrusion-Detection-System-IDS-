"""Lab only: try 200 ports on the victim. The target is fixed on purpose."""

import socket

for port in range(1, 201):
    with socket.socket() as s:
        s.settimeout(0.2)
        if s.connect_ex(("victim", port)) == 0:
            print("open:", port)
