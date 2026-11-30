"""The guided setup's ask-password helper on Windows (app/setup.py).

ssh never reads a password from a pipe, so for the setup's one password
login to the router it runs the program named in SSH_ASKPASS and reads the
password from what that program prints. Windows' ssh can't run a .py file
by itself, so it runs askpass.cmd next to this file, which starts this.

The password comes from the environment variable DASHBOARD_SETUP_PASSWORD,
which setup.py sets only for that one ssh run. It is written out as UTF-8
bytes straight to the pipe, so every character arrives as it was typed:
it never passes through cmd (which would change %, ^, &, ! and quotes),
and nothing else is printed. Without the variable it prints nothing and
fails, so ssh gives up instead of sending an empty password.
"""

import os
import sys

password = os.environ.get("DASHBOARD_SETUP_PASSWORD")
if password is None:
    sys.exit(1)
sys.stdout.buffer.write(password.encode("utf-8") + b"\n")
sys.stdout.buffer.flush()
