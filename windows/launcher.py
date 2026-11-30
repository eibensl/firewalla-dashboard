"""Firewalla Dashboard on Windows, without Docker.

What start-dashboard.sh and compose.yaml do for the container, this does
on a Windows PC, as one long-running program that a Windows service runs:
  - reads config\\settings.env (the same names, read as text, never run)
  - makes the Claude worker key in config\\ if there is none
  - keeps the SSH tunnel to the router's read-only filter open (once setup
    has saved a router key, the router's host key and its address)
  - runs the web server (uvicorn) and the Claude worker, each started
    again if it stops
  - writes everything to logs\\dashboard.log
  - stops all of it on Ctrl+C or when the service is stopped

Two folders:
  PROGRAM_DIR  the program: app\\, router\\, claude-worker\\, windows\\ (this
               file's folder's parent)
  HOME         this copy's own files: config\\, data\\, logs\\ (and runtime\\
               for the SSH key copy and the setup's scratch files).
               %ProgramData%\\Firewalla Dashboard unless FIREWALLA_HOME says
               otherwise.

HOME\\config\\windows.env (written by the installer, optional) holds what
the container gets from .env and compose.yaml's ports:
  PORT=8180        the port the dashboard opens on
  BIND=127.0.0.1   who may open it: 127.0.0.1 this PC only, 0.0.0.0 the
                   whole network
The web server and the Claude worker each have their own Python packages
(requirements.txt and claude-worker\\requirements.txt pin different
versions of pydantic), so each may run in its own Python:
  FIREWALLA_DASHBOARD_PYTHON  the python.exe for the web server
  FIREWALLA_WORKER_PYTHON     the python.exe for the Claude worker
Without them, this Python runs both. The installed copy (windows\\build.ps1)
has one Python with three names: python.exe runs this file and needs only
the standard library; firewalla-web.exe and firewalla-worker.exe are copies
of it, each with its own ._pth file next to it that adds its own packages
folder (the embeddable Python ignores PYTHONPATH). The service
(windows\\FirewallaDashboard.xml) sets the two names.

Stopping: Ctrl+C, Ctrl+Break or a service stop (the service wrapper sends
Ctrl+C to this program's console, then gives it time to stop the rest).

Standard library only: it must start even when the packages are broken.
"""

import ctypes
import logging
import logging.handlers
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

PROGRAM_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOME = os.environ.get("FIREWALLA_HOME") or os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Firewalla Dashboard")
CONFIG = os.path.join(HOME, "config")
DATA = os.path.join(HOME, "data")
LOGS = os.path.join(HOME, "logs")
RUNTIME = os.path.join(HOME, "runtime")          # private scratch area: the container's /tmp
RUNTIME_SSH = os.path.join(RUNTIME, "ssh")       # the router key copy the tunnel uses
SETUP_WORK = os.path.join(RUNTIME, "setup")      # the setup page's new key waits here until it works

SOURCE_KEY = os.path.join(CONFIG, "firewalla_ssh_key")
KNOWN_HOSTS = os.path.join(CONFIG, "firewalla_known_hosts")
SETTINGS = os.path.join(CONFIG, "settings.env")
WINDOWS_SETTINGS = os.path.join(CONFIG, "windows.env")
WORKER_KEY = os.path.join(CONFIG, "claude_worker_key")
KEY = os.path.join(RUNTIME_SSH, "id_ed25519")

# The names start-dashboard.sh takes from settings.env, and only these.
SETTING_NAMES = ("FIREWALLA_SSH_HOST FIREWALLA_MSP_URL TZ FIREWALLA_SITE_NAME FIREWALLA_DASHBOARD_URL "
                 "FIREWALLA_ALLOWED_HOSTS FIREWALLA_ROUTER_MODEL FIREWALLA_ROUTER_POLL_SECONDS FIREWALLA_SITE_OTHERS "
                 "FIREWALLA_HA_PAIRS FIREWALLA_SSH_COMPRESS FIREWALLA_CLAUDE_MODEL FIREWALLA_PING_TARGETS").split()

TUNNEL_PORTS = (18834, 18841)
LOG_BYTES = 5 * 1024 * 1024   # one log file at most 5 MB ...
LOG_FILES = 5                 # ... and 5 older ones kept: 30 MB at most
STOP_WAIT = 10                # seconds a child gets to stop by itself before it is ended

stopping = threading.Event()
log = logging.getLogger("dashboard")


# ---------- folders, log, settings ----------

HOME_FOLDERS = ("config", "data", "logs", "runtime")   # all HOME may hold


def home_problem():
    """Why HOME can't be used, or None. Its permissions are replaced at
    every start (make_private, and icacls /reset /T on everything in it), so
    it must be this copy's own folder: one that doesn't exist yet or holds
    only the four folders above. A FIREWALLA_HOME pointing at a drive, a
    user's folder or the program would otherwise have everything in it
    made private to this account."""
    path = os.path.abspath(HOME)
    if not os.path.basename(path) or os.path.dirname(path) == path:
        return f"{path} is a drive's top folder"
    try:
        others = sorted(name for name in os.listdir(path) if name.lower() not in HOME_FOLDERS)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"{path} can't be read ({exc})"
    if others:
        return f"{path} holds other things too ({', '.join(others[:5])}{', ...' if len(others) > 5 else ''})"
    return None


def make_folders():
    for folder in (HOME, CONFIG, DATA, LOGS, RUNTIME, RUNTIME_SSH, SETUP_WORK):
        os.makedirs(folder, exist_ok=True)


def account_sid():
    """The SID of the account this runs as (SYSTEM when it is a service):
    icacls takes it in any language of Windows, unlike account names."""
    line = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=10).stdout
    return line.strip().split(",")[-1].strip('"')


# This account, SYSTEM and Administrators: the only ones Windows' ssh
# accepts on a private key, and the only ones that may read this copy's
# keys, tokens, setup code (it is in the log) and network history.
PRIVATE_GRANTS = []


def private_grants():
    if not PRIVATE_GRANTS:
        PRIVATE_GRANTS.extend([f"*{account_sid()}:F", "*S-1-5-18:F", "*S-1-5-32-544:F"])
    return PRIVATE_GRANTS


def make_private(path, folder=False):
    """Replaces what a file or folder inherits (under ProgramData: every
    user may read) with access for this account, SYSTEM and Administrators
    only. A folder passes that on to everything in it, and what is already
    in it is reset to take it."""
    if os.name != "nt":
        os.chmod(path, 0o700 if folder else 0o600)
        return
    grants = [g.replace(":F", ":(OI)(CI)F") for g in private_grants()] if folder else private_grants()
    command = ["icacls", path, "/inheritance:r"]
    for grant in grants:
        command += ["/grant:r", grant]
    subprocess.run(command, capture_output=True, timeout=30, check=True)
    if folder and os.listdir(path):
        subprocess.run(["icacls", os.path.join(path, "*"), "/reset", "/T", "/C", "/Q"], capture_output=True, timeout=120)


def start_log():
    log.setLevel(logging.INFO)
    form = logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%d %H:%M:%S")
    to_file = logging.handlers.RotatingFileHandler(os.path.join(LOGS, "dashboard.log"), maxBytes=LOG_BYTES,
                                                   backupCount=LOG_FILES, encoding="utf-8")
    to_file.setFormatter(form)
    log.addHandler(to_file)
    # Run by hand in a window: on screen too. Not when run by the service,
    # whose wrapper keeps what is printed in a log of its own: that log then
    # holds only what this one can't (a Python error before this point).
    if sys.stderr is not None and sys.stderr.isatty():
        on_screen = logging.StreamHandler(sys.stderr)
        on_screen.setFormatter(form)
        log.addHandler(on_screen)


def read_key_values(path):
    """KEY=value lines as start-dashboard.sh reads them: a line's Windows CR
    is dropped, blank lines and lines starting with # are skipped, the value
    is everything after the first =, nothing is run. Returns the pairs and
    the lines without '=' (as (None, None)); None when there is no file."""
    try:
        with open(path, "rb") as handle:
            text = handle.read().decode("utf-8", "replace")
    except FileNotFoundError:
        return None
    if text.startswith("\ufeff"):   # Notepad's mark at the start of a UTF-8 file
        text = text[1:]
    pairs = []
    for line in text.split("\n"):
        line = line.replace("\r", "")
        if not line or line.startswith("#"):
            continue
        name, equals, value = line.partition("=")
        pairs.append((name, value) if equals else (None, None))
    return pairs


def read_settings(say=False):
    """This network's settings from config\\settings.env (see
    settings.env.example): only the known names. None without the file."""
    pairs = read_key_values(SETTINGS)
    if pairs is None:
        return None
    settings = {}
    for name, value in pairs:
        if name is None:
            if say:
                log.info("settings.env: a line without '=' was skipped")
        elif name in SETTING_NAMES:
            settings[name] = value
        elif say:
            log.info(f"settings.env: unknown setting {name} was skipped")
    return settings


def read_windows_settings():
    """PORT and BIND from config\\windows.env, checked; the defaults
    otherwise (8180, 127.0.0.1: this PC only)."""
    port, bind = 8180, "127.0.0.1"
    for name, value in read_key_values(WINDOWS_SETTINGS) or []:
        value = (value or "").strip()
        if name == "PORT" and value.isdigit() and 1 <= int(value) <= 65535:
            port = int(value)
        elif name == "BIND" and value in ("127.0.0.1", "0.0.0.0"):
            bind = value
        elif name in ("PORT", "BIND"):
            log.info(f"windows.env: {name}={value} isn't allowed; keeping {port if name == 'PORT' else bind}")
        else:
            log.info(f"windows.env: {'a line without =' if name is None else 'unknown setting ' + name} was skipped")
    return port, bind


def child_env(settings=None, extra=None):
    """The environment a child gets: this program's own, the container's
    fixed values (compose.yaml) with its folders mapped into HOME, and this
    network's settings."""
    env = dict(os.environ)
    env.update({
        "PATH": child_path(),
        "PYTHONUNBUFFERED": "1",         # lines reach the log as they are printed (as in the Dockerfile)
        "PYTHONDONTWRITEBYTECODE": "1",   # nothing written into the program folder
        "PYTHONUTF8": "1",                # files and printed text in UTF-8, as on Linux
        "FIREWALLA_DATA_DIR": DATA,
        "FIREWALLA_CONFIG_DIR": CONFIG,
        "FIREWALLA_SSH_USER": os.environ.get("FIREWALLA_SSH_USER", "pi"),
        "FIREWALLA_HISTORY_FILE": os.path.join(DATA, "internet_blocked_hourly.json"),
        "FIREWALLA_FLOW_DB": os.path.join(DATA, "firewalla_dashboard.db"),
        "FIREWALLA_FLOW_HISTORY_HOURS": "24",
        # The setup page's router login (app/setup.py): what the image has
        # at /router, /usr/local/bin/dashboard-askpass and /tmp.
        "FIREWALLA_ROUTER_FILES_DIR": os.path.join(PROGRAM_DIR, "router"),
        "FIREWALLA_ASKPASS": os.path.join(PROGRAM_DIR, "windows", "askpass.cmd"),
        "FIREWALLA_WORK_DIR": SETUP_WORK,
    })
    env.update(settings or {})
    if os.name == "nt":
        # Windows doesn't know time zone names like Europe/Berlin and would
        # take some TZ values wrongly, so the PC's own time zone is used.
        env.pop("TZ", None)
    env.update(extra or {})
    return env


def make_worker_key():
    """The key the dashboard and its Claude worker share (only that worker
    may fetch questions and post answers): made once if there is none."""
    try:
        if os.path.getsize(WORKER_KEY) > 0:
            return
    except OSError:
        pass
    with open(WORKER_KEY, "w", encoding="ascii", newline="\n") as handle:
        handle.write(secrets.token_hex(32))
    try:
        make_private(WORKER_KEY)
    except (OSError, subprocess.SubprocessError) as exc:
        log.info(f"config/claude_worker_key couldn't be made private ({exc}); it keeps config/'s permissions.")
    log.info("Made a new Claude worker key in config/claude_worker_key")


# ---------- the children ----------

def kill_on_close_job():
    """A Windows job that ends every process in it when this program ends,
    however it ends (even when it is killed), so no child is left running.
    None where that isn't possible."""
    if os.name != "nt":
        return None
    try:
        from ctypes import wintypes

        class Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]

        class Counters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_uint64) for name in ("ReadOps", "WriteOps", "OtherOps", "ReadBytes", "WriteBytes", "OtherBytes")]

        class Extended(ctypes.Structure):
            _fields_ = [("Basic", Basic), ("Io", Counters), ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            raise OSError(ctypes.get_last_error(), "CreateJobObject failed")
        info = Extended()
        info.Basic.LimitFlags = 0x2000   # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):   # 9: extended limits
            raise OSError(ctypes.get_last_error(), "SetInformationJobObject failed")
        return lambda process: kernel32.AssignProcessToJobObject(job, int(process._handle))
    except Exception as exc:
        log.info(f"Children can't be tied to this program ({exc}): if it is killed they keep running until stopped by hand.")
        return None


add_to_job = None


def start_child(name, command, cwd, env):
    """Starts one child with its output going to the log, one line at a
    time, marked with its name."""
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0   # Ctrl+C is ours to pass on
    process = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, creationflags=flags)
    if add_to_job:
        add_to_job(process)

    def pump():
        for raw in iter(process.stdout.readline, b""):
            log.info(f"[{name}] {raw.decode('utf-8', 'replace').rstrip()}")
        process.stdout.close()

    threading.Thread(target=pump, name=f"{name}-output", daemon=True).start()
    return process


def stop_child(name, process):
    """Asks a child to stop (Ctrl+Break: uvicorn finishes what it is doing),
    and ends it if it hasn't after STOP_WAIT seconds."""
    if process is None or process.poll() is not None:
        return
    try:
        if os.name == "nt":
            os.kill(process.pid, signal.CTRL_BREAK_EVENT)
        else:
            process.terminate()
        process.wait(STOP_WAIT)
    except (OSError, subprocess.TimeoutExpired):
        pass
    if process.poll() is None:
        log.info(f"{name} didn't stop by itself in {STOP_WAIT} s: ending it.")
        process.kill()
        process.wait(STOP_WAIT)


running = {}   # name -> the child running now
running_lock = threading.Lock()


def keep_running(name, command, cwd, make_env):
    """Runs one child for as long as this program runs. A child that stops
    (for example the web server after setup's Finish, which ends it to take
    the new settings) starts again with a fresh environment after 1 s, then
    2, 4 ... up to 60 s while it keeps stopping; back to 1 s once it has
    stayed up 60 s."""
    delay = 1
    while not stopping.is_set():
        started = time.time()
        try:
            process = start_child(name, command, cwd, make_env())
        except OSError as exc:
            log.info(f"{name} couldn't start: {exc}")
            process = None
        if process:
            with running_lock:
                running[name] = process
            code = process.wait()
            with running_lock:
                running.pop(name, None)
            if stopping.is_set():
                break
            lasted = int(time.time() - started)
            if lasted >= 60:
                delay = 1
            log.info(f"{name} stopped (exit code {code} after {lasted}s); starting it again in {delay} s.")
        stopping.wait(delay)
        delay = min(delay * 2, 60)


# ---------- the SSH tunnel ----------

def find_ssh():
    """Windows' own ssh.exe (the optional feature OpenSSH Client), else one
    on PATH, else None. The same search order as the children's PATH
    (child_env), so the setup page's ssh and ssh-keygen are the same ones."""
    return shutil.which("ssh", path=child_path())


def child_path():
    """PATH with Windows' own OpenSSH folder first: another ssh found earlier
    on PATH (Git's has its own ideas about key permissions, /dev/null and
    the ask-password helper) would otherwise win."""
    path = os.environ.get("PATH", "")
    built_in = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "OpenSSH")
    if os.name == "nt" and os.path.isfile(os.path.join(built_in, "ssh.exe")):
        path = built_in + os.pathsep + path
    return path


def ssh_option_path(path):
    """A file name inside an ssh -o option: ssh splits an option's value at
    spaces (UserKnownHostsFile may list several files) and HOME has one, so
    it is quoted, with / for \\."""
    return '"' + path.replace("\\", "/") + '"'


def router_ready(settings):
    try:
        return os.path.getsize(SOURCE_KEY) > 0 and os.path.getsize(KNOWN_HOSTS) > 0 and bool((settings or {}).get("FIREWALLA_SSH_HOST"))
    except OSError:
        return False


tunnel = {"process": None}


def keep_tunnel_open():
    """Keeps the SSH tunnel to the router open for as long as this runs,
    as start-dashboard.sh does: before setup (no router key, host key or
    router address yet) it waits and looks again every 10 seconds; when
    the router reboots, ssh notices within about 45 seconds (3 missed
    keep-alives, 15 s apart), exits, and this reconnects 5 s later. A
    changed router host key is refused (never trusted automatically) and
    logged; it keeps retrying. The tunnel goes only to the router's
    read-only filter (127.0.0.1:8934 and :8941 on the router)."""
    attempt = 0
    waiting = False
    no_ssh_told = False
    while not stopping.is_set():
        # Read again on every try: the setup page may have saved the
        # router's address since the start.
        settings = read_settings() or {}
        if not router_ready(settings):
            if not waiting:
                log.info("Waiting for setup: no router key, router host key or router address in config/ yet.")
                waiting = True
            stopping.wait(10)
            continue
        waiting = False
        ssh = find_ssh()
        if not ssh:
            if not no_ssh_told:
                log.info("Can't open the router tunnel: Windows' ssh is missing. Add the optional feature "
                         "\"OpenSSH Client\" (Settings > System > Optional features), then restart the dashboard. "
                         "The web page keeps running meanwhile.")
                no_ssh_told = True
            stopping.wait(60)
            continue
        no_ssh_told = False
        # Copied again on every try (setup may have replaced the key), and
        # made private each time: Windows' ssh refuses a key others can read.
        try:
            if os.path.exists(KEY):
                os.remove(KEY)
            shutil.copyfile(SOURCE_KEY, KEY)
            make_private(KEY)
        except (OSError, subprocess.SubprocessError) as exc:
            log.info(f"The router key couldn't be copied to runtime/ssh: {exc}; trying again in 10 s.")
            stopping.wait(10)
            continue
        compress = ["-C"] if settings.get("FIREWALLA_SSH_COMPRESS", "off") == "on" else []
        user = os.environ.get("FIREWALLA_SSH_USER", "pi")
        command = [ssh, "-N", "-T"] + compress + [
            "-i", KEY,
            "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={ssh_option_path(KNOWN_HOSTS)}",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=3",
            "-L", "127.0.0.1:18834:127.0.0.1:8934",
            "-L", "127.0.0.1:18841:127.0.0.1:8941",
            f"{user}@{settings['FIREWALLA_SSH_HOST']}",
        ]
        attempt += 1
        log.info(f"Opening Firewalla SSH tunnel (attempt {attempt})...")
        started = time.time()
        try:
            process = start_child("ssh", command, PROGRAM_DIR, child_env())
            tunnel["process"] = process
            code = process.wait()
        except OSError as exc:
            code = f"none, it couldn't start: {exc}"
        tunnel["process"] = None
        lasted = int(time.time() - started)
        if stopping.is_set():
            break
        log.info(f"Firewalla SSH tunnel closed (exit code {code} after {lasted}s); reconnecting in 5 seconds.")
        # A tunnel that stayed up a while starts the attempt count over.
        if lasted >= 60:
            attempt = 0
        stopping.wait(5)


def tunnel_up():
    for port in TUNNEL_PORTS:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                pass
        except OSError:
            return False
    return True


def wait_for_tunnel():
    """Up to 30 s for the first connection, as start-dashboard.sh does; the
    web page starts anyway after that (data shows as offline until the
    tunnel is up). Before setup there is nothing to wait for."""
    if not router_ready(read_settings()):
        return
    log.info("Waiting for Firewalla tunnel...")
    deadline = time.time() + 30
    while time.time() < deadline and not stopping.is_set():
        if tunnel_up():
            log.info("Firewalla tunnel is ready.")
            return
        stopping.wait(1)
    log.info("WARNING: Firewalla tunnel is not up yet; starting anyway and retrying in the background.")


# ---------- start and stop ----------

def on_signal(number, frame):
    if not stopping.is_set():
        log.info(f"Stop asked for (signal {number}).")
    stopping.set()


def main():
    global add_to_job
    problem = home_problem()
    if problem:
        # Nothing written, no permission changed. There is no log yet (it
        # would go in HOME), so this goes to the service wrapper's log.
        print(f"Firewalla Dashboard didn't start: {problem}. Its files' folder (FIREWALLA_HOME) must be a new "
              f"folder or one holding only {', '.join(HOME_FOLDERS)}.", file=sys.stderr, flush=True)
        sys.exit(2)
    make_folders()
    private_error = None
    if os.name == "nt":
        # Before anything is written: the setup code, keys and the network's
        # history are for this account, SYSTEM and Administrators only.
        try:
            make_private(HOME, folder=True)
        except (OSError, subprocess.SubprocessError) as exc:
            private_error = exc
    start_log()
    log.info(f"Starting Firewalla Dashboard (Windows) from {PROGRAM_DIR}, its files in {HOME}")
    if private_error:
        log.info(f"WARNING: {HOME} couldn't be made private to this account ({private_error}): "
                 "other users of this PC may be able to read its keys and log.")
    for number in [signal.SIGINT, signal.SIGTERM] + ([signal.SIGBREAK] if hasattr(signal, "SIGBREAK") else []):
        signal.signal(number, on_signal)

    port, bind = read_windows_settings()
    settings = read_settings(say=True)
    if settings is None:
        log.info("No config/settings.env yet: using the defaults until setup.")
    else:
        log.info("Settings read from config/settings.env")
        if os.name == "nt" and settings.get("TZ"):
            log.info(f"settings.env: TZ={settings['TZ']} isn't used on Windows: the dashboard uses this PC's own time zone "
                     "(set it to the router's in Settings > Time & language).")
    make_worker_key()
    add_to_job = kill_on_close_job()
    if not find_ssh():
        log.info("Windows' ssh is missing: add the optional feature \"OpenSSH Client\" "
                 "(Settings > System > Optional features). The web page runs without it; the router connection waits.")
    else:
        log.info(f"Router connection uses {find_ssh()}")

    threading.Thread(target=keep_tunnel_open, name="tunnel", daemon=True).start()
    wait_for_tunnel()

    web_python = os.environ.get("FIREWALLA_DASHBOARD_PYTHON") or sys.executable
    worker_python = os.environ.get("FIREWALLA_WORKER_PYTHON") or sys.executable
    log.info(f"Web server runs in {web_python}; Claude worker in {worker_python}")
    # The three PYTHON... settings of child_env as options too: a Python with
    # a ._pth file (the installed copy's) may not read them from the environment.
    flags = ["-u", "-B", "-X", "utf8"]
    children = [
        ("web", [web_python] + flags + ["-m", "uvicorn", "app:app", "--host", bind, "--port", str(port)],
         os.path.join(PROGRAM_DIR, "app"), lambda: child_env(read_settings())),
        ("claude", [worker_python] + flags + [os.path.join(PROGRAM_DIR, "claude-worker", "worker.py")],
         os.path.join(PROGRAM_DIR, "claude-worker"),
         lambda: child_env(extra={"DASHBOARD_URL": f"http://127.0.0.1:{port}", "WORKER_SECRETS_DIR": CONFIG})),
    ]
    if not stopping.is_set():
        log.info(f"Starting Uvicorn on {bind}:{port}...")
    threads = []
    for name, command, cwd, make_env in children:
        if stopping.is_set():
            break
        thread = threading.Thread(target=keep_running, args=(name, command, cwd, make_env), name=name, daemon=True)
        thread.start()
        threads.append(thread)

    # Woken once a second, so Ctrl+C is noticed at once.
    while not stopping.wait(1):
        pass

    log.info("Stopping: the web server, the Claude worker and the router tunnel.")
    with running_lock:
        now_running = dict(running)
    stoppers = [threading.Thread(target=stop_child, args=item) for item in now_running.items()]
    stoppers.append(threading.Thread(target=stop_child, args=("ssh", tunnel["process"])))
    for thread in stoppers:
        thread.start()
    for thread in stoppers:
        thread.join()
    for thread in threads:
        thread.join(STOP_WAIT)
    log.info("Firewalla Dashboard stopped.")
    logging.shutdown()


if __name__ == "__main__":
    main()
