#!/bin/bash
# Starts the dashboard read-only filter (see /home/pi/dashboard-filter/dashboard-filter.py).
# Firewalla runs every ~/.firewalla/config/post_main.d/*.sh after it starts
# (on boot and after upgrades), so this may run more than once: it only
# starts the filter if it isn't already running, and returns straight away.
#
# The filter runs as its own systemd service, "dashboard-filter" (6 Dec 2026).
# Until then this script left it in the background with nohup: it then still
# belonged to firewalla.service (Type=oneshot), and when main-run ended after
# a reboot systemd killed everything that unit left behind, the filter and
# its restart loop with it, so the dashboard read nothing from the router.
# systemd restarts the service itself 5 seconds after it ever stops. The
# service is made here on each start, not from a unit file: the router's
# system disk does not keep one across restarts and upgrades. The filter
# opens its own log (as pi): systemd, as root, may not append to a file
# another user owns in /tmp.

FILTER=/home/pi/dashboard-filter/dashboard-filter.py
LOG=/tmp/dashboard-filter.log
UNIT=dashboard-filter

case "$(systemctl is-active "$UNIT" 2>/dev/null)" in
    active|activating) exit 0 ;;
esac

# A copy left from the old background way (by PID, never this script).
for pid in $(pgrep -f "[d]ashboard-filter.py" || true); do
    [ "$pid" != "$$" ] && kill "$pid" 2>/dev/null
done
sudo systemctl reset-failed "$UNIT" 2>/dev/null

sudo systemd-run --quiet --unit="$UNIT" --description="Dashboard read-only filter" \
    --uid=pi --gid=pi \
    -p Restart=always -p RestartSec=5 \
    /bin/bash -c "exec /usr/bin/python3 $FILTER >>$LOG 2>&1" </dev/null >/dev/null 2>&1
exit 0
