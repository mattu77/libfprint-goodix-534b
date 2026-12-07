#!/bin/bash
# Restart fprintd whenever a session unlocks.
#
# fprintd 1.94.5 can keep the sensor claimed after the lock screen's fingerprint
# client goes away just as the device finishes opening (for example when the screen
# is unlocked with the password right after it was woken). From then on every claim
# fails with "Device was already claimed" and the fingerprint silently stops working
# until fprintd is restarted. Restarting it at each unlock clears a leaked claim
# before the next lock.
set -u
last=0
gdbus monitor --system --dest org.freedesktop.login1 2>/dev/null | \
while IFS= read -r line; do
  case "$line" in
    *"LockedHint"*"false"* | *".Session.Unlock ("* )
      now=$(date +%s)
      if [ $(( now - last )) -ge 3 ]; then     # several signals arrive per unlock
        last=$now
        systemctl restart fprintd
        logger -t fprintd-unlock-restart "restarted fprintd after session unlock"
      fi
      ;;
  esac
done
