#!/bin/bash
# Restart fprintd whenever a session unlocks.
#
# Optional safety net. Earlier goodixtls534b builds used synchronous USB
# sends, which could deadlock fprintd when the lock screen's fingerprint client went away
# while the device was opening, leaving the sensor claimed ("Device was already
# claimed") until fprintd was restarted. The driver sends asynchronously now; this
# restart at every unlock only clears a stuck claim should one still occur.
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
