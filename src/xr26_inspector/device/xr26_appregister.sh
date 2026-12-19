#!/bin/sh
# Run from the system launchd context after the XR26 apps are copied.
# Keep the result on Data so a failed registration can be diagnosed without
# another maintenance boot.
PATH=/var/jb/usr/bin:/var/jb/usr/sbin:/var/jb/bin:/usr/bin:/bin:/usr/sbin:/sbin
LOG=/private/var/root/xr26-uicache-launchd.log
printf '%s\n' XR26_APPREG_START > "$LOG"
if [ -x /var/jb/usr/bin/find ] && [ -x /var/jb/usr/bin/chown ]; then
    /var/jb/usr/bin/find /var/jb -type l -exec /var/jb/usr/bin/chown -h 0:0 {} + >>"$LOG" 2>&1
    printf '%s\n' "XR26_LINK_OWNER_EXIT=$?" >> "$LOG"
fi
if [ -x /var/jb/usr/bin/sleep ]; then
    /var/jb/usr/bin/sleep 20
else
    sleep 20
fi
if [ -f /var/jb/prep_bootstrap.sh ] && [ -x /var/jb/bin/sh ]; then
    /var/jb/bin/sh /var/jb/prep_bootstrap.sh >>"$LOG" 2>&1
    printf '%s\n' "XR26_PREP_EXIT=$?" >> "$LOG"
fi
if [ -x /var/jb/usr/bin/dpkg ]; then
    /var/jb/usr/bin/dpkg --version >>"$LOG" 2>&1
    printf '%s\n' "XR26_DPKG_EXIT=$?" >> "$LOG"
fi
/var/jb/usr/bin/uicache -f -a >>"$LOG" 2>&1
status=$?
printf '%s\n' "XR26_APPREG_EXIT=$status" >> "$LOG"
exit "$status"
