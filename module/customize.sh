# Sourced by the root manager after extraction. Manager app installs only.
# APatch and KernelSU also export Magisk compatibility variables.
if [ "${APATCH:-false}" = true ]; then
    ys_manager=apatch-family
elif [ "${KSU:-false}" = true ]; then
    ys_manager=kernelsu-family
else
    case "${MAGISK_VER_CODE:-}" in
        ''|*[!0-9]*) abort 'Unsupported root manager.';;
        *) ys_manager=magisk;;
    esac
fi
# Keep the previously accepted APatch/FolkPatch installer path.
if [ "$ys_manager" = magisk ] && [ "${BOOTMODE:-false}" != true ]; then
    abort 'Install YS Hardening from the running Magisk app, not recovery.'
fi
set_perm_recursive "$MODPATH" 0 0 0755 0644
for script in control.sh boot-completed.sh service.sh uninstall.sh monitor.sh audit.sh webui.sh; do set_perm "$MODPATH/$script" 0 0 0755; done
printf '%s\n' "$ys_manager" > "$MODPATH/manager-family" || abort 'Unable to record installer family.'
set_perm "$MODPATH/manager-family" 0 0 0644
ui_print "YS Hardening 2.3.0 Beta 2: $ys_manager; no live rules changed by installer."
ui_print 'Keep AFWall+ custom startup/shutdown scripts empty.'
ui_print 'First reboot offline; verify status before reconnecting.'
ui_print 'Automatic selection is opt-in. Use manager WebUI if available, otherwise ADB.'
OLD=/data/adb/modules/ys_hardening/profile.conf
if [ ! -e /data/adb/ys_hardening_state/config ] && [ -f "$OLD" ] && [ "$MODPATH" != /data/adb/modules/ys_hardening ]; then
    old_profile=$(cat "$OLD")
    case "$old_profile" in home|public|cellular) printf '%s\n' "$old_profile" > "$MODPATH/profile.conf"; set_perm "$MODPATH/profile.conf" 0 0 0600;; esac
fi
