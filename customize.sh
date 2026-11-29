# Sourced by APatch/FolkPatch installer after extraction.
[ "${APATCH:-false}" = true ] || abort 'This test build requires APatch or FolkPatch.'
set_perm_recursive "$MODPATH" 0 0 0755 0644
for script in control.sh boot-completed.sh uninstall.sh monitor.sh webui.sh; do set_perm "$MODPATH/$script" 0 0 0755; done
ui_print 'YS Hardening 1.8.0 TEST: no live rules changed by installer.'
ui_print 'Keep AFWall+ custom startup/shutdown scripts empty.'
ui_print 'First reboot offline; verify status before reconnecting.'
ui_print 'Automatic selection is opt-in. Open module WebUI after boot.'
OLD=/data/adb/modules/ys_hardening/profile.conf
if [ ! -e /data/adb/ys_hardening_state/config ] && [ -f "$OLD" ] && [ "$MODPATH" != /data/adb/modules/ys_hardening ]; then
    old_profile=$(cat "$OLD")
    case "$old_profile" in home|public|cellular) printf '%s\n' "$old_profile" > "$MODPATH/profile.conf"; set_perm "$MODPATH/profile.conf" 0 0 0600;; esac
fi
