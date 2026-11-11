on run {daemon_file, agent_file, user, cur_pid, source_dir}

  set unload_service to "launchctl unload -w /Library/LaunchDaemons/com.carriez.RustDesk_service.plist || true;"

  set kill_others to "pgrep -x 'RustDesk' | grep -v " & cur_pid & " | xargs kill -9;"

  -- Root-owned and writable by root alone, as install.scpt leaves it: the root
  -- LaunchDaemon runs Contents/MacOS/service from this bundle, and the LaunchAgent the
  -- app itself at the login window (WP-291). Copied and locked in a root-only folder
  -- first, then moved into place; never handed back to the person. Stops here if any
  -- step fails, so the daemon is never loaded against a missing or open bundle.
  set app_path to quoted form of "/Applications/RustDesk.app"
  set copy_files to "S=$(mktemp -d /private/tmp/RustDesk-update.XXXXXX) || exit 1; ditto --noacl " & quoted form of source_dir & " \"$S/app\" && chown -R root:wheel \"$S/app\" && chmod -R go-w \"$S/app\" || exit 1; xattr -r -d com.apple.quarantine \"$S/app\" 2>/dev/null; rm -rf " & app_path & " && mv \"$S/app\" " & app_path & " && rmdir \"$S\" || exit 1;"

  -- The daemon's log folder (see install.scpt), for installs made before it existed.
  set log_dir to quoted form of "/Library/Logs/RustDesk"
  set sh_logs to "if [ -L " & log_dir & " ]; then rm -f " & log_dir & "; fi; mkdir -p " & log_dir & " && chown root:wheel " & log_dir & " && chmod 755 " & log_dir & " || exit 1;"

  set sh1 to "echo " & quoted form of daemon_file & " > /Library/LaunchDaemons/com.carriez.RustDesk_service.plist && chown root:wheel /Library/LaunchDaemons/com.carriez.RustDesk_service.plist;"

  set sh2 to "echo " & quoted form of agent_file & " > /Library/LaunchAgents/com.carriez.RustDesk_server.plist && chown root:wheel /Library/LaunchAgents/com.carriez.RustDesk_server.plist;"

  set sh3 to "launchctl load -w /Library/LaunchDaemons/com.carriez.RustDesk_service.plist;"

  set sh to unload_service & kill_others & copy_files & sh_logs & sh1 & sh2 & sh3

  do shell script sh with prompt "Workedin Assistant wants to update itself" with administrator privileges
end run
