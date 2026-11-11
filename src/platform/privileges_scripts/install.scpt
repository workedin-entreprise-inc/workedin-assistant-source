on run {daemon_file, agent_file, user}

  -- The root LaunchDaemon runs Contents/MacOS/service from this bundle, and at the
  -- login window the LaunchAgent runs the app itself as root, so the bundle must be
  -- owned and writable by root alone: a bundle the person (or any process of theirs)
  -- can write would let it replace that code and run as root (WP-291). It's copied
  -- afresh (new files, no ACLs, so nothing opened or granted earlier still writes to
  -- it) in a root-only folder, locked there, then moved into place. Nothing is
  -- installed unless that holds.
  set app_path to quoted form of "/Applications/RustDesk.app"
  set sh0 to "test -d " & app_path & " && test ! -L " & app_path & " || exit 1; S=$(mktemp -d /private/tmp/RustDesk-install.XXXXXX) || exit 1; ditto --noacl " & app_path & " \"$S/app\" && chown -R root:wheel \"$S/app\" && chmod -R go-w \"$S/app\" && rm -rf " & app_path & " && mv \"$S/app\" " & app_path & " && rmdir \"$S\" || exit 1;"

  -- launchd writes the daemon's output as root: into a root-only directory, never /tmp.
  set log_dir to quoted form of "/Library/Logs/RustDesk"
  set sh_logs to "if [ -L " & log_dir & " ]; then rm -f " & log_dir & "; fi; mkdir -p " & log_dir & " && chown root:wheel " & log_dir & " && chmod 755 " & log_dir & " || exit 1;"

  set sh1 to "echo " & quoted form of daemon_file & " > /Library/LaunchDaemons/com.carriez.RustDesk_service.plist && chown root:wheel /Library/LaunchDaemons/com.carriez.RustDesk_service.plist;"

  set sh2 to "echo " & quoted form of agent_file & " > /Library/LaunchAgents/com.carriez.RustDesk_server.plist && chown root:wheel /Library/LaunchAgents/com.carriez.RustDesk_server.plist;"

  -- The person's settings seed root's. Read as the person (never as root, so a link
  -- in their folder can't make root read or later write another file), into a fresh
  -- file in a root-only folder.
  set root_prefs to "/var/root/Library/Preferences/com.carriez.RustDesk/"
  set as_user to "/usr/bin/sudo -u " & quoted form of user & " "
  set sh3 to "mkdir -p /var/root/Library/Preferences/com.carriez.RustDesk/ && chmod 700 " & root_prefs & ";"

  set user_toml to quoted form of ("/Users/" & user & "/Library/Preferences/com.carriez.RustDesk/RustDesk.toml")
  set sh4 to "if " & as_user & "test -f " & user_toml & "; then rm -f " & root_prefs & "RustDesk.toml; " & as_user & "/bin/cat " & user_toml & " > " & root_prefs & "RustDesk.toml; fi;"

  set user_toml2 to quoted form of ("/Users/" & user & "/Library/Preferences/com.carriez.RustDesk/RustDesk2.toml")
  set sh4b to "if " & as_user & "test -f " & user_toml2 & "; then rm -f " & root_prefs & "RustDesk2.toml; " & as_user & "/bin/cat " & user_toml2 & " > " & root_prefs & "RustDesk2.toml; fi;"

  set sh5 to "launchctl load -w /Library/LaunchDaemons/com.carriez.RustDesk_service.plist;"

  set sh to sh0 & sh_logs & sh1 & sh2 & sh3 & sh4 & sh4b & sh5

  do shell script sh with prompt "Workedin Assistant wants to install daemon and agent" with administrator privileges
end run
