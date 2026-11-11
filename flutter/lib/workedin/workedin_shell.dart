// Workedin Assistant — root shell for the MAIN window. Replaces the RustDesk
// tabbed home. Gates on auth + role: signed in → Customer or Support based on the
// platform role; added to a company with a code → that company's page; otherwise
// the code screen, with the sign-in one link away (WP-195). Owns the slim branded
// title bar and the compact, fixed window sizing.

import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/state_model.dart';
import 'package:window_manager/window_manager.dart';

import 'wd_mac_setup.dart';
import 'wd_theme.dart';
import 'workedin_chrome.dart';
import 'workedin_customer.dart';
import 'workedin_pairing.dart';
import 'workedin_sign_in.dart';
import 'workedin_support.dart';

enum _ShellKind { pairing, paired, signIn, customer, support }

class WorkedinShell extends StatefulWidget {
  const WorkedinShell({super.key});

  @override
  State<WorkedinShell> createState() => _WorkedinShellState();
}

class _WorkedinShellState extends State<WorkedinShell> {
  bool _loggedIn = false;
  String _role = '';
  String _email = '';
  String _name = '';
  bool _paired = false;
  String _company = '';
  // The person asked for the sign-in screen, or was just signed in on this run.
  bool _wantsSignIn = false;
  // On a paired computer, only while asking: signing out returns to the paired page.
  bool _pairedSignIn = false;
  Timer? _statusTimer;
  Timer? _sessionTimer;
  StreamSubscription? _uniLinksSubscription;
  // Direct-install update: the manifest info once a newer build is found.
  Map<String, dynamic>? _update;
  bool _installing = false;
  // The platform refused this computer's ID: another account's computer holds it,
  // so experts can't reach this one (WP-191).
  bool _idConflict = false;

  @override
  void initState() {
    super.initState();
    _read();
    _checkUpdate();
    WidgetsBinding.instance.addPostFrameCallback((_) => _applyWindow());
    // Drive the connection-status pill: the old home page polled this; the new
    // shell owns it now so "Ready / Connecting / Offline" reflects reality.
    _pollStatus();
    _statusTimer = Timer.periodic(const Duration(seconds: 1), (_) => _pollStatus());
    // Periodically validate the session: when the token can't be refreshed
    // (expired/revoked), sign out so the user lands on the sign-in screen.
    _validateSession();
    _sessionTimer = Timer.periodic(const Duration(seconds: 30), (_) {
      _validateSession();
      _validatePairing();
    });
    // Handle deep links ("Connect to client's computer") that arrive WHILE the app
    // is already running. The stock DesktopHomePage owned this listener; replacing
    // it with this shell dropped it, so forwarded links (the always-on case) did
    // nothing — only cold-start links worked. Mirror the stock setup here.
    _uniLinksSubscription = listenUniLinks();
  }

  // One-shot check of the direct-install update channel (skipped silently for
  // Store builds / when offline / when already current).
  Future<void> _checkUpdate() async {
    try {
      final raw = await bind.workedinCheckUpdate();
      if (raw.isEmpty || !mounted) return;
      setState(() => _update = jsonDecode(raw) as Map<String, dynamic>);
    } catch (_) {}
  }

  Future<void> _installUpdate() async {
    final info = _update;
    if (info == null || _installing) return;
    setState(() => _installing = true);
    // On success the MSI installer takes over and the app exits; only a failure
    // returns here with a message.
    final err = await bind.workedinInstallUpdate(infoJson: jsonEncode(info));
    if (!mounted) return;
    setState(() => _installing = false);
    if (err.isNotEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Update failed: $err')),
      );
    }
  }

  Future<void> _pollStatus() async {
    try {
      final s = jsonDecode(await bind.mainGetConnectStatus()) as Map<String, dynamic>;
      final n = s['status_num'] as int;
      stateGlobal.svcStatus.value = n == 1
          ? SvcStatus.ready
          : (n == 0 ? SvcStatus.connecting : SvcStatus.notReady);
    } catch (_) {}
    // Cheap sync check: if the session was cleared (here or elsewhere), return to
    // sign-in promptly.
    if (_loggedIn && !bind.workedinIsLoggedIn() && mounted) {
      _refresh();
    }
    // Same for a pairing that landed or was forgotten in this process (WP-195).
    if (_paired != bind.workedinIsPaired() && mounted) {
      _refresh();
    }
    final idConflict = bind.workedinPeerIdConflict();
    if (idConflict != _idConflict && mounted) {
      setState(() => _idConflict = idConflict);
    }
  }

  // The service forgets a pairing when the owner removes this computer: back to the
  // code screen (WP-195).
  Future<void> _validatePairing() async {
    if (!_paired) return;
    final stillPaired = await bind.workedinValidatePairing();
    if (!stillPaired && mounted) _refresh();
  }

  Future<void> _validateSession() async {
    if (!_loggedIn) return;
    final stillLoggedIn = await bind.workedinValidateSession();
    if (!stillLoggedIn && mounted) {
      setState(_read); // session expired → shell switches to the sign-in screen
    }
  }

  @override
  void dispose() {
    _statusTimer?.cancel();
    _sessionTimer?.cancel();
    _uniLinksSubscription?.cancel();
    super.dispose();
  }

  void _read() {
    _loggedIn = bind.workedinIsLoggedIn();
    _role = bind.workedinGetRole();
    _email = bind.workedinGetUserEmail();
    // Fall back to the user id only if the email is somehow unavailable.
    if (_email.isEmpty) _email = bind.workedinGetUserId();
    _name = bind.workedinGetUserName();
    _paired = bind.workedinIsPaired();
    _company = bind.workedinPairedCompany();
    if (_loggedIn) _wantsSignIn = true;
    if (_loggedIn || !_paired) _pairedSignIn = false;
  }

  bool get _isExpert => _role.toUpperCase().contains('EXPERT');

  _ShellKind get _kind {
    if (_loggedIn) return _isExpert ? _ShellKind.support : _ShellKind.customer;
    if (_paired) return _pairedSignIn ? _ShellKind.signIn : _ShellKind.paired;
    return _wantsSignIn ? _ShellKind.signIn : _ShellKind.pairing;
  }

  /// The platform-provided display name; when absent, derive a friendly name from
  /// the email ("alex.morgan@acme.co" → "Alex Morgan").
  String get _displayName {
    if (_name.trim().isNotEmpty) return _name.trim();
    final local = _email.contains('@') ? _email.split('@').first : _email;
    if (local.isEmpty) return _email;
    return local
        .split(RegExp(r'[._-]+'))
        .where((p) => p.isNotEmpty)
        .map((p) => p[0].toUpperCase() + p.substring(1))
        .join(' ');
  }

  void _refresh() {
    setState(_read);
    _applyWindow();
  }

  Future<void> _signOut() async {
    await bind.workedinLogout();
    if (mounted) _refresh();
  }

  Future<void> _openSettings() async {
    await showWorkedinSettings(
      context,
      name: _displayName,
      email: _email,
      onSignOut: _signOut,
    );
  }

  String get _windowTitle => switch (_kind) {
        _ShellKind.support => 'Workedin — Support',
        _ShellKind.customer => 'Workedin — Customer',
        _ShellKind.signIn || _ShellKind.pairing || _ShellKind.paired => 'Workedin',
      };

  // The in-app title bar shows no title text on any screen — the branded header
  // below already identifies the app, and a blank bar reads cleaner. The OS
  // window title (alt-tab / taskbar) still uses `_windowTitle`.
  String get _titleBarText => '';

  Size get _windowSize => switch (_kind) {
        _ShellKind.signIn || _ShellKind.pairing => const Size(420, 660),
        _ShellKind.paired => const Size(440, 740),
        _ShellKind.customer => const Size(440, 740),
        _ShellKind.support => const Size(440, 860),
      };

  Future<void> _applyWindow() async {
    if (!isDesktop) return;
    try {
      setResizable(false);
      await windowManager.setSize(_windowSize);
      await windowManager.center();
      await windowManager.setTitle(_windowTitle);
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context) {
    final Widget body = switch (_kind) {
      _ShellKind.pairing => WorkedinPairingPage(
          onDone: _refresh,
          onSignIn: () => setState(() => _wantsSignIn = true),
        ),
      _ShellKind.paired => WorkedinPairedPage(
          company: _company,
          onSignIn: () {
            setState(() => _pairedSignIn = true);
            _applyWindow();
          },
        ),
      _ShellKind.signIn => WorkedinSignInPage(
          onSignedIn: _refresh,
          onBack: () {
            setState(() {
              _wantsSignIn = false;
              _pairedSignIn = false;
            });
            _applyWindow();
          },
          backLabel:
              translate(_paired ? 'wd_pair_back' : 'wd_pair_use_code'),
        ),
      _ShellKind.customer => WorkedinCustomerPage(
          name: _displayName,
          email: _email,
          onSignOut: _signOut,
          onSettings: _openSettings,
        ),
      _ShellKind.support => WorkedinSupportPage(
          name: _displayName,
          email: _email,
          roleLabel: 'Agent',
          onSignOut: _signOut,
          onSettings: _openSettings,
        ),
    };

    return Scaffold(
      backgroundColor: WdColors.bg,
      body: Column(
        children: [
          _TitleBar(title: _titleBarText),
          // macOS only: what this Mac still needs before an expert can see and use
          // it (WP-291). Shown on every screen: a new Mac starts on the code screen.
          if (isMacOS) const WdMacSetupBanner(),
          if (_update != null &&
              _kind != _ShellKind.signIn &&
              _kind != _ShellKind.pairing)
            _UpdateBanner(
              version: (_update!['version'] ?? '').toString(),
              installing: _installing,
              onInstall: _installUpdate,
              onDismiss: () => setState(() => _update = null),
            ),
          if (_idConflict &&
              _kind != _ShellKind.signIn &&
              _kind != _ShellKind.pairing)
            const _IdConflictBanner(),
          // Hide the desktop scrollbar across the Workedin screens — the compact,
          // fixed-size windows read cleaner without it; content still scrolls.
          Expanded(
            child: ScrollConfiguration(
              behavior:
                  ScrollConfiguration.of(context).copyWith(scrollbars: false),
              child: body,
            ),
          ),
        ],
      ),
    );
  }
}

/// A slim "Update available · Install" strip shown above the main screens when a
/// newer direct-install build is published.
class _UpdateBanner extends StatelessWidget {
  const _UpdateBanner({
    required this.version,
    required this.installing,
    required this.onInstall,
    required this.onDismiss,
  });

  final String version;
  final bool installing;
  final VoidCallback onInstall;
  final VoidCallback onDismiss;

  @override
  Widget build(BuildContext context) {
    return Container(
      color: WdColors.accentSoft,
      padding: const EdgeInsets.symmetric(
          horizontal: WdSpace.lg, vertical: WdSpace.sm),
      child: Row(
        children: [
          const Icon(Icons.system_update_alt_rounded,
              size: 16, color: WdColors.accent),
          const SizedBox(width: WdSpace.sm),
          Expanded(
            child: Text(
              'Update available${version.isEmpty ? '' : ' (v$version)'}',
              style: const TextStyle(
                  color: WdColors.text,
                  fontSize: 12.5,
                  fontWeight: FontWeight.w500),
            ),
          ),
          if (installing)
            const SizedBox(
                width: 14,
                height: 14,
                child: CircularProgressIndicator(
                    strokeWidth: 2, color: WdColors.accent))
          else ...[
            TextButton(
              onPressed: onInstall,
              child: const Text('Install',
                  style: TextStyle(
                      color: WdColors.accent,
                      fontSize: 12.5,
                      fontWeight: FontWeight.w600)),
            ),
            InkWell(
              onTap: onDismiss,
              child: const Padding(
                padding: EdgeInsets.all(4),
                child: Icon(Icons.close_rounded,
                    size: 14, color: WdColors.textMuted),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

/// A slim error strip, like the update one, while the platform refuses this
/// computer's ID (WP-191). It stays until a heartbeat is accepted.
class _IdConflictBanner extends StatelessWidget {
  const _IdConflictBanner();

  @override
  Widget build(BuildContext context) {
    return Container(
      color: WdColors.danger.withValues(alpha: 0.12),
      padding: const EdgeInsets.symmetric(
          horizontal: WdSpace.lg, vertical: WdSpace.sm),
      child: const Row(
        children: [
          Icon(Icons.error_outline_rounded, size: 16, color: WdColors.danger),
          SizedBox(width: WdSpace.sm),
          Expanded(
            child: Text(
              'This computer\'s ID is registered to another Workedin account, '
              'so experts can\'t connect to it. Contact Workedin support.',
              style: TextStyle(
                  color: WdColors.text,
                  fontSize: 12.5,
                  fontWeight: FontWeight.w500),
            ),
          ),
        ],
      ),
    );
  }
}

/// A slim, draggable title bar with a centred title and (non-mac) min/close
/// controls. On macOS the OS draws the traffic lights, so we just leave room.
class _TitleBar extends StatelessWidget {
  const _TitleBar({required this.title});
  final String title;

  @override
  Widget build(BuildContext context) {
    return GestureDetector(
      behavior: HitTestBehavior.opaque,
      onPanStart: (_) => windowManager.startDragging(),
      onDoubleTap: () {}, // swallow double-tap maximise (window is fixed-size)
      child: Container(
        height: 36,
        color: WdColors.bg,
        child: Row(
          children: [
            SizedBox(width: isMacOS ? 72 : WdSpace.lg), // room for traffic lights
            Expanded(
              child: Center(
                child: title.isEmpty
                    ? const SizedBox.shrink()
                    : Text(
                        title,
                        style: const TextStyle(
                            color: WdColors.textMuted,
                            fontSize: 12.5,
                            fontWeight: FontWeight.w500),
                      ),
              ),
            ),
            if (!isMacOS) ...[
              _WinButton(
                  icon: Icons.remove_rounded,
                  onTap: () => windowManager.minimize()),
              _WinButton(
                  icon: Icons.close_rounded,
                  hoverDanger: true,
                  // Quit the UI but keep the assistant running. Hide to the tray
                  // only when installed (the tray process only runs for installed
                  // builds); otherwise minimize so an uninstalled/dev run can't
                  // strand the window with no way to restore it.
                  onTap: () =>
                      bind.mainIsInstalled() ? windowManager.hide() : windowManager.minimize()),
            ] else
              const SizedBox(width: WdSpace.lg),
          ],
        ),
      ),
    );
  }
}

class _WinButton extends StatefulWidget {
  const _WinButton({required this.icon, required this.onTap, this.hoverDanger = false});
  final IconData icon;
  final VoidCallback onTap;
  final bool hoverDanger;

  @override
  State<_WinButton> createState() => _WinButtonState();
}

class _WinButtonState extends State<_WinButton> {
  bool _hover = false;

  @override
  Widget build(BuildContext context) {
    return MouseRegion(
      onEnter: (_) => setState(() => _hover = true),
      onExit: (_) => setState(() => _hover = false),
      child: GestureDetector(
        onTap: widget.onTap,
        child: Container(
          width: 40,
          height: 36,
          color: _hover
              ? (widget.hoverDanger ? WdColors.danger : WdColors.card)
              : Colors.transparent,
          alignment: Alignment.center,
          child: Icon(widget.icon,
              size: 16,
              color: _hover && widget.hoverDanger
                  ? Colors.white
                  : WdColors.textMuted),
        ),
      ),
    );
  }
}
