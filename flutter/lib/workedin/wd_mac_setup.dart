// Workedin Assistant — "Finish setting up this Mac" card (WP-291), macOS only.
//
// The shell replaced RustDesk's DesktopHomePage, which held the macOS setup cards.
// Without them nobody is asked for Screen Recording, Accessibility or Input
// Monitoring, so the Mac reads "Ready" while an expert sees a black screen and
// can't type or click. This card lists only what is missing, each with one button
// that calls the same upstream check with `prompt: true`, and disappears once
// everything is granted.
//
// The background service (LaunchDaemon + LaunchAgent) is installed from here too,
// behind macOS's admin prompt, and only when the person presses Install: at launch
// the app only reads whether it's installed, so cancelling the prompt never brings
// it back by itself.

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart' show translate, isMacOS;
import 'package:flutter_hbb/consts.dart' show kOptionStopService;
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:url_launcher/url_launcher.dart';

import 'wd_theme.dart';

/// Amber "action needed", the tone the security card uses for restart/approve.
const Color _amber = Color(0xFFF59E0B);

/// While something is missing, re-check this often so the card follows System
/// Settings as the person grants each item.
const Duration _pollMissing = Duration(seconds: 2);

/// Once everything is granted, check now and then in case a permission is removed.
const Duration _pollComplete = Duration(seconds: 30);

/// How long Install stays disabled after a press, so a second press doesn't stack a
/// second admin prompt while the first is still open.
const Duration _installGrace = Duration(seconds: 60);

enum _Item { screen, accessibility, input, service }

/// The System Settings pane for a permission. macOS shows a permission's own prompt
/// only the first time it's asked, so a later press opens its pane instead.
const Map<_Item, String> _settingsPane = {
  _Item.screen:
      'x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture',
  _Item.accessibility:
      'x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility',
  _Item.input:
      'x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent',
};

class WdMacSetupBanner extends StatefulWidget {
  const WdMacSetupBanner({super.key});

  @override
  State<WdMacSetupBanner> createState() => _WdMacSetupBannerState();
}

class _WdMacSetupBannerState extends State<WdMacSetupBanner> {
  List<_Item> _missing = const [];
  Timer? _timer;
  // Permissions already asked for once in this run (their prompt won't show again).
  final Set<_Item> _asked = {};
  DateTime? _installPressedAt;

  @override
  void initState() {
    super.initState();
    if (!isMacOS) return;
    _missing = _read();
    _schedule();
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  List<_Item> _read() => <_Item>[
      if (!bind.mainIsCanScreenRecording(prompt: false)) _Item.screen,
      if (!bind.mainIsProcessTrusted(prompt: false)) _Item.accessibility,
      if (!bind.mainIsCanInputMonitoring(prompt: false)) _Item.input,
      // The service only applies to the copy in /Applications (a portable run
      // serves sessions from its own process).
      if (bind.mainIsInstalled() && !bind.mainIsInstalledDaemon(prompt: false))
        _Item.service,
    ];

  void _check() {
    final missing = _read();
    if (mounted) setState(() => _missing = missing);
    _schedule();
  }

  void _schedule() {
    _timer?.cancel();
    _timer = Timer(_missing.isEmpty ? _pollComplete : _pollMissing, _check);
  }

  bool get _installPending {
    final at = _installPressedAt;
    return at != null && DateTime.now().difference(at) < _installGrace;
  }

  Future<void> _fix(_Item item) async {
    final pane = _settingsPane[item];
    if (pane != null && !_asked.add(item)) {
      await launchUrl(Uri.parse(pane));
      return;
    }
    switch (item) {
      case _Item.screen:
        bind.mainIsCanScreenRecording(prompt: true);
      case _Item.accessibility:
        bind.mainIsProcessTrusted(prompt: true);
      case _Item.input:
        bind.mainIsCanInputMonitoring(prompt: true);
      case _Item.service:
        if (_installPending) return;
        setState(() => _installPressedAt = DateTime.now());
        // An earlier uninstall set stop-service, which would keep the reinstalled
        // service stopped. Clearing it doesn't ask for anything on macOS.
        await bind.mainSetOption(key: kOptionStopService, value: '');
        bind.mainIsInstalledDaemon(prompt: true);
    }
  }

  String _label(_Item item) => translate(switch (item) {
        _Item.screen => 'wd_mac_screen',
        _Item.accessibility => 'wd_mac_accessibility',
        _Item.input => 'wd_mac_input',
        _Item.service => 'wd_mac_service',
      });

  @override
  Widget build(BuildContext context) {
    if (!isMacOS || _missing.isEmpty) return const SizedBox.shrink();
    const textStyle = TextStyle(
        color: WdColors.text, fontSize: 12.5, fontWeight: FontWeight.w500);
    return Container(
      color: _amber.withValues(alpha: 0.12),
      padding: const EdgeInsets.symmetric(
          horizontal: WdSpace.lg, vertical: WdSpace.sm),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.warning_amber_rounded, size: 16, color: _amber),
              const SizedBox(width: WdSpace.sm),
              Expanded(
                child: Text(translate('wd_mac_setup_title'),
                    style: textStyle.copyWith(fontWeight: FontWeight.w600)),
              ),
            ],
          ),
          Padding(
            padding: const EdgeInsets.only(left: 24, top: 2),
            child: Text(translate('wd_mac_setup_body'),
                style: const TextStyle(
                    color: WdColors.textMuted, fontSize: 12)),
          ),
          for (final item in _missing)
            Padding(
              padding: const EdgeInsets.only(left: 24),
              child: Row(
                children: [
                  Expanded(child: Text(_label(item), style: textStyle)),
                  TextButton(
                    onPressed: item == _Item.service && _installPending
                        ? null
                        : () => _fix(item),
                    child: Text(
                        translate(item == _Item.service
                            ? 'wd_mac_install'
                            : 'wd_mac_allow'),
                        style: const TextStyle(
                            color: _amber,
                            fontSize: 12.5,
                            fontWeight: FontWeight.w600)),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }
}
