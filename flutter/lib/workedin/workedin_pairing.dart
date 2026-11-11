// Workedin Assistant — add this computer to a company with a code (WP-195). The
// first screen when nobody is signed in and the computer isn't paired: it shows a
// code for the owner to type on their Devices page, then asks the person at the
// computer to accept once. That prompt is a security requirement (it stops someone
// phoning the office and asking for the code). The Assistant never decides on its
// own; once paired, protection installs by itself and this page only reports it.
// The person accepting may narrow protection down to remote access only, never
// widen a remote-only choice into protection (WP-289).

import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart' show isDesktop, translate;
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:window_manager/window_manager.dart';

import 'wd_lang_toggle.dart';
import 'wd_security_card.dart';
import 'wd_theme.dart';
import 'wd_widgets.dart';
import 'workedin_chrome.dart';

/// How often the code screen asks the platform for news.
const Duration _pollEvery = Duration(seconds: 3);

/// How long to wait before asking for a code again after a failure, so a platform
/// that is down or rate-limiting isn't asked every poll (the endpoint is public).
const Duration _retryAfterError = Duration(seconds: 15);
const Duration _retryAfterRateLimit = Duration(seconds: 60);

/// The code as shown: "4KF92Q" → "4KF-92Q". Pure.
String wdFormatPairingCode(String code) {
  if (code.length != 6) return code;
  return '${code.substring(0, 3)}-${code.substring(3)}';
}

/// The time left as mm:ss, never negative. Pure.
String wdFormatCountdown(Duration left) {
  final secs = left.isNegative ? 0 : left.inSeconds;
  final mm = secs ~/ 60;
  final ss = (secs % 60).toString().padLeft(2, '0');
  return '$mm:$ss';
}

/// The language key for what a paired computer says about its protection state,
/// empty when "Protected" says it all. Pure.
String wdPairedHeadlineKey(String state) {
  switch (state) {
    case 'INSTALLED':
    case 'PROTECTED':
      return '';
    case '': // nothing heard yet: the install starts right after pairing
    case 'READY':
    case 'IN_PROGRESS':
      return 'wd_sec_installing';
    case 'NOT_CHOSEN':
    case 'REMOVED':
      return 'wd_pair_not_protected';
    default: // NOT_READY, NO_PACKAGE and anything else that isn't protecting it
      return 'wd_pair_inactive';
  }
}

class WorkedinPairingPage extends StatefulWidget {
  /// This computer is paired now (or turned out to be signed in): the shell re-reads.
  final VoidCallback onDone;

  /// "I have a Workedin account": the existing sign-in.
  final VoidCallback onSignIn;

  const WorkedinPairingPage(
      {super.key, required this.onDone, required this.onSignIn});

  @override
  State<WorkedinPairingPage> createState() => _WorkedinPairingPageState();
}

class _WorkedinPairingPageState extends State<WorkedinPairingPage> {
  Timer? _pollTimer;
  Timer? _clockTimer;
  String? _pairingId;
  String _code = '';
  DateTime? _expiresAt;
  bool _confirming = false;
  String _company = '';
  bool _accepting = false;
  // The company adds it for remote access only (WP-289).
  bool _remoteOnly = false;
  // The person here narrowed protection down to remote access only (WP-289).
  bool _narrowed = false;
  // A translated line under the code / prompt; empty when all is well.
  String _notice = '';
  // Why the last code stopped working. Stays with the new code, so it can be read.
  String _rejection = '';
  // Not before this time when the last request for a code failed.
  DateTime? _nextStart;
  // Only one request at a time. Bumped by a click, so a poll already in flight
  // can't overwrite what the click decided.
  bool _inFlight = false;
  int _generation = 0;

  @override
  void initState() {
    super.initState();
    _tick();
    _pollTimer = Timer.periodic(_pollEvery, (_) => _tick());
    _clockTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted && _expiresAt != null && !_confirming) setState(() {});
    });
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    _clockTimer?.cancel();
    super.dispose();
  }

  Future<void> _tick() async {
    if (_inFlight || _accepting) return;
    _inFlight = true;
    final generation = _generation;
    try {
      final id = _pairingId;
      if (id == null) {
        await _askForCode(generation);
      } else {
        await _poll(id, generation);
      }
    } catch (_) {
      if (mounted) setState(() => _notice = translate('wd_pair_unavailable'));
    } finally {
      _inFlight = false;
    }
  }

  Future<void> _askForCode(int generation) async {
    final next = _nextStart;
    if (next != null && DateTime.now().isBefore(next)) return;
    final raw = await bind.workedinPairingStart();
    if (!mounted || generation != _generation) return;
    final r = jsonDecode(raw) as Map<String, dynamic>;
    if (r['already'] == true) {
      widget.onDone();
      return;
    }
    final error = r['error'];
    if (error != null) {
      final limited = error == 'rate_limited';
      final asked = r['retryAfter'];
      _nextStart = DateTime.now().add(asked is int
          ? Duration(seconds: asked)
          : (error == 'unavailable' ? _retryAfterError : _retryAfterRateLimit));
      final reason = (r['message'] ?? '').toString();
      setState(() => _notice = reason.isNotEmpty
          ? reason
          : translate(
              limited ? 'wd_pair_rate_limited' : 'wd_pair_unavailable'));
      return;
    }
    _nextStart = null;
    setState(() {
      _pairingId = r['pairingId'] as String;
      _code = r['code'] as String;
      _expiresAt = DateTime.tryParse((r['expiresAt'] ?? '').toString());
      _confirming = false;
      _notice = '';
    });
  }

  Future<void> _poll(String id, int generation) async {
    final raw = await bind.workedinPairingStatus(pairingId: id);
    if (!mounted || generation != _generation) return;
    final r = jsonDecode(raw) as Map<String, dynamic>;
    if (r['error'] != null) {
      setState(() => _notice = translate('wd_pair_unavailable'));
      return;
    }
    switch (r['status']) {
      case 'WAITING':
        setState(() {
          _confirming = false;
          _notice = '';
          _expiresAt =
              DateTime.tryParse((r['expiresAt'] ?? '').toString()) ?? _expiresAt;
        });
      case 'CONFIRMING':
        if (!_confirming) {
          _bringToFront();
          _narrowed = false;
        }
        setState(() {
          _confirming = true;
          _company = (r['companyName'] ?? '').toString();
          _remoteOnly = r['remoteOnly'] == true;
          _notice = '';
          _rejection = '';
        });
      case 'PAIRED':
        widget.onDone();
      default:
        // EXPIRED, DECLINED or no longer known: a new code, automatically.
        _newCode();
    }
  }

  void _newCode({String rejection = ''}) {
    if (!mounted) return;
    setState(() {
      _pairingId = null;
      _code = '';
      _expiresAt = null;
      _confirming = false;
      _accepting = false;
      _notice = '';
      _rejection = rejection;
    });
    // After the current tick has finished, if this runs inside one.
    Future.delayed(Duration.zero, _tick);
  }

  /// The prompt must be seen: the window may be hidden in the tray or behind others
  /// when the owner types the code.
  Future<void> _bringToFront() async {
    if (!isDesktop) return;
    try {
      await windowManager.show();
      await windowManager.focus();
    } catch (_) {}
  }

  Future<void> _accept() async {
    final id = _pairingId;
    if (id == null || _accepting) return;
    _generation++;
    setState(() {
      _accepting = true;
      _notice = '';
    });
    String raw;
    try {
      raw = await bind.workedinPairingAccept(
          pairingId: id, remoteOnly: !_remoteOnly && _narrowed);
    } catch (_) {
      raw = '{"error":"unavailable"}';
    }
    if (!mounted) return;
    final r = jsonDecode(raw) as Map<String, dynamic>;
    if (r['status'] == 'PAIRED') {
      widget.onDone();
    } else if (r['error'] == 'rejected') {
      final message = (r['message'] ?? '').toString();
      _newCode(
          rejection: message.isEmpty ? translate('wd_pair_rejected') : message);
    } else {
      // Stay on the prompt: the answer didn't reach the platform, they can retry.
      setState(() {
        _accepting = false;
        _notice = translate('wd_pair_unavailable');
      });
    }
  }

  Future<void> _decline() async {
    final id = _pairingId;
    if (id == null || _accepting) return;
    _generation++;
    // No polling until the answer is in: _newCode lets it go again.
    setState(() => _accepting = true);
    try {
      await bind.workedinPairingDecline(pairingId: id);
    } catch (_) {}
    _newCode();
  }

  @override
  Widget build(BuildContext context) {
    return Stack(
      children: [
        WdScaffold(
          maxWidth: 400,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const SizedBox(height: WdSpace.xxl),
                const Center(child: WdWordmark(height: 28)),
                const SizedBox(height: WdSpace.xxl),
                if (_confirming) ..._buildConfirm() else ..._buildCode(),
              ],
            ),
          ),
        ),
        // Language switch pinned top-left, like the sign-in screen.
        Positioned(
          top: WdSpace.lg,
          left: 0,
          right: 0,
          child: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 400),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: WdSpace.xxl),
                child: Align(
                  alignment: Alignment.centerLeft,
                  child: WdLangToggle(onChanged: () => setState(() {})),
                ),
              ),
            ),
          ),
        ),
      ],
    );
  }

  List<Widget> _buildCode() {
    final expiresAt = _expiresAt;
    return [
      Text(translate('wd_pair_title'),
          style: WdType.heading, textAlign: TextAlign.center),
      const SizedBox(height: WdSpace.md),
      Text(translate('wd_pair_body'),
          style: WdType.bodyMuted, textAlign: TextAlign.center),
      const SizedBox(height: WdSpace.xl),
      Container(
        decoration: Wd.cardDecoration(),
        padding: const EdgeInsets.symmetric(vertical: WdSpace.xl),
        alignment: Alignment.center,
        child: _code.isEmpty
            ? Text(translate('wd_pair_getting'), style: WdType.bodyMuted)
            : SelectableText(wdFormatPairingCode(_code), style: WdType.peerId),
      ),
      if (_code.isNotEmpty && expiresAt != null) ...[
        const SizedBox(height: WdSpace.md),
        Text(
          translate('wd_pair_expires').replaceAll('{}',
              wdFormatCountdown(expiresAt.difference(DateTime.now()))),
          style: WdType.small,
          textAlign: TextAlign.center,
        ),
      ],
      ..._buildNotice(),
      const SizedBox(height: WdSpace.xl),
      const Divider(color: WdColors.border),
      const SizedBox(height: WdSpace.sm),
      TextButton(
        onPressed: widget.onSignIn,
        child: Text(translate('wd_pair_sign_in'),
            style: const TextStyle(color: WdColors.accent, fontSize: 13)),
      ),
    ];
  }

  List<Widget> _buildConfirm() {
    final company =
        _company.isEmpty ? translate('wd_pair_your_company') : _company;
    return [
      Text(translate('wd_pair_confirm').replaceAll('{}', company),
          style: WdType.heading, textAlign: TextAlign.center),
      const SizedBox(height: WdSpace.lg),
      if (_remoteOnly)
        Text(translate('wd_pair_remote_only'),
            style: WdType.bodyMuted, textAlign: TextAlign.center)
      else ...[
        _WdChoice(
          title: translate('wd_pair_choice_protect'),
          hint: translate('wd_pair_choice_protect_hint'),
          selected: !_narrowed,
          onTap: _accepting ? null : () => setState(() => _narrowed = false),
        ),
        const SizedBox(height: WdSpace.sm),
        _WdChoice(
          title: translate('wd_pair_choice_remote'),
          hint: translate('wd_pair_choice_remote_hint'),
          selected: _narrowed,
          onTap: _accepting ? null : () => setState(() => _narrowed = true),
        ),
      ],
      ..._buildNotice(),
      const SizedBox(height: WdSpace.xxl),
      WdPrimaryButton(
          label: translate('wd_pair_add'), busy: _accepting, onTap: _accept),
      const SizedBox(height: WdSpace.sm),
      TextButton(
        onPressed: _accepting ? null : _decline,
        child: Text(translate('wd_cancel'),
            style: const TextStyle(color: WdColors.textMuted, fontSize: 13)),
      ),
    ];
  }

  List<Widget> _buildNotice() {
    final notice = _notice.isEmpty ? _rejection : _notice;
    if (notice.isEmpty) return const [];
    return [
      const SizedBox(height: WdSpace.md),
      Text(notice,
          style: const TextStyle(color: WdColors.danger, fontSize: 12.5),
          textAlign: TextAlign.center),
    ];
  }
}

/// One of the two ways to accept (WP-289): a card with a radio mark, the selected
/// one outlined in the accent colour.
class _WdChoice extends StatelessWidget {
  final String title;
  final String hint;
  final bool selected;
  final VoidCallback? onTap;

  const _WdChoice(
      {required this.title,
      required this.hint,
      required this.selected,
      required this.onTap});

  @override
  Widget build(BuildContext context) {
    return Semantics(
      inMutuallyExclusiveGroup: true,
      checked: selected,
      button: true,
      // While the choice is being sent it can't change: read as disabled.
      enabled: onTap != null,
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(WdRadius.md),
        child: Container(
          decoration: Wd.cardDecoration(
            radius: WdRadius.md,
            color: selected ? WdColors.accentSoft : null,
            borderColor: selected ? WdColors.accent : null,
          ),
          padding: const EdgeInsets.all(WdSpace.md),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(
                selected
                    ? Icons.radio_button_checked
                    : Icons.radio_button_unchecked,
                size: 18,
                color: selected ? WdColors.accent : WdColors.textMuted,
              ),
              const SizedBox(width: WdSpace.md),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(title, style: WdType.body),
                    const SizedBox(height: WdSpace.xs),
                    Text(hint, style: WdType.small),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// A paired computer: whose it is, how its protection is going, and its connection
/// ID for the owner to give an expert. Someone can sign in with their own account,
/// but nobody at the computer can take it out of the company: only the owner or an
/// admin can, from Devices on the web. Incoming sessions stay refused until the
/// platform's mission check covers these computers.
class WorkedinPairedPage extends StatefulWidget {
  final String company;

  /// "Sign in with my account": the existing sign-in.
  final VoidCallback onSignIn;

  const WorkedinPairedPage(
      {super.key, required this.company, required this.onSignIn});

  @override
  State<WorkedinPairedPage> createState() => _WorkedinPairedPageState();
}

class _WorkedinPairedPageState extends State<WorkedinPairedPage> {
  String _peerId = '';
  String _version = '';

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final id = await bind.mainGetMyId();
    final v = await bind.mainGetVersion();
    if (!mounted) return;
    setState(() {
      _peerId = id;
      _version = v;
    });
  }

  String _headline(String state) {
    final key = wdPairedHeadlineKey(state);
    if (key.isEmpty) return '';
    if (key == 'wd_pair_inactive') {
      return widget.company.isEmpty
          ? translate('wd_pair_inactive_no_name')
          : translate(key).replaceAll('{}', widget.company);
    }
    return translate(key);
  }

  @override
  Widget build(BuildContext context) {
    final belongs = widget.company.isEmpty
        ? translate('wd_pair_belongs_no_name')
        : translate('wd_pair_belongs').replaceAll('{}', widget.company);
    return WdScaffold(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Align(
            alignment: Alignment.centerLeft,
            child: WdLangToggle(onChanged: () => setState(() {})),
          ),
          const SizedBox(height: WdSpace.md),
          const Align(
            alignment: Alignment.centerLeft,
            child: WdWordmark(height: 20),
          ),
          const SizedBox(height: WdSpace.xl),
          Text(belongs, style: WdType.heading),
          const SizedBox(height: WdSpace.xl),
          // Driven by the install flow's state, as the platform reports it.
          WdSecurityCard(idleHeadline: _headline),
          const SizedBox(height: WdSpace.lg),
          WdPeerIdCard(
            peerId: _peerId,
            label: translate('wd_peer_id_label'),
            copyLabel: translate('wd_copy'),
            helper: translate('wd_peer_id_helper'),
            copiedMessage: translate('wd_peer_id_copied'),
          ),
          const SizedBox(height: WdSpace.sm),
          TextButton(
            onPressed: widget.onSignIn,
            child: Text(translate('wd_pair_sign_in_account'),
                style: const TextStyle(color: WdColors.accent, fontSize: 13)),
          ),
          const Spacer(),
          const SizedBox(height: WdSpace.xl),
          WdFooter(
              left: _version.isEmpty ? '' : 'v$_version', right: regionLabel()),
        ],
      ),
    );
  }
}
