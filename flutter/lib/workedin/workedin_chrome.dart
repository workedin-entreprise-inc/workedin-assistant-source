// Shared chrome for the Workedin role screens: the header power/settings actions,
// the minimal settings sheet (Account + About only — no network), and small
// shared helpers. Networking is baked at build time and never exposed here.

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart' show translate;
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/state_model.dart';
import 'package:get/get.dart';

import 'wd_legal.dart';
import 'wd_theme.dart';
import 'wd_widgets.dart';

/// Connection-status pill driven by the live service status. Reflects the real
/// rendezvous state (Ready / Connecting / Offline) instead of a hardcoded label.
class WorkedinStatusRow extends StatelessWidget {
  const WorkedinStatusRow({super.key, this.trailing});
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    return Obx(() {
      final (label, color) = switch (stateGlobal.svcStatus.value) {
        SvcStatus.ready => (translate('wd_status_ready'), WdColors.ready),
        SvcStatus.connecting => (translate('wd_status_connecting'), const Color(0xFFF59E0B)),
        SvcStatus.notReady => (translate('wd_status_offline'), WdColors.textFaint),
      };
      return WdStatusRow(statusLabel: label, dotColor: color, trailing: trailing);
    });
  }
}

/// Header trailing controls: a prominent power (sign-out) button + a settings gear.
class WorkedinHeaderActions extends StatelessWidget {
  const WorkedinHeaderActions({
    super.key,
    required this.onPower,
    required this.onSettings,
  });

  final VoidCallback onPower;
  final VoidCallback onSettings;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        WdIconSquareButton(
            icon: Icons.power_settings_new_rounded,
            accent: true,
            tooltip: translate('wd_signout'),
            onTap: onPower),
        const SizedBox(width: WdSpace.sm),
        WdIconSquareButton(
            icon: Icons.settings_outlined, tooltip: translate('wd_settings'), onTap: onSettings),
      ],
    );
  }
}

/// Footer region label from the build-baked deployment region; empty hides the
/// right side of the footer.
String regionLabel() {
  final r = bind.workedinGetRegion();
  return r.isEmpty ? '' : '${translate('wd_region')}: $r';
}

/// Confirm + sign out.
Future<void> confirmSignOut(BuildContext context, VoidCallback onSignedOut) async {
  final ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      backgroundColor: WdColors.cardAlt,
      title: Text(translate('wd_signout'), style: WdType.heading),
      content: Text(translate('wd_signout_confirm'),
          style: WdType.bodyMuted),
      actions: [
        TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: Text(translate('wd_cancel'),
                style: const TextStyle(color: WdColors.textMuted))),
        TextButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: Text(translate('wd_signout'),
                style: const TextStyle(color: WdColors.danger))),
      ],
    ),
  );
  if (ok == true) {
    await bind.workedinLogout();
    onSignedOut();
  }
}

/// Minimal settings sheet — Account (identity + sign out) and About only.
/// Deliberately has NO network section: ID/relay/API/key are build-baked and
/// must not be user-editable.
Future<void> showWorkedinSettings(
  BuildContext context, {
  required String name,
  required String email,
  required VoidCallback onSignOut,
}) async {
  final version = await bind.mainGetVersion();
  if (!context.mounted) return;
  await showModalBottomSheet<void>(
    context: context,
    backgroundColor: WdColors.bgElevated,
    shape: const RoundedRectangleBorder(
      borderRadius: BorderRadius.vertical(top: Radius.circular(WdRadius.xl)),
    ),
    builder: (ctx) => Padding(
      padding: const EdgeInsets.fromLTRB(
          WdSpace.xxl, WdSpace.xl, WdSpace.xxl, WdSpace.xxl),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          WdSectionLabel(label: translate('wd_account')),
          const SizedBox(height: WdSpace.md),
          WdUserCard(name: name, email: email),
          const SizedBox(height: WdSpace.lg),
          WdPrimaryButton(
            label: translate('wd_signout'),
            onTap: () {
              Navigator.pop(ctx);
              onSignOut();
            },
          ),
          const SizedBox(height: WdSpace.xxl),
          const _OpenAtSignInToggle(),
          const SizedBox(height: WdSpace.xxl),
          WdSectionLabel(label: translate('wd_about')),
          const SizedBox(height: WdSpace.md),
          _AboutRow(label: 'Workedin Assistant', value: 'v$version'),
          if (bind.workedinGetRegion().isNotEmpty)
            _AboutRow(label: translate('wd_region'), value: bind.workedinGetRegion()),
          const SizedBox(height: WdSpace.sm),
          Text(kWorkedinCopyright, style: WdType.bodyMuted),
          Text(kUpstreamAttribution, style: WdType.bodyMuted),
          const SizedBox(height: WdSpace.md),
          // WP-329: Terms of Service, Privacy Policy and About → Licences.
          WdLegalLinks(version: version),
        ],
      ),
    ),
  );
}

/// WP-84: per-user "Open the Workedin Assistant when I sign in" toggle.
/// Reads/writes the LocalConfig key `open-at-sign-in`. Default ON when unset —
/// only the literal "N" means off, matching the Rust `open_at_sign_in_from`.
class _OpenAtSignInToggle extends StatefulWidget {
  const _OpenAtSignInToggle();

  @override
  State<_OpenAtSignInToggle> createState() => _OpenAtSignInToggleState();
}

class _OpenAtSignInToggleState extends State<_OpenAtSignInToggle> {
  static const String _key = 'open-at-sign-in';
  late bool _on;

  @override
  void initState() {
    super.initState();
    // Default ON: only the explicit "N" is off.
    _on = bind.mainGetLocalOption(key: _key) != 'N';
  }

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Expanded(
          child: Text(translate('wd_open_at_sign_in'), style: WdType.body),
        ),
        const SizedBox(width: WdSpace.lg),
        Switch(
          value: _on,
          activeThumbColor: WdColors.accent,
          onChanged: (v) {
            setState(() => _on = v);
            // Persists the per-user preference AND reports it to the backend now
            // (the periodic heartbeat runs in the SYSTEM service, which omits it).
            bind.workedinSetOpenAtSignIn(on: v);
          },
        ),
      ],
    );
  }
}

class _AboutRow extends StatelessWidget {
  const _AboutRow({required this.label, required this.value});
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: WdSpace.xs),
      child: Row(
        children: [
          Text(label, style: WdType.bodyMuted),
          const Spacer(),
          Text(value, style: WdType.body),
        ],
      ),
    );
  }
}
