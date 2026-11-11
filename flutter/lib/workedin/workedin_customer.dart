// Workedin Assistant — Customer (controlled) screen. Shows the signed-in identity,
// this machine's Peer ID to share, and a waiting-for-incoming banner. The customer
// approves every incoming session (handled by the connection manager).

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart' show translate;
import 'package:flutter_hbb/models/platform_model.dart';

import 'wd_lang_toggle.dart';
import 'wd_security_card.dart';
import 'wd_theme.dart';
import 'wd_widgets.dart';
import 'workedin_chrome.dart';

class WorkedinCustomerPage extends StatefulWidget {
  final String name;
  final String email;
  final VoidCallback onSignOut;
  final VoidCallback onSettings;

  const WorkedinCustomerPage({
    super.key,
    required this.name,
    required this.email,
    required this.onSignOut,
    required this.onSettings,
  });

  @override
  State<WorkedinCustomerPage> createState() => _WorkedinCustomerPageState();
}

class _WorkedinCustomerPageState extends State<WorkedinCustomerPage> {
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

  @override
  Widget build(BuildContext context) {
    return WdScaffold(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          // Language switch, top-left.
          Align(
            alignment: Alignment.centerLeft,
            child: WdLangToggle(onChanged: () => setState(() {})),
          ),
          const SizedBox(height: WdSpace.md),
          WdHeader(
            trailing: WorkedinHeaderActions(
              onPower: widget.onSignOut,
              onSettings: widget.onSettings,
            ),
          ),
          const SizedBox(height: WdSpace.xl),
          WdUserCard(name: widget.name, email: widget.email, onMenu: widget.onSettings),
          const SizedBox(height: WdSpace.xl),
          WorkedinStatusRow(
            trailing: WdEncryptedMeta(label: translate('wd_encrypted')),
          ),
          const SizedBox(height: WdSpace.xl),
          WdPeerIdCard(
            peerId: _peerId,
            label: translate('wd_peer_id_label'),
            copyLabel: translate('wd_copy'),
            helper: translate('wd_peer_id_helper'),
            copiedMessage: translate('wd_peer_id_copied'),
          ),
          const SizedBox(height: WdSpace.lg),
          // One always-present status card (WP-82): the "waiting for incoming
          // connections" default, or — by priority — a live remote session, an
          // action the customer must take, or managed-protection progress.
          const WdSecurityCard(),
          const Spacer(),
          const SizedBox(height: WdSpace.xl),
          WdFooter(left: _version.isEmpty ? '' : 'v$_version', right: regionLabel()),
        ],
      ),
    );
  }
}
