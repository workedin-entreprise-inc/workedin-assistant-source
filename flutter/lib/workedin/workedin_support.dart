// Workedin Assistant — Support (controller) screen. Shows the agent's identity,
// their own Peer ID, an input to connect to a customer's Peer ID, and a list of
// recent sessions to reconnect.

import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/platform_model.dart';

import 'wd_lang_toggle.dart';
import 'wd_theme.dart';
import 'wd_widgets.dart';
import 'workedin_chrome.dart';

class WorkedinSupportPage extends StatefulWidget {
  final String name;
  final String email;
  final String roleLabel;
  final VoidCallback onSignOut;
  final VoidCallback onSettings;

  const WorkedinSupportPage({
    super.key,
    required this.name,
    required this.email,
    required this.roleLabel,
    required this.onSignOut,
    required this.onSettings,
  });

  @override
  State<WorkedinSupportPage> createState() => _WorkedinSupportPageState();
}

class _RecentSession {
  _RecentSession(this.id, this.title);
  final String id;
  final String title;
}

class _WorkedinSupportPageState extends State<WorkedinSupportPage> {
  final _idController = TextEditingController();
  String _peerId = '';
  String _version = '';
  List<_RecentSession> _recent = [];
  bool _starting = false;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _idController.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    final id = await bind.mainGetMyId();
    final v = await bind.mainGetVersion();
    final recent = await _loadRecent();
    if (!mounted) return;
    setState(() {
      _peerId = id;
      _version = v;
      _recent = recent;
    });
  }

  Future<List<_RecentSession>> _loadRecent() async {
    try {
      final raw = await bind.mainLoadRecentPeersForAb(filter: '');
      final decoded = jsonDecode(raw);
      final List list = decoded is List
          ? decoded
          : (decoded is Map && decoded['peers'] is List
              ? decoded['peers']
              : const []);
      return list
          .take(6)
          .map((p) {
            final m = p as Map<String, dynamic>;
            final id = (m['id'] ?? '').toString();
            final alias = (m['alias'] ?? '').toString();
            final hostname = (m['hostname'] ?? '').toString();
            final username = (m['username'] ?? '').toString();
            final title = alias.isNotEmpty
                ? alias
                : (hostname.isNotEmpty
                    ? hostname
                    : (username.isNotEmpty ? username : id));
            return _RecentSession(id, title);
          })
          .where((s) => s.id.isNotEmpty)
          .toList();
    } catch (_) {
      return [];
    }
  }

  /// Connects only once the platform started a session within one of the
  /// expert's missions in progress for that computer (WP-287): the broker and
  /// the computer let nothing else in.
  Future<void> _connectTo(String id) async {
    final clean = id.replaceAll(RegExp(r'\s+'), '');
    if (clean.isEmpty || _starting) return;
    setState(() => _starting = true);
    String refused;
    try {
      refused = await bind.workedinStartRemoteSession(peerId: clean);
    } catch (_) {
      refused = 'failed';
    } finally {
      if (mounted) setState(() => _starting = false);
    }
    if (!mounted) return;
    if (refused.isEmpty) {
      connect(context, clean);
      return;
    }
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(
      content: Text(translate(switch (refused) {
        'not-yours' => 'wd_support_not_yours',
        'invalid' => 'wd_support_invalid_id',
        _ => 'wd_support_start_failed',
      })),
      duration: const Duration(seconds: 4),
    ));
  }

  @override
  Widget build(BuildContext context) {
    return WdScaffold(
      // Fill the (tall) window so content sits at the top and the footer pins to
      // the bottom instead of the whole block floating in the vertical centre;
      // still scrolls when there are many recent sessions.
      child: LayoutBuilder(
        builder: (context, constraints) => SingleChildScrollView(
          child: ConstrainedBox(
            constraints: BoxConstraints(minHeight: constraints.maxHeight),
            child: IntrinsicHeight(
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
                  WdUserCard(
                      name: widget.name,
                      email: widget.email,
                      onMenu: widget.onSettings),
                  const SizedBox(height: WdSpace.xl),
                  WorkedinStatusRow(
                    trailing: Text(widget.roleLabel,
                        style: const TextStyle(
                            color: WdColors.textMuted, fontSize: 13)),
                  ),
                  const SizedBox(height: WdSpace.xl),
                  WdPeerIdCard(
                    peerId: _peerId,
                    label: translate('wd_peer_id_label'),
                    copyLabel: translate('wd_copy'),
                    helper: translate('wd_peer_id_helper'),
                    copiedMessage: translate('wd_peer_id_copied'),
                  ),
                  const SizedBox(height: WdSpace.xl),
                  WdSectionLabel(label: translate('wd_support_connect_label')),
                  const SizedBox(height: WdSpace.md),
                  Row(
                    children: [
                      Expanded(
                        child: WdTextField(
                          controller: _idController,
                          hint: translate('wd_support_peer_hint'),
                          icon: Icons.search_rounded,
                          keyboardType: TextInputType.number,
                          onSubmitted: _connectTo,
                        ),
                      ),
                      const SizedBox(width: WdSpace.md),
                      WdPrimaryButton(
                        label: translate('wd_support_connect_btn'),
                        trailingIcon: Icons.arrow_forward_rounded,
                        expand: false,
                        busy: _starting,
                        onTap: _starting
                            ? null
                            : () => _connectTo(_idController.text),
                      ),
                    ],
                  ),
                  if (_recent.isNotEmpty) ...[
                    const SizedBox(height: WdSpace.xl),
                    WdSectionLabel(
                        label: translate('wd_support_recent'),
                        icon: Icons.history_rounded),
                    const SizedBox(height: WdSpace.md),
                    ..._recent.map((s) => Padding(
                          padding: const EdgeInsets.only(bottom: WdSpace.sm),
                          child: WdSessionRow(
                            title: s.title,
                            peerId: s.id,
                            onTap: () => _connectTo(s.id),
                          ),
                        )),
                  ],
                  const Spacer(),
                  const SizedBox(height: WdSpace.lg),
                  WdFooter(
                      left: _version.isEmpty ? '' : 'v$_version',
                      right: regionLabel()),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
