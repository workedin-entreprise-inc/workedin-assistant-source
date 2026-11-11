// Workedin Security Assessment page (Assessment Engine UI).
//
// Streams a live assessment from the Rust engine over `workedinStartAssessment`
// (one JSON ProgressEvent per frame, then a final {"event":"report",...} frame),
// rendering per-collector progress, a qualitative SecurityStatus + severity
// counts (never a numeric score), and the findings. The completed report can be
// uploaded to the platform (device-centric `/assessments`, via the Outbox).

import 'dart:async';
import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_hbb/models/platform_model.dart';

const _roleClient = 'ROLE_CLIENT';
const _profileId = 'standard';

class WorkedinAssessmentPage extends StatefulWidget {
  const WorkedinAssessmentPage({super.key});

  @override
  State<WorkedinAssessmentPage> createState() => _WorkedinAssessmentPageState();
}

/// One collector's live row state.
class _CollectorRow {
  final String id;
  final String name;
  String status; // running | success | partial | failed | skipped | unsupported
  int? durationMs;
  _CollectorRow(this.id, this.name, this.status);
}

class _WorkedinAssessmentPageState extends State<WorkedinAssessmentPage> {
  bool _loggedIn = false;
  String _role = '';

  StreamSubscription<String>? _sub;
  bool _running = false;
  bool _done = false;
  String _stateLabel = '';
  int _totalCollectors = 0;

  final List<_CollectorRow> _collectors = [];
  String _securityStatus = ''; // healthy | needs-attention | at-risk
  Map<String, int> _counts = {};
  List<Map<String, dynamic>> _findings = [];
  String _deviceLabel = '';
  String _reportJson = '';

  String _status = '';
  bool _error = false;

  @override
  void initState() {
    super.initState();
    _loggedIn = bind.workedinIsLoggedIn();
    _role = bind.workedinGetRole();
  }

  @override
  void dispose() {
    _sub?.cancel();
    super.dispose();
  }

  void _resetRun() {
    _collectors.clear();
    _securityStatus = '';
    _counts = {};
    _findings = [];
    _deviceLabel = '';
    _reportJson = '';
    _stateLabel = '';
    _totalCollectors = 0;
    _status = '';
    _error = false;
    _done = false;
  }

  void _run() {
    setState(() {
      _resetRun();
      _running = true;
    });
    _sub = bind.workedinStartAssessment(profileId: _profileId).listen(
      _onFrame,
      onError: (e) {
        if (!mounted) return;
        setState(() {
          _running = false;
          _error = true;
          _status = 'Assessment error: $e';
        });
      },
      onDone: () {
        if (!mounted) return;
        setState(() => _running = false);
      },
    );
  }

  Future<void> _cancel() async {
    await bind.workedinCancelAssessment();
    if (!mounted) return;
    setState(() => _status = 'Cancelling…');
  }

  void _onFrame(String frame) {
    Map<String, dynamic> ev;
    try {
      ev = jsonDecode(frame) as Map<String, dynamic>;
    } catch (_) {
      return;
    }
    if (!mounted) return;
    final event = (ev['event'] ?? '').toString();
    setState(() {
      switch (event) {
        case 'started':
          _totalCollectors = (ev['total_collectors'] as num?)?.toInt() ?? 0;
          break;
        case 'state':
          _stateLabel = (ev['state'] ?? '').toString();
          break;
        case 'collector-started':
          final id = (ev['id'] ?? '').toString();
          if (!_collectors.any((c) => c.id == id)) {
            _collectors.add(_CollectorRow(
                id, (ev['name'] ?? id).toString(), 'running'));
          }
          break;
        case 'collector-finished':
          final id = (ev['id'] ?? '').toString();
          final i = _collectors.indexWhere((c) => c.id == id);
          if (i >= 0) {
            _collectors[i].status = (ev['status'] ?? 'success').toString();
            _collectors[i].durationMs = (ev['duration_ms'] as num?)?.toInt();
          }
          break;
        case 'completed':
          _securityStatus = (ev['status'] ?? '').toString();
          _counts = _intMap(ev['counts']);
          break;
        case 'report':
          _ingestReport(ev['assessment']);
          // The report frame is the logical end of the run — surface results +
          // the Upload action now rather than waiting for the stream to close.
          _done = true;
          _running = false;
          break;
        case 'failed':
          _error = true;
          _running = false;
          _status = (ev['message'] ?? 'Assessment failed').toString();
          break;
      }
    });
  }

  void _ingestReport(dynamic assessment) {
    if (assessment is! Map) return;
    _reportJson = jsonEncode(assessment);
    final summary = assessment['summary'];
    if (summary is Map) {
      _securityStatus = (summary['status'] ?? _securityStatus).toString();
      _counts = _intMap(summary['counts']);
    }
    final findings = assessment['findings'];
    if (findings is List) {
      _findings = findings.cast<Map<String, dynamic>>();
    }
    final device = assessment['device'];
    final os = assessment['os'];
    final host = (device is Map ? device['hostname'] : null)?.toString() ?? '';
    final osName = (os is Map ? os['product_name'] : null)?.toString() ?? '';
    _deviceLabel = [host, osName].where((s) => s.isNotEmpty).join('  ·  ');
  }

  Map<String, int> _intMap(dynamic v) {
    final out = <String, int>{};
    if (v is Map) {
      v.forEach((k, val) {
        if (val is num) out[k.toString()] = val.toInt();
      });
    }
    return out;
  }

  Future<void> _upload() async {
    if (_reportJson.isEmpty) return;
    setState(() {
      _status = 'Uploading…';
      _error = false;
    });
    final err = await bind.workedinUploadAssessment(assessmentJson: _reportJson);
    if (!mounted) return;
    setState(() {
      _error = err.isNotEmpty;
      _status = err.isEmpty
          ? 'Assessment queued for upload to your Workedin account.'
          : 'Failed to queue upload: $err';
    });
  }

  // --- colors ---------------------------------------------------------------

  Color _severityColor(String sev) {
    switch (sev.toLowerCase()) {
      case 'critical':
        return Colors.red.shade900;
      case 'high':
        return Colors.red;
      case 'medium':
        return Colors.orange;
      case 'low':
        return Colors.amber.shade700;
      default:
        return Colors.blueGrey;
    }
  }

  Color _statusColor(String s) {
    switch (s.toLowerCase()) {
      case 'healthy':
        return Colors.green;
      case 'needs-attention':
        return Colors.orange;
      case 'at-risk':
        return Colors.red;
      default:
        return Colors.grey;
    }
  }

  Color _collectorColor(String s) {
    switch (s.toLowerCase()) {
      case 'success':
        return Colors.green;
      case 'partial':
        return Colors.orange;
      case 'failed':
        return Colors.red;
      case 'unsupported':
        return Colors.blueGrey;
      case 'skipped':
        return Colors.grey;
      case 'running':
        return Colors.blue;
      default:
        return Colors.grey;
    }
  }

  String _statusText(String s) {
    switch (s.toLowerCase()) {
      case 'healthy':
        return 'Healthy';
      case 'needs-attention':
        return 'Needs attention';
      case 'at-risk':
        return 'At risk';
      default:
        return s;
    }
  }

  // --- build ----------------------------------------------------------------

  @override
  Widget build(BuildContext context) {
    if (!_loggedIn) {
      return _centered(Icons.account_circle_outlined,
          'Sign in to Workedin to run a security assessment.');
    }
    if (_role != _roleClient) {
      return _centered(Icons.info_outline,
          'The Security Assessment is run from the client account.');
    }
    return _buildActive(context);
  }

  Widget _centered(IconData icon, String text) {
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, size: 48, color: Colors.grey),
            const SizedBox(height: 12),
            Text(text, textAlign: TextAlign.center),
          ],
        ),
      ),
    );
  }

  Widget _buildActive(BuildContext context) {
    final finished = _collectors.where((c) => c.status != 'running').length;
    final progress =
        _totalCollectors == 0 ? null : finished / _totalCollectors;
    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              const Icon(Icons.shield_outlined, size: 22),
              const SizedBox(width: 8),
              Expanded(
                child: Text('Security Assessment',
                    style: Theme.of(context).textTheme.titleLarge),
              ),
              if (_done && _securityStatus.isNotEmpty) _statusBadge(),
            ],
          ),
          if (_deviceLabel.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(_deviceLabel,
                  style: TextStyle(
                      fontSize: 12,
                      color: Theme.of(context)
                          .textTheme
                          .bodySmall
                          ?.color
                          ?.withValues(alpha: 0.7))),
            ),
          const SizedBox(height: 14),
          Row(
            children: [
              FilledButton.icon(
                onPressed: _running ? null : _run,
                icon: const Icon(Icons.play_arrow),
                label: Text(_done ? 'Run again' : 'Run assessment'),
              ),
              const SizedBox(width: 12),
              if (_running)
                OutlinedButton.icon(
                  onPressed: _cancel,
                  icon: const Icon(Icons.stop),
                  label: const Text('Cancel'),
                ),
              if (_done && !_running)
                OutlinedButton.icon(
                  onPressed: _reportJson.isEmpty ? null : _upload,
                  icon: const Icon(Icons.cloud_upload_outlined),
                  label: const Text('Upload'),
                ),
            ],
          ),
          if (_running && progress != null) ...[
            const SizedBox(height: 12),
            LinearProgressIndicator(value: progress),
            const SizedBox(height: 4),
            Text(
                '${_stateLabel.isEmpty ? 'Collecting' : _stateLabel} · $finished/$_totalCollectors collectors',
                style: const TextStyle(fontSize: 11, color: Colors.grey)),
          ],
          if (_done && _counts.isNotEmpty) ...[
            const SizedBox(height: 14),
            _severityCounts(),
          ],
          if (_status.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 12),
              child: Text(_status,
                  style: TextStyle(
                      color: _error ? Colors.red : Colors.green, fontSize: 12)),
            ),
          const SizedBox(height: 12),
          const Divider(),
          Expanded(child: _resultsArea()),
        ],
      ),
    );
  }

  Widget _statusBadge() {
    final c = _statusColor(_securityStatus);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: c.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: c),
      ),
      child: Text(_statusText(_securityStatus),
          style: TextStyle(color: c, fontWeight: FontWeight.bold, fontSize: 12)),
    );
  }

  Widget _severityCounts() {
    Widget chip(String label, String key, String sev) {
      final n = _counts[key] ?? 0;
      final c = _severityColor(sev);
      return Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
        decoration: BoxDecoration(
          color: n == 0 ? Colors.grey.withValues(alpha: 0.08) : c.withValues(alpha: 0.12),
          borderRadius: BorderRadius.circular(8),
        ),
        child: Text('$label $n',
            style: TextStyle(
                color: n == 0 ? Colors.grey : c,
                fontWeight: FontWeight.w600,
                fontSize: 12)),
      );
    }

    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        chip('Critical', 'critical', 'critical'),
        chip('High', 'high', 'high'),
        chip('Medium', 'medium', 'medium'),
        chip('Low', 'low', 'low'),
        chip('Info', 'info', 'info'),
      ],
    );
  }

  Widget _resultsArea() {
    // While running (no findings yet): show the live collector list.
    if (!_done) {
      if (_collectors.isEmpty) {
        return const Center(
            child: Text('Run the assessment to begin.',
                style: TextStyle(color: Colors.grey)));
      }
      return ListView(children: _collectors.map(_collectorTile).toList());
    }
    // Completed: findings (or an all-clear), with the collector summary below.
    return ListView(
      children: [
        if (_findings.isEmpty)
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 12),
            child: Row(children: [
              Icon(Icons.check_circle, color: Colors.green, size: 18),
              SizedBox(width: 8),
              Text('No findings — nothing flagged.'),
            ]),
          )
        else
          ..._findings.map(_findingTile),
        const Divider(),
        Padding(
          padding: const EdgeInsets.only(top: 4, bottom: 6),
          child: Text('Collectors',
              style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.bold,
                  color: Colors.grey.shade600)),
        ),
        ..._collectors.map(_collectorTile),
      ],
    );
  }

  Widget _collectorTile(_CollectorRow c) {
    final col = _collectorColor(c.status);
    final isRunning = c.status == 'running';
    return ListTile(
      dense: true,
      leading: isRunning
          ? const SizedBox(
              width: 14,
              height: 14,
              child: CircularProgressIndicator(strokeWidth: 2))
          : Icon(Icons.circle, size: 12, color: col),
      title: Text(c.name, style: const TextStyle(fontSize: 13)),
      trailing: Text(
        isRunning
            ? '…'
            : '${c.status.toUpperCase()}'
                '${c.durationMs != null ? '  ${c.durationMs}ms' : ''}',
        style: TextStyle(color: col, fontSize: 10, fontWeight: FontWeight.bold),
      ),
    );
  }

  Widget _findingTile(Map<String, dynamic> f) {
    final sev = (f['severity'] ?? 'info').toString();
    final col = _severityColor(sev);
    final code = (f['code'] ?? '').toString();
    final title = (f['title'] ?? '').toString();
    final detail = (f['detail'] ?? '').toString();
    final guidance = (f['guidance'] ?? '').toString();
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                decoration: BoxDecoration(
                  color: col.withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(4),
                ),
                child: Text(sev.toUpperCase(),
                    style: TextStyle(
                        color: col, fontSize: 10, fontWeight: FontWeight.bold)),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(title,
                    style: const TextStyle(
                        fontSize: 13, fontWeight: FontWeight.w600)),
              ),
              if (code.isNotEmpty)
                Text(code,
                    style: const TextStyle(fontSize: 10, color: Colors.grey)),
            ],
          ),
          if (detail.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 2, left: 2),
              child: Text(detail, style: const TextStyle(fontSize: 12)),
            ),
          if (guidance.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 2, left: 2),
              child: Text(guidance,
                  style: TextStyle(
                      fontSize: 11,
                      fontStyle: FontStyle.italic,
                      color: Colors.grey.shade600)),
            ),
        ],
      ),
    );
  }
}

/// Show the Security Assessment page as a modal dialog.
Future<void> showWorkedinAssessmentDialog(BuildContext context) async {
  await showDialog(
    context: context,
    builder: (ctx) => const Dialog(
      child: SizedBox(
        width: 640,
        height: 600,
        child: WorkedinAssessmentPage(),
      ),
    ),
  );
}
