// Workedin Platform login screen for the assistant (Phase 0 foundation).
//
// Email + password sign-in against the Workedin Platform. On success the Rust
// core persists the JWT + refresh token (encrypted) in the local config; both
// the Security Diagnostics and Remote Desktop features require being signed in.
// Link-code and OAuth sign-in will be added later alongside these fields.

import 'package:flutter/material.dart';
import 'package:flutter_hbb/models/platform_model.dart';

class WorkedinLoginPage extends StatefulWidget {
  /// Called after a successful login or logout so the host can refresh its UI.
  final VoidCallback? onChanged;
  const WorkedinLoginPage({super.key, this.onChanged});

  @override
  State<WorkedinLoginPage> createState() => _WorkedinLoginPageState();
}

class _WorkedinLoginPageState extends State<WorkedinLoginPage> {
  final _server = TextEditingController();
  final _email = TextEditingController();
  final _password = TextEditingController();
  bool _busy = false;
  bool _loggedIn = false;
  String _userId = '';
  String _status = '';
  bool _error = false;

  @override
  void initState() {
    super.initState();
    _server.text = bind.workedinGetApiServer();
    _refreshState();
  }

  @override
  void dispose() {
    _server.dispose();
    _email.dispose();
    _password.dispose();
    super.dispose();
  }

  void _refreshState() {
    setState(() {
      _loggedIn = bind.workedinIsLoggedIn();
      _userId = bind.workedinGetUserId();
    });
  }

  Future<void> _login() async {
    setState(() {
      _busy = true;
      _status = '';
      _error = false;
    });
    final err = await bind.workedinLoginWithPassword(
      server: _server.text.trim(),
      email: _email.text.trim(),
      password: _password.text,
    );
    if (!mounted) return;
    setState(() => _busy = false);
    if (err.isEmpty) {
      _password.clear();
      _refreshState();
      widget.onChanged?.call();
    } else {
      setState(() {
        _status = err;
        _error = true;
      });
    }
  }

  Future<void> _logout() async {
    setState(() => _busy = true);
    await bind.workedinLogout();
    if (!mounted) return;
    setState(() {
      _busy = false;
      _status = '';
      _error = false;
    });
    _refreshState();
    widget.onChanged?.call();
  }

  // Phase 0 verification: round-trip the token against /api/v1/auth/user.
  Future<void> _verify() async {
    setState(() {
      _busy = true;
      _status = '';
      _error = false;
    });
    final body = await bind.workedinWhoami();
    if (!mounted) return;
    setState(() {
      _busy = false;
      _error = body.isEmpty;
      _status = body.isEmpty ? 'Verification failed (token rejected)' : body;
    });
  }

  @override
  Widget build(BuildContext context) {
    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 420),
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: _loggedIn ? _buildSignedIn() : _buildSignIn(),
        ),
      ),
    );
  }

  Widget _buildSignIn() {
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text('Sign in to Workedin',
            style: Theme.of(context).textTheme.headlineSmall,
            textAlign: TextAlign.center),
        const SizedBox(height: 4),
        Text('Your Workedin account is required to use the assistant.',
            style: Theme.of(context).textTheme.bodySmall,
            textAlign: TextAlign.center),
        const SizedBox(height: 20),
        TextField(
          controller: _server,
          enabled: !_busy,
          decoration: const InputDecoration(
            labelText: 'Workedin server',
            prefixIcon: Icon(Icons.dns_outlined),
            border: OutlineInputBorder(),
          ),
        ),
        const SizedBox(height: 12),
        TextField(
          controller: _email,
          enabled: !_busy,
          keyboardType: TextInputType.emailAddress,
          autofillHints: const [AutofillHints.email],
          decoration: const InputDecoration(
            labelText: 'Email',
            prefixIcon: Icon(Icons.alternate_email),
            border: OutlineInputBorder(),
          ),
        ),
        const SizedBox(height: 12),
        TextField(
          controller: _password,
          enabled: !_busy,
          obscureText: true,
          autofillHints: const [AutofillHints.password],
          onSubmitted: (_) => _busy ? null : _login(),
          decoration: const InputDecoration(
            labelText: 'Password',
            prefixIcon: Icon(Icons.lock_outline),
            border: OutlineInputBorder(),
          ),
        ),
        const SizedBox(height: 20),
        FilledButton(
          onPressed: _busy ? null : _login,
          child: _busy
              ? const SizedBox(
                  height: 18,
                  width: 18,
                  child: CircularProgressIndicator(strokeWidth: 2))
              : const Text('Sign in'),
        ),
        if (_status.isNotEmpty) _statusText(),
      ],
    );
  }

  Widget _buildSignedIn() {
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const Icon(Icons.verified_user, size: 48, color: Colors.green),
        const SizedBox(height: 12),
        Text('Signed in to Workedin',
            style: Theme.of(context).textTheme.titleMedium,
            textAlign: TextAlign.center),
        const SizedBox(height: 4),
        Text('User: $_userId',
            style: Theme.of(context).textTheme.bodySmall,
            textAlign: TextAlign.center),
        const SizedBox(height: 20),
        OutlinedButton.icon(
          onPressed: _busy ? null : _verify,
          icon: const Icon(Icons.cloud_done_outlined),
          label: const Text('Verify connection'),
        ),
        const SizedBox(height: 8),
        TextButton.icon(
          onPressed: _busy ? null : _logout,
          icon: const Icon(Icons.logout),
          label: const Text('Sign out'),
        ),
        if (_status.isNotEmpty) _statusText(),
      ],
    );
  }

  Widget _statusText() {
    return Padding(
      padding: const EdgeInsets.only(top: 16),
      child: Text(
        _status,
        style: TextStyle(
            color: _error ? Colors.red : Colors.green, fontSize: 12),
        textAlign: TextAlign.center,
      ),
    );
  }
}

/// Show the Workedin login as a modal dialog.
Future<void> showWorkedinLoginDialog(BuildContext context,
    {VoidCallback? onChanged}) async {
  await showDialog(
    context: context,
    builder: (ctx) => Dialog(
      child: SizedBox(
        width: 460,
        child: WorkedinLoginPage(onChanged: () {
          onChanged?.call();
        }),
      ),
    ),
  );
}
