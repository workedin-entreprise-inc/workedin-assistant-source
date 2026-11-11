// Workedin Assistant — sign-in screen. Email + password against the platform
// (server baked at build time, never shown). Social providers are rendered to
// match the design and wired by the link-code flow (Phase 10).

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart' show translate;
import 'package:flutter_hbb/models/platform_model.dart';

import 'wd_lang_toggle.dart';
import 'wd_legal.dart';
import 'wd_theme.dart';
import 'wd_widgets.dart';
import 'workedin_mfa.dart';

class WorkedinSignInPage extends StatefulWidget {
  /// Called after a successful sign-in so the shell can switch to the role screen.
  final VoidCallback onSignedIn;

  /// Back to where the sign-in link was, for someone who followed it by mistake and
  /// has no account: the code screen or the paired page (WP-195).
  final VoidCallback onBack;
  final String backLabel;

  const WorkedinSignInPage(
      {super.key,
      required this.onSignedIn,
      required this.onBack,
      required this.backLabel});

  @override
  State<WorkedinSignInPage> createState() => _WorkedinSignInPageState();
}

class _WorkedinSignInPageState extends State<WorkedinSignInPage> {
  final _email = TextEditingController();
  final _password = TextEditingController();
  bool _obscure = true;
  bool _busy = false;
  bool _oauthBusy = false;
  bool _mfaStage = false;
  String _error = '';

  // Sentinel the Rust OAuth flow returns when the user cancels — not a real error.
  static const _kOauthCancelled = 'Cancelled';
  // Sentinel the Rust login returns when the account needs a second factor: the
  // password was accepted and a challenge is now pending verify_mfa().
  static const _kMfaRequired = 'MFA_REQUIRED';

  @override
  void dispose() {
    _email.dispose();
    _password.dispose();
    super.dispose();
  }

  Future<void> _signIn() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = '';
    });
    final err = await bind.workedinLoginWithPassword(
      server: bind.workedinGetApiServer(),
      email: _email.text.trim(),
      password: _password.text,
    );
    if (!mounted) return;
    if (err.isEmpty) {
      _password.clear();
      widget.onSignedIn();
    } else if (err == _kMfaRequired) {
      // Password OK, second factor pending — switch to the code-entry screen.
      setState(() {
        _busy = false;
        _error = '';
        _mfaStage = true;
      });
    } else {
      setState(() {
        _busy = false;
        _error = err;
      });
    }
  }

  // Browser-delegated social sign-in (loopback). Opens the provider's web login;
  // the assistant captures the result and signs in.
  Future<void> _social(String provider) async {
    if (_busy || _oauthBusy) return;
    setState(() {
      _oauthBusy = true;
      _error = '';
    });
    final err = await bind.workedinOauthLogin(provider: provider);
    if (!mounted) return;
    if (err.isEmpty) {
      widget.onSignedIn();
    } else {
      setState(() {
        _oauthBusy = false;
        // A user-initiated cancel isn't an error — clear silently.
        _error = err == _kOauthCancelled ? '' : err;
      });
    }
  }

  // Abort a pending browser sign-in. Unblocks the Rust loopback wait, which
  // returns the cancel sentinel; clear the spinner immediately for responsiveness.
  void _cancelSocial() {
    if (!_oauthBusy) return;
    bind.workedinOauthCancel();
    setState(() => _oauthBusy = false);
  }

  @override
  Widget build(BuildContext context) {
    // Second-factor step: password was accepted, collect the TOTP code. A nested
    // view (no session exists yet, so the shell can't route to it by role).
    if (_mfaStage) {
      return WorkedinMfaView(
        onVerified: () {
          _password.clear();
          widget.onSignedIn();
        },
        onCancel: () => setState(() {
          _mfaStage = false;
          _error = '';
        }),
      );
    }
    return Stack(
      children: [
        WdScaffold(
          maxWidth: 400,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const SizedBox(height: WdSpace.xl),
                // Brand lockup: wordmark + "Assistant".
                Column(
                  children: const [
                    WdWordmark(height: 34),
                    SizedBox(height: WdSpace.md),
                    Text(
                      'Assistant',
                      style: TextStyle(
                        color: WdColors.text,
                        fontSize: 17,
                        fontWeight: FontWeight.w600,
                        letterSpacing: 6,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: WdSpace.xxl),

                // Email
                WdSectionLabel(label: translate('wd_signin_email_label')),
                const SizedBox(height: WdSpace.sm),
                WdTextField(
                  controller: _email,
                  hint: translate('wd_signin_email_hint'),
                  icon: Icons.mail_outline_rounded,
                  keyboardType: TextInputType.emailAddress,
                  autofocus: true,
                ),
                const SizedBox(height: WdSpace.lg),

                // Password
                Row(
                  children: [
                    WdSectionLabel(
                        label: translate('wd_signin_password_label')),
                    const Spacer(),
                  ],
                ),
                const SizedBox(height: WdSpace.sm),
                WdTextField(
                  controller: _password,
                  hint: '••••••••',
                  icon: Icons.lock_outline_rounded,
                  obscure: _obscure,
                  onSubmitted: (_) => _signIn(),
                  suffix: IconButton(
                    splashRadius: 18,
                    icon: Icon(
                        _obscure
                            ? Icons.visibility_outlined
                            : Icons.visibility_off_outlined,
                        size: 18,
                        color: WdColors.textFaint),
                    onPressed: () => setState(() => _obscure = !_obscure),
                  ),
                ),
                if (_error.isNotEmpty) ...[
                  const SizedBox(height: WdSpace.md),
                  Text(_error,
                      style: const TextStyle(
                          color: WdColors.danger, fontSize: 12.5),
                      textAlign: TextAlign.center),
                ],
                const SizedBox(height: WdSpace.xl),
                WdPrimaryButton(
                    label: translate('wd_signin_submit'),
                    busy: _busy,
                    onTap: _signIn),

                const SizedBox(height: WdSpace.xl),
                _OrDivider(label: translate('wd_signin_or_continue')),
                const SizedBox(height: WdSpace.lg),
                Row(
                  children: [
                    Expanded(
                        child: _SocialButton(
                            label: 'Google',
                            icon: Icons.g_mobiledata_rounded,
                            onTap: () => _social('google'))),
                    const SizedBox(width: WdSpace.md),
                    Expanded(
                        child: _SocialButton(
                            label: 'Apple',
                            icon: Icons.apple,
                            onTap: () => _social('apple'))),
                    const SizedBox(width: WdSpace.md),
                    Expanded(
                        child: _SocialButton(
                            label: 'Facebook',
                            icon: Icons.facebook,
                            onTap: () => _social('facebook'))),
                  ],
                ),
                if (_oauthBusy) ...[
                  const SizedBox(height: WdSpace.md),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      const SizedBox(
                          width: 14,
                          height: 14,
                          child: CircularProgressIndicator(
                              strokeWidth: 2, color: WdColors.accent)),
                      const SizedBox(width: WdSpace.sm),
                      Text(translate('wd_signin_browser_wait'),
                          style: const TextStyle(
                              color: WdColors.textMuted, fontSize: 12.5)),
                    ],
                  ),
                  TextButton(
                    onPressed: _cancelSocial,
                    child: Text(translate('wd_cancel'),
                        style: const TextStyle(
                            color: WdColors.textMuted, fontSize: 12.5)),
                  ),
                ],
                const SizedBox(height: WdSpace.md),
                TextButton(
                  // Not mid sign-in: leaving would drop its result.
                  onPressed: _busy || _oauthBusy ? null : widget.onBack,
                  child: Text(widget.backLabel,
                      style: const TextStyle(
                          color: WdColors.accent, fontSize: 13)),
                ),
                const SizedBox(height: WdSpace.md),
                // WP-329: what signing in agrees to, and the app's licences.
                Text(translate('wd_signin_agree'),
                    textAlign: TextAlign.center,
                    style: const TextStyle(
                        color: WdColors.textFaint, fontSize: 12)),
                const SizedBox(height: WdSpace.xs),
                const WdLegalLinks(),
                const SizedBox(height: WdSpace.lg),
              ],
            ),
          ),
        ),
        // Language switch pinned near the top-left, kept OUT of the vertically
        // centered form so it doesn't drift to the middle. Aligned with the
        // form's left edge via the same max-width + padding. Nudge `top` to taste.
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
}

class _OrDivider extends StatelessWidget {
  const _OrDivider({required this.label});
  final String label;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        const Expanded(child: Divider(color: WdColors.border)),
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: WdSpace.md),
          child: Text(label, style: WdType.label),
        ),
        const Expanded(child: Divider(color: WdColors.border)),
      ],
    );
  }
}

class _SocialButton extends StatelessWidget {
  const _SocialButton(
      {required this.label, required this.icon, required this.onTap});
  final String label;
  final IconData icon;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: WdColors.card,
      borderRadius: BorderRadius.circular(WdRadius.md),
      child: InkWell(
        borderRadius: BorderRadius.circular(WdRadius.md),
        onTap: onTap,
        child: Container(
          height: 46,
          alignment: Alignment.center,
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(WdRadius.md),
            border: Border.all(color: WdColors.border),
          ),
          child: Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Icon(icon, size: 18, color: WdColors.text),
              const SizedBox(width: 6),
              Flexible(
                child: Text(label,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                        color: WdColors.text,
                        fontSize: 13,
                        fontWeight: FontWeight.w500)),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
