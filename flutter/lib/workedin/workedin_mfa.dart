// Workedin Assistant — second-factor (TOTP) entry. Shown by the sign-in page when
// the platform returns an MFA challenge (the `MFA_REQUIRED` sentinel from the Rust
// login call). Collects the 6-digit authenticator code and completes the session
// via `workedinVerifyMfa`. MFA enrollment lives on the web; this only consumes it.

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common.dart' show translate;
import 'package:flutter_hbb/models/platform_model.dart';

import 'wd_lang_toggle.dart';
import 'wd_theme.dart';
import 'wd_widgets.dart';

class WorkedinMfaView extends StatefulWidget {
  /// Called after the code verifies and the session is established.
  final VoidCallback onVerified;

  /// Called to abandon the MFA step and return to the credential form.
  final VoidCallback onCancel;

  const WorkedinMfaView(
      {super.key, required this.onVerified, required this.onCancel});

  @override
  State<WorkedinMfaView> createState() => _WorkedinMfaViewState();
}

class _WorkedinMfaViewState extends State<WorkedinMfaView> {
  final _code = TextEditingController();
  bool _busy = false;
  String _error = '';

  // Sentinels returned by the Rust verify_mfa call, mapped to friendly copy here.
  static const _kInvalidCode = 'INVALID_CODE';
  static const _kMfaExpired = 'MFA_EXPIRED';

  @override
  void dispose() {
    _code.dispose();
    super.dispose();
  }

  Future<void> _verify() async {
    if (_busy) return;
    final code = _code.text.trim();
    if (code.isEmpty) return;
    setState(() {
      _busy = true;
      _error = '';
    });
    final err = await bind.workedinVerifyMfa(code: code, recovery: false);
    if (!mounted) return;
    if (err.isEmpty) {
      widget.onVerified();
      return;
    }
    setState(() {
      _busy = false;
      _error = _message(err);
    });
  }

  String _message(String err) {
    switch (err) {
      case _kInvalidCode:
        return translate('wd_mfa_invalid');
      case _kMfaExpired:
        return translate('wd_mfa_expired');
      default:
        return err;
    }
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
                const SizedBox(height: WdSpace.xl),
                // Brand lockup: wordmark + "Assistant" (matches the sign-in page).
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
                Text(
                  translate('wd_mfa_title'),
                  style: const TextStyle(
                      color: WdColors.text,
                      fontSize: 15,
                      fontWeight: FontWeight.w600),
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: WdSpace.sm),
                Text(
                  translate('wd_mfa_subtitle'),
                  style: const TextStyle(
                      color: WdColors.textMuted, fontSize: 12.5),
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: WdSpace.xl),
                WdSectionLabel(label: translate('wd_mfa_code_label')),
                const SizedBox(height: WdSpace.sm),
                WdTextField(
                  controller: _code,
                  hint: '123456',
                  icon: Icons.security_rounded,
                  keyboardType: TextInputType.number,
                  inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                  maxLength: 6,
                  autofocus: true,
                  onSubmitted: (_) => _verify(),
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
                    label: translate('wd_mfa_verify'),
                    busy: _busy,
                    onTap: _verify),
                const SizedBox(height: WdSpace.md),
                TextButton(
                  onPressed: widget.onCancel,
                  child: Text(translate('wd_mfa_back'),
                      style: const TextStyle(
                          color: WdColors.textMuted, fontSize: 12.5)),
                ),
                const SizedBox(height: WdSpace.lg),
              ],
            ),
          ),
        ),
        // Language switch pinned top-left, consistent with the sign-in screen.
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
