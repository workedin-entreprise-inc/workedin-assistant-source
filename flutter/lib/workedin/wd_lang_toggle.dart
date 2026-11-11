// Compact EN | FR language switch for the Workedin screens. Writes the `lang`
// local option (empty = follow the OS locale) and reloads the UI so every
// translate() string re-resolves. Kept out of wd_widgets.dart because it depends
// on the app's FFI + i18n helpers.

import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/platform_model.dart';

import 'wd_theme.dart';

class WdLangToggle extends StatefulWidget {
  /// Called after the language changes so the host can rebuild its own subtree
  /// (translate() only re-resolves on a rebuild). The RustDesk RefreshWrapper
  /// reload doesn't always reach the custom shell, so the host drives it too.
  const WdLangToggle({super.key, this.onChanged});

  final VoidCallback? onChanged;

  @override
  State<WdLangToggle> createState() => _WdLangToggleState();
}

class _WdLangToggleState extends State<WdLangToggle> {
  // The active language: the explicit `lang` override, or the OS default when
  // unset (which is how translate() resolves it too).
  String _active() {
    final opt = bind.mainGetLocalOption(key: 'lang');
    if (opt == 'en' || opt == 'fr') return opt;
    return Platform.localeName.toLowerCase().startsWith('fr') ? 'fr' : 'en';
  }

  Future<void> _set(String lang) async {
    if (_active() == lang) return;
    // Persist the option (Rust translate() reads `lang` from LocalConfig) AND
    // notify the core — mirrors the stock settings language switch exactly.
    await bind.mainSetLocalOption(key: 'lang', value: lang);
    await bind.mainChangeLanguage(lang: lang);
    reloadCurrentWindow(); // RefreshWrapper rebuild (stock windows)
    widget.onChanged?.call(); // rebuild the custom shell subtree so strings re-resolve
    if (mounted) setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final active = _active();
    return Container(
      decoration: BoxDecoration(
        color: WdColors.card,
        borderRadius: BorderRadius.circular(WdRadius.pill),
        border: Border.all(color: WdColors.border),
      ),
      padding: const EdgeInsets.all(2),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          _seg('EN', 'en', active),
          _seg('FR', 'fr', active),
        ],
      ),
    );
  }

  Widget _seg(String label, String lang, String active) {
    final selected = active == lang;
    return GestureDetector(
      onTap: () => _set(lang),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: WdSpace.md, vertical: 5),
        decoration: BoxDecoration(
          color: selected ? WdColors.accentSoft : Colors.transparent,
          borderRadius: BorderRadius.circular(WdRadius.pill),
        ),
        child: Text(
          label,
          style: TextStyle(
            color: selected ? WdColors.accent : WdColors.textMuted,
            fontSize: 12.5,
            fontWeight: FontWeight.w600,
          ),
        ),
      ),
    );
  }
}
