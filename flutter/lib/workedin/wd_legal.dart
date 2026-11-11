// Terms, privacy and licences (WP-329).
//
// The Assistant shows Workedin's own Terms of Service and Privacy Policy. The
// GNU AGPL-3.0 licence and the upstream copyright notices it inherits as a fork
// are shown here, under About → Licences, and in the LICENCE and NOTICE files.
// The About screens also carry the one-line attribution [kUpstreamAttribution].

import 'dart:io' show Platform;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show rootBundle;
import 'package:flutter_hbb/common.dart' show translate;
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:url_launcher/url_launcher_string.dart';

import 'wd_theme.dart';

const String kWorkedinTermsUrl = 'https://workedin.ca/legal/terms';
const String kWorkedinPrivacyUrl = 'https://workedin.ca/legal/privacy';

/// The app's own copyright line, shown on every About screen.
String get kWorkedinCopyright =>
    'Copyright © ${DateTime.now().year} Workedin Entreprise Inc.';

/// The upstream attribution shown on the About screens next to our copyright
/// (AGPL-3.0 §5/§7(b)). The only RustDesk mention outside About → Licences;
/// allowlisted in .github/scripts/check-branding.sh. Not translated.
const String kUpstreamAttribution =
    'Based on RustDesk, © Purslane Ltd., AGPL-3.0';

/// `?lang=fr|en`, the same as the web app's links to these pages. The language
/// is resolved the same way as translate() and the EN | FR switch.
String _withLang(String url) {
  final opt = bind.mainGetLocalOption(key: 'lang');
  final fr = opt == 'fr' ||
      (opt != 'en' && Platform.localeName.toLowerCase().startsWith('fr'));
  return '$url?lang=${fr ? 'fr' : 'en'}';
}

/// Copy of the repository's LICENCE file (CI checks they stay identical).
const String _kLicenceAsset = 'assets/LICENCE.txt';

/// The original copyright and licence notice of the upstream project. AGPL-3.0
/// §5 requires it to be kept; it is shown here and in NOTICE. Not
/// translated (a legal notice), so it is not in the language files.
const String kUpstreamNotice =
    'RustDesk (https://github.com/rustdesk/rustdesk) — Copyright © Purslane Ltd. '
    'and the RustDesk contributors — GNU Affero General Public License v3.0';

/// The source of the running version (AGPL-3.0 §6/§13): build-baked
/// `SOURCE_CODE_URL`, see `workedin::source_code_url`.
String workedinSourceCodeUrl() => bind.workedinGetSourceCodeUrl();

String _notice(String sourceUrl) => """
Workedin Assistant
$kWorkedinCopyright

This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, version 3.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License below for more details.

Source code of this version: $sourceUrl

Based on $kUpstreamNotice.
""";

bool _registered = false;

void _registerLicence() {
  if (_registered) return;
  _registered = true;
  final notice = _notice(workedinSourceCodeUrl());
  LicenseRegistry.addLicense(() async* {
    final text = await rootBundle.loadString(_kLicenceAsset);
    yield LicenseEntryWithLineBreaks(
        const ['Workedin Assistant'], '$notice\n$text');
  });
}

/// About → Licences: the AGPL notice, the original copyright, a link to the
/// source of this version, and the full texts (the app's LICENCE, then every
/// package it is built with, on Flutter's licence page).
Future<void> showWorkedinLicences(BuildContext context,
    {String version = ''}) async {
  final source = workedinSourceCodeUrl();
  await showDialog<void>(
    context: context,
    builder: (ctx) => AlertDialog(
      backgroundColor: WdColors.bgElevated,
      title: Text(translate('wd_licences'), style: WdType.body),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 420),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                  'Workedin Assistant${version.isEmpty ? '' : ' v$version'}\n'
                  '$kWorkedinCopyright',
                  style: WdType.body),
              const SizedBox(height: WdSpace.md),
              Text(translate('wd_licence_agpl'), style: WdType.bodyMuted),
              const SizedBox(height: WdSpace.md),
              Text(translate('wd_licence_based_on'), style: WdType.bodyMuted),
              const SizedBox(height: WdSpace.xs),
              SelectableText(kUpstreamNotice, style: WdType.bodyMuted),
              const SizedBox(height: WdSpace.md),
              Text(translate('wd_source_code'), style: WdType.body),
              const SizedBox(height: WdSpace.xs),
              InkWell(
                onTap: () => launchUrlString(source),
                child: Text(source,
                    style: const TextStyle(
                        color: WdColors.accent,
                        fontSize: 12.5,
                        decoration: TextDecoration.underline)),
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () {
            _registerLicence();
            showLicensePage(
              context: ctx,
              applicationName: 'Workedin Assistant',
              applicationVersion: version.isEmpty ? null : 'v$version',
              applicationLegalese: kWorkedinCopyright,
            );
          },
          child: Text(translate('wd_licence_full'),
              style: const TextStyle(color: WdColors.accent)),
        ),
        TextButton(
          onPressed: () => Navigator.pop(ctx),
          child: Text(translate('Close'),
              style: const TextStyle(color: WdColors.textMuted)),
        ),
      ],
    ),
  );
}

/// "Terms of Service · Privacy Policy · Licences", small and centred.
class WdLegalLinks extends StatelessWidget {
  const WdLegalLinks({super.key, this.version = ''});
  final String version;

  @override
  Widget build(BuildContext context) {
    Widget link(String label, VoidCallback onTap) => InkWell(
          onTap: onTap,
          borderRadius: BorderRadius.circular(WdRadius.sm),
          child: Padding(
            padding: const EdgeInsets.symmetric(
                horizontal: WdSpace.xs, vertical: 2),
            child: Text(label,
                style: const TextStyle(
                    color: WdColors.textMuted,
                    fontSize: 12,
                    decoration: TextDecoration.underline)),
          ),
        );
    const dot = Text(' · ',
        style: TextStyle(color: WdColors.textFaint, fontSize: 12));
    return Wrap(
      alignment: WrapAlignment.center,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        link(translate('wd_terms'),
            () => launchUrlString(_withLang(kWorkedinTermsUrl))),
        dot,
        link(translate('wd_privacy'),
            () => launchUrlString(_withLang(kWorkedinPrivacyUrl))),
        dot,
        link(translate('wd_licences'),
            () => showWorkedinLicences(context, version: version)),
      ],
    );
  }
}
