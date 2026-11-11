// Workedin Assistant design system — colour, spacing and type tokens for the
// compact, fully-branded remote-access UI. Dark-only by design (the Assistant is
// a focused agent, not a full app). Tokens are derived from the product design;
// keep this the single source of truth so every screen stays pixel-consistent.

import 'package:flutter/material.dart';

/// Brand + surface colours.
class WdColors {
  WdColors._();

  // Window / surfaces (near-black with subtle elevation steps).
  static const Color bg = Color(0xFF0A0B0D); // window background
  static const Color bgElevated = Color(0xFF101216); // raised panels
  static const Color card = Color(0xFF141619); // cards / inputs
  static const Color cardAlt = Color(0xFF17191D); // user card / list rows
  static const Color border = Color(0xFF24272E); // hairline borders
  static const Color borderStrong = Color(0xFF2E323A);

  // Brand accent (blue).
  static const Color accent = Color(0xFF4F7DF6);
  static const Color accentHover = Color(0xFF5C88F8);
  static const Color accentSoft = Color(0x1A4F7DF6); // 10% tint for chips/icons

  // Status.
  static const Color ready = Color(0xFF34D399); // green "ready" dot
  static const Color readySoft = Color(0x1A34D399);
  static const Color danger = Color(0xFFF87171);

  // Text.
  static const Color text = Color(0xFFF4F5F7); // primary
  static const Color textMuted = Color(0xFF9AA0AA); // secondary
  static const Color textFaint = Color(0xFF6B7280); // tertiary / hints
  static const Color label = Color(0xFF7C828C); // uppercase labels

  // Avatar.
  static const Color avatarBg = Color(0xFF1B2A4A);
  static const Color avatarFg = Color(0xFF7FA6FF);
}

/// Spacing scale (8pt-ish, tuned to the design).
class WdSpace {
  WdSpace._();
  static const double xs = 4;
  static const double sm = 8;
  static const double md = 12;
  static const double lg = 16;
  static const double xl = 20;
  static const double xxl = 24;
  static const double xxxl = 32;
}

/// Corner radii.
class WdRadius {
  WdRadius._();
  static const double sm = 8;
  static const double md = 12;
  static const double lg = 14;
  static const double xl = 18;
  static const double pill = 999;
}

/// Type ramp. Uses the default platform font for UI and a monospace face for the
/// Peer ID. Kept as helpers so callers don't repeat sizes/weights.
class WdType {
  WdType._();

  static const String _mono = 'monospace';

  static const TextStyle title = TextStyle(
    color: WdColors.text,
    fontSize: 19,
    fontWeight: FontWeight.w700,
    height: 1.2,
  );

  static const TextStyle heading = TextStyle(
    color: WdColors.text,
    fontSize: 16,
    fontWeight: FontWeight.w600,
  );

  static const TextStyle body = TextStyle(
    color: WdColors.text,
    fontSize: 14,
    fontWeight: FontWeight.w400,
    height: 1.4,
  );

  static const TextStyle bodyMuted = TextStyle(
    color: WdColors.textMuted,
    fontSize: 14,
    height: 1.45,
  );

  static const TextStyle small = TextStyle(
    color: WdColors.textMuted,
    fontSize: 12.5,
  );

  /// Uppercase, letter-spaced section labels ("YOUR PEER ID").
  static const TextStyle label = TextStyle(
    color: WdColors.label,
    fontSize: 11.5,
    fontWeight: FontWeight.w600,
    letterSpacing: 1.4,
  );

  /// The big grouped Peer ID.
  static const TextStyle peerId = TextStyle(
    color: WdColors.text,
    fontFamily: _mono,
    fontSize: 38,
    fontWeight: FontWeight.w700,
    letterSpacing: 2,
    height: 1.05,
  );

  /// Monospace id used in list rows / helper lines.
  static const TextStyle monoSmall = TextStyle(
    color: WdColors.textFaint,
    fontFamily: _mono,
    fontSize: 12.5,
    letterSpacing: 1.5,
  );
}

/// Shared helpers.
class Wd {
  Wd._();

  /// Standard card decoration (surface + hairline border).
  static BoxDecoration cardDecoration({
    Color? color,
    double radius = WdRadius.lg,
    Color? borderColor,
  }) =>
      BoxDecoration(
        color: color ?? WdColors.card,
        borderRadius: BorderRadius.circular(radius),
        border: Border.all(color: borderColor ?? WdColors.border),
      );

  /// Group a raw peer id ("482915630") into "482 915 630".
  static String groupPeerId(String id) {
    final digits = id.replaceAll(RegExp(r'\s+'), '');
    if (digits.isEmpty) return '';
    final buf = StringBuffer();
    for (var i = 0; i < digits.length; i++) {
      if (i > 0 && i % 3 == 0) buf.write(' ');
      buf.write(digits[i]);
    }
    return buf.toString();
  }

  /// Initials for an avatar from a display name (falls back to email/local-part).
  static String initials(String nameOrEmail) {
    final s = nameOrEmail.trim();
    if (s.isEmpty) return '?';
    final namePart = s.contains('@') ? s.split('@').first : s;
    final parts = namePart.split(RegExp(r'[\s._-]+')).where((p) => p.isNotEmpty).toList();
    if (parts.isEmpty) return '?';
    if (parts.length == 1) {
      return parts.first.substring(0, parts.first.length >= 2 ? 2 : 1).toUpperCase();
    }
    return (parts.first[0] + parts.last[0]).toUpperCase();
  }
}
