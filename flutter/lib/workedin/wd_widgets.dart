// Workedin Assistant design-system widgets. Small, composable, dark-only pieces
// that the three compact screens (sign-in, customer, support) assemble. Built on
// Flutter + wd_theme tokens; the only app dependency is translate() for the one
// inline label here (all other copy is passed in already-translated by callers).

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common.dart' show translate;
import 'package:flutter_svg/flutter_svg.dart';

import 'wd_theme.dart';

/// The branded window surface: dark background + a centred, width-capped content
/// column with consistent padding. Every screen wraps its body in this.
class WdScaffold extends StatelessWidget {
  const WdScaffold({super.key, required this.child, this.maxWidth = 460});

  final Widget child;
  final double maxWidth;

  @override
  Widget build(BuildContext context) {
    return Container(
      color: WdColors.bg,
      child: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: BoxConstraints(maxWidth: maxWidth),
            child: Padding(
              padding: const EdgeInsets.fromLTRB(
                  WdSpace.xxl, WdSpace.md, WdSpace.xxl, WdSpace.xl),
              child: child,
            ),
          ),
        ),
      ),
    );
  }
}

/// A small rounded-square icon button (the power + gear controls in the header).
class WdIconSquareButton extends StatelessWidget {
  const WdIconSquareButton({
    super.key,
    required this.icon,
    required this.onTap,
    this.accent = false,
    this.tooltip,
  });

  final IconData icon;
  final VoidCallback onTap;
  final bool accent;
  final String? tooltip;

  @override
  Widget build(BuildContext context) {
    final btn = Material(
      color: accent ? WdColors.accentSoft : WdColors.card,
      borderRadius: BorderRadius.circular(WdRadius.md),
      child: InkWell(
        borderRadius: BorderRadius.circular(WdRadius.md),
        onTap: onTap,
        child: Container(
          width: 40,
          height: 40,
          alignment: Alignment.center,
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(WdRadius.md),
            border: Border.all(
                color: accent ? WdColors.accent.withValues(alpha: 0.4) : WdColors.border),
          ),
          child: Icon(icon,
              size: 18, color: accent ? WdColors.accent : WdColors.textMuted),
        ),
      ),
    );
    return tooltip == null ? btn : Tooltip(message: tooltip!, child: btn);
  }
}

/// Top header: brand mark + name/subtitle, with optional trailing controls.
class WdHeader extends StatelessWidget {
  const WdHeader({super.key, this.trailing});

  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: [
            const WdWordmark(height: 20),
            const SizedBox(height: 4),
            Text(translate('wd_header_remote_access'),
                style: const TextStyle(
                    color: WdColors.label,
                    fontSize: 10.5,
                    fontWeight: FontWeight.w600,
                    letterSpacing: 2)),
          ],
        ),
        const Spacer(),
        if (trailing != null) trailing!,
      ],
    );
  }
}

/// The Workedin wordmark logo (white "WorkedIn" SVG, ~641:105). Sized by height;
/// width follows the aspect ratio.
class WdWordmark extends StatelessWidget {
  const WdWordmark({super.key, this.height = 22});

  final double height;

  @override
  Widget build(BuildContext context) {
    return SvgPicture.asset(
      'assets/workedin_wordmark.svg',
      height: height,
      fit: BoxFit.contain,
    );
  }
}

/// User identity card: avatar initials + name + email, with an optional trailing
/// action (the chevron menu button).
class WdUserCard extends StatelessWidget {
  const WdUserCard({
    super.key,
    required this.name,
    required this.email,
    this.onMenu,
  });

  final String name;
  final String email;
  final VoidCallback? onMenu;

  @override
  Widget build(BuildContext context) {
    return Container(
      decoration: Wd.cardDecoration(color: WdColors.cardAlt),
      padding: const EdgeInsets.all(WdSpace.lg),
      child: Row(
        children: [
          _Avatar(label: Wd.initials(name.isNotEmpty ? name : email)),
          const SizedBox(width: WdSpace.lg),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(name.isNotEmpty ? name : email,
                    style: WdType.title.copyWith(fontSize: 18),
                    overflow: TextOverflow.ellipsis),
                const SizedBox(height: 2),
                Text(email, style: WdType.small, overflow: TextOverflow.ellipsis),
              ],
            ),
          ),
          if (onMenu != null) ...[
            const SizedBox(width: WdSpace.sm),
            WdIconSquareButton(
                icon: Icons.keyboard_arrow_down_rounded, onTap: onMenu!),
          ],
        ],
      ),
    );
  }
}

class _Avatar extends StatelessWidget {
  const _Avatar({required this.label});
  final String label;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: 48,
      height: 48,
      alignment: Alignment.center,
      decoration: const BoxDecoration(
          color: WdColors.avatarBg, shape: BoxShape.circle),
      child: Text(label,
          style: const TextStyle(
              color: WdColors.avatarFg,
              fontSize: 15,
              fontWeight: FontWeight.w700)),
    );
  }
}

/// A status row: a "ready" pill on the left, free-form meta on the right.
class WdStatusRow extends StatelessWidget {
  const WdStatusRow({
    super.key,
    required this.statusLabel,
    this.trailing,
    this.dotColor = WdColors.ready,
  });

  final String statusLabel;
  final Widget? trailing;
  final Color dotColor;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Container(
          padding: const EdgeInsets.symmetric(
              horizontal: WdSpace.md, vertical: WdSpace.sm),
          decoration: BoxDecoration(
            color: WdColors.card,
            borderRadius: BorderRadius.circular(WdRadius.pill),
            border: Border.all(color: WdColors.border),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(
                width: 8,
                height: 8,
                decoration: BoxDecoration(
                    color: dotColor, shape: BoxShape.circle),
              ),
              const SizedBox(width: WdSpace.sm),
              Text(statusLabel,
                  style: const TextStyle(
                      color: WdColors.text,
                      fontSize: 13.5,
                      fontWeight: FontWeight.w600)),
            ],
          ),
        ),
        const Spacer(),
        if (trailing != null) trailing!,
      ],
    );
  }
}

/// "🛡 End-to-end encrypted" meta used on the customer status row.
class WdEncryptedMeta extends StatelessWidget {
  const WdEncryptedMeta({super.key, required this.label});
  final String label;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        const Icon(Icons.shield_outlined, size: 15, color: WdColors.ready),
        const SizedBox(width: 6),
        Text(label,
            style: const TextStyle(color: WdColors.ready, fontSize: 13)),
      ],
    );
  }
}

/// The Peer ID card: label + Copy button, the big grouped id, and a helper line.
class WdPeerIdCard extends StatelessWidget {
  const WdPeerIdCard({
    super.key,
    required this.peerId,
    required this.label,
    required this.copyLabel,
    required this.helper,
    required this.copiedMessage,
  });

  final String peerId;
  final String label;
  final String copyLabel;
  final String helper;
  final String copiedMessage;

  @override
  Widget build(BuildContext context) {
    final grouped = Wd.groupPeerId(peerId);
    return Container(
      width: double.infinity,
      decoration: Wd.cardDecoration(radius: WdRadius.xl),
      padding: const EdgeInsets.all(WdSpace.xl),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Text(label, style: WdType.label),
              const Spacer(),
              _CopyButton(
                value: peerId,
                copyLabel: copyLabel,
                copiedMessage: copiedMessage,
              ),
            ],
          ),
          const SizedBox(height: WdSpace.lg),
          Text(grouped.isEmpty ? '— — —' : grouped, style: WdType.peerId),
          const SizedBox(height: WdSpace.md),
          Text(helper, style: WdType.small),
        ],
      ),
    );
  }
}

class _CopyButton extends StatelessWidget {
  const _CopyButton({
    required this.value,
    required this.copyLabel,
    required this.copiedMessage,
  });

  final String value;
  final String copyLabel;
  final String copiedMessage;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: WdColors.bgElevated,
      borderRadius: BorderRadius.circular(WdRadius.sm),
      child: InkWell(
        borderRadius: BorderRadius.circular(WdRadius.sm),
        onTap: () async {
          await Clipboard.setData(ClipboardData(text: value));
          if (context.mounted) {
            ScaffoldMessenger.of(context).showSnackBar(
              SnackBar(content: Text(copiedMessage), duration: const Duration(seconds: 1)),
            );
          }
        },
        child: Container(
          padding: const EdgeInsets.symmetric(
              horizontal: WdSpace.md, vertical: WdSpace.sm),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(WdRadius.sm),
            border: Border.all(color: WdColors.border),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.content_copy_rounded,
                  size: 14, color: WdColors.textMuted),
              const SizedBox(width: 6),
              Text(copyLabel,
                  style: const TextStyle(
                      color: WdColors.textMuted,
                      fontSize: 13,
                      fontWeight: FontWeight.w500)),
            ],
          ),
        ),
      ),
    );
  }
}

/// A bordered text input with a leading icon (email, password, search).
class WdTextField extends StatelessWidget {
  const WdTextField({
    super.key,
    required this.controller,
    required this.hint,
    this.icon,
    this.obscure = false,
    this.suffix,
    this.keyboardType,
    this.onSubmitted,
    this.autofocus = false,
    this.inputFormatters,
    this.maxLength,
  });

  final TextEditingController controller;
  final String hint;
  final IconData? icon;
  final bool obscure;
  final Widget? suffix;
  final TextInputType? keyboardType;
  final ValueChanged<String>? onSubmitted;
  final bool autofocus;
  final List<TextInputFormatter>? inputFormatters;
  final int? maxLength;

  @override
  Widget build(BuildContext context) {
    return Container(
      decoration: BoxDecoration(
        color: WdColors.bgElevated,
        borderRadius: BorderRadius.circular(WdRadius.md),
        border: Border.all(color: WdColors.borderStrong),
      ),
      padding: const EdgeInsets.symmetric(horizontal: WdSpace.md),
      child: Row(
        children: [
          if (icon != null) ...[
            Icon(icon, size: 18, color: WdColors.textFaint),
            const SizedBox(width: WdSpace.md),
          ],
          Expanded(
            child: TextField(
              controller: controller,
              obscureText: obscure,
              keyboardType: keyboardType,
              autofocus: autofocus,
              onSubmitted: onSubmitted,
              inputFormatters: inputFormatters,
              maxLength: maxLength,
              style: WdType.body,
              cursorColor: WdColors.accent,
              decoration: InputDecoration(
                isCollapsed: true,
                // Hide the maxLength character counter (keeps the compact row clean).
                counterText: '',
                // Override the global dark theme's grey fill — the container
                // already provides the (themed) background.
                filled: false,
                fillColor: Colors.transparent,
                contentPadding:
                    const EdgeInsets.symmetric(vertical: WdSpace.lg),
                border: InputBorder.none,
                enabledBorder: InputBorder.none,
                focusedBorder: InputBorder.none,
                hintText: hint,
                hintStyle: const TextStyle(color: WdColors.textFaint, fontSize: 14),
              ),
            ),
          ),
          if (suffix != null) suffix!,
        ],
      ),
    );
  }
}

/// The primary (blue) action button.
class WdPrimaryButton extends StatelessWidget {
  const WdPrimaryButton({
    super.key,
    required this.label,
    required this.onTap,
    this.busy = false,
    this.trailingIcon,
    this.expand = true,
  });

  final String label;
  final VoidCallback? onTap;
  final bool busy;
  final IconData? trailingIcon;
  final bool expand;

  @override
  Widget build(BuildContext context) {
    final child = Material(
      color: onTap == null ? WdColors.accent.withValues(alpha: 0.5) : WdColors.accent,
      borderRadius: BorderRadius.circular(WdRadius.md),
      child: InkWell(
        borderRadius: BorderRadius.circular(WdRadius.md),
        onTap: busy ? null : onTap,
        child: Container(
          height: 48,
          alignment: Alignment.center,
          padding: const EdgeInsets.symmetric(horizontal: WdSpace.xl),
          child: busy
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(
                      strokeWidth: 2, color: Colors.white))
              : Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(label,
                        style: const TextStyle(
                            color: Colors.white,
                            fontSize: 15,
                            fontWeight: FontWeight.w600)),
                    if (trailingIcon != null) ...[
                      const SizedBox(width: WdSpace.sm),
                      Icon(trailingIcon, size: 18, color: Colors.white),
                    ],
                  ],
                ),
        ),
      ),
    );
    return expand ? SizedBox(width: double.infinity, child: child) : child;
  }
}

/// An uppercase section label, optionally with a leading icon.
class WdSectionLabel extends StatelessWidget {
  const WdSectionLabel({super.key, required this.label, this.icon});
  final String label;
  final IconData? icon;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        if (icon != null) ...[
          Icon(icon, size: 13, color: WdColors.label),
          const SizedBox(width: 6),
        ],
        Text(label, style: WdType.label),
      ],
    );
  }
}

/// A recent-session list row: friendly name + grouped id + chevron.
class WdSessionRow extends StatelessWidget {
  const WdSessionRow({
    super.key,
    required this.title,
    required this.peerId,
    required this.onTap,
  });

  final String title;
  final String peerId;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: WdColors.cardAlt,
      borderRadius: BorderRadius.circular(WdRadius.md),
      child: InkWell(
        borderRadius: BorderRadius.circular(WdRadius.md),
        onTap: onTap,
        child: Container(
          padding: const EdgeInsets.symmetric(
              horizontal: WdSpace.lg, vertical: WdSpace.md),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(WdRadius.md),
            border: Border.all(color: WdColors.border),
          ),
          child: Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(title,
                        style: WdType.body.copyWith(fontWeight: FontWeight.w600),
                        overflow: TextOverflow.ellipsis),
                    const SizedBox(height: 3),
                    Text(Wd.groupPeerId(peerId), style: WdType.monoSmall),
                  ],
                ),
              ),
              const Icon(Icons.arrow_forward_ios_rounded,
                  size: 14, color: WdColors.textFaint),
            ],
          ),
        ),
      ),
    );
  }
}

/// The dark info banner on the customer screen ("Waiting for incoming…").
class WdInfoBanner extends StatelessWidget {
  const WdInfoBanner({super.key, required this.text, this.icon = Icons.bolt});
  final String text;
  final IconData icon;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      decoration: Wd.cardDecoration(),
      padding: const EdgeInsets.all(WdSpace.lg),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, size: 16, color: WdColors.accent),
          const SizedBox(width: WdSpace.md),
          Expanded(child: Text(text, style: WdType.bodyMuted)),
        ],
      ),
    );
  }
}

/// Footer: a hairline divider then version/build on the left, region on the right.
class WdFooter extends StatelessWidget {
  const WdFooter({super.key, required this.left, this.right});
  final String left;
  final String? right;

  @override
  Widget build(BuildContext context) {
    return Column(
      children: [
        const Divider(color: WdColors.border, height: 1),
        const SizedBox(height: WdSpace.md),
        Row(
          children: [
            Text(left, style: const TextStyle(color: WdColors.textFaint, fontSize: 12)),
            const Spacer(),
            if (right != null)
              Text(right!,
                  style: const TextStyle(color: WdColors.textFaint, fontSize: 12)),
          ],
        ),
      ],
    );
  }
}
