// Unit tests for the customer status card's pure priority/mode selection
// (WP-82). The widget renders straight from `pickStatusMode`, so these cases
// cover the real logic — in particular that a never-enrolled computer stays on
// the clean idle default and never shows "starting…" or "service not running".

import 'package:flutter_hbb/workedin/wd_security_card.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('pickStatusMode', () {
    WdStatusMode mode(
      String state, {
      bool sessionActive = false,
      bool everInvolved = false,
      bool stale = false,
      bool removedExpired = false,
    }) =>
        pickStatusMode(
          sessionActive: sessionActive,
          state: state,
          everInvolved: everInvolved,
          stale: stale,
          removedExpired: removedExpired,
        );

    test('common never-enrolled states stay on the idle default', () {
      // No company package / not chosen / expert-only, and the empty "{}" status
      // on a computer that was never involved → always idle, never starting and
      // never unavailable. This is the most common client.
      for (final s in ['NO_PACKAGE', 'NOT_CHOSEN', 'EXPERT_ONLY', 'UNKNOWN', '']) {
        expect(mode(s, everInvolved: false), WdStatusMode.idle,
            reason: '"$s" with everInvolved=false should be idle');
      }
      // Even stale, a never-involved computer must not show "not running".
      expect(mode('', everInvolved: false, stale: true), WdStatusMode.idle);
      expect(mode('NO_PACKAGE', everInvolved: false, stale: true),
          WdStatusMode.idle);
    });

    test('a live session wins over everything', () {
      expect(mode('DOWNLOADING', sessionActive: true), WdStatusMode.session);
      expect(mode('', sessionActive: true, everInvolved: true),
          WdStatusMode.session);
      expect(mode('FAILED', sessionActive: true, stale: true),
          WdStatusMode.session);
    });

    test('changing states map to the changing mode', () {
      for (final s in [
        'READY',
        'IN_PROGRESS',
        'NOT_READY',
        'DOWNLOADING',
        'INSTALLING',
        'REGISTERING',
        'REMOVING',
        'REMOVED',
      ]) {
        expect(mode(s), WdStatusMode.changing, reason: '"$s" should be changing');
      }
    });

    test('FAILED is an action', () {
      expect(mode('FAILED'), WdStatusMode.action);
    });

    test('"Protection removed" is a brief confirmation then settles to idle', () {
      // REMOVING → REMOVED shows the confirmation (changing), then after the
      // timeout the card returns to the idle default on its own, even if the
      // service still reports REMOVED.
      expect(mode('REMOVING'), WdStatusMode.changing);
      expect(mode('REMOVED', removedExpired: false), WdStatusMode.changing);
      expect(mode('REMOVED', removedExpired: true, everInvolved: true),
          WdStatusMode.idle);
      // Removal is terminal: an expired REMOVED settles to idle even if the status
      // has since gone stale (a service-down alarm would be spurious for a device
      // that is now un-enrolled).
      expect(
          mode('REMOVED',
              removedExpired: true, everInvolved: true, stale: true),
          WdStatusMode.idle);
      // A live remote session still wins over the expired removal.
      expect(mode('REMOVED', removedExpired: true, sessionActive: true),
          WdStatusMode.session);
      // Once the backend deletes the row it answers NOT_CHOSEN → idle regardless.
      expect(mode('NOT_CHOSEN', everInvolved: true), WdStatusMode.idle);
    });

    test('protected states are the idle default (with a badge)', () {
      expect(mode('INSTALLED'), WdStatusMode.idle);
      expect(mode('PROTECTED'), WdStatusMode.idle);
    });

    test('empty status after real activity shows starting', () {
      expect(mode('', everInvolved: true), WdStatusMode.starting);
    });

    test('stale status after real activity shows unavailable', () {
      expect(mode('INSTALLED', everInvolved: true, stale: true),
          WdStatusMode.unavailable);
      expect(mode('DOWNLOADING', everInvolved: true, stale: true),
          WdStatusMode.unavailable);
    });

    test('case and whitespace are normalised', () {
      expect(mode('  downloading '), WdStatusMode.changing);
      expect(mode('failed'), WdStatusMode.action);
    });
  });

  group('wdStateIsInvolved', () {
    test('true for chosen/changing/protected/failed states', () {
      for (final s in [
        'READY',
        'IN_PROGRESS',
        'NOT_READY',
        'DOWNLOADING',
        'INSTALLING',
        'REGISTERING',
        'REMOVING',
        'REMOVED',
        'INSTALLED',
        'PROTECTED',
        'FAILED',
      ]) {
        expect(wdStateIsInvolved(s), isTrue, reason: '"$s" should be involved');
      }
    });

    test('false for never-enrolled / unknown states', () {
      for (final s in [
        '',
        'NO_PACKAGE',
        'NO_INSTALLER',
        'NOT_CHOSEN',
        'EXPERT_ONLY',
        'UNKNOWN',
        'SOMETHING_NEW',
      ]) {
        expect(wdStateIsInvolved(s), isFalse,
            reason: '"$s" should not be involved');
      }
    });
  });
}
