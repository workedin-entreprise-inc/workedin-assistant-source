// Unit tests for how the code screen shows the code and the time left (WP-195).

import 'package:flutter_hbb/workedin/workedin_pairing.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('a paired computer says what its protection state means', () {
    expect(wdPairedHeadlineKey('PROTECTED'), '');
    expect(wdPairedHeadlineKey('INSTALLED'), '');
    for (final s in ['', 'READY', 'IN_PROGRESS']) {
      expect(wdPairedHeadlineKey(s), 'wd_sec_installing');
    }
    for (final s in ['NOT_CHOSEN', 'REMOVED']) {
      expect(wdPairedHeadlineKey(s), 'wd_pair_not_protected');
    }
    for (final s in ['NOT_READY', 'NO_PACKAGE', 'SOMETHING_NEW']) {
      expect(wdPairedHeadlineKey(s), 'wd_pair_inactive');
    }
  });

  test('the code is shown in two groups of three', () {
    expect(wdFormatPairingCode('4KF92Q'), '4KF-92Q');
    // Anything else is shown as it came, rather than cut up.
    expect(wdFormatPairingCode('4KF92'), '4KF92');
    expect(wdFormatPairingCode(''), '');
  });

  test('the time left is mm:ss and never negative', () {
    expect(wdFormatCountdown(const Duration(minutes: 9, seconds: 41)), '9:41');
    expect(wdFormatCountdown(const Duration(seconds: 5)), '0:05');
    expect(wdFormatCountdown(Duration.zero), '0:00');
    expect(wdFormatCountdown(const Duration(seconds: -30)), '0:00');
  });
}
