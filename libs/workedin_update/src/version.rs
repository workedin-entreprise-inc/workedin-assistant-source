//! Release versions are plain dotted numbers ("1.4.3"). Anything else, a pre-release
//! like "1.5.0-rc.1" included, is not something the stable channel ships, so it never
//! counts as newer.

use std::cmp::Ordering;

/// The numeric parts of a release version, or None if it isn't one.
pub fn parse(v: &str) -> Option<Vec<u64>> {
    let v = v.trim();
    let v = v.strip_prefix('v').unwrap_or(v);
    if v.is_empty() {
        return None;
    }
    v.split('.').map(|p| p.parse::<u64>().ok()).collect()
}

/// Order two release versions; missing parts count as 0 ("1.4" == "1.4.0").
pub fn compare(a: &[u64], b: &[u64]) -> Ordering {
    let len = a.len().max(b.len());
    for i in 0..len {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        match x.cmp(&y) {
            Ordering::Equal => continue,
            o => return o,
        }
    }
    Ordering::Equal
}

/// Whether `candidate` is a release strictly newer than `current`. An unparseable
/// candidate is never newer. An unparseable current version (a dev build) is never
/// replaced either: we can't tell an update from a downgrade.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    match (parse(candidate), parse(current)) {
        (Some(c), Some(cur)) => compare(&c, &cur) == Ordering::Greater,
        _ => false,
    }
}

/// Whether `v` is at least `min` (both release versions).
/// Whether both are release versions and the same one ("1.4" and "1.4.0" are).
pub fn same(a: &str, b: &str) -> bool {
    match (parse(a), parse(b)) {
        (Some(x), Some(y)) => compare(&x, &y) == Ordering::Equal,
        _ => false,
    }
}

pub fn at_least(v: &str, min: &str) -> bool {
    match (parse(v), parse(min)) {
        (Some(v), Some(m)) => compare(&v, &m) != Ordering::Less,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newer_is_strictly_greater_by_number_not_by_text() {
        assert!(is_newer("1.4.10", "1.4.9"));
        assert!(is_newer("2.0.0", "1.99.99"));
        assert!(is_newer("1.4.1", "1.4"));
        assert!(!is_newer("1.4.0", "1.4"));
        assert!(!is_newer("1.4.3", "1.4.3"));
        assert!(!is_newer("1.4.2", "1.4.3"));
    }

    #[test]
    fn pre_releases_and_garbage_are_never_newer() {
        assert!(!is_newer("1.5.0-rc.1", "1.4.3"));
        assert!(!is_newer("", "1.4.3"));
        assert!(!is_newer("latest", "1.4.3"));
        assert!(!is_newer("1..5", "1.4.3"));
        // A dev build's version can't be compared, so it's left alone.
        assert!(!is_newer("1.5.0", "dev"));
    }

    #[test]
    fn a_leading_v_is_accepted() {
        assert!(is_newer("v1.4.4", "1.4.3"));
        assert!(at_least("1.4.3", "v1.4.3"));
        assert!(!at_least("1.4.2", "1.4.3"));
    }
}
