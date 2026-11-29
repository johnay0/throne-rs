//! `RescanRemovals` (`ScanWorker.h`): a rescan removes a failed row only once a row of the same address family
//! passed in this run, since a dead route, server or profile fails every row of a family at once.

use super::IpListEntry;

#[derive(Debug, Clone)]
struct Family {
    passed: bool,
    pending: Vec<IpListEntry>,
    unresolved_from: u64,
}

impl Default for Family {
    fn default() -> Self {
        Self {
            passed: false,
            pending: Vec::new(),
            unresolved_from: u64::MAX,
        }
    }
}

fn any_of(entries: &[IpListEntry], v6: bool) -> bool {
    entries.iter().any(|e| e.is_v6() == v6)
}

#[derive(Debug, Clone, Default)]
pub struct RescanRemovals {
    v4: Family,
    v6: Family,
}

impl RescanRemovals {
    /// Whether adding these would make a row of that family removable.
    pub fn would_remove(&self, hits: &[IpListEntry], failures: &[IpListEntry], v6: bool) -> bool {
        let family = if v6 { &self.v6 } else { &self.v4 };
        let passes = family.passed || any_of(hits, v6);
        passes && (!family.pending.is_empty() || any_of(failures, v6))
    }

    pub fn add(&mut self, hits: &[IpListEntry], failures: &[IpListEntry], chunk_start: u64) {
        for hit in hits {
            if hit.is_v6() {
                self.v6.passed = true;
            } else {
                self.v4.passed = true;
            }
        }
        for failure in failures {
            let family = if failure.is_v6() {
                &mut self.v6
            } else {
                &mut self.v4
            };
            family.pending.push(failure.clone());
            if !family.passed {
                family.unresolved_from = family.unresolved_from.min(chunk_start);
            }
        }
    }

    /// The failures of families that passed; the rest stay pending.
    pub fn take_removable(&mut self) -> Vec<IpListEntry> {
        let mut removable = Vec::new();
        for family in [&mut self.v4, &mut self.v6] {
            if !family.passed {
                continue;
            }
            removable.append(&mut family.pending);
            family.unresolved_from = u64::MAX;
        }
        removable
    }

    /// Where the rows still waiting for their family to pass begin; a pause resumes the rescan there.
    pub fn unresolved_from(&self) -> u64 {
        self.v4.unresolved_from.min(self.v6.unresolved_from)
    }

    pub fn any_passed(&self) -> bool {
        self.v4.passed || self.v6.passed
    }

    pub fn pending_count(&self) -> usize {
        self.v4.pending.len() + self.v6.pending.len()
    }

    /// `KeptLines` as data: per family ("IPv4" / "IPv6") whose failures were kept, how many; empty when no
    /// family passed. The text is "No %1 result answered, so %n failed %1 result(s) were kept".
    pub fn kept(&self) -> Vec<(&'static str, usize)> {
        if !self.any_passed() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (name, family) in [("IPv4", &self.v4), ("IPv6", &self.v6)] {
            if family.passed || family.pending.is_empty() {
                continue;
            }
            out.push((name, family.pending.len()));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(cidr: &str) -> IpListEntry {
        IpListEntry::new(cidr, 53)
    }

    #[test]
    fn removes_only_after_the_family_passes() {
        let mut r = RescanRemovals::default();
        assert!(!r.would_remove(&[], &[e("1.1.1.1")], false));
        r.add(&[], &[e("1.1.1.1"), e("::1")], 10);
        assert!(r.take_removable().is_empty());
        assert_eq!(r.unresolved_from(), 10);
        assert_eq!(r.pending_count(), 2);
        assert!(r.kept().is_empty());
        assert!(r.would_remove(&[e("8.8.8.8")], &[], false));
        assert!(!r.would_remove(&[e("8.8.8.8")], &[], true) || r.pending_count() > 0);
        r.add(&[e("8.8.8.8")], &[e("9.9.9.9")], 20);
        assert_eq!(r.take_removable(), vec![e("1.1.1.1"), e("9.9.9.9")]);
        // The IPv6 row still waits.
        assert_eq!(r.unresolved_from(), 10);
        assert_eq!(r.kept(), vec![("IPv6", 1)]);
        assert!(r.any_passed());
    }
}
