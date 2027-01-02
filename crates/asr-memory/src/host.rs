// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! How much memory the host has free, so that a large allocation can be refused before it is
//! tried rather than get the process killed while it is filled.
//!
//! Under memory overcommit an allocation can succeed and the process be killed later, when its
//! pages are touched: the allocator's answer says nothing about whether the memory is there. So a
//! caller about to fill a large buffer (Argon2id's working memory, chiefly) asks [`free_memory`]
//! first and refuses what will not fit.
//!
//! On Linux the answer is the smaller of two figures, each read from the kernel's own files:
//!
//! - `MemAvailable` in `/proc/meminfo`: what the kernel estimates it can give a new workload
//!   without swapping, reclaimable page cache included.
//! - The cgroup v2 headroom of this process: for its own cgroup and each one above it that sets a
//!   limit, `memory.max` less what the cgroup uses, not counting its inactive file cache, which
//!   the kernel reclaims before it kills anything. A container's limit is the usual one; the
//!   host's `MemAvailable` knows nothing of it.
//!
//! The answer is an estimate taken at one moment. Another process can take the memory between
//! the check and the allocation, and a cgroup v1 limit is not read. It turns the common case, a
//! cost the host plainly cannot hold, into an error; it is no guarantee.
//!
//! Elsewhere (Windows, macOS, the BSDs) the figure needs a system call that safe Rust cannot make
//! without a new dependency, so [`free_memory`] returns `None` there, and also on Linux when
//! neither figure can be read. `None` means "not known", and a caller then goes ahead as it did
//! before this check existed.

/// The memory this host has free for a new allocation, in bytes, or `None` where it is not
/// known. See the module docs for what it reads and what it does not promise.
#[must_use]
pub fn free_memory() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        linux::free_memory()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// The smaller of two figures, either of which may be unknown.
#[cfg(any(target_os = "linux", test))]
fn smaller(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, None) => a,
        (None, b) => b,
    }
}

/// `MemAvailable` from the text of `/proc/meminfo`, in bytes. The kernel writes it in KiB, with
/// the unit `kB`.
#[cfg(any(target_os = "linux", test))]
fn mem_available(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?;
    let mut words = line.split_whitespace();
    let kib: u64 = words.next()?.parse().ok()?;
    if words.next()? != "kB" || words.next().is_some() {
        return None;
    }
    kib.checked_mul(1024)
}

/// The cgroup v2 path of this process from the text of `/proc/self/cgroup`: the line `0::<path>`.
/// `None` without one (cgroup v1 alone), or for a path that leaves the cgroup namespace (the
/// kernel writes `/..` components then), which cannot be read from inside it.
#[cfg(any(target_os = "linux", test))]
fn cgroup_v2_path(self_cgroup: &str) -> Option<Vec<&str>> {
    let path = self_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?;
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    if parts.iter().any(|p| *p == ".." || *p == ".") {
        return None;
    }
    Some(parts)
}

/// One cgroup's headroom from its `memory.max`, `memory.current` and `memory.stat`: `None` when
/// it sets no limit (`max`) or a file cannot be read as the kernel writes it.
#[cfg(any(target_os = "linux", test))]
fn cgroup_headroom(max: &str, current: &str, stat: &str) -> Option<u64> {
    let max = max.trim();
    if max == "max" {
        return None;
    }
    let max: u64 = max.parse().ok()?;
    let current: u64 = current.trim().parse().ok()?;
    let inactive_file: u64 = stat
        .lines()
        .find_map(|line| line.strip_prefix("inactive_file "))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    Some(max.saturating_sub(current.saturating_sub(inactive_file)))
}

#[cfg(target_os = "linux")]
mod linux {
    use std::path::{Path, PathBuf};

    pub(super) fn free_memory() -> Option<u64> {
        let meminfo = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|text| super::mem_available(&text));
        let cgroup = std::fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|text| cgroup_limit(Path::new("/sys/fs/cgroup"), &text));
        super::smaller(meminfo, cgroup)
    }

    /// The smallest headroom of this process's cgroup and each one above it, under `root` (the
    /// cgroup v2 mount), or `None` where none sets a limit or none can be read.
    pub(super) fn cgroup_limit(root: &Path, self_cgroup: &str) -> Option<u64> {
        let parts = super::cgroup_v2_path(self_cgroup)?;
        let mut limit = None;
        let mut dir = PathBuf::from(root);
        // The mount itself is included: inside a container it is the container's own cgroup,
        // with its limit. On the host it is the root cgroup, which has no `memory.max`, so it is
        // skipped by its files being absent, as is any cgroup whose files cannot be read.
        let mut dirs = vec![dir.clone()];
        for part in parts {
            dir.push(part);
            dirs.push(dir.clone());
        }
        for dir in dirs {
            let read = |name: &str| std::fs::read_to_string(dir.join(name)).ok();
            let (Some(max), Some(current)) = (read("memory.max"), read("memory.current")) else {
                continue;
            };
            let stat = read("memory.stat").unwrap_or_default();
            limit = super::smaller(limit, super::cgroup_headroom(&max, &current, &stat));
        }
        limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_available_is_read_in_bytes() {
        let meminfo = "MemTotal:       32654128 kB\nMemFree:         1234567 kB\n\
                       MemAvailable:   20000000 kB\nBuffers:          100000 kB\n";
        assert_eq!(mem_available(meminfo), Some(20_000_000 * 1024));
    }

    #[test]
    fn mem_available_refuses_what_the_kernel_does_not_write() {
        for meminfo in [
            "",
            "MemTotal:       32654128 kB\n",
            "MemAvailable:\n",
            "MemAvailable:   lots kB\n",
            "MemAvailable:   20000000 MB\n",
            "MemAvailable:   20000000\n",
            "MemAvailable:   20000000 kB extra\n",
            "MemAvailable:   -1 kB\n",
            // Would overflow a u64 in bytes.
            "MemAvailable:   18446744073709551615 kB\n",
        ] {
            assert_eq!(mem_available(meminfo), None, "{meminfo:?}");
        }
    }

    #[test]
    fn the_cgroup_v2_path_is_the_zero_line() {
        assert_eq!(
            cgroup_v2_path("0::/system.slice/app.service\n"),
            Some(vec!["system.slice", "app.service"])
        );
        // A container sees its own cgroup as the root.
        assert_eq!(cgroup_v2_path("0::/\n"), Some(vec![]));
        // A hybrid host lists v1 controllers too; only the v2 line counts.
        assert_eq!(
            cgroup_v2_path("12:memory:/docker/abc\n0::/user.slice\n"),
            Some(vec!["user.slice"])
        );
    }

    #[test]
    fn a_cgroup_path_that_cannot_be_read_from_inside_is_none() {
        // cgroup v1 alone has no 0:: line.
        assert_eq!(cgroup_v2_path("12:memory:/docker/abc\n"), None);
        // Outside the cgroup namespace the kernel writes `..` components.
        assert_eq!(cgroup_v2_path("0::/../../other.slice\n"), None);
        assert_eq!(cgroup_v2_path("0::/a/./b\n"), None);
    }

    #[test]
    fn headroom_is_the_limit_less_what_cannot_be_reclaimed() {
        let stat = "anon 100\nfile 900\ninactive_file 300\nactive_file 600\n";
        // 1000 used, 300 of it inactive file cache: 700 counts, 300 left of 1000.
        assert_eq!(cgroup_headroom("1000\n", "1000\n", stat), Some(300));
        // Without memory.stat every byte used counts.
        assert_eq!(cgroup_headroom("1000\n", "400\n", ""), Some(600));
        // Over the limit (it can happen briefly): nothing left, never a wrapped figure.
        assert_eq!(cgroup_headroom("1000\n", "1500\n", ""), Some(0));
    }

    #[test]
    fn a_cgroup_without_a_limit_or_with_unreadable_files_gives_none() {
        assert_eq!(cgroup_headroom("max\n", "400\n", ""), None);
        assert_eq!(cgroup_headroom("lots\n", "400\n", ""), None);
        assert_eq!(cgroup_headroom("1000\n", "\n", ""), None);
    }

    #[test]
    fn the_smaller_known_figure_wins() {
        assert_eq!(smaller(Some(5), Some(3)), Some(3));
        assert_eq!(smaller(Some(5), None), Some(5));
        assert_eq!(smaller(None, Some(3)), Some(3));
        assert_eq!(smaller(None, None), None);
    }

    #[cfg(target_os = "linux")]
    mod linux_files {
        use std::path::{Path, PathBuf};

        use super::super::linux::cgroup_limit;

        struct Tree(PathBuf);

        impl Drop for Tree {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn tree(name: &str) -> Tree {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = std::env::temp_dir().join(format!(
                "asr-memory-host-{name}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Tree(dir)
        }

        fn cgroup(dir: &Path, max: &str, current: &str) {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("memory.max"), max).unwrap();
            std::fs::write(dir.join("memory.current"), current).unwrap();
        }

        #[test]
        #[cfg_attr(
            miri,
            ignore = "reads and writes files, which Miri's isolation refuses"
        )]
        fn the_tightest_limit_on_the_way_up_wins() {
            let root = tree("tightest");
            // The parent's limit is the tighter: 4000 less 3500 used.
            cgroup(&root.0.join("system.slice"), "4000\n", "3500\n");
            cgroup(
                &root.0.join("system.slice/app.service"),
                "10000\n",
                "1000\n",
            );
            let limit = cgroup_limit(&root.0, "0::/system.slice/app.service\n");
            assert_eq!(limit, Some(500));
        }

        #[test]
        #[cfg_attr(
            miri,
            ignore = "reads and writes files, which Miri's isolation refuses"
        )]
        fn a_tree_with_no_limit_gives_none() {
            let root = tree("unlimited");
            cgroup(&root.0.join("user.slice"), "max\n", "1000\n");
            assert_eq!(cgroup_limit(&root.0, "0::/user.slice\n"), None);
            // And a cgroup whose files are missing is skipped, not read as zero.
            assert_eq!(cgroup_limit(&root.0, "0::/user.slice/gone\n"), None);
        }

        #[test]
        #[cfg_attr(miri, ignore = "reads /proc, which Miri's isolation refuses")]
        fn this_host_reports_a_figure() {
            // Linux always has /proc/meminfo, so the figure is known and not more than the
            // machine's memory. It can be 0: a cgroup at or over its limit has no headroom.
            let free = super::super::free_memory().unwrap();
            let total = std::fs::read_to_string("/proc/meminfo")
                .unwrap()
                .lines()
                .find_map(|l| l.strip_prefix("MemTotal:"))
                .and_then(|l| l.split_whitespace().next())
                .and_then(|kib| kib.parse::<u64>().ok())
                .unwrap()
                * 1024;
            assert!(free <= total, "free {free}, total {total}");
        }
    }
}
