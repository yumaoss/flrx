use flyx_common::protocol::{HostFacts, SystemInfo};
use std::ffi::CString;
use std::fs;
use std::time::Instant;

#[derive(Debug, Clone, Default)]
pub struct CpuSample {
    total: u64,
    idle: u64,
}

#[derive(Debug, Clone, Default)]
pub struct NetSample {
    rx_bytes: u64,
    tx_bytes: u64,
}

pub struct MetricsCollector {
    prev_cpu: Option<CpuSample>,
    prev_net: Option<NetSample>,
    prev_at: Option<Instant>,
    host_facts: HostFacts,
    sent_host: bool,
}

impl MetricsCollector {
    pub fn new() -> Self {
        Self {
            prev_cpu: read_cpu_sample(),
            prev_net: read_net_sample(),
            prev_at: Some(Instant::now()),
            host_facts: collect_host_facts(),
            sent_host: false,
        }
    }

    pub fn collect(&mut self, include_host: bool, agent_version: &str) -> SystemInfo {
        let now = Instant::now();
        let dt_secs = self
            .prev_at
            .map(|t| now.duration_since(t).as_secs_f64().max(0.1))
            .unwrap_or(1.0);

        let cur_cpu = read_cpu_sample();
        let cpu_usage = match (&self.prev_cpu, &cur_cpu) {
            (Some(prev), Some(cur)) => {
                let total_diff = cur.total.saturating_sub(prev.total);
                let idle_diff = cur.idle.saturating_sub(prev.idle);
                if total_diff > 0 {
                    ((total_diff.saturating_sub(idle_diff)) as f64 / total_diff as f64) * 100.0
                } else {
                    0.0
                }
            }
            _ => 0.0,
        };
        self.prev_cpu = cur_cpu;

        let cur_net = read_net_sample();
        let (bytes_received, bytes_transmitted, net_in_speed, net_out_speed) =
            match (&self.prev_net, &cur_net) {
                (Some(prev), Some(cur)) => {
                    let drx = cur.rx_bytes.saturating_sub(prev.rx_bytes);
                    let dtx = cur.tx_bytes.saturating_sub(prev.tx_bytes);
                    (
                        cur.rx_bytes,
                        cur.tx_bytes,
                        (drx as f64 / dt_secs) as i64,
                        (dtx as f64 / dt_secs) as i64,
                    )
                }
                (_, Some(cur)) => (cur.rx_bytes, cur.tx_bytes, 0, 0),
                _ => (0, 0, 0, 0),
            };
        self.prev_net = cur_net;
        self.prev_at = Some(now);

        let uptime = read_uptime();
        let (load1, load5, load15) = read_loadavg();
        let (mem_used, mem_total, memory_usage, swap_used, swap_total) = read_meminfo();
        let (disk_used, disk_total, disk_usage) = read_disk_usage("/");
        let cpu_cores = read_cpu_cores();
        let (tcp_conns, udp_conns) = read_sockstat_counts();
        let process_count = count_processes();

        let host = if include_host || !self.sent_host {
            self.sent_host = true;
            Some(self.host_facts.clone())
        } else {
            None
        };

        SystemInfo {
            uptime,
            bytes_received,
            bytes_transmitted,
            cpu_usage: round2(cpu_usage),
            memory_usage: round2(memory_usage),
            disk_usage: round2(disk_usage),
            load1,
            load5,
            load15,
            tcp_conns,
            udp_conns,
            net_in_speed,
            net_out_speed,
            cpu_cores,
            mem_used,
            mem_total,
            disk_used,
            disk_total,
            swap_used,
            swap_total,
            process_count,
            host,
            agent_version: Some(agent_version.to_string()),
            nic: read_default_route_iface(),
        }
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Default-route interface from /proc/net/route (Destination
/// 00000000, lowest Metric wins); empty when unreadable/no default.
fn read_default_route_iface() -> String {
    fs::read_to_string("/proc/net/route")
        .map(|raw| parse_default_route_iface(&raw))
        .unwrap_or_default()
}

pub fn parse_default_route_iface(raw: &str) -> String {
    // Columns: Iface Destination Gateway Flags RefCnt Use Metric ...
    let mut best: Option<(u64, &str)> = None;
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 7 || cols[1] != "00000000" {
            continue;
        }
        let metric: u64 = cols[6].parse().unwrap_or(u64::MAX);
        if best.is_none_or(|(m, _)| metric < m) {
            best = Some((metric, cols[0]));
        }
    }
    best.map(|(_, iface)| iface.to_string()).unwrap_or_default()
}

fn read_cpu_sample() -> Option<CpuSample> {
    let raw = fs::read_to_string("/proc/stat").ok()?;
    parse_proc_stat_line(raw.lines().next()?)
}

pub fn parse_proc_stat_line(line: &str) -> Option<CpuSample> {
    let mut parts = line.split_whitespace();
    if parts.next()? != "cpu" {
        return None;
    }
    let vals: Vec<u64> = parts.filter_map(|s| s.parse::<u64>().ok()).collect();
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3].saturating_add(*vals.get(4).unwrap_or(&0));
    // Sum only the first 8 columns (user, nice, system, idle, iowait, irq, softirq, steal);
    // guest & guest_nice (cols 9..10) are already accounted for in user/nice.
    let total: u64 = vals.iter().take(8).sum();
    Some(CpuSample { total, idle })
}

fn read_net_sample() -> Option<NetSample> {
    let raw = fs::read_to_string("/proc/net/dev").ok()?;
    Some(parse_proc_net_dev(&raw))
}

pub fn parse_proc_net_dev(raw: &str) -> NetSample {
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in raw.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface == "lo"
            || iface.starts_with("docker")
            || iface.starts_with("veth")
            || iface.starts_with("br-")
        {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() >= 9 {
            rx_total = rx_total.saturating_add(cols[0]);
            tx_total = tx_total.saturating_add(cols[8]);
        }
    }
    NetSample {
        rx_bytes: rx_total,
        tx_bytes: tx_total,
    }
}

fn read_uptime() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|f| f as u64)
        .unwrap_or(0)
}

fn read_loadavg() -> (f64, f64, f64) {
    let Ok(raw) = fs::read_to_string("/proc/loadavg") else {
        return (0.0, 0.0, 0.0);
    };
    let mut parts = raw.split_whitespace();
    let l1 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let l5 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let l15 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    (l1, l5, l15)
}

fn read_meminfo() -> (u64, u64, f64, u64, u64) {
    let Ok(raw) = fs::read_to_string("/proc/meminfo") else {
        return (0, 0, 0.0, 0, 0);
    };
    parse_meminfo(&raw)
}

pub fn parse_meminfo(raw: &str) -> (u64, u64, f64, u64, u64) {
    let mut mem_total_kb = 0u64;
    let mut mem_avail_kb = 0u64;
    let mut has_available = false;
    let mut mem_free_kb = 0u64;
    let mut buffers_kb = 0u64;
    let mut cached_kb = 0u64;
    let mut swap_total_kb = 0u64;
    let mut swap_free_kb = 0u64;

    for line in raw.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let kb = val
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        match key {
            "MemTotal" => mem_total_kb = kb,
            "MemAvailable" => {
                mem_avail_kb = kb;
                has_available = true;
            }
            "MemFree" => mem_free_kb = kb,
            "Buffers" => buffers_kb = kb,
            "Cached" => cached_kb = kb,
            "SwapTotal" => swap_total_kb = kb,
            "SwapFree" => swap_free_kb = kb,
            _ => {}
        }
    }
    let effective_avail_kb = if has_available {
        mem_avail_kb
    } else {
        mem_free_kb
            .saturating_add(buffers_kb)
            .saturating_add(cached_kb)
    };
    let mem_total = mem_total_kb.saturating_mul(1024);
    let mem_used = mem_total_kb.saturating_sub(effective_avail_kb).saturating_mul(1024);
    let mem_pct = if mem_total > 0 {
        (mem_used as f64 / mem_total as f64) * 100.0
    } else {
        0.0
    };
    let swap_total = swap_total_kb.saturating_mul(1024);
    let swap_used = swap_total_kb.saturating_sub(swap_free_kb).saturating_mul(1024);
    (mem_used, mem_total, mem_pct, swap_used, swap_total)
}

fn read_disk_usage(path: &str) -> (u64, u64, f64) {
    let Ok(c_path) = CString::new(path) else {
        return (0, 0, 0.0);
    };
    unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut stat) != 0 {
            return (0, 0, 0.0);
        }
        let bsize = if stat.f_frsize > 0 {
            stat.f_frsize as u64
        } else {
            stat.f_bsize as u64
        };
        let total = (stat.f_blocks as u64).saturating_mul(bsize);
        let avail = (stat.f_bavail as u64).saturating_mul(bsize);
        let used = total.saturating_sub((stat.f_bfree as u64).saturating_mul(bsize));
        let denom = used.saturating_add(avail);
        let pct = if denom > 0 {
            (used as f64 / denom as f64) * 100.0
        } else {
            0.0
        };
        (used, total, pct)
    }
}

fn read_cpu_cores() -> i32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as i32)
        .unwrap_or(1)
}

fn parse_sockstat_inuse(text: &str, prefix: &str) -> Option<i64> {
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix(prefix) {
            let mut tokens = rest.split_whitespace();
            while let Some(tok) = tokens.next() {
                if tok == "inuse" {
                    if let Some(val) = tokens.next() {
                        if let Ok(n) = val.parse::<i64>() {
                            return Some(n.max(0));
                        }
                    }
                }
            }
        }
    }
    None
}

fn read_sockstat_counts() -> (i64, i64) {
    let s4 = fs::read_to_string("/proc/net/sockstat").ok();
    let s6 = fs::read_to_string("/proc/net/sockstat6").ok();
    let tcp = match s4.as_deref().and_then(|s| parse_sockstat_inuse(s, "TCP:")) {
        Some(v4) => v4 + s6.as_deref().and_then(|s| parse_sockstat_inuse(s, "TCP6:")).unwrap_or(0),
        None => count_proc_net_lines("/proc/net/tcp") + count_proc_net_lines("/proc/net/tcp6"),
    };
    let udp = match s4.as_deref().and_then(|s| parse_sockstat_inuse(s, "UDP:")) {
        Some(v4) => v4 + s6.as_deref().and_then(|s| parse_sockstat_inuse(s, "UDP6:")).unwrap_or(0),
        None => count_proc_net_lines("/proc/net/udp") + count_proc_net_lines("/proc/net/udp6"),
    };
    (tcp, udp)
}

fn count_proc_net_lines(path: &str) -> i64 {
    fs::read_to_string(path)
        .map(|s| s.lines().skip(1).filter(|l| !l.trim().is_empty()).count() as i64)
        .unwrap_or(0)
}

fn count_processes() -> i64 {
    fs::read_dir("/proc")
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .map(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
                        .unwrap_or(false)
                })
                .count() as i64
        })
        .unwrap_or(0)
}

fn collect_host_facts() -> HostFacts {
    let os = read_os_pretty_name();
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let arch = std::env::consts::ARCH.to_string();
    let cpu_name = read_cpu_model_name();
    let virtualization = detect_virtualization();
    HostFacts {
        os,
        kernel,
        arch,
        cpu_name,
        virtualization,
    }
}

fn read_os_pretty_name() -> String {
    if let Ok(raw) = fs::read_to_string("/etc/os-release") {
        for line in raw.lines() {
            if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                return val.trim().trim_matches('"').to_string();
            }
        }
    }
    "Linux".to_string()
}

fn read_cpu_model_name() -> String {
    if let Ok(raw) = fs::read_to_string("/proc/cpuinfo") {
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                if key == "model name" || key == "Hardware" || key == "Model" {
                    return v.trim().to_string();
                }
            }
        }
    }
    String::new()
}

fn detect_virtualization() -> String {
    // Read-only DMI/CPUID probe: no capability needed.
    if let Some(mut c) =
        crate::privs::helper_std("systemd-detect-virt", crate::privs::MASK_NONE)
    {
        if let Ok(out) = c.output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() && s != "none" {
                return s;
            }
        }
        }
    }
    if fs::metadata("/proc/vz").is_ok() {
        return "openvz".to_string();
    }
    if let Ok(raw) = fs::read_to_string("/sys/class/dmi/id/product_name") {
        let low = raw.to_ascii_lowercase();
        if low.contains("kvm") || low.contains("qemu") {
            return "kvm".to_string();
        }
        if low.contains("vmware") {
            return "vmware".to_string();
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_stat_and_net_dev() {
        let s = parse_proc_stat_line("cpu  100 20 30 400 50 0 0 0 99 11").unwrap();
        assert_eq!(s.total, 600);
        assert_eq!(s.idle, 450);

        let dev = "Inter-|\n face |\n  lo: 100 0 0 0 0 0 0 0 100 0\n eth0: 1024 1 0 0 0 0 0 0 2048 2\n";
        let ns = parse_proc_net_dev(dev);
        assert_eq!(ns.rx_bytes, 1024);
        assert_eq!(ns.tx_bytes, 2048);

        let mem_fallback = "MemTotal: 1000 kB\nMemFree: 200 kB\nBuffers: 100 kB\nCached: 300 kB\nSwapTotal: 500 kB\nSwapFree: 400 kB\n";
        let (used, total, pct, sw_used, sw_total) = parse_meminfo(mem_fallback);
        assert_eq!(total, 1000 * 1024);
        assert_eq!(used, 400 * 1024);
        assert!((pct - 40.0).abs() < 0.01);
        assert_eq!(sw_used, 100 * 1024);
        assert_eq!(sw_total, 500 * 1024);
    }

    #[test]
    fn parse_default_route_picks_lowest_metric() {
        let raw = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                   eth1\t00000000\t0101A8C0\t0003\t0\t0\t200\t00000000\n\
                   eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n\
                   eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n";
        assert_eq!(parse_default_route_iface(raw), "eth0");
        assert_eq!(parse_default_route_iface(""), "");
        assert_eq!(parse_default_route_iface("Iface Destination\nlo 00000000 x"), "");
    }

    #[test]
    fn parse_sockstat_inuse_counts() {
        let v4 = "sockets: used 42\nTCP: inuse 12 orphan 0 tw 3 alloc 16 mem 2\nUDP: inuse 4 mem 1\nRAW: inuse 0\n";
        let v6 = "TCP6: inuse 5\nUDP6: inuse 2\nRAW6: inuse 0\n";
        assert_eq!(parse_sockstat_inuse(v4, "TCP:"), Some(12));
        assert_eq!(parse_sockstat_inuse(v4, "UDP:"), Some(4));
        assert_eq!(parse_sockstat_inuse(v6, "TCP6:"), Some(5));
        assert_eq!(parse_sockstat_inuse(v6, "UDP6:"), Some(2));
        assert_eq!(parse_sockstat_inuse(v4, "TCP6:"), None);
    }
}
