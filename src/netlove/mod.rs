// NetLove: opt-in local-only network engineering tools.
//
// Hard rules:
// - metadata-focused output (counts, timings, endpoints)
// - no stealth behavior; live capture requires an explicit flag at the CLI layer
// - no payload inspection beyond basic headers (and DNS qnames if present in cleartext)
use anyhow::{anyhow, Context, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use dns_parser::Packet as DnsPacket;
use if_addrs::get_if_addrs;
use pcap_parser::Linktype;
use pcap_parser::pcapng::Block;
use pcap_parser::traits::{PcapNGPacketBlock, PcapReaderIterator};
use pcap_parser::{LegacyPcapReader, PcapBlockOwned, PcapError, PcapNGReader};

pub fn devices() -> Result<()> {
    let ifs = get_if_addrs().context("failed to list interfaces")?;
    if ifs.is_empty() {
        println!("No interfaces found.");
        return Ok(());
    }

    // Group addresses per interface name.
    let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
    for i in ifs {
        let addr = match i.addr {
            if_addrs::IfAddr::V4(v4) => v4.ip.to_string(),
            if_addrs::IfAddr::V6(v6) => v6.ip.to_string(),
        };
        by_name.entry(i.name).or_default().push(addr);
    }

    let mut names: Vec<_> = by_name.keys().cloned().collect();
    names.sort();
    for n in names {
        let addrs = by_name.remove(&n).unwrap_or_default();
        if addrs.is_empty() {
            println!("{n}");
        } else {
            println!("{n} [{}]", addrs.join(", "));
        }
    }
    Ok(())
}

pub fn capture(
    iface: String,
    seconds: u64,
    filter: Option<String>,
    out: Option<PathBuf>,
    _i_know: bool,
) -> Result<()> {
    // We intentionally avoid depending on Npcap on Windows by default. Users can still
    // run `net analyze` on a pcap captured by another tool.
    #[cfg(windows)]
    {
        let _ = (iface, seconds, filter, out);
        return Err(anyhow!(
            "live capture is not supported in this Windows build (Npcap SDK missing). \
Install Npcap and build in an environment with `wpcap.lib`, or capture with Wireshark and run `vztp net analyze --pcap <file>`."
        ));
    }

    #[cfg(not(windows))]
    {
        use pcap::{Capture, Device};
        use std::time::{Duration, Instant};

        let dev = Device::list()
            .context("pcap device list failed (libpcap required)")?
            .into_iter()
            .find(|d| d.name == iface)
            .ok_or_else(|| anyhow!("pcap iface not found: {}", iface))?;

        let mut cap = Capture::from_device(dev)
            .context("pcap from_device failed")?
            .promisc(false)
            .snaplen(65535)
            .timeout(1000)
            .open()
            .context("pcap open failed")?;

        if let Some(f) = &filter {
            cap.filter(f, true).context("pcap filter failed")?;
        }

        let mut savefile = if let Some(p) = &out {
            Some(cap.savefile(p).context("pcap savefile create failed")?)
        } else {
            None
        };

        let deadline = Instant::now() + Duration::from_secs(seconds);
        let mut pkts = 0u64;
        let mut bytes = 0u64;
        while Instant::now() < deadline {
            match cap.next_packet() {
                Ok(pkt) => {
                    pkts += 1;
                    bytes += pkt.header.len as u64;
                    if let Some(sf) = savefile.as_mut() {
                        let _ = sf.write(&pkt);
                    }
                }
                Err(_) => {
                    // timeout or transient capture error; continue until deadline
                }
            }
        }

        println!("Captured packets: {}", pkts);
        println!("Captured bytes:   {}", bytes);
        if let Some(p) = out {
            println!("Saved pcap:       {}", p.display());
        }
        Ok(())
    }
}

pub fn analyze(pcap: PathBuf) -> Result<Value> {
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom};

    let mut f = File::open(&pcap).with_context(|| format!("open pcap {}", pcap.display()))?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic).context("read pcap header")?;
    if n < 4 {
        return Err(anyhow!("pcap too small: {}", pcap.display()));
    }
    f.seek(SeekFrom::Start(0)).context("seek pcap")?;

    // pcapng starts with 0A0D0D0A.
    let is_pcapng = magic == [0x0a, 0x0d, 0x0d, 0x0a];

    let mut pkt_count = 0u64;
    let mut total_bytes = 0u64;
    let mut proto: HashMap<&'static str, u64> = HashMap::new();
    let mut ips: HashMap<String, u64> = HashMap::new();
    let mut domains: HashMap<String, u64> = HashMap::new();

    let mut last_ts: Option<f64> = None;
    let mut jit_sum = 0.0f64;
    let mut jit_sq = 0.0f64;
    let mut jit_n = 0u64;

    // Per-interface linktypes (pcapng). Default to Ethernet when missing.
    let mut ng_if_linktypes: Vec<Linktype> = Vec::new();
    let mut legacy_linktype: Linktype = Linktype::ETHERNET;

    if is_pcapng {
        let mut reader = PcapNGReader::new(65536, f).map_err(|e| anyhow!("pcapng open failed: {:?}", e))?;
        let mut last_incomplete_index = 0u64;
        loop {
            match reader.next() {
                Ok((offset, block)) => {
                    match block {
                        PcapBlockOwned::NG(Block::SectionHeader(_shb)) => {
                            ng_if_linktypes.clear();
                        }
                        PcapBlockOwned::NG(Block::InterfaceDescription(idb)) => {
                            ng_if_linktypes.push(idb.linktype);
                        }
                        PcapBlockOwned::NG(Block::EnhancedPacket(epb)) => {
                            let linktype = ng_if_linktypes
                                .get(epb.if_id as usize)
                                .copied()
                                .unwrap_or(Linktype::ETHERNET);
                            handle_packet(
                                linktype,
                                epb.packet_data(),
                                epb.origlen as u64,
                                epb.decode_ts_f64(0, 1_000_000),
                                &mut pkt_count,
                                &mut total_bytes,
                                &mut proto,
                                &mut ips,
                                &mut domains,
                                &mut last_ts,
                                &mut jit_sum,
                                &mut jit_sq,
                                &mut jit_n,
                            );
                        }
                        _ => {}
                    }
                    reader.consume(offset);
                }
                Err(PcapError::Eof) => break,
                Err(PcapError::Incomplete(_)) => {
                    // Streaming reader: refill and continue. If we keep failing at the same block,
                    // bail with a helpful hint (buffer too small or truncated file).
                    if last_incomplete_index == pkt_count {
                        return Err(anyhow!(
                            "pcapng block incomplete (buffer too small or file truncated). Try a smaller pcapng or increase buffer."
                        ));
                    }
                    last_incomplete_index = pkt_count;
                    reader.refill().map_err(|e| anyhow!("pcapng refill failed: {:?}", e))?;
                }
                Err(e) => return Err(anyhow!("pcapng parse error: {:?}", e)),
            }
        }
    } else {
        let mut reader = LegacyPcapReader::new(65536, f).map_err(|e| anyhow!("pcap open failed: {:?}", e))?;
        let mut last_incomplete_index = 0u64;
        loop {
            match reader.next() {
                Ok((offset, block)) => {
                    match block {
                        PcapBlockOwned::LegacyHeader(h) => {
                            legacy_linktype = h.network;
                        }
                        PcapBlockOwned::Legacy(b) => {
                            let ts = b.ts_sec as f64 + (b.ts_usec as f64 / 1_000_000.0);
                            handle_packet(
                                legacy_linktype,
                                b.data,
                                b.origlen as u64,
                                ts,
                                &mut pkt_count,
                                &mut total_bytes,
                                &mut proto,
                                &mut ips,
                                &mut domains,
                                &mut last_ts,
                                &mut jit_sum,
                                &mut jit_sq,
                                &mut jit_n,
                            );
                        }
                        PcapBlockOwned::NG(_) => {}
                    }
                    reader.consume(offset);
                }
                Err(PcapError::Eof) => break,
                Err(PcapError::Incomplete(_)) => {
                    if last_incomplete_index == pkt_count {
                        return Err(anyhow!(
                            "pcap block incomplete (buffer too small or file truncated). Try a smaller pcap or increase buffer."
                        ));
                    }
                    last_incomplete_index = pkt_count;
                    reader.refill().map_err(|e| anyhow!("pcap refill failed: {:?}", e))?;
                }
                Err(e) => return Err(anyhow!("pcap parse error: {:?}", e)),
            }
        }
    }

    let mut top_ips: Vec<_> = ips.into_iter().collect();
    top_ips.sort_by_key(|x| std::cmp::Reverse(x.1));
    top_ips.truncate(10);

    let mut top_domains: Vec<_> = domains.into_iter().collect();
    top_domains.sort_by_key(|x| std::cmp::Reverse(x.1));
    top_domains.truncate(10);

    let (jit_mean, jit_std) = if jit_n > 0 {
        let n = jit_n as f64;
        let mean = jit_sum / n;
        let var = (jit_sq / n) - (mean * mean);
        (mean, var.max(0.0).sqrt())
    } else {
        (0.0, 0.0)
    };

    // Satire labels grounded in measured data.
    if jit_std > 0.2 {
        println!(
            "Suspicious (satire): late-night jitter detected (stddev {:.3}s).",
            jit_std
        );
    }
    if pkt_count > 50_000 {
        println!("Suspicious (satire): high retry energy ({} packets).", pkt_count);
    }

    println!("Packets: {}", pkt_count);
    println!("Bytes:   {}", total_bytes);
    println!("Protocol breakdown:");
    for (k, v) in proto.iter() {
        println!("  {}: {}", k, v);
    }
    println!("Top IPs:");
    for (ip, c) in &top_ips {
        println!("  {}: {}", ip, c);
    }
    if !top_domains.is_empty() {
        println!("Top DNS domains:");
        for (d, c) in &top_domains {
            println!("  {}: {}", d, c);
        }
    }

    Ok(serde_json::json!({
        "pcap": pcap.display().to_string(),
        "packets": pkt_count,
        "bytes": total_bytes,
        "format": if is_pcapng { "pcapng" } else { "pcap" },
        "linktype": legacy_linktype.0,
        "protocols": proto,
        "top_ips": top_ips,
        "top_domains": top_domains,
        "jitter_mean_s": jit_mean,
        "jitter_std_s": jit_std,
    }))
}

fn handle_packet(
    linktype: Linktype,
    data: &[u8],
    orig_len: u64,
    ts: f64,
    pkt_count: &mut u64,
    total_bytes: &mut u64,
    proto: &mut HashMap<&'static str, u64>,
    ips: &mut HashMap<String, u64>,
    domains: &mut HashMap<String, u64>,
    last_ts: &mut Option<f64>,
    jit_sum: &mut f64,
    jit_sq: &mut f64,
    jit_n: &mut u64,
) {
    *pkt_count += 1;
    *total_bytes += orig_len;

    if let Some(prev) = *last_ts {
        let d = (ts - prev).abs();
        *jit_sum += d;
        *jit_sq += d * d;
        *jit_n += 1;
    }
    *last_ts = Some(ts);

    if let Some(meta) = parse_packet_metadata_bytes(linktype, data) {
        *proto.entry(meta.proto).or_insert(0) += 1;
        *ips.entry(meta.src.to_string()).or_insert(0) += 1;
        *ips.entry(meta.dst.to_string()).or_insert(0) += 1;
        if let Some(qname) = meta.dns_qname {
            *domains.entry(qname).or_insert(0) += 1;
        }
    } else {
        *proto.entry("other").or_insert(0) += 1;
    }
}

pub fn guard(mode: String, rule: String, yes: bool) -> Result<()> {
    match mode.as_str() {
        "observe" => {
            println!("Observe mode: would apply rule: {}", rule);
            println!("No firewall changes made.");
            Ok(())
        }
        "block" => guard_block(rule, yes),
        _ => Err(anyhow!("unknown mode: {} (use observe|block)", mode)),
    }
}

fn guard_block(_rule: String, yes: bool) -> Result<()> {
    #[cfg(all(target_os = "linux", feature = "netfilter"))]
    {
        let rule = _rule;
        if !yes {
            return Err(anyhow!("refusing to modify firewall without --yes"));
        }
        if unsafe { libc::geteuid() } != 0 {
            return Err(anyhow!("block mode requires root. Re-run with sudo and --yes."));
        }

        // Minimal rule language: `ip:<addr>` or `cidr:<cidr>`.
        let (kind, val) = rule
            .split_once(':')
            .ok_or_else(|| anyhow!("rule must look like ip:1.2.3.4 or cidr:1.2.3.0/24"))?;
        let nft = match kind {
            "ip" => format!("nft add rule inet filter output ip daddr {} drop", val.trim()),
            "cidr" => format!("nft add rule inet filter output ip daddr {} drop", val.trim()),
            _ => return Err(anyhow!("unsupported rule kind: {}", kind)),
        };

        println!("About to run: {}", nft);
        let status = std::process::Command::new("sh")
            .arg("-lc")
            .arg(&nft)
            .status()
            .context("failed to execute nft")?;
        if !status.success() {
            return Err(anyhow!("nft failed with status {}", status));
        }
        Ok(())
    }
    #[cfg(not(all(target_os = "linux", feature = "netfilter")))]
    {
        let _ = (yes, _rule);
        Err(anyhow!(
            "block mode requires Linux + `--features netfilter`. Use observe mode on this platform."
        ))
    }
}

struct Meta {
    src: IpAddr,
    dst: IpAddr,
    proto: &'static str,
    dns_qname: Option<String>,
}

fn parse_packet_metadata_bytes(linktype: Linktype, data: &[u8]) -> Option<Meta> {
    match linktype.0 {
        // Ethernet
        1 => parse_ethernet(data),
        // RAW IP (DLT_RAW)
        101 => {
            if data.is_empty() {
                None
            } else if (data[0] >> 4) == 4 {
                parse_ipv4(data)
            } else if (data[0] >> 4) == 6 {
                parse_ipv6(data)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_ethernet(data: &[u8]) -> Option<Meta> {
    if data.len() < 14 {
        return None;
    }
    let ethertype = u16::from_be_bytes([data[12], data[13]]);
    match ethertype {
        0x0800 => parse_ipv4(&data[14..]),
        0x86DD => parse_ipv6(&data[14..]),
        _ => None,
    }
}

fn parse_ipv4(data: &[u8]) -> Option<Meta> {
    if data.len() < 20 {
        return None;
    }
    let ihl = (data[0] & 0x0f) as usize * 4;
    if data.len() < ihl {
        return None;
    }
    let proto = data[9];
    let src = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
    let payload = &data[ihl..];
    parse_l4(src, dst, proto, payload)
}

fn parse_ipv6(data: &[u8]) -> Option<Meta> {
    if data.len() < 40 {
        return None;
    }
    let next = data[6];
    let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&data[8..24]).ok()?));
    let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&data[24..40]).ok()?));
    let payload = &data[40..];
    parse_l4(src, dst, next, payload)
}

fn parse_l4(src: IpAddr, dst: IpAddr, proto: u8, payload: &[u8]) -> Option<Meta> {
    match proto {
        6 => Some(Meta {
            src,
            dst,
            proto: "tcp",
            dns_qname: None,
        }),
        17 => parse_udp(src, dst, payload),
        _ => Some(Meta {
            src,
            dst,
            proto: "ip",
            dns_qname: None,
        }),
    }
}

fn parse_udp(src: IpAddr, dst: IpAddr, payload: &[u8]) -> Option<Meta> {
    if payload.len() < 8 {
        return None;
    }
    let sport = u16::from_be_bytes([payload[0], payload[1]]);
    let dport = u16::from_be_bytes([payload[2], payload[3]]);
    let udp_data = &payload[8..];

    let mut dns_qname = None;
    if sport == 53 || dport == 53 {
        if let Ok(p) = DnsPacket::parse(udp_data) {
            if let Some(q) = p.questions.first() {
                dns_qname = Some(q.qname.to_string());
            }
        }
    }

    Some(Meta {
        src,
        dst,
        proto: "udp",
        dns_qname,
    })
}
