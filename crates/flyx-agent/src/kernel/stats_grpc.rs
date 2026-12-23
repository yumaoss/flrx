//! Minimal gRPC client for the kernel stats APIs (xray StatsService
//! and sing-box v2ray_api, same wire protocol:
//! `v2ray.core.app.stats.command.StatsService/QueryStats`).
//!
//! Hand-rolled HTTP/2 prior-knowledge (h2c) + protobuf instead of a
//! tonic/h2 dependency: the agent only ever makes one unary call to
//! a loopback port, so the full stack is unjustified surface. The
//! request side is fixed-shape (HPACK literal headers, no Huffman);
//! the response side parses frames and the QueryStatsResponse
//! protobuf, ignoring header blocks entirely (their lengths are
//! self-describing, so Huffman-coded values never need decoding).
//! A gRPC error response carries no DATA frame, which is how errors
//! are detected here.

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const STATS_PATH: &str = "/v2ray.core.app.stats.command.StatsService/QueryStats";
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);

/// One per-user cumulative counter pair from a kernel stats API.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserTraffic {
    pub up: i64,
    pub down: i64,
}

/// Query `user>>>` counters from the stats API on 127.0.0.1:`port`.
/// Returns subscription id -> cumulative (up, down) bytes since
/// kernel start. Counters are NOT reset (reset=false): the caller
/// settles restarts into monotonic totals.
pub async fn query_user_stats(port: u16) -> Result<HashMap<i64, UserTraffic>> {
    let mut stream = tokio::time::timeout(
        QUERY_TIMEOUT,
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .context("stats API 连接超时")?
    .context("stats API 连接失败")?;
    let request = build_request(port);
    tokio::time::timeout(QUERY_TIMEOUT, stream.write_all(&request))
        .await
        .context("stats API 发送超时")??;
    let payload = tokio::time::timeout(QUERY_TIMEOUT, read_grpc_payload(&mut stream))
        .await
        .context("stats API 响应超时")??;
    parse_user_stats(&payload)
}

fn build_request(port: u16) -> Vec<u8> {
    const INITIAL_WINDOW: u32 = 4 * 1024 * 1024;
    const DEFAULT_H2_WINDOW: u32 = 65_535;
    let mut out = Vec::new();
    // HTTP/2 client connection preface + SETTINGS frame advertising
    // a 4 MiB stream initial window so large QueryStatsResponse payloads
    // (>~650 active users) do not stall at the 65535-byte RFC 7540 default.
    out.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let mut settings_payload = [0u8; 6];
    settings_payload[0..2].copy_from_slice(&0x0004u16.to_be_bytes()); // SETTINGS_INITIAL_WINDOW_SIZE
    settings_payload[2..6].copy_from_slice(&INITIAL_WINDOW.to_be_bytes());
    push_frame(&mut out, 0x04, 0x00, 0, &settings_payload);
    // Connection-level WINDOW_UPDATE (stream 0) to match the 4 MiB window.
    let conn_inc = INITIAL_WINDOW - DEFAULT_H2_WINDOW;
    push_frame(&mut out, 0x08, 0x00, 0, &conn_inc.to_be_bytes());
    // HEADERS (stream 1, END_HEADERS): HPACK literal-without-indexing
    // fields, plain (non-Huffman) strings.
    let authority = format!("127.0.0.1:{port}");
    let headers: [(&str, &str); 7] = [
        (":method", "POST"),
        (":scheme", "http"),
        (":path", STATS_PATH),
        (":authority", &authority),
        ("content-type", "application/grpc"),
        ("user-agent", "flyx-agent"),
        ("te", "trailers"),
    ];
    let mut block = Vec::new();
    for (name, value) in headers {
        block.push(0x00); // literal without indexing, new name
        push_hpack_string(&mut block, name);
        push_hpack_string(&mut block, value);
    }
    push_frame(&mut out, 0x01, 0x04, 1, &block);
    // DATA (END_STREAM): gRPC length-prefixed QueryStatsRequest
    // { pattern: "user>>>", reset: false }.
    let mut msg = Vec::new();
    msg.push(0x0a); // field 1, length-delimited
    msg.push(7);
    msg.extend_from_slice(b"user>>>");
    let mut data = Vec::with_capacity(5 + msg.len());
    data.push(0); // not compressed
    data.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    data.extend_from_slice(&msg);
    push_frame(&mut out, 0x00, 0x01, 1, &data);
    out
}

fn push_frame(out: &mut Vec<u8>, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

fn push_hpack_string(out: &mut Vec<u8>, s: &str) {
    // H=0 (no Huffman), 7-bit prefix integer length; all our header
    // strings are far below 127 bytes.
    debug_assert!(s.len() < 127);
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}

/// Read HTTP/2 frames until stream 1 ends; return the concatenated
/// gRPC message payload (length prefix stripped). PINGs are ACKed;
/// SETTINGS/WINDOW_UPDATE/HEADERS are skipped by length.
async fn read_grpc_payload(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut data: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        // Parse every complete frame already buffered.
        loop {
            if buf.len() < 9 {
                break;
            }
            let len = ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | buf[2] as usize;
            if len > MAX_RESPONSE_BYTES {
                bail!("stats API 响应帧过大");
            }
            if buf.len() < 9 + len {
                break;
            }
            let frame_type = buf[3];
            let flags = buf[4];
            let stream_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
            let payload: Vec<u8> = buf.drain(..9 + len).skip(9).collect();
            match frame_type {
                0x00 if stream_id == 1 => {
                    // Handle optional HTTP/2 PADDED flag (0x08).
                    let body = if flags & 0x08 != 0 {
                        if payload.is_empty() {
                            bail!("stats API DATA 帧填充非法");
                        }
                        let pad_len = payload[0] as usize;
                        if 1 + pad_len > payload.len() {
                            bail!("stats API DATA 帧填充越界");
                        }
                        &payload[1..payload.len() - pad_len]
                    } else {
                        &payload[..]
                    };
                    data.extend_from_slice(body);
                    if data.len() > MAX_RESPONSE_BYTES {
                        bail!("stats API 响应过大");
                    }
                }
                0x04 if flags & 0x01 == 0 => {
                    // Server SETTINGS without ACK: reply with SETTINGS ACK.
                    let mut ack = Vec::new();
                    push_frame(&mut ack, 0x04, 0x01, 0, &[]);
                    let _ = stream.write_all(&ack).await;
                }
                0x06 if flags & 0x01 == 0 => {
                    // PING without ACK flag: reply ACK with same payload.
                    let mut ack = Vec::new();
                    push_frame(&mut ack, 0x06, 0x01, 0, &payload);
                    let _ = stream.write_all(&ack).await;
                }
                0x07 => bail!("stats API 连接被对端关闭 (GOAWAY)"),
                0x03 if stream_id == 1 => bail!("stats API 流被重置 (RST_STREAM)"),
                _ => {}
            }
            if stream_id == 1 && flags & 0x01 != 0 {
                // END_STREAM on our stream (DATA or trailers HEADERS).
                return strip_grpc_prefix(&data);
            }
        }
        let n = stream.read(&mut chunk).await.context("stats API 读取失败")?;
        if n == 0 {
            bail!("stats API 连接提前关闭");
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_RESPONSE_BYTES + 9 {
            bail!("stats API 响应过大");
        }
    }
}

fn strip_grpc_prefix(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 5 {
        // No DATA frame at all: gRPC error (trailers-only response)
        // or a non-gRPC service on the port.
        bail!("stats API 未返回数据（gRPC 错误或端口上不是 stats 服务）");
    }
    if data[0] != 0 {
        bail!("stats API 返回压缩消息，不支持");
    }
    let len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
    if data.len() < 5 + len {
        bail!("stats API 消息截断");
    }
    Ok(data[5..5 + len].to_vec())
}

/// Parse QueryStatsResponse { repeated Stat stat = 1 },
/// Stat { string name = 1; int64 value = 2 }, keeping only
/// `user>>>sub-{id}>>>traffic>>>uplink|downlink` counters.
pub fn parse_user_stats(payload: &[u8]) -> Result<HashMap<i64, UserTraffic>> {
    let mut out: HashMap<i64, UserTraffic> = HashMap::new();
    let mut pos = 0;
    while pos < payload.len() {
        let (tag, next) = read_varint(payload, pos)?;
        pos = next;
        let field = tag >> 3;
        match tag & 0x07 {
            2 => {
                let (len, next) = read_varint(payload, pos)?;
                pos = next;
                let len = usize::try_from(len).map_err(|_| anyhow::anyhow!("stats 长度溢出"))?;
                let end = pos.checked_add(len).filter(|e| *e <= payload.len())
                    .ok_or_else(|| anyhow::anyhow!("stats 消息截断"))?;
                if field == 1 {
                    if let Some((id, dir, value)) = parse_stat(&payload[pos..end])? {
                        let entry = out.entry(id).or_default();
                        if dir == "up" {
                            entry.up = entry.up.max(value);
                        } else {
                            entry.down = entry.down.max(value);
                        }
                    }
                }
                pos = end;
            }
            0 => {
                let (_, next) = read_varint(payload, pos)?;
                pos = next;
            }
            1 => pos = pos.checked_add(8).filter(|e| *e <= payload.len())
                .ok_or_else(|| anyhow::anyhow!("stats 消息截断"))?,
            5 => pos = pos.checked_add(4).filter(|e| *e <= payload.len())
                .ok_or_else(|| anyhow::anyhow!("stats 消息截断"))?,
            other => bail!("stats protobuf 未知 wire type {other}"),
        }
    }
    Ok(out)
}

fn parse_stat(buf: &[u8]) -> Result<Option<(i64, &'static str, i64)>> {
    let mut name = "";
    let mut value: i64 = 0;
    let mut pos = 0;
    while pos < buf.len() {
        let (tag, next) = read_varint(buf, pos)?;
        pos = next;
        match (tag >> 3, tag & 0x07) {
            (1, 2) => {
                let (len, next) = read_varint(buf, pos)?;
                pos = next;
                let len = usize::try_from(len).map_err(|_| anyhow::anyhow!("stats 长度溢出"))?;
                let end = pos.checked_add(len).filter(|e| *e <= buf.len())
                    .ok_or_else(|| anyhow::anyhow!("stats 消息截断"))?;
                name = std::str::from_utf8(&buf[pos..end]).unwrap_or("");
                pos = end;
            }
            (2, 0) => {
                let (v, next) = read_varint(buf, pos)?;
                pos = next;
                value = v as i64;
            }
            (_, 0) => {
                let (_, next) = read_varint(buf, pos)?;
                pos = next;
            }
            (_, 2) => {
                let (len, next) = read_varint(buf, pos)?;
                pos = next;
                let len = usize::try_from(len).map_err(|_| anyhow::anyhow!("stats 长度溢出"))?;
                pos = pos.checked_add(len).filter(|e| *e <= buf.len())
                    .ok_or_else(|| anyhow::anyhow!("stats 消息截断"))?;
            }
            (_, 1) => pos = pos.checked_add(8).filter(|e| *e <= buf.len())
                .ok_or_else(|| anyhow::anyhow!("stats 消息截断"))?,
            (_, 5) => pos = pos.checked_add(4).filter(|e| *e <= buf.len())
                .ok_or_else(|| anyhow::anyhow!("stats 消息截断"))?,
            _ => bail!("stats protobuf 未知字段编码"),
        }
    }
    // user>>>sub-{id}>>>traffic>>>uplink|downlink
    let mut parts = name.split(">>>");
    if parts.next() != Some("user") {
        return Ok(None);
    }
    let Some(label) = parts.next() else { return Ok(None) };
    let Some(id) = label
        .strip_prefix("sub-")
        .and_then(|n| n.parse::<i64>().ok())
        .filter(|id| *id > 0)
    else {
        return Ok(None);
    };
    if parts.next() != Some("traffic") {
        return Ok(None);
    }
    let dir = match parts.next() {
        Some("uplink") => "up",
        Some("downlink") => "down",
        _ => return Ok(None),
    };
    if value < 0 {
        return Ok(None);
    }
    Ok(Some((id, dir, value)))
}

fn read_varint(buf: &[u8], mut pos: usize) -> Result<(u64, usize)> {
    let mut value: u64 = 0;
    for i in 0..10 {
        let byte = *buf.get(pos).ok_or_else(|| anyhow::anyhow!("stats varint 截断"))?;
        pos += 1;
        value |= ((byte & 0x7f) as u64) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((value, pos));
        }
    }
    bail!("stats varint 过长")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_stat(name: &str, value: u64) -> Vec<u8> {
        let mut stat = Vec::new();
        stat.push(0x0a);
        stat.push(name.len() as u8);
        stat.extend_from_slice(name.as_bytes());
        stat.push(0x10);
        let mut v = value;
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v > 0 {
                b |= 0x80;
            }
            stat.push(b);
            if v == 0 {
                break;
            }
        }
        let mut out = vec![0x0a, stat.len() as u8];
        out.extend_from_slice(&stat);
        out
    }

    #[test]
    fn parse_user_stats_filters_and_maps() {
        let mut payload = Vec::new();
        payload.extend(encode_stat("user>>>sub-7>>>traffic>>>uplink", 1500));
        payload.extend(encode_stat("user>>>sub-7>>>traffic>>>downlink", 3000));
        payload.extend(encode_stat("user>>>admin>>>traffic>>>uplink", 999));
        payload.extend(encode_stat("inbound>>>in-1>>>traffic>>>uplink", 888));
        payload.extend(encode_stat("user>>>sub-70000>>>traffic>>>downlink", 42));
        let got = parse_user_stats(&payload).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[&7], UserTraffic { up: 1500, down: 3000 });
        assert_eq!(got[&70000], UserTraffic { up: 0, down: 42 });
        assert!(parse_user_stats(&[]).unwrap().is_empty());
        assert!(parse_user_stats(&[0x0a, 0x05, 0x01]).is_err());
    }

    #[test]
    fn request_shape() {
        let req = build_request(29100);
        assert!(req.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
        let text = String::from_utf8_lossy(&req);
        assert!(text.contains(STATS_PATH));
        assert!(text.contains("127.0.0.1:29100"));
        assert!(text.contains("user>>>"));
    }

    #[test]
    fn strip_prefix_rejects_trailers_only() {
        assert!(strip_grpc_prefix(&[]).is_err());
        assert_eq!(strip_grpc_prefix(&[0, 0, 0, 0, 0]).unwrap(), Vec::<u8>::new());
    }
}
