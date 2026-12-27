//! Reservation of an ICOM by its web service: `IcomAllocateDevice`.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const PORT: u16 = 5302;
/// `IcomOwner`
pub(super) const OWNER: &str = "EXPERT";
/// The content is known, so the separator of its parts does not need to be random.
const BOUNDARY: &str = "3f1c9f5e-7d0b-4d36-9a63-2c8b1f0e5a47";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// The ICOM answered with this status, -1 if there is none in the answer.
    Done(i32),
    /// No connection or no usable answer
    Failed,
    Timeout,
    Cancelled,
}

/// Reserves the ICOM for this program or releases it.
pub(super) fn request(
    ip: Ipv4Addr,
    allocate: bool,
    timeout: Duration,
    cancelled: impl Fn() -> bool,
) -> Outcome {
    let end = Instant::now() + timeout;
    let mut answer = Vec::new();
    let mut socket = match TcpStream::connect_timeout(&SocketAddr::from((ip, PORT)), timeout) {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::TimedOut => return Outcome::Timeout,
        Err(_) => return Outcome::Failed,
    };
    let _ = socket.set_nodelay(true);
    if socket.write_all(&message(ip, allocate)).is_err() {
        return Outcome::Failed;
    }
    loop {
        if let Some(status) = parse_answer(&answer, false) {
            return status;
        }
        if cancelled() {
            return Outcome::Cancelled;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Outcome::Timeout;
        }
        let mut data = [0; 2048];
        // wake up regularly to notice a cancellation
        let _ = socket.set_read_timeout(Some(left.min(Duration::from_millis(50))));
        match socket.read(&mut data) {
            Ok(0) => return parse_answer(&answer, true).unwrap_or(Outcome::Failed),
            Ok(n) => answer.extend(&data[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => return Outcome::Failed,
        }
        if answer.len() > 1 << 20 {
            return Outcome::Failed;
        }
    }
}

fn message(ip: Ipv4Addr, allocate: bool) -> Vec<u8> {
    let (function, command, clients) = if allocate {
        (
            "nvmAllocateDevice",
            "com.nubix.nvm.commands.Allocate",
            "<var name='IfhClientIpAddr'><string>ANY_HOST</string></var>\
             <var name='IfhClientTcpPorts'><string>IP_PORT_ANY</string></var>",
        )
    } else {
        ("nvmReleaseDevice", "com.nubix.nvm.commands.Release", "")
    };
    let xml = format!(
        "<?xml version='1.0'?><!DOCTYPE wddxPacket SYSTEM \
         'http://www.openwddx.org/downloads/dtd/wddx_dtd_10.txt'>\
         <wddxPacket version='1.0'><header/><data><struct>\
         <var name='DeviceOwner'><string>{OWNER}</string></var>{clients}\
         </struct></data></wddxPacket>"
    );
    let body = format!(
        "--{BOUNDARY}\r\n\
         Content-Type: text/plain; charset=us-ascii\r\n\
         Content-Disposition: form-data; name=FunctionName\r\n\r\n\
         {function}\r\n\
         --{BOUNDARY}\r\n\
         Content-Type: application/octet-stream; charset=iso-8859-1\r\n\
         Content-Disposition: form-data; name={command}; filename={command}; \
         filename*=utf-8''{command}\r\n\r\n\
         {xml}\r\n\
         --{BOUNDARY}--\r\n"
    );
    format!(
        "POST /nVm HTTP/1.1\r\n\
         Host: {ip}:{PORT}\r\n\
         User-Agent: Jakarta Commons-HttpClient/3.1\r\n\
         Content-Type: multipart/form-data; boundary=\"{BOUNDARY}\"\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// `None` if the answer is not complete yet
fn parse_answer(answer: &[u8], closed: bool) -> Option<Outcome> {
    let at = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&answer[..at]).into_owned();
    let body = &answer[at + 4..];
    let mut lines = head.split("\r\n");
    let status: Option<u32> = lines
        .next()
        .filter(|l| l.starts_with("HTTP/"))
        .and_then(|l| l.split(' ').nth(1)?.parse().ok());
    let Some(status) = status else {
        return Some(Outcome::Failed);
    };
    if status / 100 == 1 {
        // provisional answer, the final one follows
        return parse_answer(body, closed);
    }
    let header = |name: &str| {
        lines
            .clone()
            .filter_map(|l| l.split_once(':'))
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    };
    let body = if header("Transfer-Encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        match unchunk(body) {
            Some(b) => b,
            None => return closed.then_some(Outcome::Failed),
        }
    } else if let Some(len) = header("Content-Length") {
        let Ok(len) = len.parse::<usize>() else {
            return Some(Outcome::Failed);
        };
        match body.get(..len) {
            Some(b) => b.to_vec(),
            None => return closed.then_some(Outcome::Failed),
        }
    } else if closed {
        body.to_vec()
    } else {
        return None;
    };
    // the original fails if there is no type
    if status / 100 != 2 || header("Content-Type").is_none() {
        return Some(Outcome::Failed);
    }
    Some(status_code(&body).map_or(Outcome::Failed, Outcome::Done))
}

/// `None` if the last chunk is missing
fn unchunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = data.windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&data[..end]).ok()?;
        let len = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        data = &data[end + 2..];
        if len == 0 {
            return Some(out);
        }
        out.extend(data.get(..len)?);
        data = data.get(len.checked_add(2)?..)?;
    }
}

/// `GetIcomAllocateStatus`: the last number `code` in the structure `Status`; `None` if the answer
/// does not have the expected form
fn status_code(body: &[u8]) -> Option<i32> {
    let text: String = body.iter().map(|&b| b as char).collect(); // ISO 8859-1
    let options = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    let doc = roxmltree::Document::parse_with_options(&text, options).ok()?;
    let children = |n: roxmltree::Node<'_, '_>, tag: &'static str| {
        n.children()
            .filter(move |c| c.has_tag_name(tag))
            .map(|c| c.id())
            .collect::<Vec<_>>()
    };
    let node = |id| doc.get_node(id);
    // the values of all variables with this name
    let vars = |parent, name: &str| -> Vec<roxmltree::NodeId> {
        node(parent)
            .into_iter()
            .flat_map(|p| children(p, "struct"))
            .filter_map(node)
            .flat_map(|s| children(s, "var"))
            .filter(|&v| {
                node(v)
                    .and_then(|v| v.attribute("name"))
                    .is_some_and(|n| n.trim().eq_ignore_ascii_case(name))
            })
            .collect()
    };
    let data = *children(doc.root_element(), "data").first()?;
    let mut code = -1;
    for status in vars(data, "Status") {
        for var in vars(status, "code") {
            for number in node(var).into_iter().flat_map(|v| children(v, "number")) {
                let text: String = node(number)?
                    .descendants()
                    .filter(|d| d.is_text())
                    .filter_map(|d| d.text())
                    .collect();
                if let Ok(v) = text.trim().parse() {
                    code = v;
                }
            }
        }
    }
    Some(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers() {
        let xml = |code: &str| {
            format!(
                "<?xml version='1.0'?><!DOCTYPE wddxPacket SYSTEM 'x'><wddxPacket><header/><data>\
                 <struct><var name='Status'><struct><var name='code'><number>{code}</number></var>\
                 </struct></var></struct></data></wddxPacket>"
            )
        };
        let answer = |head: &str, body: &str| format!("HTTP/1.1 200 OK\r\n{head}\r\n\r\n{body}");
        let ok = xml("0.0");
        let typed = format!("content-type: text/xml\r\nContent-Length: {}", ok.len());
        let parse = |s: String, closed| parse_answer(s.as_bytes(), closed);
        assert_eq!(parse(answer(&typed, &ok), false), Some(Outcome::Done(-1)));
        let ok = xml(" 0 ");
        let typed = format!("content-type: text/xml\r\nContent-Length: {}", ok.len());
        assert_eq!(parse(answer(&typed, &ok), false), Some(Outcome::Done(0)));
        let short = answer(&typed, &ok[..50]);
        assert_eq!(parse(short.clone(), false), None);
        assert_eq!(parse(short, true), Some(Outcome::Failed));
        let more = format!("HTTP/1.1 100 Continue\r\n\r\n{}", answer(&typed, &ok));
        assert_eq!(parse(more, false), Some(Outcome::Done(0)));
        let chunked = "Content-Type: text/xml\r\nTransfer-Encoding: chunked";
        let (a, b) = ok.split_at(20);
        let body = format!("14;x=y\r\n{a}\r\n{:X}\r\n{b}\r\n0\r\n\r\n", b.len());
        assert_eq!(parse(answer(chunked, &body), false), Some(Outcome::Done(0)));
        let part = answer(chunked, &body[..60]);
        assert_eq!(parse(part.clone(), false), None);
        assert_eq!(parse(part, true), Some(Outcome::Failed));
        let huge = answer(chunked, "ffffffffffffffff\r\n");
        assert_eq!(parse(huge, true), Some(Outcome::Failed));
        assert_eq!(parse("x\r\n\r\n".into(), false), Some(Outcome::Failed));
    }
}
