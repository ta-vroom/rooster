//! Early network interface bring-up, static IPv4 configuration, and pure-Rust DHCPv4 client.

use crate::log::Logger;
use crate::modules::{KernelBackend, ModuleLoader};
use crate::uevent::UeventListener;
use rooster_common::cmdline::IpConfig;
use std::ffi::CString;
use std::fs;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

const DHCP_CLIENT_PORT: u16 = 68;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

const DHCP_MSG_DISCOVER: u8 = 1;
const DHCP_MSG_OFFER: u8 = 2;
const DHCP_MSG_REQUEST: u8 = 3;
const DHCP_MSG_ACK: u8 = 5;
const DHCP_MSG_NAK: u8 = 6;

const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_HOSTNAME: u8 = 12;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAM_REQ_LIST: u8 = 55;
const OPT_END: u8 = 255;

#[derive(Debug, Clone)]
pub struct ConfiguredNetwork {
    pub interface: String,
    pub address: [u8; 4],
    pub prefix_len: u8,
    pub gateway: Option<[u8; 4]>,
    pub dns: Option<[u8; 4]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DhcpOfferOrAck {
    msg_type: u8,
    yiaddr: [u8; 4],
    subnet_mask: Option<[u8; 4]>,
    router: Option<[u8; 4]>,
    dns: Option<[u8; 4]>,
    hostname: Option<String>,
    server_id: Option<[u8; 4]>,
}

pub fn load_network_modules(loader: &mut ModuleLoader<KernelBackend>, logger: &Logger) {
    if let Err(e) = loader.load_module("af_packet", Some(logger)) {
        logger.debug(&format!(
            "network module 'af_packet' not loaded (may be built-in or absent): {e}"
        ));
    }
    loader.load_by_modalias("net-pf-17", Some(logger));
}

pub fn format_ipv4(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

pub fn prefix_to_netmask(prefix_len: u8) -> [u8; 4] {
    if prefix_len == 0 {
        [0, 0, 0, 0]
    } else if prefix_len >= 32 {
        [255, 255, 255, 255]
    } else {
        (!0u32 << (32 - prefix_len)).to_be_bytes()
    }
}

fn netmask_to_prefix_len(mask: [u8; 4]) -> u8 {
    let bits = u32::from_be_bytes(mask);
    bits.leading_ones() as u8
}

fn open_inet_dgram() -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn make_ifreq(iface: &str) -> io::Result<libc::ifreq> {
    if iface.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("interface name '{iface}' exceeds IFNAMSIZ"),
        ));
    }
    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
    for (dst, &src) in ifr.ifr_name.iter_mut().zip(iface.as_bytes()) {
        *dst = src as libc::c_char;
    }
    Ok(ifr)
}

fn make_sockaddr_in(ip: [u8; 4]) -> libc::sockaddr {
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip),
        },
        sin_zero: [0; 8],
    };
    unsafe { mem::transmute(sin) }
}

fn set_iface_flags(sock: &OwnedFd, iface: &str, set_bits: i16, clear_bits: i16) -> io::Result<i16> {
    let mut ifr = make_ifreq(iface)?;
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut ifr) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let cur = unsafe { ifr.ifr_ifru.ifru_flags };
    let next = (cur | set_bits) & !clear_bits;
    ifr.ifr_ifru.ifru_flags = next;
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as _, &ifr) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(next)
}

fn get_iface_flags(sock: &OwnedFd, iface: &str) -> io::Result<i16> {
    let mut ifr = make_ifreq(iface)?;
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut ifr) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { ifr.ifr_ifru.ifru_flags })
}

fn get_iface_index(sock: &OwnedFd, iface: &str) -> io::Result<i32> {
    let mut ifr = make_ifreq(iface)?;
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFINDEX as _, &mut ifr) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { ifr.ifr_ifru.ifru_ifindex })
}

fn get_iface_mac(sock: &OwnedFd, iface: &str) -> io::Result<[u8; 6]> {
    let mut ifr = make_ifreq(iface)?;
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFHWADDR as _, &mut ifr) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let sa = unsafe { ifr.ifr_ifru.ifru_hwaddr };
    let mut mac = [0u8; 6];
    for (dst, &src) in mac.iter_mut().zip(&sa.sa_data[..6]) {
        *dst = src as u8;
    }
    Ok(mac)
}

fn set_iface_ipv4(sock: &OwnedFd, iface: &str, ip: [u8; 4], prefix_len: u8) -> io::Result<()> {
    let mut ifr = make_ifreq(iface)?;
    ifr.ifr_ifru.ifru_addr = make_sockaddr_in(ip);
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFADDR as _, &ifr) } != 0 {
        return Err(io::Error::last_os_error());
    }

    if ip != [0, 0, 0, 0] {
        let mask = prefix_to_netmask(prefix_len);
        let mut mask_ifr = make_ifreq(iface)?;
        mask_ifr.ifr_ifru.ifru_netmask = make_sockaddr_in(mask);
        if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFNETMASK as _, &mask_ifr) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn add_default_gateway(sock: &OwnedFd, iface: &str, gateway: [u8; 4]) -> io::Result<()> {
    let mut rt: libc::rtentry = unsafe { mem::zeroed() };
    rt.rt_dst = make_sockaddr_in([0, 0, 0, 0]);
    rt.rt_genmask = make_sockaddr_in([0, 0, 0, 0]);
    rt.rt_gateway = make_sockaddr_in(gateway);
    rt.rt_flags = libc::RTF_UP | libc::RTF_GATEWAY;
    let mut dev_buf = CString::new(iface)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid iface name"))?
        .into_bytes_with_nul();
    rt.rt_dev = dev_buf.as_mut_ptr() as *mut libc::c_char;

    let rc = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCADDRT as _, &rt) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(err);
        }
    }
    Ok(())
}

fn set_system_hostname(hostname: &str, logger: &Logger) {
    if hostname.is_empty() || hostname.len() > 64 {
        return;
    }
    let rc = unsafe { libc::sethostname(hostname.as_ptr() as *const libc::c_char, hostname.len()) };
    if rc != 0 {
        logger.warn(&format!(
            "failed to set hostname '{hostname}': {}",
            io::Error::last_os_error()
        ));
    } else {
        logger.debug(&format!("set hostname to {hostname}"));
    }
}

fn list_ethernet_interfaces() -> Vec<String> {
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    let mut ifaces = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "lo" {
            continue;
        }
        let type_path = entry.path().join("type");
        if let Ok(t) = fs::read_to_string(type_path)
            && t.trim() == "1"
        {
            ifaces.push(name);
        }
    }
    ifaces.sort();
    ifaces
}

fn is_storage_only_pci_modalias(modalias: &str) -> bool {
    modalias.starts_with("pci:") && modalias.contains("bc01")
}

fn flush_deferred_modaliases(
    deferred: &mut Vec<String>,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
) {
    for modalias in deferred.drain(..) {
        loader.load_by_modalias_async(&modalias, Some(logger));
    }
}

fn find_network_interface(
    requested: Option<&str>,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    deadline: Instant,
    logger: &Logger,
) -> io::Result<String> {
    let pick = |ifaces: &[String]| -> Option<String> {
        if let Some(req) = requested {
            ifaces.iter().find(|i| i.as_str() == req).cloned()
        } else {
            ifaces.first().cloned()
        }
    };

    if let Some(found) = pick(&list_ethernet_interfaces()) {
        return Ok(found);
    }

    let defer_until = Instant::now() + Duration::from_millis(100);
    let mut deferred_storage: Vec<String> = Vec::new();
    let mut found_iface: Option<String> = None;

    loop {
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            break;
        }
        if !deferred_storage.is_empty() && now >= defer_until {
            flush_deferred_modaliases(&mut deferred_storage, loader, logger);
        }
        let max_poll = if deferred_storage.is_empty() { 200 } else { 50 };
        let poll_ms = remaining.as_millis().min(max_poll) as i32;
        match listener.poll_event(poll_ms) {
            Ok(Some(ev)) => {
                if let Some(ref modalias) = ev.modalias {
                    let now = Instant::now();
                    if is_storage_only_pci_modalias(modalias) && now < defer_until {
                        deferred_storage.push(modalias.clone());
                    } else {
                        if !deferred_storage.is_empty() && now >= defer_until {
                            flush_deferred_modaliases(&mut deferred_storage, loader, logger);
                        }
                        loader.load_by_modalias_async(modalias, Some(logger));
                    }
                }
                if ev.subsystem == "net"
                    && let Some(found) = pick(&list_ethernet_interfaces())
                {
                    found_iface = Some(found);
                    break;
                }
            }
            Ok(None) => {
                if !deferred_storage.is_empty() && Instant::now() >= defer_until {
                    flush_deferred_modaliases(&mut deferred_storage, loader, logger);
                }
                if let Some(found) = pick(&list_ethernet_interfaces()) {
                    found_iface = Some(found);
                    break;
                }
            }
            Err(_) => thread::sleep(
                Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now())),
            ),
        }
    }

    flush_deferred_modaliases(&mut deferred_storage, loader, logger);

    if let Some(found) = found_iface {
        return Ok(found);
    }

    pick(&list_ethernet_interfaces()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            match requested {
                Some(r) => format!("timed out waiting for network interface '{r}'"),
                None => "timed out waiting for any Ethernet network interface".to_string(),
            },
        )
    })
}

fn wait_for_carrier(sock: &OwnedFd, iface: &str, deadline: Instant, logger: &Logger) {
    let carrier_path = Path::new("/sys/class/net").join(iface).join("carrier");
    let mut backoff_ms = 2u64;
    loop {
        if let Ok(val) = fs::read_to_string(&carrier_path)
            && val.trim() == "1"
        {
            logger.debug(&format!("interface {iface} link carrier is up"));
            return;
        }
        if let Ok(flags) = get_iface_flags(sock, iface)
            && (flags & libc::IFF_RUNNING as i16) != 0
        {
            logger.debug(&format!("interface {iface} IFF_RUNNING is set"));
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(backoff_ms).min(deadline - now));
        backoff_ms = (backoff_ms * 2).min(50);
    }
    logger.warn(&format!(
        "interface {iface} did not report carrier before the link deadline"
    ));
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, _) = header.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], udp_segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in [
        [src_ip[0], src_ip[1]],
        [src_ip[2], src_ip[3]],
        [dst_ip[0], dst_ip[1]],
        [dst_ip[2], dst_ip[3]],
        [0, 17], // protocol UDP = 17
    ] {
        sum += u16::from_be_bytes(pair) as u32;
    }
    sum += udp_segment.len() as u32;

    let (chunks, rem) = udp_segment.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(&last) = rem.first() {
        sum += ((last as u16) << 8) as u32;
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    if csum == 0 { 0xffff } else { csum }
}

fn build_dhcp_packet(
    msg_type: u8,
    xid: u32,
    mac: [u8; 6],
    requested_ip: Option<[u8; 4]>,
    server_id: Option<[u8; 4]>,
) -> Vec<u8> {
    let mut bootp = Vec::with_capacity(300);
    bootp.push(1); // op = BOOTREQUEST
    bootp.push(1); // htype = Ethernet
    bootp.push(6); // hlen = 6
    bootp.push(0); // hops = 0
    bootp.extend_from_slice(&xid.to_be_bytes());
    bootp.extend_from_slice(&0u16.to_be_bytes()); // secs
    bootp.extend_from_slice(&0u16.to_be_bytes()); // flags (unicast reply)
    bootp.extend_from_slice(&[0u8; 16]); // ciaddr, yiaddr, siaddr, giaddr
    bootp.extend_from_slice(&mac);
    bootp.extend_from_slice(&[0u8; 10]); // chaddr padding
    bootp.extend_from_slice(&[0u8; 192]); // sname + file
    bootp.extend_from_slice(&DHCP_MAGIC_COOKIE);

    bootp.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type]);
    if let Some(req_ip) = requested_ip {
        bootp.push(OPT_REQUESTED_IP);
        bootp.push(4);
        bootp.extend_from_slice(&req_ip);
    }
    if let Some(srv) = server_id {
        bootp.push(OPT_SERVER_ID);
        bootp.push(4);
        bootp.extend_from_slice(&srv);
    }
    // Parameter request list: Subnet Mask, Router, DNS, Hostname
    bootp.extend_from_slice(&[
        OPT_PARAM_REQ_LIST,
        4,
        OPT_SUBNET_MASK,
        OPT_ROUTER,
        OPT_DNS,
        OPT_HOSTNAME,
    ]);
    bootp.push(OPT_END);
    while bootp.len() < 300 {
        bootp.push(0);
    }

    let udp_len = (8 + bootp.len()) as u16;
    let total_len = 20 + udp_len;
    let src_ip = [0u8; 4];
    let dst_ip = [255u8; 4];

    let mut pkt = Vec::with_capacity(total_len as usize);
    // IPv4 header (20 bytes)
    pkt.push(0x45); // version=4, ihl=5
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&(xid as u16).to_be_bytes()); // identification
    pkt.extend_from_slice(&0u16.to_be_bytes()); // flags/frag
    pkt.push(64); // ttl
    pkt.push(17); // UDP
    pkt.extend_from_slice(&[0, 0]); // checksum placeholder
    pkt.extend_from_slice(&src_ip);
    pkt.extend_from_slice(&dst_ip);
    let ip_csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP header (8 bytes)
    let udp_start = pkt.len();
    pkt.extend_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
    pkt.extend_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0, 0]); // checksum placeholder
    pkt.extend_from_slice(&bootp);

    let udp_csum = udp_ipv4_checksum(src_ip, dst_ip, &pkt[udp_start..]);
    pkt[udp_start + 6..udp_start + 8].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

fn parse_dhcp_ip_packet(
    pkt: &[u8],
    expected_xid: u32,
    expected_mac: [u8; 6],
) -> Option<DhcpOfferOrAck> {
    if pkt.len() < 20 {
        return None;
    }
    if (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    if pkt[9] != 17 {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let pkt = pkt.get(..total_len).unwrap_or(pkt);

    let udp = &pkt[ihl..];
    if udp.len() < 8 {
        return None;
    }
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    if src_port != DHCP_SERVER_PORT || dst_port != DHCP_CLIENT_PORT {
        return None;
    }

    let bootp = &udp[8..];
    if bootp.len() < 240 {
        return None;
    }
    if bootp[0] != 2 || bootp[1] != 1 || bootp[2] != 6 {
        return None;
    }
    let xid = u32::from_be_bytes(bootp[4..8].try_into().ok()?);
    if xid != expected_xid {
        return None;
    }
    if bootp[28..34] != expected_mac {
        return None;
    }
    if bootp[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }

    let yiaddr: [u8; 4] = bootp[16..20].try_into().ok()?;
    let mut msg_type = None;
    let mut subnet_mask = None;
    let mut router = None;
    let mut dns = None;
    let mut hostname = None;
    let mut server_id = None;

    let mut i = 240;
    while i < bootp.len() {
        let code = bootp[i];
        i += 1;
        if code == 0 {
            continue;
        }
        if code == OPT_END {
            break;
        }
        if i >= bootp.len() {
            break;
        }
        let len = bootp[i] as usize;
        i += 1;
        if i + len > bootp.len() {
            break;
        }
        let data = &bootp[i..i + len];
        i += len;

        match code {
            OPT_MSG_TYPE if len == 1 => msg_type = Some(data[0]),
            OPT_SUBNET_MASK if len == 4 => subnet_mask = data.try_into().ok(),
            OPT_ROUTER if len >= 4 => router = data[..4].try_into().ok(),
            OPT_DNS if len >= 4 => dns = data[..4].try_into().ok(),
            OPT_HOSTNAME if len > 0 => {
                if let Ok(s) = std::str::from_utf8(data) {
                    hostname = Some(s.trim_end_matches('\0').to_string());
                }
            }
            OPT_SERVER_ID if len == 4 => server_id = data.try_into().ok(),
            _ => {}
        }
    }

    let msg_type = msg_type?;
    Some(DhcpOfferOrAck {
        msg_type,
        yiaddr,
        subnet_mask,
        router,
        dns,
        hostname,
        server_id,
    })
}

fn open_packet_socket(ifindex: i32) -> io::Result<OwnedFd> {
    let proto = (libc::ETH_P_IP as u16).to_be() as libc::c_int;
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            proto,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = (libc::ETH_P_IP as u16).to_be();
    sll.sll_ifindex = ifindex;
    let rc = unsafe {
        libc::bind(
            owned.as_raw_fd(),
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

fn send_packet_broadcast(pkt_fd: &OwnedFd, ifindex: i32, payload: &[u8]) -> io::Result<()> {
    let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = (libc::ETH_P_IP as u16).to_be();
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    sll.sll_addr[..6].copy_from_slice(&[0xff; 6]);

    let sent = unsafe {
        libc::sendto(
            pkt_fd.as_raw_fd(),
            payload.as_ptr() as *const libc::c_void,
            payload.len(),
            0,
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn poll_dhcp_reply(
    pkt_fd: &OwnedFd,
    xid: u32,
    mac: [u8; 6],
    wait_until: Instant,
) -> io::Result<Option<DhcpOfferOrAck>> {
    let mut buf = [0u8; 2048];
    loop {
        let now = Instant::now();
        if now >= wait_until {
            return Ok(None);
        }
        let rem_ms = wait_until
            .duration_since(now)
            .as_millis()
            .min(i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd: pkt_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(None);
        }
        let n = unsafe {
            libc::recv(
                pkt_fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n <= 0 {
            continue;
        }
        if let Some(parsed) = parse_dhcp_ip_packet(&buf[..n as usize], xid, mac) {
            return Ok(Some(parsed));
        }
    }
}

fn random_xid() -> u32 {
    let mut bytes = [0u8; 4];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut bytes).is_ok() {
            return u32::from_be_bytes(bytes);
        }
    }
    0x524f_4f53
}

fn run_dhcpv4(
    inet_sock: &OwnedFd,
    iface: &str,
    deadline: Instant,
    logger: &Logger,
) -> io::Result<ConfiguredNetwork> {
    let ifindex = get_iface_index(inet_sock, iface)?;
    let mac = get_iface_mac(inet_sock, iface)?;
    let pkt_fd = open_packet_socket(ifindex)?;

    let xid = random_xid();
    let discover_pkt = build_dhcp_packet(DHCP_MSG_DISCOVER, xid, mac, None, None);

    let mut offer = None;
    while Instant::now() < deadline {
        logger.debug(&format!(
            "sending DHCPDISCOVER on {iface} (xid={xid:#010x})"
        ));
        send_packet_broadcast(&pkt_fd, ifindex, &discover_pkt)?;
        let step_deadline = (Instant::now() + Duration::from_secs(2)).min(deadline);
        if let Some(reply) = poll_dhcp_reply(&pkt_fd, xid, mac, step_deadline)?
            && reply.msg_type == DHCP_MSG_OFFER
            && reply.yiaddr != [0, 0, 0, 0]
        {
            offer = Some(reply);
            break;
        }
    }

    let offer = offer.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("DHCPv4 timed out waiting for DHCPOFFER on {iface}"),
        )
    })?;

    logger.debug(&format!(
        "received DHCPOFFER {} on {iface} (server={:?})",
        format_ipv4(offer.yiaddr),
        offer.server_id.map(format_ipv4)
    ));

    let request_pkt = build_dhcp_packet(
        DHCP_MSG_REQUEST,
        xid,
        mac,
        Some(offer.yiaddr),
        offer.server_id,
    );

    let mut ack = None;
    while Instant::now() < deadline {
        send_packet_broadcast(&pkt_fd, ifindex, &request_pkt)?;
        let step_deadline = (Instant::now() + Duration::from_secs(2)).min(deadline);
        if let Some(reply) = poll_dhcp_reply(&pkt_fd, xid, mac, step_deadline)? {
            if reply.msg_type == DHCP_MSG_ACK && reply.yiaddr != [0, 0, 0, 0] {
                ack = Some(reply);
                break;
            } else if reply.msg_type == DHCP_MSG_NAK {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("DHCPv4 server sent DHCPNAK on {iface}"),
                ));
            }
        }
    }

    let ack = ack.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("DHCPv4 timed out waiting for DHCPACK on {iface}"),
        )
    })?;

    let address = ack.yiaddr;
    let prefix_len = ack
        .subnet_mask
        .or(offer.subnet_mask)
        .map(netmask_to_prefix_len)
        .unwrap_or(24);
    let gateway = ack.router.or(offer.router);
    let dns = ack.dns.or(offer.dns);
    let hostname = ack.hostname.or(offer.hostname);

    set_iface_ipv4(inet_sock, iface, address, prefix_len)?;
    if let Some(gw) = gateway {
        add_default_gateway(inet_sock, iface, gw)?;
    }
    if let Some(ref host) = hostname {
        set_system_hostname(host, logger);
    }

    Ok(ConfiguredNetwork {
        interface: iface.to_string(),
        address,
        prefix_len,
        gateway,
        dns,
    })
}

pub fn bring_up_network(
    ip_cfg: &IpConfig,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<ConfiguredNetwork> {
    if matches!(ip_cfg, IpConfig::Off) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "network explicitly disabled via ip=off",
        ));
    }

    // Driver discovery, carrier and both DHCP exchanges share one budget.
    let deadline = Instant::now() + timeout;
    let t_mods = logger.timer_start();
    load_network_modules(loader, logger);
    logger.log_timing("net.load_modules", t_mods);

    let inet_sock = open_inet_dgram()?;
    // Bring up loopback best-effort.
    let _ = set_iface_flags(&inet_sock, "lo", libc::IFF_UP as i16, 0);

    let requested_iface = match ip_cfg {
        IpConfig::Dhcp { interface } | IpConfig::Static { interface, .. } => interface.as_deref(),
        IpConfig::Off => unreachable!(),
    };

    let t_iface = logger.timer_start();
    let iface = find_network_interface(requested_iface, loader, listener, deadline, logger)?;
    logger.log_timing("net.find_iface", t_iface);
    logger.info(&format!("bringing up network interface {iface}"));
    set_iface_flags(&inet_sock, &iface, libc::IFF_UP as i16, 0)?;

    let carrier_deadline = deadline.min(Instant::now() + Duration::from_secs(5));
    let t_carrier = logger.timer_start();
    wait_for_carrier(&inet_sock, &iface, carrier_deadline, logger);
    logger.log_timing("net.wait_carrier", t_carrier);

    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "network setup deadline expired",
        ));
    }
    let configured = match ip_cfg {
        IpConfig::Static {
            address,
            prefix_len,
            gateway,
            dns,
            hostname,
            ..
        } => {
            let t_static = logger.timer_start();
            set_iface_ipv4(&inet_sock, &iface, *address, *prefix_len)?;
            if let Some(gw) = gateway {
                add_default_gateway(&inet_sock, &iface, *gw)?;
            }
            if let Some(host) = hostname {
                set_system_hostname(host, logger);
            }
            logger.log_timing("net.static_ip", t_static);
            ConfiguredNetwork {
                interface: iface.clone(),
                address: *address,
                prefix_len: *prefix_len,
                gateway: *gateway,
                dns: *dns,
            }
        }
        IpConfig::Dhcp { .. } => {
            let t_dhcp = logger.timer_start();
            let cfg = run_dhcpv4(&inet_sock, &iface, deadline, logger)?;
            logger.log_timing("net.dhcpv4", t_dhcp);
            cfg
        }
        IpConfig::Off => unreachable!(),
    };

    logger.info(&format!(
        "network ready on {}: {}/{} gw={} dns={}",
        configured.interface,
        format_ipv4(configured.address),
        configured.prefix_len,
        configured
            .gateway
            .map(format_ipv4)
            .unwrap_or_else(|| "none".to_string()),
        configured
            .dns
            .map(format_ipv4)
            .unwrap_or_else(|| "none".to_string()),
    ));
    Ok(configured)
}

pub fn teardown_network(net: &ConfiguredNetwork, logger: &Logger) {
    logger.debug(&format!("tearing down network interface {}", net.interface));
    if let Ok(sock) = open_inet_dgram() {
        let _ = set_iface_ipv4(&sock, &net.interface, [0, 0, 0, 0], 0);
        let _ = set_iface_flags(&sock, &net.interface, 0, libc::IFF_UP as i16);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_and_netmask_conversions() {
        assert_eq!(prefix_to_netmask(24), [255, 255, 255, 0]);
        assert_eq!(prefix_to_netmask(16), [255, 255, 0, 0]);
        assert_eq!(prefix_to_netmask(0), [0, 0, 0, 0]);
        assert_eq!(prefix_to_netmask(32), [255, 255, 255, 255]);
        assert_eq!(netmask_to_prefix_len([255, 255, 255, 128]), 25);
    }

    #[test]
    fn dhcp_discover_and_offer_ack_roundtrip() {
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let xid = 0x1234_5678;

        let discover = build_dhcp_packet(DHCP_MSG_DISCOVER, xid, mac, None, None);
        assert_eq!(discover[0] >> 4, 4);
        assert_eq!(discover[9], 17);
        assert_eq!(ipv4_checksum(&discover[..20]), 0);
        assert_eq!(
            u16::from_be_bytes([discover[20], discover[21]]),
            DHCP_CLIENT_PORT
        );
        assert_eq!(
            u16::from_be_bytes([discover[22], discover[23]]),
            DHCP_SERVER_PORT
        );

        // Craft a synthetic DHCPOFFER IPv4/UDP/BOOTP packet
        let mut bootp = vec![0u8; 300];
        bootp[0] = 2; // BOOTREPLY
        bootp[1] = 1; // Ethernet
        bootp[2] = 6; // hlen
        bootp[4..8].copy_from_slice(&xid.to_be_bytes());
        bootp[16..20].copy_from_slice(&[10, 0, 2, 15]); // yiaddr
        bootp[28..34].copy_from_slice(&mac);
        bootp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

        let opts = [
            OPT_MSG_TYPE,
            1,
            DHCP_MSG_OFFER,
            OPT_SUBNET_MASK,
            4,
            255,
            255,
            255,
            0,
            OPT_ROUTER,
            4,
            10,
            0,
            2,
            2,
            OPT_DNS,
            4,
            10,
            0,
            2,
            3,
            OPT_SERVER_ID,
            4,
            10,
            0,
            2,
            2,
            OPT_HOSTNAME,
            7,
            b'r',
            b'o',
            b'o',
            b's',
            b't',
            b'e',
            b'r',
            OPT_END,
        ];
        bootp[240..240 + opts.len()].copy_from_slice(&opts);

        let total_len = (20 + 8 + bootp.len()) as u16;
        let udp_len = (8 + bootp.len()) as u16;
        let mut pkt = vec![0u8; 28 + bootp.len()];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 0, 2, 2]);
        pkt[16..20].copy_from_slice(&[10, 0, 2, 15]);
        let ip_csum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        pkt[20..22].copy_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
        pkt[22..24].copy_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(&bootp);

        let parsed = parse_dhcp_ip_packet(&pkt, xid, mac).unwrap();
        assert_eq!(parsed.msg_type, DHCP_MSG_OFFER);
        assert_eq!(parsed.yiaddr, [10, 0, 2, 15]);
        assert_eq!(parsed.subnet_mask, Some([255, 255, 255, 0]));
        assert_eq!(parsed.router, Some([10, 0, 2, 2]));
        assert_eq!(parsed.dns, Some([10, 0, 2, 3]));
        assert_eq!(parsed.server_id, Some([10, 0, 2, 2]));
        assert_eq!(parsed.hostname.as_deref(), Some("rooster"));

        // Mismatched XID or MAC must be rejected
        assert!(parse_dhcp_ip_packet(&pkt, xid ^ 1, mac).is_none());
        assert!(parse_dhcp_ip_packet(&pkt, xid, [0; 6]).is_none());
    }

    #[test]
    fn storage_only_pci_modalias_matches_mass_storage_only() {
        assert!(is_storage_only_pci_modalias(
            "pci:v00008086d00007010sv00001AF4sd00001100bc01sc01i80"
        ));
        assert!(is_storage_only_pci_modalias(
            "pci:v00001AF4d00001001sv00001AF4sd00000002bc01sc00i00"
        ));
        assert!(!is_storage_only_pci_modalias(
            "pci:v00001AF4d00001000sv00001AF4sd00000001bc02sc00i00"
        ));
        assert!(!is_storage_only_pci_modalias("virtio:d00000001v00001AF4"));
    }
}
