use std::collections::HashMap;
use reqtls::{rand, Addr, EchConfig, Writer, ALPN, Reader};
use std::ffi::CStr;
use std::io;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
#[cfg(target_os = "windows")]
use std::ptr::null_mut;
use std::str::FromStr;
use std::sync::LazyLock;
use std::time::Duration;
use crate::error::HlsResult;
use crate::packet::{Additional, DNS, DNSValue, SvcType};
use crate::Time;

pub(crate) static SYNC_DNS: LazyLock<std::sync::RwLock<HashMap<String, DNSCache>>> = LazyLock::new(|| std::sync::RwLock::new(HashMap::with_capacity(10)));
#[cfg(feature = "aync")]
pub(crate) static ASYNC_DNS: LazyLock<tokio::sync::RwLock<HashMap<String, DNSCache>>> = LazyLock::new(|| tokio::sync::RwLock::new(HashMap::with_capacity(10)));

fn get_https_sync(addr: &Addr) -> HlsResult<(SocketAddr, EchConfig)> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let mut dns = DNSStream::new(socket)?;
    let mut cache = dns.get_https_dns(addr.host())?;
    if cache.addrs.is_empty() {
        let addrs = addr.to_string().to_socket_addrs()?.map(|x| x.ip()).collect::<Vec<_>>();
        cache.set_addrs(addrs);
    }
    let mut writing = SYNC_DNS.write()?;
    let ip_addr = *cache.addrs.first().ok_or(io::Error::from(ErrorKind::AddrNotAvailable))?;
    let ech = cache.echo.clone().unwrap();
    writing.insert(addr.host().to_string(), cache);
    Ok((SocketAddr::new(ip_addr, addr.port()), ech))
}

pub fn get_dns_sync(addr: &Addr, ech: bool) -> HlsResult<(SocketAddr, EchConfig)> {
    match (IpAddr::from_str(addr.host()), ech) {
        (Ok(_), true) => return Err("ip addr not supported https dns".into()),
        (Ok(ip_addr), false) => return Ok((SocketAddr::new(ip_addr, addr.port()), EchConfig::default())),
        _ => {}
    }
    let reading = SYNC_DNS.read()?;
    match (reading.get(addr.host()), ech) {
        (Some(cache), true) => match cache.echo.is_some() {
            true => {
                let ip_addr = *cache.addrs.first().ok_or(io::Error::from(ErrorKind::AddrNotAvailable))?;
                Ok((SocketAddr::new(ip_addr, addr.port()), cache.echo.clone().unwrap()))
            }
            false => {
                drop(reading);
                get_https_sync(addr)
            }
        },
        (None, true) => {
            drop(reading);
            get_https_sync(addr)
        }
        (Some(cache), false) => {
            let ip_addr = *cache.addrs.first().ok_or(io::Error::from(ErrorKind::AddrNotAvailable))?;
            Ok((SocketAddr::new(ip_addr, addr.port()), EchConfig::default()))
        }
        (None, false) => {
            drop(reading);
            let addrs = addr.to_string().to_socket_addrs()?.map(|x| x.ip()).collect::<Vec<_>>();
            let cache = DNSCache::new_addrs(addrs);
            let ip_addr = *cache.addrs.first().ok_or(io::Error::from(ErrorKind::AddrNotAvailable))?;
            let mut writing = SYNC_DNS.write()?;
            writing.insert(addr.host().to_string(), cache);
            Ok((SocketAddr::new(ip_addr, addr.port()), EchConfig::default()))
        }
    }
}

#[cfg(feature = "aync")]
async fn get_https_async(addr: &Addr) -> HlsResult<(SocketAddr, EchConfig)> {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let mut dns = DNSStream::new(socket)?;
    let mut cache = dns.get_https_dns(addr.host()).await?;
    if cache.addrs.is_empty() {
        let addrs = addr.to_string().to_socket_addrs()?.map(|x| x.ip()).collect::<Vec<_>>();
        cache.set_addrs(addrs);
    }
    let mut writing = ASYNC_DNS.write().await;
    let ip_addr = *cache.addrs.first().ok_or(io::Error::from(ErrorKind::AddrNotAvailable))?;
    let ech = cache.echo.clone().unwrap();
    writing.insert(addr.host().to_string(), cache);
    Ok((SocketAddr::new(ip_addr, addr.port()), ech))
}

#[cfg(feature = "aync")]
pub async fn get_dns_async(addr: &Addr, ech: bool) -> HlsResult<(SocketAddr, EchConfig)> {
    match (IpAddr::from_str(addr.host()), ech) {
        (Ok(_), true) => return Err("ip addr not supported https dns".into()),
        (Ok(ip_addr), false) => return Ok((SocketAddr::new(ip_addr, addr.port()), EchConfig::default())),
        _ => {}
    }
    let reading = ASYNC_DNS.read().await;
    match (reading.get(addr.host()), ech) {
        (Some(cache), true) => match cache.echo.is_some() {
            true => {
                let ip_addr = *cache.addrs.first().ok_or(io::Error::from(ErrorKind::AddrNotAvailable))?;
                Ok((SocketAddr::new(ip_addr, addr.port()), cache.echo.clone().unwrap()))
            }
            false => {
                drop(reading);
                get_https_async(addr).await
            }
        },
        (None, true) => {
            drop(reading);
            get_https_async(addr).await
        }
        (Some(cache), false) => {
            let ip_addr = *cache.addrs.first().ok_or(io::Error::from(ErrorKind::AddrNotAvailable))?;
            Ok((SocketAddr::new(ip_addr, addr.port()), EchConfig::default()))
        }
        (None, false) => {
            drop(reading);
            let addrs = addr.to_string().to_socket_addrs()?.map(|x| x.ip()).collect::<Vec<_>>();
            let cache = DNSCache::new_addrs(addrs);
            let ip_addr = *cache.addrs.first().ok_or(io::Error::from(ErrorKind::AddrNotAvailable))?;
            let mut writing = ASYNC_DNS.write().await;
            writing.insert(addr.host().to_string(), cache);
            Ok((SocketAddr::new(ip_addr, addr.port()), EchConfig::default()))
        }
    }
}

#[derive(Clone)]
#[cfg_attr(debug_assertions, derive(Debug))]
pub struct DNSCache {
    addrs: Vec<IpAddr>,
    alpn: Vec<ALPN>,
    echo: Option<EchConfig>,
    time: u64,
}
#[allow(unused)]
impl DNSCache {
    pub fn new_addrs(addrs: Vec<IpAddr>) -> Self {
        DNSCache {
            addrs,
            alpn: vec![],
            echo: None,
            time: 0,
        }
    }
    pub fn addrs(&self) -> &Vec<IpAddr> {
        &self.addrs
    }

    pub fn set_addrs(&mut self, addrs: Vec<IpAddr>) {
        self.addrs = addrs;
    }

    pub fn into_addrs(self) -> Vec<IpAddr> { self.addrs }

    pub fn alpn(&self) -> &Vec<ALPN> {
        &self.alpn
    }
    pub fn time(&self) -> u64 { self.time }

    pub fn set_time(&mut self, time: u64) {
        self.time = time;
    }
}

#[allow(unused)]
#[cfg(target_os = "windows")]
#[repr(C)]
struct IpAddrString {
    next: *mut IpAddrString,
    ip_address: [u8; 16],
    ip_mask: [u8; 16],
    context: u32,
}
#[allow(unused)]
#[cfg(target_os = "windows")]
#[repr(C)]
struct FixedInfo {
    host_name: [u8; 128 + 4],
    domain_name: [u8; 128 + 4],
    current_dns_server: *mut IpAddrString,
    dns_server_list: IpAddrString,
}
#[allow(unused)]
#[cfg(target_os = "windows")]
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetNetworkParams(p_fixed_info: *mut u8, p_out_buf_len: *mut u32) -> u32;
}

pub struct DNSStream<S> {
    dns_addr: SocketAddr,
    socket: S,
    write_buf: Writer,
    read_buf: Vec<u8>,

}

impl<S> DNSStream<S> {
    pub fn new(socket: S) -> io::Result<DNSStream<S>> {
        let dns_addr = Self::get_dns_addr().ok_or(io::Error::other("unknown dns host"))?;
        Ok(DNSStream {
            dns_addr,
            socket,
            write_buf: Writer::with_capacity(256),
            read_buf: vec![0; 2048],
        })
    }

    fn get_dns_addr() -> Option<SocketAddr> {
        cfg_select! {
            target_os="windows"=>{
                let mut len = 0;
                unsafe { GetNetworkParams(null_mut(), &mut len); }
                let mut buffer = vec![0; len as usize];
                unsafe { GetNetworkParams(buffer.as_mut_ptr(), &mut len) };
                let info = unsafe { (buffer.as_ptr() as *const FixedInfo).as_ref() }?;
                let curr = &info.dns_server_list as *const IpAddrString;
                if let Some(ip_addr) = unsafe { curr.as_ref() } {
                    let addr=unsafe{CStr::from_ptr(ip_addr.ip_address.as_ptr() as _)}.to_str().ok()?;
                    let addr = IpAddr::from_str(addr).ok()?;
                    return Some(SocketAddr::new(addr, 53));
                }
            }
            _=>{
                let resolv = std::fs::read_to_string("/etc/resolv.conf").ok()?.replace("\r\n", "\n");
                let mut res = vec![];
                for line in resolv.split("\n") {
                    if !line.starts_with("nameserver") { continue; }
                    let mut ip = line.split(" ");
                    let _ = ip.next();
                    let addr = IpAddr::from_str(ip.next()?).ok()?;
                    return Some(SocketAddr::new(addr, 53))
                }
            }
        }
        None
    }

    fn explain_packet(&self, len: usize) -> io::Result<DNSCache> {
        let dns = DNS::from_bytes(&self.read_buf[..len])?;
        let answers = dns.into_answers();
        println!("{:#?}", answers);
        let mut cache = DNSCache::new_addrs(Vec::with_capacity(5));
        cache.echo = Some(EchConfig::default());
        cache.time = Time::now_secs();
        for answer in answers {
            match answer.into_data() {
                DNSValue::A(v4) => cache.addrs.push(IpAddr::V4(v4)),
                DNSValue::AAAA(v6) => cache.addrs.push(IpAddr::V6(v6)),
                DNSValue::Https { params, .. } => for param in params {
                    let mut reader = Reader::from_slice(param.value().as_slice());
                    match param.typ() {
                        SvcType::ALPN => {
                            while reader.unread_len() > 0 {
                                let len = reader.read_u8()? as usize;
                                cache.alpn.push(ALPN::from_slice(reader.read_slice(len)?))
                            }
                        }
                        SvcType::IPV4 => {
                            while reader.unread_len() > 0 {
                                let v4 = Ipv4Addr::from_bits(reader.read_u32_le()?);
                                cache.addrs.push(IpAddr::V4(v4));
                            }
                        }
                        SvcType::IPV6 => {
                            while reader.unread_len() > 0 {
                                let octets = reader.read_slice(16)?.try_into().or(Err(ErrorKind::InvalidData))?;
                                let v6 = Ipv6Addr::from_octets(octets);
                                cache.addrs.push(IpAddr::V6(v6));
                            }
                        }
                        SvcType::ECHO => {
                            reader.read_u16()?;
                            cache.echo = Some(EchConfig::from_reader(&mut reader)?);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        Ok(cache)
    }
}

impl DNSStream<std::net::UdpSocket> {
    fn read(&mut self) -> io::Result<usize> {
        for _ in 0..3 {
            match self.socket.recv(&mut self.read_buf) {
                Ok(len) => return Ok(len),
                Err(e) => match e.kind() {
                    ErrorKind::TimedOut | ErrorKind::WouldBlock => {
                        self.socket.send_to(self.write_buf.filled(), self.dns_addr)?;
                        continue;
                    }
                    _ => return Err(e)
                }
            }
        }
        Err(ErrorKind::TimedOut.into())
    }

    pub fn get_https_dns(&mut self, domain: &str) -> io::Result<DNSCache> {
        self.write_buf.reset();
        let cookie = rand::random::<[u8; 8]>();
        let add = Additional::new_opt(&cookie);
        let mut dns = DNS::new_query_https(domain);
        dns.add_additional(add);
        dns.write_to(&mut self.write_buf)?;
        self.socket.set_read_timeout(Some(Duration::from_millis(50)))?;
        self.socket.send_to(self.write_buf.filled(), self.dns_addr)?;
        let len = self.read()?;
        self.explain_packet(len)
    }
}

#[cfg(feature = "aync")]
impl DNSStream<tokio::net::UdpSocket> {
    async fn read(&mut self) -> io::Result<usize> {
        for _ in 0..3 {
            let task = self.socket.recv(&mut self.read_buf);
            let timeout = tokio::time::timeout(Duration::from_millis(50), task).await;
            match timeout {
                Ok(res) => return res,
                Err(_) => continue,
            }
        }
        Err(ErrorKind::TimedOut.into())
    }

    pub async fn get_https_dns(&mut self, domain: &str) -> io::Result<DNSCache> {
        self.write_buf.reset();
        let cookie = rand::random::<[u8; 8]>();
        let add = Additional::new_opt(&cookie);
        let mut dns = DNS::new_query_https(domain);
        dns.add_additional(add);
        dns.write_to(&mut self.write_buf)?;
        self.socket.send_to(self.write_buf.filled(), self.dns_addr).await?;
        let len = self.read().await?;
        self.explain_packet(len)
    }
}


#[cfg(test)]
mod test {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    use reqtls::Addr;
    use super::{get_dns_sync, DNSStream};

    #[test]
    fn test_https_dns() {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        let mut stream = DNSStream::new(socket).unwrap();
        let dns = stream.get_https_dns("crypto.cloudflare.com").unwrap();
        // println!("{:#?}", dns);
        // let dns = stream.get_dns_a("m.so.com").unwrap();
        // println!("{:#?}", dns);
        let dns = stream.get_https_dns("cn.bing.com").unwrap();
        // println!("{:#?}", dns);
        // let dns = stream.get_dns_a("www.baidu.com").unwrap();
        // println!("{:#?}", dns);
        // let dns = stream.get_dns_aaaa("www.baidu.com").unwrap();
        // println!("{:#?}", dns);
    }


    #[test]
    fn test_dns_sync() {
        let addr = Addr::new_addr("192.168.1.15", 443);
        let (addr, _) = get_dns_sync(&addr, false).unwrap();
        assert_eq!(addr, SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 15)), 443));

        let addr = Addr::new_addr("cn.bing.com", 443);
        let res = get_dns_sync(&addr, false);
        assert!(res.is_ok());

        let res = get_dns_sync(&addr, true);
        assert!(res.is_ok());

        let addr = Addr::new_addr("crypto.cloudflare.com", 443);
        let (_, ech) = get_dns_sync(&addr, true).unwrap();
        println!("{:#?}", ech);
        assert_ne!(ech.ver(), 0)
    }
}