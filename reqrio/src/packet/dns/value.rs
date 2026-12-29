use super::SvcParam;
use super::add::AddOption;
use super::domain::Domain;
use reqtls::{BufferError, Reader, Writer};
#[cfg(debug_assertions)]
use std::fmt::Debug;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Copy, Clone, PartialEq)]
pub struct DnsType(u16);

#[allow(dead_code)]
impl DnsType {
    ///Host Address
    pub const A: DnsType = DnsType::new(0x0001);
    /// Authoritative name server
    pub const NS: DnsType = DnsType::new(0x0002);
    ///Canonical Name
    pub const CNAME: DnsType = DnsType::new(0x0005);
    ///Start of a zone of authority
    pub const SOA: DnsType = DnsType::new(0x0006);
    ///Domain name PoinTeR
    pub const PTR: DnsType = DnsType::new(0x000c);
    ///IPv6 Address
    pub const AAAA: DnsType = DnsType::new(0x001c);
    ///
    pub const OPT: DnsType = DnsType::new(0x0029);
    pub const RRSIG: DnsType = DnsType::new(0x002e);
    ///Https specific service endpoints
    pub const HTTPS: DnsType = DnsType::new(0x0041);

    pub const fn new(val: u16) -> DnsType {
        DnsType(val)
    }

    pub const fn into_inner(self) -> u16 { self.0 }

    const fn spec(&self) -> &str {
        match *self {
            DnsType::A => "A",
            DnsType::NS => "NS",
            DnsType::CNAME => "CNAME",
            DnsType::SOA => "SOA",
            DnsType::PTR => "PTR",
            DnsType::AAAA => "AAAA",
            DnsType::OPT => "OPT",
            DnsType::HTTPS => "HTTPS",
            DnsType::RRSIG => "RRSIG",
            _ => "Reserved"
        }
    }
}
#[cfg(debug_assertions)]
impl Debug for DnsType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}(0x{:x})", self.spec(), self.0)
    }
}

#[cfg_attr(debug_assertions, derive(Debug))]
pub enum DNSValue<'a> {
    A(Ipv4Addr),
    // NS(Domain<'a>),
    // CName(Domain<'a>),
    // Soa(Buf<'a>),
    // {
    //     primary_name: Domain<'a>,
    //     authority: Domain<'a>,
    //     serial_number: u32,
    //     refresh_interval: u32,
    //     retry_interval: u32,
    //     expire_limit: u32,
    //     min_ttl: u32,
    // },
    AAAA(Ipv6Addr),
    OPT(AddOption<'a>),
    #[allow(unused)]
    Https {
        priority: u16,
        target: Domain<'a>,
        params: Vec<SvcParam<'a>>,
    },
    // RRSIG(Buf<'a>),
    // RRSIG {
    //     covered: u16,
    //     alg: u8,
    //     labels: u8,
    //     ttl: u32,
    //     sign_expire: u32,
    //     sign_incept: u32,
    //     tag: u16,
    //     domain: Domain<'a>,
    //     sign: Buf<'a>,
    // },
    Null,
}

impl<'b, 'a: 'b> DNSValue<'a> {
    pub fn len(&self) -> usize {
        if let DNSValue::OPT(value) = self {
            value.len()
        } else { unreachable!() }
    }

    pub fn from_reader(typ: &DnsType, reader: &'b mut Reader<'a>, len: usize) -> Result<Self, BufferError> {
        if len == 0 { return Ok(DNSValue::Null); }
        match *typ {
            DnsType::A => Ok(DNSValue::A(Ipv4Addr::from_bits(reader.read_u32_le()?))),
            // DnsType::NS => Ok(DNSValue::NS(Domain::from_reader(reader)?)),
            // DnsType::CNAME => Ok(DNSValue::CName(Domain::from_reader(reader)?)),
            // DnsType::SOA => {
            //     Ok(DNSValue::Soa(Buf::new_ref(reader.read_slice(len)?)))
            //     // let primary_name = Domain::from_reader(reader)?;
            //     // let authority = Domain::from_reader(reader)?;
            //     // Ok(DNSValue::Soa {
            //     //     primary_name,
            //     //     authority,
            //     //     serial_number: reader.read_u32()?,
            //     //     refresh_interval: reader.read_u32()?,
            //     //     retry_interval: reader.read_u32()?,
            //     //     expire_limit: reader.read_u32()?,
            //     //     min_ttl: reader.read_u32()?,
            //     // })
            // }
            DnsType::AAAA => Ok(DNSValue::AAAA(Ipv6Addr::from_octets(reader.read_slice(16)?.try_into().map_err(|_| BufferError::Insufficient)?))),
            DnsType::OPT => {
                Ok(DNSValue::OPT(AddOption::from_reader(reader)?))
            }
            DnsType::HTTPS => {
                let start = reader.position();
                let priority = reader.read_u16()?;
                let target = Domain::from_reader(reader)?;
                let mut params = vec![];
                while reader.position() < start + len {
                    let param = SvcParam::from_reader(reader)?;
                    params.push(param);
                }
                Ok(DNSValue::Https {
                    priority,
                    target,
                    params,
                })
            }
            // DnsType::RRSIG => {
            //     Ok(DNSValue::Soa(Buf::new_ref(reader.read_slice(len)?)))
            //     // let start = reader.position();
            //     // let covered = reader.read_u16().unwrap();
            //     // let alg = reader.read_u8().unwrap();
            //     // let labels = reader.read_u8().unwrap();
            //     // let ttl = reader.read_u32().unwrap();
            //     // let sign_expire = reader.read_u32().unwrap();
            //     // let sign_incept = reader.read_u32().unwrap();
            //     // let tag = reader.read_u16().unwrap();
            //     // let domain = Domain::from_reader(reader).unwrap();
            //     // let sign = Buf::new_ref(reader.read_slice(start + len - reader.position())?);
            //     // Ok(DNSValue::RRSIG {
            //     //     covered,
            //     //     alg,
            //     //     labels,
            //     //     ttl,
            //     //     sign_expire,
            //     //     sign_incept,
            //     //     tag,
            //     //     domain,
            //     //     sign,
            //     // })
            // }
            _ => {
                reader.add_len(len);
                Ok(DNSValue::Null)
                // unreachable!("unknown dns-{:?}", typ)
            }
        }
    }

    pub fn write_to(self, writer: &mut Writer) -> Result<(), BufferError> {
        if let DNSValue::OPT(value) = self {
            value.write_to(writer)
        } else { unreachable!() }
    }
}
