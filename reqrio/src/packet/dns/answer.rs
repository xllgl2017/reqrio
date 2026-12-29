use super::{DNSClass, DNSValue, DnsType, Domain};
use crate::Reader;
#[cfg(debug_assertions)]
use std::fmt::Debug;
use reqtls::BufferError;

#[cfg_attr(debug_assertions, derive(Debug))]
#[allow(dead_code)]
pub struct DNSAnswer<'a> {
    name: Domain<'a>,
    typ: DnsType,
    class: DNSClass,
    live_sec: u32,
    data_len: u16,
    data: DNSValue<'a>,
}
#[allow(unused)]
impl<'b, 'a: 'b> DNSAnswer<'a> {
    pub fn from_reader(reader: &'b mut Reader<'a>) -> Result<DNSAnswer<'a>, BufferError> {
        let name = Domain::from_reader(reader)?;
        let typ = DnsType::new(reader.read_u16()?);
        let class = DNSClass::new(reader.read_u16()?);
        let live_sec = reader.read_u32()?;
        let data_len = reader.read_u16()?;
        let data = DNSValue::from_reader(&typ, reader, data_len as usize)?;
        Ok(DNSAnswer {
            name,
            typ,
            class,
            live_sec,
            data_len,
            data,

        })
    }

    pub const fn typ(&self) -> DnsType {
        self.typ
    }

    pub const fn data(&self) -> &DNSValue<'a> {
        &self.data
    }

    pub fn into_data(self) -> DNSValue<'a> {
        self.data
    }
}