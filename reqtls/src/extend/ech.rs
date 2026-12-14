use crate::boring::BczExt;
use crate::{Buf, BufferError, Reader};
#[cfg(debug_assertions)]
use std::fmt::Debug;
use std::os::raw::c_int;

unsafe extern "C" {
    fn ECH_add_raw(
        raw: *const u8,
        raw_len: usize,
        sni: *const u8,
        sni_len: usize,
        timestamp: u64,
    ) -> c_int;
}

pub fn add(raw_ech: &[u8], sni: &str, timestamp: u64) -> Result<(), String> {
    unsafe {
        ECH_add_raw(
            raw_ech.as_ptr(),
            raw_ech.len(),
            sni.as_ptr(),
            sni.len(),
            timestamp,
        )
    }.checked()
}


#[repr(C)]
#[derive(Clone, Default)]
#[cfg_attr(debug_assertions, derive(Debug))]
pub struct ECHConfig {
    config_id: u8,
    kem_id: u16,
    pubkey: Buf<'static>,
    ciphers: Buf<'static>,
    max_name_len: u8,
    name: Buf<'static>,
    ext_len: u16,
}

impl ECHConfig {
    pub fn from_reader(reader: &mut Reader) -> Result<ECHConfig, BufferError> {
        let config_id = reader.read_u8()?;
        let kem_id = reader.read_u16()?;
        let key_len = reader.read_u16()?;
        let pubkey = Buf::Vec(reader.read_slice(key_len as usize)?.to_vec());
        let cipher_len = reader.read_u16()?;
        let ciphers = Buf::Vec(reader.read_slice(cipher_len as usize)?.to_vec());
        let max_name_len = reader.read_u8()?;
        let name_len = reader.read_u8()?;
        let name = Buf::Vec(reader.read_slice(name_len as usize)?.to_vec());
        let ext_len = reader.read_u16()?;
        Ok(ECHConfig {
            config_id,
            kem_id,
            pubkey,
            ciphers,
            max_name_len,
            name,
            ext_len,
        })
    }
}