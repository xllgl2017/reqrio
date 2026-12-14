use crate::key::DerivedKey;
use crate::{Buffer, CipherSuite, DigestError, HandshakeType, Hasher, Hkdf, KeyType};
use std::mem;

#[repr(C)]
pub struct Transcript {
    pub(crate) mtls_enable: bool,
    hello_retry_offset: usize,
    client_hello_offset: usize,
    server_hello_offset: usize,
    pub(crate) session: Hasher,
    ech: Hasher,
    pub(crate) inner_hello: Buffer,
    pub(crate) derived: DerivedKey,
    pub(crate) session_bytes: Vec<u8>,
}


impl Transcript {
    const ECH_EXTEND: [u8; 4] = [0xfe, 0x0d, 0x00, 0x08];
    pub(crate) const HRR_MAGIC: [u8; 32] = [207, 33, 173, 116, 229, 154, 97, 17, 190, 29, 140, 2, 30, 101, 184, 145, 194, 162, 17, 22, 122, 187, 140, 94, 7, 158, 9, 226, 200, 168, 51, 156];

    pub fn new(derived: DerivedKey) -> Transcript {
        Transcript {
            mtls_enable: false,
            hello_retry_offset: 0,
            client_hello_offset: 0,
            server_hello_offset: 0,
            session: Hasher::uninit(),
            ech: Hasher::uninit(),
            inner_hello: Buffer::with_capacity(512),
            session_bytes: Vec::with_capacity(3072),
            derived,
        }
    }
    fn update_inner(&mut self, ech: bool) -> Result<(), DigestError> {
        if self.inner_hello.is_empty() { return Ok(()); }
        let hasher = if ech { &mut self.ech } else { &mut self.session };
        let inner = self.inner_hello.filled();
        hasher.update(&inner[..1])?;
        let mut inner_len = inner.len() - 4;
        if !self.derived.quic { inner_len += self.derived.session.session_id().len(); };
        hasher.update(&(inner_len as u32).to_be_bytes()[1..])?;
        hasher.update(&inner[4..38])?;
        if !self.derived.quic {
            hasher.update([32])?;
            hasher.update(self.derived.session.session_id())?;
        } else {
            hasher.update([0])?;
        }
        hasher.update(&inner[39..])?;
        Ok(())
    }

    fn compare_ech_conf(&self, hrr: bool) -> Result<bool, DigestError> {
        let mut conf = [0; 8];
        let mut hasher = self.ech.try_clone()?;
        let peer_conf;
        if hrr {
            debug_assert_ne!(self.hello_retry_offset, 0);
            let hello_retry = &self.session_bytes[self.hello_retry_offset..];
            let pos = hello_retry.windows(4).position(|w| w == Self::ECH_EXTEND);
            println!("{:?} {:?}", pos, hello_retry);
            let Some(mut pos) = pos else { return Ok(false); };
            pos += 4;
            hasher.update(&hello_retry[..pos])?;
            hasher.update(conf)?;
            peer_conf = &hello_retry[pos..pos + 8];
            hasher.update(&hello_retry[pos + 8..])?;
        } else {
            let server_hello = &self.session_bytes[self.server_hello_offset..];
            hasher.update(&server_hello[..30])?;
            peer_conf = &server_hello[30..38];
            hasher.update(conf)?;
            hasher.update(&server_hello[38..])?;
        }
        let mut hkdf = Hkdf::new(&[], &self.derived.inner_random, self.ech.hash_type())?;
        let label = if hrr { "tls13 hrr ech accept confirmation" } else { "tls13 ech accept confirmation" };
        hkdf.hkdf(label, &hasher.finalize()?, &mut conf)?;
        Ok(conf == peer_conf)
    }

    fn complete_message_hash(&mut self, ech: bool) -> Result<(), DigestError> {
        let hash = self.session.hash_type();
        let mut old_hasher = match ech {
            true => mem::replace(&mut self.ech, Hasher::new(hash)?),
            false => mem::replace(&mut self.session, Hasher::new(hash)?),
        };
        let hasher = match ech {
            true => &mut self.ech,
            false => &mut self.session
        };
        let session_hash = old_hasher.current_hash()?;
        hasher.update([HandshakeType::MessageHash.into_inner(), 0, 0, session_hash.len() as u8])?;
        hasher.update(session_hash)?;
        Ok(())
    }

    pub fn init(&mut self, suite: &'static CipherSuite) -> Result<(), DigestError> {
        let hrr = !self.session.initialed() && self.hello_retry_offset != 0;
        let pos = if hrr { self.hello_retry_offset } else { self.server_hello_offset };
        if !self.session.initialed() {
            self.session.init(suite.hash())?;
            self.session.update(&self.session_bytes[..pos])?;
            // self.session.update(self.session_bytes.as_slice())?;
        }
        if !self.ech.initialed() { self.ech.init(suite.hash())?; }
        self.update_inner(true)?;
        if hrr {
            self.complete_message_hash(true)?;
            self.derived.ech_accepted = self.compare_ech_conf(true)?;
            println!("hrr_ech:{}, {:?}", self.derived.ech_accepted, &self.session_bytes[self.hello_retry_offset..]);
            if self.derived.ech_accepted {
                self.ech.update(&self.session_bytes[self.hello_retry_offset..])?;
                drop(mem::replace(&mut self.session, self.ech.try_clone()?));
                return Ok(());
            }
            self.complete_message_hash(false)?;
            self.session.update(&self.session_bytes[self.hello_retry_offset..])?;
        } else {
            self.derived.init(KeyType::Handshake, suite);
            self.derived.ech_accepted = self.compare_ech_conf(false)?;
            println!("ech:{} {:?}", self.derived.ech_accepted, &self.session_bytes[self.server_hello_offset..]);
            if self.derived.ech_accepted {
                self.ech.update(&self.session_bytes[self.server_hello_offset..])?;
                drop(mem::replace(&mut self.session, self.ech.try_clone()?));
                return Ok(());
            }
            if self.hello_retry_offset == 0 { self.session.update(&self.session_bytes[pos..])? }
        }
        Ok(())
    }

    pub fn update_session(&mut self, typ: HandshakeType, data: &[u8]) -> Result<(), DigestError> {
        // println!("{} {} {} {:?}", self.mtls_enable, self.derived.ech_accepted, !self.session.initialed(), typ);
        if self.mtls_enable || self.derived.ech_accepted || !self.session.initialed() {
            match typ {
                HandshakeType::ClientHello => self.client_hello_offset = self.session_bytes.len(),
                HandshakeType::ServerHello => match data[6..38] == Transcript::HRR_MAGIC {
                    true => self.hello_retry_offset = self.session_bytes.len(),
                    false => {
                        self.server_hello_offset = self.session_bytes.len()
                    }
                }
                _ => {}
            }
            self.session_bytes.extend_from_slice(data);
        }
        if self.session.initialed() { self.session.update(data)?; }
        Ok(())
    }
}

