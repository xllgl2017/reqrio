use super::TrafficSecret;
use super::block::{KeyBlock, KeyType, TlsSession};
use crate::error::RlsResult;
use crate::hkdf::Hkdf;
use crate::prf::Prf;
use crate::{CipherSuite, HandShakeError, HashType, Hmac, Version, rand};
use std::ffi::CStr;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::raw::c_char;
use std::slice;
use std::sync::Arc;
#[cfg(all(debug_assertions, feature = "log"))]
use log::{trace, debug};

/// # Safety
/// * call back, all param not null
pub unsafe extern "C" fn ssl_key_log_export(derived: &DerivedKey, label: *const c_char, key: *const u8, key_len: usize) {
    let label = unsafe { CStr::from_ptr(label) };
    let key = unsafe { slice::from_raw_parts(key, key_len) };
    // derived.export_key(false, label.to_str().unwrap_or(""), key);
}

#[repr(C)]
pub struct DerivedKey {
    pub(crate) client_random: [u8; 32],
    pub(crate) inner_random: [u8; 32],
    pub(crate) server_random: [u8; 32],
    pub(crate) traffic_secret: TrafficSecret,
    pub(crate) hash: HashType,
    pub(crate) use_ems: bool,
    pub(crate) quic: bool,
    pub(crate) ech_accepted: bool,
    pub(crate) session: TlsSession,
    prf: Prf,
    key_block: KeyBlock,
    prk: Vec<u8>,
    key_log: Option<Arc<String>>,
}

impl DerivedKey {
    const ZERO: [u8; 64] = [0; 64];
    #[cfg(feature = "quic")]
    const INIT_SLAT: [u8; 20] = [56, 118, 44, 247, 245, 89, 52, 179, 77, 23, 154, 230, 164, 200, 12, 173, 204, 187, 127, 10];
    pub fn new(session: TlsSession, key_log: Option<Arc<String>>, quic: bool) -> Self {
        DerivedKey {
            prf: Prf::default(),
            hash: HashType::Sha256,
            client_random: rand::random::<[u8; 32]>(),
            inner_random: rand::random(),
            server_random: rand::random::<[u8; 32]>(),
            use_ems: false,
            traffic_secret: TrafficSecret {
                client_traffic: [0; 48],
                server_traffic: [0; 48],
                size: 32,
            },
            key_block: KeyBlock::Uninitialed,
            prk: vec![],
            session,
            key_log,
            quic,
            ech_accepted: false,
        }
    }


    pub fn init(&mut self, typ: KeyType, suite: &'static CipherSuite) {
        self.prf = Prf::from_hasher(suite.hash());
        self.hash = suite.hash();
        self.traffic_secret.size = self.hash.hash_size();
        self.key_block.init(self.quic, typ, suite);
        if suite.version == &Version::TLS_1_3 {
            self.session.master_secret_len = suite.hash().hash_size();
            self.session.psk_len = suite.hash().hash_size();
        }
    }

    fn export_key(&self, inner: bool, label: &str, key: &[u8]) {
        let Some(ref key_log) = self.key_log else { return; };
        let Ok(mut f) = OpenOptions::new().create(true).append(true).open(key_log.as_str()) else { return; };
        let random = match inner {
            true => hex::encode(self.inner_random),
            false => hex::encode(self.client_random)
        };
        let _ = writeln!(f, "{} {} {}", label, random, hex::encode(key));
    }


    ///gen tls 1.2 master secret key
    fn make_tls12_master(&mut self, share_secret: Vec<u8>, session_hash: &[u8]) -> RlsResult<()> {
        let (label, seed) = match self.use_ems {
            true => ("extended master secret", session_hash.to_vec()),
            false => ("master secret", [self.client_random, self.server_random].concat())
        };
        self.prf.prf(&share_secret, label, &seed, self.session.master_secret_mut())?;
        self.export_key(self.ech_accepted, "CLIENT_RANDOM", self.session.master_secret());
        Ok(())
    }


    pub fn make_handshake_traffic_secret(&mut self, share_secret: Vec<u8>, session_hash: &[u8]) -> RlsResult<()> {
        #[cfg(all(debug_assertions, feature = "log"))]
        trace!("[MakeHandshakeTraffic] hash={:?}",self.hash);
        let mut derived_hkdf = Hkdf::new(&[], self.session.psk(), self.hash)?;
        let mut derived = vec![0; self.hash.hash_size()];
        derived_hkdf.hkdf("tls13 derived", self.hash.tls13_secret()?, &mut derived)?;
        //client handshake traffic
        let mut hkdf = Hkdf::new(&derived, &share_secret, self.hash)?;
        hkdf.hkdf("tls13 c hs traffic", session_hash, self.traffic_secret.client_traffic_mut())?;
        self.export_key(self.ech_accepted, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", self.traffic_secret.client_traffic());
        //server handshake traffic
        hkdf.hkdf("tls13 s hs traffic", session_hash, self.traffic_secret.server_traffic_mut())?;
        self.prk = hkdf.into_prk().into_owned();
        self.export_key(self.ech_accepted, "SERVER_HANDSHAKE_TRAFFIC_SECRET", self.traffic_secret.server_traffic());
        Ok(())
    }

    /// ClientHello...server Finished
    pub fn make_application_traffic_secret(&mut self, session_hash: &[u8]) -> RlsResult<()> {
        #[cfg(all(debug_assertions, feature = "log"))]
        trace!("[MakeApplicationTraffic] hash={:?}",self.hash);
        let mut hkdf = Hkdf::from_prk(&self.prk, self.hash);
        let mut salt = vec![0; self.hash.hash_size()];
        hkdf.hkdf("tls13 derived", self.hash.tls13_secret()?, &mut salt)?;
        let mut hkdf = Hkdf::new(&salt, &Self::ZERO[..self.hash.hash_size()], self.hash)?;
        hkdf.hkdf("tls13 c ap traffic", session_hash, self.traffic_secret.client_traffic_mut())?;
        self.export_key(self.ech_accepted, "CLIENT_TRAFFIC_SECRET_0", self.traffic_secret.client_traffic());
        hkdf.hkdf("tls13 s ap traffic", session_hash, self.traffic_secret.server_traffic_mut())?;
        self.export_key(self.ech_accepted, "SERVER_TRAFFIC_SECRET_0", self.traffic_secret.server_traffic());
        Ok(())
    }

    /// * ClientHello...client Finished
    ///
    /// make psk and finsh key for tls1.3
    pub(crate) fn make_resumption_secret(&mut self, session_hash: &[u8], ticket_nonce: &[u8]) -> RlsResult<()> {
        #[cfg(all(debug_assertions, feature = "log"))]
        debug!("[MakeResumptionSecret] hash={:?}; nonce:{}",self.hash,hex::encode(ticket_nonce));
        let mut hkdf = Hkdf::from_prk(&self.prk, self.hash);
        let mut salt = vec![0; self.hash.hash_size()];
        hkdf.hkdf("tls13 derived", self.hash.tls13_secret()?, &mut salt)?;
        let mut hkdf = Hkdf::new(&salt, &Self::ZERO[..self.hash.hash_size()], self.hash)?;
        let mut resumption_master_secret = vec![0; self.hash.hash_size()];
        hkdf.hkdf("tls13 res master", session_hash, &mut resumption_master_secret)?;

        let mut hkdf = Hkdf::from_prk(&resumption_master_secret, self.hash);
        // let mut psk = vec![0; self.hash.hash_size()];
        hkdf.hkdf("tls13 resumption", ticket_nonce, self.session.psk_mut())?;

        let mut hkdf = Hkdf::new(&[], self.session.psk(), self.hash)?;
        let mut binder_key = vec![0; self.hash.hash_size()];
        hkdf.hkdf("tls13 res binder", self.hash.tls13_secret()?, &mut binder_key)?;

        let mut hkdf = Hkdf::from_prk(binder_key, self.hash);
        hkdf.hkdf("tls13 finished", &[], self.session.finished_key_mut())?;
        Ok(())
    }

    ///make tls1.3 finish verify data
    fn make_tls13_finish(&mut self, server: bool, session_hash: &[u8], out: &mut [u8]) -> RlsResult<usize> {
        let finish = &mut out[..self.hash.hash_size() + 4];
        finish.fill(0);
        let traffic_secret = match server {
            true => self.traffic_secret.server_traffic(),
            false => self.traffic_secret.client_traffic()
        };
        let mut hkdf = Hkdf::from_prk(traffic_secret, self.hash);
        finish[0] = 20;
        finish[3] = self.hash.hash_size() as u8;
        hkdf.hkdf("tls13 finished", &[], &mut finish[4..])?;
        let mut hmac = Hmac::new(&finish[4..], self.hash)?;
        hmac.update(session_hash)?;
        hmac.finalize_extract(&mut finish[4..])?;
        Ok(self.hash.hash_size() + 4)
    }

    ///make tls1.2 finish verify data
    fn make_tls12_finish(&mut self, server: bool, session_hash: &[u8], out: &mut [u8]) -> RlsResult<usize> {
        let finish = &mut out[..16];
        finish[0..4].copy_from_slice(&[20, 0, 0, 12]);
        let label = if !server { "client finished" } else { "server finished" };
        self.prf.prf(self.session.master_secret(), label, session_hash, &mut finish[4..16])?;
        Ok(16)
    }

    pub fn make_master(&mut self, version: Version, share_secret: Vec<u8>, session_hash: &[u8]) -> RlsResult<()> {
        match version {
            Version::TLS_1_2 | Version::TLCP => self.make_tls12_master(share_secret, session_hash),
            Version::TLS_1_3 => Ok(()),
            _ => Err(HandShakeError::UnsupportedVersion(version).into()),
        }
    }

    fn make_tls12_cipher_key(&mut self) -> RlsResult<&KeyBlock> {
        let seed = [self.server_random, self.client_random].concat();
        self.prf.prfs(self.session.master_secret(), "key expansion", &seed, self.key_block.bufs())?;
        Ok(&self.key_block)
    }

    pub fn make_tls13_cipher_key(&mut self, typ: KeyType) -> RlsResult<&KeyBlock> {
        if !self.quic {
            //client
            let mut hkdf = Hkdf::from_prk(self.traffic_secret.client_traffic(), self.hash);
            hkdf.hkdf("tls13 key", &[], self.key_block.client_key_mut(typ))?;
            hkdf.hkdf("tls13 iv", &[], self.key_block.client_iv_mut(typ))?;
            //server
            let mut hkdf = Hkdf::from_prk(self.traffic_secret.server_traffic(), self.hash);
            hkdf.hkdf("tls13 key", &[], self.key_block.server_key_mut(typ))?;
            hkdf.hkdf("tls13 iv", &[], self.key_block.server_iv_mut(typ))?;
        } else {
            #[cfg(feature = "quic")]
            {
                let mut hkdf = Hkdf::from_prk(self.traffic_secret.client_traffic(), self.hash);
                hkdf.hkdf("tls13 quic key", b"", self.key_block.client_key_mut(typ))?;
                hkdf.hkdf("tls13 quic iv", b"", self.key_block.client_iv_mut(typ))?;
                hkdf.hkdf("tls13 quic hp", b"", self.key_block.client_hp_key_mut(typ))?;
                let mut hkdf = Hkdf::from_prk(self.traffic_secret.server_traffic(), self.hash);
                hkdf.hkdf("tls13 quic key", b"", self.key_block.server_key_mut(typ))?;
                hkdf.hkdf("tls13 quic iv", b"", self.key_block.server_iv_mut(typ))?;
                hkdf.hkdf("tls13 quic hp", b"", self.key_block.server_hp_key_mut(typ))?;
            }
        }

        Ok(&self.key_block)
    }

    #[cfg(feature = "quic")]
    pub fn make_initial_quic_secret(&mut self, cid: &[u8]) -> RlsResult<()> {
        let mut inti_hkdf = Hkdf::new(&Self::INIT_SLAT, cid, HashType::Sha256)?;
        inti_hkdf.hkdf("tls13 client in", b"", self.traffic_secret.client_traffic_mut())?;
        inti_hkdf.hkdf("tls13 server in", b"", self.traffic_secret.server_traffic_mut())?;
        Ok(())
    }


    pub fn make_cipher_key(&mut self, version: &Version, typ: KeyType) -> RlsResult<&KeyBlock> {
        Ok(match *version {
            Version::TLS_1_2 | Version::TLCP => self.make_tls12_cipher_key()?,
            Version::TLS_1_3 => self.make_tls13_cipher_key(typ)?,
            _ => return Err(HandShakeError::UnsupportedVersion(*version).into()),
        })
    }


    pub fn make_finish(&mut self, version: Version, server: bool, session_hash: &[u8], out: &mut [u8]) -> RlsResult<usize> {
        match version {
            Version::TLS_1_2 | Version::TLCP => self.make_tls12_finish(server, session_hash, out),
            Version::TLS_1_3 => self.make_tls13_finish(server, session_hash, out),
            _ => Err(HandShakeError::UnsupportedVersion(version).into()),
        }
    }

    pub fn set_client_random(&mut self, client_random: &[u8]) {
        self.client_random.copy_from_slice(client_random);
    }

    pub fn set_server_random(&mut self, server_random: &[u8]) {
        self.server_random.copy_from_slice(server_random);
    }

    #[cfg(feature = "quic")]
    pub fn key_block(&self) -> &KeyBlock {
        &self.key_block
    }
}