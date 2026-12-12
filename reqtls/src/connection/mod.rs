#[cfg(feature = "quic")]
mod quic;
use super::record::RecordType;
use super::suite::CipherSuite;
use super::version::Version;
use crate::boring::{AeadDir, AlgoSigner, BczExt, BoringResExt, certificate};
use crate::buffer::{Buf, CipherEncodeBuffer, TlsDecodeBuffer};
use crate::error::{HandShakeError, RlsResult};
use crate::key::{DerivedKey, KeyType, TlsSession};
use crate::message::{CompressedCertificate, HandshakeType};
use crate::*;
#[cfg(feature = "quic")]
pub use quic::QUICConnection;
use crate::ffi::c_struct_free;
use std::os::raw::{c_int, c_void};
use std::ptr::null_mut;
use std::sync::Arc;
use std::mem;

unsafe extern "C" {
    #[allow(improper_ctypes)]
    fn Connection_free(conn: *mut Connection);
    #[allow(improper_ctypes)]
    fn Connection_get_pubkey(conn: *mut Connection, pubkey: *mut u8, pubkey_len: *mut usize) -> c_int;
    #[allow(improper_ctypes)]
    fn Connection_diffie_hellman(
        conn: *const Connection,
        pubkey: *const u8,
        pubkey_len: usize,
        out: *mut u8,
        out_len: *mut usize,
    ) -> c_int;
    #[allow(improper_ctypes)]
    fn Connection_handle_extension(
        conn: *mut Connection,
        reader: *mut Reader,
        share_secret: *mut u8,
        share_secret_len: *mut usize,
        ech_conf: *const u8,
        ech_conf_len: usize,
    ) -> c_int;
    #[allow(improper_ctypes)]
    fn ServerHello_from_client_hello(
        config: *const RecordParam,
        client_hello: *const ClientHello,
        share_secret: *mut u8,
        share_secret_len: *mut usize,
    ) -> c_int;
}

c_struct_free!(Connection, Connection_free);
#[repr(C)]
pub struct Connection {
    pub(crate) decryptor: AeadCtx,
    pub(crate) encryptor: AeadCtx,
    pub(crate) ech_encryptor: AeadCtx,
    suite: &'static CipherSuite,
    named_curve: NamedCurve,
    sig_alg: SignatureAlgorithm,
    version: Version,
    verify: bool,
    server: bool,
    mtls_enable: bool,
    mtls_hash: SignatureAlgorithm,
    secrets_count: usize,
    secrets: *mut c_void,
    alpn: ALPN,
    server_name: ServerName,
    hasher: Hasher,
    pub(crate) inner_hello: Buffer,
    pub(crate) derived: DerivedKey,
    //--------------owner----------
    exchange_pub_key: Buf<'static>,
    session_bytes: Vec<u8>,
    certificates: Vec<Certificate>,
    root_stores: &'static CertStore,

    // pub(crate) inner_offset: usize,
    // pub(crate) inner_len: usize,
}
impl Default for Connection {
    fn default() -> Self {
        Connection::new(TlsSession::default(), None, false)
    }
}

impl Connection {
    const HRR_MAGIC: [u8; 32] = [207, 33, 173, 116, 229, 154, 97, 17, 190, 29, 140, 2, 30, 101, 184, 145, 194, 162, 17, 22, 122, 187, 140, 94, 7, 158, 9, 226, 200, 168, 51, 156];

    pub fn new(session: TlsSession, key_log: Option<Arc<String>>, quic: bool) -> Connection {
        Connection {
            decryptor: AeadCtx::none(),
            encryptor: AeadCtx::none(),
            ech_encryptor: AeadCtx::none(),
            named_curve: NamedCurve::PreMaster,
            exchange_pub_key: Buf::default(),
            alpn: ALPN::nullptr(),
            server_name: ServerName::nullptr(),
            suite: &CipherSuite::UNKNOWN,
            session_bytes: Vec::with_capacity(4096),
            derived: DerivedKey::new(session, key_log, quic),
            certificates: vec![],
            root_stores: &certificate::ROOT_STORES,
            mtls_hash: SignatureAlgorithm::new(0),
            secrets_count: 0,
            mtls_enable: false,
            version: Version::TLS_1_2,
            verify: true,
            server: false,
            hasher: Hasher::uninit(),
            sig_alg: SignatureAlgorithm::new(0),
            secrets: null_mut(),

            // inner_offset: 0,
            // inner_len: 0,
            inner_hello: Buffer::with_capacity(512),

        }
    }

    pub fn new_client(session: TlsSession, key_log: Option<Arc<String>>, quic: bool) -> Connection {
        Connection::new(session, key_log, quic)
    }

    pub fn client_random(&self) -> &[u8] {
        &self.derived.client_random
    }

    pub fn with_verify(mut self, verify: bool) -> Connection {
        self.verify = verify;
        self
    }

    pub fn with_named_curve(mut self, named_curve: NamedCurve) -> Connection {
        self.named_curve = named_curve;
        self
    }

    pub fn disable_verify(mut self) -> Connection {
        self.verify = false;
        self
    }

    pub fn with_mtls(mut self, mtls: bool) -> Connection {
        self.mtls_enable = mtls;
        self
    }

    fn update_ech_inner(&mut self, hasher: Option<&mut Hasher>) -> RlsResult<()> {
        let hasher = hasher.unwrap_or(&mut self.hasher);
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

    fn init_session_hash(&mut self, ech_accepted: bool, mut hasher: Option<&mut Hasher>) -> RlsResult<usize> {
        let mut session_bytes: &[u8] = &self.session_bytes;
        //message hash
        let ml = u32::from_be_bytes([0, session_bytes[1], session_bytes[2], session_bytes[3]]) as usize + 4;
        if ml == self.suite.hash().hash_size() + 4 {
            match hasher.as_mut() {
                None => self.hasher.update(&session_bytes[..ml])?,
                Some(hasher) => hasher.update(&session_bytes[..ml])?
            }
            session_bytes = &session_bytes[ml..];
            //hrr
            let sl = u32::from_be_bytes([0, session_bytes[1], session_bytes[2], session_bytes[3]]) as usize + 4;
            match hasher.as_mut() {
                None => self.hasher.update(&session_bytes[..sl])?,
                Some(hasher) => hasher.update(&session_bytes[..sl])?
            }
            session_bytes = &session_bytes[sl..];
            //client hello
            let cl = u32::from_be_bytes([0, session_bytes[1], session_bytes[2], session_bytes[3]]) as usize + 4;
            match ech_accepted {
                true => self.update_ech_inner(hasher)?,
                false => match hasher.as_mut() {
                    None => self.hasher.update(&session_bytes[..cl])?,
                    Some(hasher) => hasher.update(&session_bytes[..cl])?
                }
            };
            Ok(ml + sl + cl)
        } else {
            match ech_accepted {
                true => self.update_ech_inner(hasher)?,
                false => match hasher.as_mut() {
                    None => self.hasher.update(&session_bytes[..ml])?,
                    Some(hasher) => hasher.update(&session_bytes[..ml])?
                }
            };
            Ok(ml)
        }
    }

    fn ech_accept_conf(&mut self, hrr: bool) -> RlsResult<[u8; 8]> {
        let mut conf = [0u8; 8];
        let mut hasher = Hasher::new(self.suite.hash())?;
        if hrr {
            let mut hrr = Hasher::new(self.suite.hash())?;
            self.update_ech_inner(Some(&mut hrr))?;
            let session_hash = hrr.current_hash()?;
            hasher.update([HandshakeType::MessageHash.into_inner(), 0, 0, session_hash.len() as u8])?;
            hasher.update(session_hash)?;
            let cl = u32::from_be_bytes([0, self.session_bytes[1], self.session_bytes[2], self.session_bytes[3]]) as usize + 4;
            hasher.update(&self.session_bytes[cl..self.session_bytes.len() - 8])?;
            hasher.update(conf)?;
        } else {
            let sl = self.init_session_hash(true, Some(&mut hasher))?;
            let session_bytes = &self.session_bytes[sl..];
            hasher.update(&session_bytes[..30])?;
            hasher.update(conf)?;
            hasher.update(&session_bytes[38..])?;
        }
        let mut hkdf = Hkdf::new(&[], &self.derived.inner_random, self.suite.hash())?;
        let label = if hrr { "tls13 hrr ech accept confirmation" } else { "tls13 ech accept confirmation" };
        hkdf.hkdf(label, &hasher.finalize().unwrap(), &mut conf).unwrap();
        println!("{:?}", hex::encode(conf));
        Ok(conf)
    }

    pub fn hello_retry(&mut self) -> RlsResult<()> {
        let cl = u32::from_be_bytes([0, self.session_bytes[1], self.session_bytes[2], self.session_bytes[3]]) as usize + 4;
        match self.derived.ech_accepted {
            true => self.update_ech_inner(None)?,
            false => self.hasher.update(&self.session_bytes[..cl])?
        }
        let session_hash = &mut self.session_bytes[4..self.hasher.hash_type().hash_size() + 4];
        let hash_len = self.hasher.current_hash_extract(session_hash)?;
        self.session_bytes[0] = HandshakeType::MessageHash.into_inner();
        self.session_bytes[1] = 0;
        self.session_bytes[2] = 0;
        self.session_bytes[3] = hash_len as u8;
        let len = self.session_bytes.len();
        self.session_bytes.copy_within(cl..len, hash_len + 4);
        unsafe { self.session_bytes.set_len(hash_len + 4 + len - cl); }
        self.hasher = Hasher::uninit();
        Ok(())
    }

    pub fn set_by_server_hello(&mut self, server_hello: &ServerHello, version: Version) -> RlsResult<bool> {
        self.suite = CipherSuite::find(server_hello.cipher_suite).ok_or(HandShakeError::UnknownCipherSuite(server_hello.cipher_suite))?;
        self.hasher.init(self.suite.hash())?;
        self.version = version;

        let hrr = server_hello.random() == Self::HRR_MAGIC;
        let ech_conf = self.ech_accept_conf(hrr)?;
        self.derived.ech_accepted = true;
        let share_secret = self.handle_extension(server_hello.extend_reader(), &ech_conf)?;
        if hrr {
            println!("retry:{}", self.derived.ech_accepted);
            self.hello_retry()?;
            return Ok(true);
        }
        self.derived.init(KeyType::Handshake, self.suite);
        self.derived.set_server_random(server_hello.random());
        self.derived.session.set_session_id(server_hello.session_id());
        self.derived.ech_accepted = self.derived.server_random.ends_with(&ech_conf);
        println!("{}", self.derived.ech_accepted);
        let offset = self.init_session_hash(self.derived.ech_accepted, None)?;
        self.hasher.update(&self.session_bytes[offset..])?;
        #[cfg(feature = "log")]
        info!("[ParsedServerHello] Version: {:?} | CipherSuite: {} | Hasher: {:?} | AEAD: {:?}",
            self.version, self.suite.spec(), self.suite.hash(), self.suite.aead());
        if Version::TLS_1_3 == self.version {
            if share_secret.is_empty() { return Err(HandShakeError::InvalidShareSecret.into()); }
            self.derived.make_handshake_traffic_secret(share_secret, self.hasher.current_hash()?)?;
            #[cfg(feature = "log")]
            info!("[ParsedServerHello] KeyShare={:?}",self.named_curve);
            self.derived_key_cipher(KeyType::Handshake)?;
        }
        Ok(false)
    }

    pub(crate) fn derived_key_cipher(&mut self, typ: KeyType) -> RlsResult<()> {
        let aead = *self.suite.aead();
        #[cfg(feature = "log")]
        trace!("[DerivedCipher] type={:?}; cipher={:?}; mac={:?}; veriosn={:?}",
            typ,aead,self.suite.mac_hash(),self.version);
        let key = self.derived.make_cipher_key(&self.version, typ)?;
        let sk = key.send_key(typ, self.server);
        self.encryptor.init_aead(aead, AeadDir::Seal, sk, key.send_iv(typ, self.server))?;
        let rk = key.recv_key(typ, self.server);
        self.decryptor.init_aead(aead, AeadDir::Open, rk, key.recv_iv(typ, self.server))?;
        Ok(())
    }

    pub fn handle_extension(&mut self, mut reader: Reader, ech_conf: &[u8]) -> Result<Vec<u8>, HandShakeError> {
        let mut share_secret = vec![0; 66];
        let mut len = 0;
        unsafe {
            Connection_handle_extension(
                self,
                &mut reader,
                share_secret.as_mut_ptr(),
                &mut len,
                ech_conf.as_ptr(),
                ech_conf.len(),
            )
        }.ok(HandShakeError::ExtendParseFailed)?;
        share_secret.truncate(len);
        Ok(share_secret)
    }

    pub fn set_by_certificate(&mut self, certificate: Certificates, ext_cas: &[Certificate], sni: &str) -> RlsResult<()> {
        for certificate in certificate.certificates() {
            self.certificates.push(Certificate::from_der(certificate.as_ref())?);
        }
        if !self.verify { return Ok(()); };
        if self.version == Version::TLCP {
            self.certificates[0].verify_sni(sni)?;
            return Ok(());
        }
        self.root_stores.verify_cert(&mut self.certificates, ext_cas, sni)
    }

    pub fn set_by_compressed_certificate(&mut self, cc: CompressedCertificate<'_>, ext_cas: &[Certificate], sni: &str) -> RlsResult<()> {
        #[cfg(feature = "log")]
        debug!("[ParsedCompCert] method={}; size={}",cc.algorithm(), cc.compressed_data().len());
        match cc.algorithm() {
            CompressionMethod::BROTLI => {
                let data = coder::br_decompress(cc.compressed_data())?;
                let mut reader = Reader::from_slice(data.filled());
                let certs = Certificates::from_reader(self.version, &mut reader, true)?;
                self.set_by_certificate(certs, ext_cas, sni)?;
                Ok(())
            }
            _ => panic!("unsupported compression method"),
        }
    }

    ///TLS 1.2 or TLCP
    fn update_sign(&mut self, server_key: &ServerKeyExchange, signer: &mut AlgoSigner) -> RlsResult<()> {
        signer.update(self.derived.client_random)?;
        signer.update(self.derived.server_random)?;
        match self.version {
            Version::TLCP => {
                let cert = self.certificates.iter_mut().find(|x| x.key_usage().contains(&KeyUsage::KeyEncipherment))
                    .ok_or(HandShakeError::MissingKeyEncCert)?;
                let der = cert.as_der()?;
                signer.update(&(der.len() as u32).to_be_bytes()[1..])?;
                signer.update(der.as_slice())?;
            }
            _ => {
                signer.update([*server_key.hellman_param().curve_type() as u8])?;
                signer.update(server_key.hellman_param().named_curve().as_u16().to_be_bytes())?;
                signer.update([server_key.hellman_param().pub_key().len() as u8])?;
                signer.update(server_key.hellman_param().pub_key().as_slice())?;
            }
        }
        Ok(())
    }

    pub fn verify_cert(&mut self, verify: CertificateVerify<'_>, server: bool) -> RlsResult<()> {
        #[cfg(feature = "log")]
        info!("[CertVerify] verify={}; server={}; algorithm={}", self.verify, server, verify.hash().spec());
        if !self.verify { return Ok(()); }
        let cert = self.certificates.first().ok_or("missing cert")?;
        let mut signer = AlgoSigner::new(cert.pubkey()?.as_slice(), verify.hash(), 0)?;
        signer.update([0x20; 64])?;
        match server {
            true => signer.update(b"TLS 1.3, server CertificateVerify")?,
            false => signer.update(b"TLS 1.3, client CertificateVerify")?
        }
        signer.update([0])?;
        signer.update(self.hasher.current_hash()?)?;
        signer.verify_final(verify.sign())?;
        Ok(())
    }

    pub fn set_by_cert_req(&mut self, req: CertificateRequest, cert: Option<&Certificate>) -> RlsResult<()> {
        if let Some(cert) = cert {
            for hash in req.into_hashes() {
                match (hash, cert.cert_type()) {
                    (SignatureAlgorithm::RSA_PSS_RSAE_SHA256, CertType::RSA) => self.mtls_hash = hash,
                    (SignatureAlgorithm::RSA_PSS_RSAE_SHA384, CertType::RSA) => self.mtls_hash = hash,
                    (SignatureAlgorithm::RSA_PSS_RSAE_SHA512, CertType::RSA) => self.mtls_hash = hash,
                    (SignatureAlgorithm::ECDSA_SECP256R1_SHA256, CertType::ECDSA) => self.mtls_hash = hash,
                    (SignatureAlgorithm::ECDSA_SECP384R1_SHA384, CertType::ECDSA) => self.mtls_hash = hash,
                    (SignatureAlgorithm::ECDSA_SECP521R1_SHA512, CertType::ECDSA) => self.mtls_hash = hash,
                    (SignatureAlgorithm::RSA_PKCS1_SHA1, CertType::RSA) => self.mtls_hash = hash,
                    (SignatureAlgorithm::RSA_PKCS1_SHA256, CertType::RSA) => self.mtls_hash = hash,
                    (SignatureAlgorithm::RSA_PKCS1_SHA384, CertType::RSA) => self.mtls_hash = hash,
                    (SignatureAlgorithm::RSA_PKCS1_SHA512, CertType::RSA) => self.mtls_hash = hash,
                    _ => continue,
                }
                break;
            }
        } else { self.mtls_hash = SignatureAlgorithm::RSA_PKCS1_SHA1 }
        Ok(())
    }

    pub fn set_by_server_exchange_key(&mut self, server_key: ServerKeyExchange) -> RlsResult<()> {
        self.sig_alg = server_key.hellman_param().signature_algorithm();
        self.named_curve = *server_key.hellman_param().named_curve();
        #[cfg(feature = "log")]
        info!("[ExchangeKey] algorithm={}; curve={:?}; verify={}", self.sig_alg.spec(), self.named_curve, self.verify);
        if self.verify {
            let cert = self.certificates.iter().find(|x| x.key_usage().contains(&KeyUsage::DigitalSignature))
                .ok_or(HandShakeError::MissingDigestSignCert)?;
            let mut signer = AlgoSigner::new(cert.pubkey()?.as_slice(), server_key.hellman_param().signature_algorithm(), 0)?;
            self.update_sign(&server_key, &mut signer)?;
        }
        self.exchange_pub_key = Buf::Vec(server_key.hellman_param().pub_key().to_vec());
        Ok(())
    }

    pub fn set_by_session_ticket(&mut self, ticket: SessionTicket) {
        self.derived.session.set_ticket(ticket.ticket().to_vec());
    }

    pub fn set_by_client_exchange_key(&mut self, client_key: ClientKeyExchange) {
        self.exchange_pub_key = Buf::Vec(client_key.hellman_param().pub_key().to_vec());
    }

    pub fn pub_share_key(&mut self) -> RlsResult<Buf<'_>> {
        let mut pubkey_len = 0;
        let mut pubkey = vec![0; self.named_curve.pubkey_len()];
        unsafe { Connection_get_pubkey(self, pubkey.as_mut_ptr(), &mut pubkey_len) }.checked()?;
        assert_eq!(pubkey_len, pubkey.len());
        match (self.named_curve, self.version) {
            (NamedCurve::PreMaster, Version::TLCP) => {
                debug_assert_eq!(self.version, Version::TLCP);
                let en_pubkey = self.certificates.iter_mut().find_map(|cert| {
                    if cert.key_usage().contains(&KeyUsage::KeyEncipherment) {
                        cert.pubkey().ok()
                    } else { None }
                }).ok_or(HandShakeError::MissingPubkey)?;
                let sm2_key = Sm2Key::from_pub_key(&en_pubkey.as_slice()[26..])?;
                let pubkey = sm2_key.encrypt_premaster(pubkey.as_slice())?;
                Ok(Buf::Vec(pubkey))
            }
            (NamedCurve::PreMaster, Version::TLS_1_2) => {
                debug_assert_eq!(self.version, Version::TLS_1_2);
                let pkey = RsaKey::from_pub_der(self.certificates[0].pubkey()?.as_slice())?;
                let rsa = RsaCipher::new(pkey.pkey())?;
                Ok(Buf::Vec(rsa.encrypt(pubkey)?))
            }
            (_, _) => Ok(Buf::Vec(pubkey))
        }
    }

    fn diffie_hellman(&self, pubkey: &[u8]) -> Result<Vec<u8>, HandShakeError> {
        let mut share_secret = vec![0; 66];
        let mut len = 0;
        unsafe {
            Connection_diffie_hellman(
                self,
                pubkey.as_ptr(),
                pubkey.len(),
                share_secret.as_mut_ptr(),
                &mut len,
            )
        }.ok(HandShakeError::DiffieHellmanFailed)?;
        share_secret.truncate(len);
        Ok(share_secret)
    }

    pub fn make_cipher(&mut self, recover: bool) -> RlsResult<()> {
        if matches!(self.version, Version::TLS_1_2|Version::TLCP) && !recover {
            let share_secret = self.diffie_hellman(self.exchange_pub_key.as_ref())?;
            self.derived.make_master(Version::TLS_1_2, share_secret, self.hasher.current_hash()?)?;
        }
        self.derived_key_cipher(KeyType::Application)?;
        Ok(())
    }

    pub fn handle_client_hello(&mut self, writer: &mut Writer, config: &mut ServerConfig, client_hello: ClientHello) -> RlsResult<()> {
        writer.write_u8(RecordType::HandShake.into_inner())?;
        writer.write_u16(Version::TLS_1_2.into_inner())?;
        let start = writer.offset().end;
        writer.write_u16(0)?;
        let mut shared_secret = vec![0; 66];
        let mut shared_secret_len = 0;
        unsafe {
            ServerHello_from_client_hello(&RecordParam {
                alpn: config.alpn,
                writer,
                conn: self,
                version: config.version,
                ..Default::default()
            }, &client_hello, shared_secret.as_mut_ptr(), &mut shared_secret_len)
        }.ok(BufferError::InvalidCEncode)?;
        writer.write_u16_in(start, (writer.end() - start - 2) as u16)?;
        self.update_session(&writer.filled()[5..])?;
        //init conn
        self.suite = match self.version {
            Version::TLS_1_2 => &CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            Version::TLS_1_3 => &CipherSuite::TLS_AES_128_GCM_SHA256,
            _ => return Err(HandShakeError::UnsupportedVersion(self.version).into()),
        };
        self.hasher.init(self.suite.hash())?;
        self.derived.init(KeyType::Handshake, self.suite);
        self.hasher.update(self.session_bytes.as_slice())?;
        self.derived.set_client_random(client_hello.random());
        self.sig_alg = SignatureAlgorithm::RSA_PSS_RSAE_SHA256;
        self.server = true;
        if self.version() == Version::TLS_1_3 {
            writer.write_u8(RecordType::CipherSpec.into_inner())?;
            writer.write_u16(Version::TLS_1_2.into_inner())?;
            writer.write_slice(&[0, 1, 1])?;
            shared_secret.truncate(shared_secret_len);
            if shared_secret.is_empty() { return Err("shared mut not be empty".into()); }
            #[cfg(feature = "log")]
            info!("[ParsedServerHello] KeyShare={:?} {:?}",self.named_curve,shared_secret);
            self.derived.make_handshake_traffic_secret(shared_secret, self.hasher.current_hash()?)?;
            self.derived_key_cipher(KeyType::Handshake)?;
        }
        Ok(())
    }

    pub fn gen_server_hello(&mut self, writer: &mut Writer, pri_key_der: &[u8]) -> RlsResult<()> {
        match self.version {
            Version::TLS_1_2 | Version::TLCP => {
                //server_key_exchange
                let mut server_key_exchange = ServerKeyExchange::default();
                self.named_curve = *server_key_exchange.hellman_param().named_curve();
                let mut pubkey_len = 0;
                let mut pubkey = vec![0; self.named_curve.pubkey_len()];
                unsafe { Connection_get_pubkey(self, pubkey.as_mut_ptr(), &mut pubkey_len) }.checked()?;
                server_key_exchange.hellman_param_mut().set_pub_key(Buf::Vec(pubkey));
                let mut signer = AlgoSigner::new(pri_key_der, server_key_exchange.hellman_param().signature_algorithm(), 1)?;
                self.update_sign(&server_key_exchange, &mut signer)?;
                server_key_exchange.hellman_param_mut().set_signature(Buf::Vec(signer.sign_final()?));
                self.exchange_pub_key = Buf::Vec(server_key_exchange.hellman_param().pub_key().to_vec());
                server_key_exchange.write_to(writer)?;
                ServerHelloDone::new().write_to(writer)?;
            }
            Version::TLS_1_3 => {
                self.update_session(writer.filled())?;
                let start = writer.end();

                let mut verify = CertificateVerify::default();
                let mut signer = AlgoSigner::new(pri_key_der, verify.hash(), 1)?;
                signer.update([0x20; 64])?;
                signer.update(b"TLS 1.3, server CertificateVerify")?;
                signer.update([0])?;
                signer.update(self.hasher.current_hash()?)?;


                verify.set_sign(Buf::Vec(signer.sign_final()?));
                verify.write_to(writer)?;

                self.update_session(writer.slice_at(start))?;
                let start = writer.end();
                let finish = self.derived.make_finish(Version::TLS_1_3, true, self.hasher.current_hash()?)?;
                writer.write_slice(finish.as_slice())?;
                self.update_session(writer.slice_at(start))?;
            }
            _ => return Err(HandShakeError::UnsupportedVersion(self.version).into())
        }
        Ok(())
    }

    ///#### TLS record structure: 5-byte header
    /// * aes-gcm: payload (8-byte explicit + 16-byte payload + 16-byte tag)
    /// * chacha20_poly1305: payload (16-byte payload + 16-byte tag)
    pub fn make_finish_message(&mut self, buffer: &mut [u8], server: bool) -> RlsResult<usize> {
        let session_hash = self.hasher.current_hash()?;
        let finish = self.derived.make_finish(self.version, server, session_hash)?;
        if self.version == Version::TLS_1_3 { self.derived.make_application_traffic_secret(session_hash)?; }
        self.update_session(&finish)?;
        if self.derived.quic {
            buffer[..finish.len()].copy_from_slice(finish.as_slice());
            Ok(finish.len())
        } else {
            self.make_message(RecordType::HandShake, &finish, buffer)
        }
    }

    pub fn verify_finish(&mut self, data: &[u8], server: bool) -> RlsResult<()> {
        let session_hash = self.hasher.current_hash()?;
        if self.verify {
            let out = self.derived.make_finish(self.version, server, session_hash)?;
            if data != out { return Err(HandShakeError::VerifyFinishedFail.into()); }
        }
        if self.server && self.version == Version::TLS_1_3 { self.derived.make_application_traffic_secret(session_hash)?; }
        self.update_session(data)?;
        Ok(())
    }

    pub fn read_message(&mut self, origin: &[u8], out: &mut [u8]) -> RlsResult<usize> {
        let mut buffer = TlsDecodeBuffer::from_buffer(origin, out, self.suite)?;
        let aad = buffer.aad(self.decryptor.seq)?;
        let nonce = buffer.nonce(&self.decryptor.iv, self.decryptor.seq);
        let len = self.decryptor.open(&nonce, &aad, &mut buffer)?;
        self.decryptor.seq += 1;
        Ok(len)
    }
    //
    pub fn make_message(&mut self, rt: RecordType, origin: &[u8], out: &mut [u8]) -> RlsResult<usize> {
        if out.len() < 5 + origin.len() {
            return Err(BufferError::CapacityTooSmall {
                needed: 5 + origin.len(),
                current: out.len(),
                file: file!(),
                line: line!(),
            }.into());
        }
        let mut buffer = CipherEncodeBuffer::new_tls(rt, out, origin, self.suite);
        let aad = buffer.aad(self.encryptor.seq);
        let nonce = self.encryptor.iv.as_array(self.encryptor.seq, None);
        buffer.add_explicit_iv(&nonce);
        self.encryptor.seal(&nonce, &aad, &mut buffer)?;
        self.encryptor.seq += 1;
        Ok(buffer.record_len())
    }

    pub fn alpn(&self) -> &ALPN {
        &self.alpn
    }

    pub fn update_session(&mut self, data: impl AsRef<[u8]>) -> RlsResult<()> {
        // println!("update session: {} {:x?}", data.as_ref().len(), data.as_ref());
        if self.mtls_enable || !self.hasher.initialed() {
            self.session_bytes.extend_from_slice(data.as_ref());
        }
        if self.hasher.initialed() {
            self.hasher.update(data)?;
        }
        Ok(())
    }

    pub fn session_bytes(&self) -> &[u8] { &self.session_bytes }
    pub fn cipher_suite(&self) -> &'static CipherSuite { self.suite }
    pub fn session(&self) -> &TlsSession { &self.derived.session }
    pub fn server(&self) -> bool { self.server }
    pub fn handle_mtls_client(&mut self, writer: &mut Writer, pri_key_der: &[u8]) -> RlsResult<()> {
        let mut cert_verify = CertificateVerify::default();
        cert_verify.set_hash(self.mtls_hash);
        let sign = AlgoSigner::sign(pri_key_der, self.mtls_hash, &mem::take(&mut self.session_bytes))?;
        cert_verify.set_sign(Buf::Vec(sign));
        writer.write_u8(RecordType::HandShake.into_inner())?;
        writer.write_u16(self.version.inner())?;
        writer.write_u16(cert_verify.len() as u16)?;
        cert_verify.write_to(writer)?;
        Ok(())
    }

    pub fn named_curve(&self) -> NamedCurve { self.named_curve }

    pub fn version(&self) -> Version { self.version }

    pub fn sig_alg(&self) -> SignatureAlgorithm { self.sig_alg }

    pub fn certs(&self) -> &[Certificate] {
        &self.certificates
    }

    pub fn server_name(&self) -> &ServerName { &self.server_name }
}


#[cfg(test)]
mod tests {
    use crate::boring::AeadDir;
    use crate::{CipherSuite, Connection, NamedCurve, RecordType, TlsSession, Version};
    use std::mem;

    fn test_encrypt(key: &[u8], suite: &'static CipherSuite, iv: &[u8], en: &[u8]) {
        let mut connection = Connection::new_client(TlsSession::default(), None, false);
        connection.suite = suite;
        connection.encryptor.init_aead(*suite.aead(), AeadDir::Seal, key, iv).unwrap();
        connection.decryptor.init_aead(*suite.aead(), AeadDir::Open, key, iv).unwrap();
        let payload = [1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 34, 3, 3, 3];
        let mut out = [0; 1024];
        let len = connection.make_message(RecordType::HandShake, &payload, &mut out).unwrap();
        assert_eq!(&out[..len], en);

        let mut decoded = [0; 80];
        let mut len = connection.read_message(&out[..len], &mut decoded).unwrap();
        if suite.version == &Version::TLS_1_3 { len -= 1; }
        assert_eq!(&decoded[..len], payload);
    }


    #[test]
    fn test_connection() {
        let suite = &CipherSuite::TLS_AES_128_GCM_SHA256;
        let key = [1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        let iv = [1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4];
        let en = [23, 3, 3, 0, 33, 34, 40, 91, 27, 49, 27, 234, 48, 61, 80, 240, 83, 57, 50, 173, 18, 215, 175, 31, 86, 15, 170, 121, 14, 214, 229, 157, 92, 45, 134, 62, 241, 235];
        test_encrypt(&key, suite, &iv, &en);


        let suite = &CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA;
        let mut mac_key = vec![12; suite.mac_key_size];
        mac_key.extend([1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
        let iv = [1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        let en = [22, 3, 3, 0, 64, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 206, 174, 82, 144, 162, 110, 228, 50, 236, 145, 88, 67, 130, 252, 202, 24, 27, 211, 112, 165, 77, 208, 61, 245, 177, 74, 121, 201, 13, 139, 77, 138, 249, 229, 227, 166, 194, 52, 189, 241, 222, 162, 0, 251, 58, 226, 9, 63];
        test_encrypt(&mac_key, suite, &iv, &en);

        let suite = &CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA256;
        let mut mac_key = vec![12; suite.mac_key_size];
        mac_key.extend([1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
        let en = [22, 3, 3, 0, 80, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 29, 210, 41, 29, 168, 173, 203, 170, 224, 45, 110, 107, 227, 240, 203, 36, 83, 152, 13, 240, 33, 31, 255, 32, 130, 27, 164, 212, 181, 49, 82, 194, 45, 165, 174, 78, 135, 40, 209, 43, 152, 115, 18, 62, 249, 120, 250, 211, 76, 205, 68, 187, 65, 233, 12, 243, 36, 90, 202, 83, 240, 2, 66, 29];
        test_encrypt(&mac_key, suite, &iv, &en);


        let suite = &CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384;
        let mut mac_key = vec![12; suite.mac_key_size];
        mac_key.extend([1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
        let en = [22, 3, 3, 0, 96, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 29, 210, 41, 29, 168, 173, 203, 170, 224, 45, 110, 107, 227, 240, 203, 36, 88, 19, 168, 94, 92, 196, 205, 85, 207, 171, 128, 243, 140, 155, 132, 219, 46, 163, 37, 192, 137, 243, 11, 54, 186, 7, 106, 84, 73, 57, 240, 54, 21, 24, 229, 49, 75, 248, 187, 83, 119, 59, 42, 138, 145, 251, 110, 138, 132, 1, 18, 241, 53, 8, 132, 204, 209, 1, 197, 246, 216, 9, 55, 48];
        test_encrypt(&mac_key, suite, &iv, &en);

        // let suite = &CipherSuite::ECC_SM4_CBC_SM3;
        // let mut mac_key = vec![12; suite.mac_key_size];
        // mac_key.extend([1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
        // let en = [22, 1, 1, 0, 80, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 198, 14, 19, 241, 183, 40, 82, 246, 189, 252, 121, 16, 190, 240, 95, 119, 196, 14, 130, 24, 130, 104, 168, 11, 212, 183, 172, 109, 10, 147, 121, 104, 165, 193, 48, 97, 205, 97, 245, 216, 86, 25, 229, 237, 236, 10, 247, 24, 137, 39, 196, 218, 125, 105, 75, 180, 126, 4, 204, 216, 153, 88, 207, 149];
        // test_encrypt(&mac_key, suite, &iv, &en);

        let mut conn = Connection::new(TlsSession::default(), None, false);
        conn.named_curve = NamedCurve::X25519MLKEM768;
        conn.pub_share_key().unwrap();
        conn.diffie_hellman(&crate::rand::random::<[u8; 32]>()).unwrap();
    }

    #[test]
    fn test_conn_struct() {
        assert_eq!(size_of::<Connection>(), 1440);
        assert_eq!(align_of::<Connection>(), 8);
        assert_eq!(mem::offset_of!(Connection, decryptor), 0);
        assert_eq!(mem::offset_of!(Connection, encryptor), 184);
        assert_eq!(mem::offset_of!(Connection,ech_encryptor), 368);
        assert_eq!(mem::offset_of!(Connection, suite), 552);
        assert_eq!(mem::offset_of!(Connection, named_curve), 560);
        assert_eq!(mem::offset_of!(Connection, sig_alg), 562);
        assert_eq!(mem::offset_of!(Connection, version), 564);
        assert_eq!(mem::offset_of!(Connection, verify), 566);
        assert_eq!(mem::offset_of!(Connection, server), 567);
        assert_eq!(mem::offset_of!(Connection, mtls_enable), 568);
        assert_eq!(mem::offset_of!(Connection, mtls_hash), 570);
        assert_eq!(mem::offset_of!(Connection, secrets_count), 576);
        assert_eq!(mem::offset_of!(Connection, secrets), 584);
        assert_eq!(mem::offset_of!(Connection, alpn), 592);
        assert_eq!(mem::offset_of!(Connection, server_name), 624);
        assert_eq!(mem::offset_of!(Connection, hasher), 664);
        assert_eq!(mem::offset_of!(Connection, derived), 760);
        assert_eq!(mem::offset_of!(Connection, exchange_pub_key), 1352);
        assert_eq!(mem::offset_of!(Connection, session_bytes), 1384);
        assert_eq!(mem::offset_of!(Connection, certificates), 1408);
        assert_eq!(mem::offset_of!(Connection, root_stores), 1432);
    }
}