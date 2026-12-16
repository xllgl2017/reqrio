use std::mem;
use crate::config::{ClientConfig, Config};
use crate::error::RlsResult;
use crate::*;
#[cfg(feature = "log")]
use log::debug;
#[cfg(all(debug_assertions, feature = "log"))]
use log::{trace, warn};
use crate::finger::RecordParam;

pub struct StreamParam<'a> {
    pub handshake_finish: &'a mut bool,
    pub encrypted_channel: &'a mut bool,
    pub hello_retrying: &'a mut bool,
    pub write_buffer: &'a mut Writer,
    pub conn: &'a mut Connection,
}

pub trait StreamHandle {
    const CHANGE_CIPHER_SPEC: [u8; 6] = [20, 3, 3, 0, 1, 1];

    fn stream_param(&mut self) -> (&Writer, StreamParam<'_>);

    fn build_client_hello(&mut self, config: &ClientConfig) -> RlsResult<()> {
        let (_, param) = self.stream_param();
        let mut record_param = RecordParam::from(config);
        record_param.writer = param.write_buffer;
        record_param.conn = param.conn;
        config.fingerprint.build_client_hello(&mut record_param)?;
        param.conn.update_session(HandshakeType::ClientHello, &param.write_buffer.filled()[5..])?;
        Ok(())
    }

    /// Process `ServerHello`; prepare a new `ClientHello` when a HelloRetryRequest is received.
    /// * `param` - stream parameters
    /// * `server_hello` - parsed server hello structure
    /// * Returns whether a `hello_retry` was triggered
    fn handle_server_hello(param: &mut StreamParam<'_>, config: &ClientConfig, server_hello: ServerHello) -> Result<bool, RlsError> {
        let hello_retry = param.conn.set_by_server_hello(&server_hello)?;
        if hello_retry {
            #[cfg(feature = "log")]
            debug!("[ParsingServerHello] hello_retry=true; retry_share={:?}", param.conn.named_curve());
            let server_entries = [KeyEntry::new(param.conn.named_curve())];
            let mut record_param = RecordParam::from(config);
            record_param.writer = param.write_buffer;
            record_param.conn = param.conn;
            record_param.entries_count = server_entries.len();
            record_param.entries = server_entries.as_ptr();
            record_param.hrr = true;
            config.fingerprint.build_client_hello(&mut record_param)?;
            param.conn.update_session(HandshakeType::ClientHello, &param.write_buffer.filled()[5..])?;
            *param.hello_retrying = true;
            return Ok(true);
        }
        *param.hello_retrying = false;
        Ok(false)
    }

    fn handle_server_hello_done(param: &mut StreamParam<'_>, config: &mut ClientConfig) -> Result<(), RlsError> {
        let offset = param.write_buffer.offset().end;
        let kea = param.conn.cipher_suite().exchange_alg();
        if param.conn.transcript.mtls_enable {
            //client certificate
            param.write_buffer.write_u8(RecordType::HandShake.into_inner())?;
            param.write_buffer.write_u16(param.conn.version().into_inner())?;
            let start = param.write_buffer.end();
            Certificates::build(param.write_buffer, param.conn.version(), config.client_cert)?;
            param.write_buffer.write_u16_in(start, (param.write_buffer.end() - start - 2) as u16)?;
            param.conn.update_session(HandshakeType::Certificate, param.write_buffer.slice_at(offset + 5))?;
        }
        let offset = param.write_buffer.offset().end;
        //client key exchange
        param.write_buffer.write_u8(RecordType::HandShake.into_inner())?;
        param.write_buffer.write_u16(param.conn.version().into_inner())?;
        let mut client_key_exchange = ClientKeyExchange::default();
        let pub_key = param.conn.pub_share_key()?;
        client_key_exchange.set_pub_key(pub_key.as_ref());
        param.write_buffer.write_u16(client_key_exchange.len(kea) as u16)?;
        client_key_exchange.write_to(param.write_buffer, kea)?;

        param.conn.update_session(HandshakeType::ClientKeyExchange, param.write_buffer.slice_at(offset + 5))?;
        param.conn.make_cipher(false)?;

        //certificate verify
        if !config.client_cert.is_empty() && param.conn.transcript.mtls_enable {
            let offset = param.write_buffer.len();
            // param.conn.handle_mtls_client(param.write_buffer, config.cert_key)?;
            let mut cert_verify = CertificateVerify::default();
            cert_verify.set_hash(param.conn.mtls_hash);
            let sign = AlgoSigner::sign(config.cert_key, param.conn.mtls_hash, &mem::take(&mut param.conn.transcript.session_bytes))?;
            cert_verify.set_sign(Buf::Vec(sign));
            param.write_buffer.write_u8(RecordType::HandShake.into_inner())?;
            param.write_buffer.write_u16(param.conn.version().into_inner())?;
            param.write_buffer.write_u16(cert_verify.len() as u16)?;
            cert_verify.write_to(param.write_buffer)?;
            param.conn.update_session(HandshakeType::CertificateVerify, param.write_buffer.slice_at(offset + 5))?;
        }
        //change_cipher_spec
        param.write_buffer.write_u8(20)?;
        param.write_buffer.write_u16(param.conn.version().inner())?;
        param.write_buffer.write_u8(0)?;
        param.write_buffer.write_u8(1)?;
        param.write_buffer.write_u8(1)?;
        //finish
        let mut finish = vec![0; 16];
        let len = param.conn.make_finish_message(&mut finish, false)?;
        let record_len = param.conn.make_message(RecordType::HandShake, &finish[..len], param.write_buffer.unfilled())?;
        param.write_buffer.add_len(record_len);
        Ok(())
    }

    fn handle_by_alert(&mut self) -> Result<Alert, RlsError> {
        let (read_buffer, param) = self.stream_param();
        match param.encrypted_channel {
            true => {
                let len = param.conn.read_message(read_buffer.filled(), param.write_buffer.unfilled())?;
                Ok(Alert::from_bytes(&param.write_buffer.unfilled()[..len])?)
            }
            false => Ok(Alert::from_bytes(&read_buffer.filled()[5..7])?)
        }
    }

    fn handle_finish(param: &mut StreamParam<'_>) -> Result<(), RlsError> {
        //tls12 server
        if param.conn.server() && param.conn.version() == Version::TLS_1_2 {
            let offset = param.write_buffer.offset().end;
            let tbs = rand::random::<[u8; 276]>();
            let ticket = SessionTicket::new(3600, tbs.as_ref());
            param.write_buffer.write_slice(&[22, 3, 3])?;
            param.write_buffer.write_u16((ticket.len() + 1) as u16)?;
            param.write_buffer.write_u8(HandshakeType::NewSessionTicket.into_inner())?;
            ticket.write_to(param.write_buffer)?;
            param.conn.update_session(HandshakeType::NewSessionTicket, param.write_buffer.slice_at(offset + 5))?;
        }
        //tls12 client or server
        if (param.conn.certs().is_empty()) || param.conn.server() {
            #[cfg(feature = "log")]
            debug!("[HandleRecord] Recover TLS_1.2");
            param.write_buffer.write_slice(&Self::CHANGE_CIPHER_SPEC)?;
            let mut finish = vec![0; 16];
            let len = param.conn.make_finish_message(&mut finish, param.conn.server())?;
            let len = param.conn.make_message(RecordType::HandShake, &finish[..len], param.write_buffer.unfilled())?;
            param.write_buffer.add_len(len);
            *param.handshake_finish = true;
        }
        Ok(())
    }

    fn handle_cert_req(param: &mut StreamParam<'_>, config: &mut ClientConfig, req: CertificateRequest) -> RlsResult<()> {
        if let Some(cert) = config.client_cert.first() {
            let ver = param.conn.version();
            let mut select_sig = |sig_alg: SignatureAlgorithm| -> bool{
                match (sig_alg, cert.cert_type()) {
                    (SignatureAlgorithm::RSA_PSS_RSAE_SHA256, CertType::RSA) => param.conn.mtls_hash = sig_alg,
                    (SignatureAlgorithm::RSA_PSS_RSAE_SHA384, CertType::RSA) => param.conn.mtls_hash = sig_alg,
                    (SignatureAlgorithm::RSA_PSS_RSAE_SHA512, CertType::RSA) => param.conn.mtls_hash = sig_alg,
                    (SignatureAlgorithm::ECDSA_SECP256R1_SHA256, CertType::ECDSA) => param.conn.mtls_hash = sig_alg,
                    (SignatureAlgorithm::ECDSA_SECP384R1_SHA384, CertType::ECDSA) => param.conn.mtls_hash = sig_alg,
                    (SignatureAlgorithm::ECDSA_SECP521R1_SHA512, CertType::ECDSA) => param.conn.mtls_hash = sig_alg,
                    (SignatureAlgorithm::RSA_PKCS1_SHA1, CertType::RSA) => param.conn.mtls_hash = sig_alg,
                    (SignatureAlgorithm::RSA_PKCS1_SHA256, CertType::RSA) => param.conn.mtls_hash = sig_alg,
                    (SignatureAlgorithm::RSA_PKCS1_SHA384, CertType::RSA) => param.conn.mtls_hash = sig_alg,
                    (SignatureAlgorithm::RSA_PKCS1_SHA512, CertType::RSA) => param.conn.mtls_hash = sig_alg,
                    _ => return false,
                }
                true
            };
            match ver {
                Version::TLS_1_2 => {
                    for sig_alg in req.into_sig_algs() {
                        if select_sig(sig_alg) { break; }
                    }
                }
                Version::TLS_1_3 => {
                    let mut reader = req.extend_reader();
                    while reader.unread_len() > 0 {
                        if ExtensionType::new(reader.read_u16()?) == ExtensionType::SignatureAlgorithms {
                            reader.read_u16()? as usize;
                            let sig_len = reader.read_u16()? as usize;
                            let mut sig_reader = reader.read_reader(sig_len)?;
                            while sig_reader.unread_len() > 0 {
                                let sig_alg = SignatureAlgorithm::new(sig_reader.read_u16()?);
                                if select_sig(sig_alg) { break; }
                            }
                            break;
                        }
                    }
                }
                _ => return Err("unsupported tls version for mtls".into())
            }
        }
        param.conn.transcript.mtls_enable = true;
        // let start = param.write_buffer.end();
        // Certificates::build(param.write_buffer, param.conn.version(), config.client_cert)?;
        // param.conn.update_session(HandshakeType::Certificate, param.write_buffer.slice_at(start))?;
        Ok(())
    }

    // fn make_finish(param:&mut StreamParam<'_>,)->RlsResult<()>{
    //
    // }

    fn handle_handshake(param: &mut StreamParam<'_>, mut config: Option<&mut Config<'_>>, message: Message<'_>) -> RlsResult<()> {
        #[cfg(all(debug_assertions, feature = "log"))]
        trace!("[HandleHandshake] message: {:?}]", message);
        match message.parsed {
            MessageParsed::ServerHello(server_hello) => {
                param.conn.update_session(HandshakeType::ServerHello, message.encoded.as_ref())?;
                let config = config.as_mut().and_then(|x| x.client_mut())
                    .ok_or(HandShakeError::MissingClientConfig)?;
                let hello_retry = Self::handle_server_hello(param, config, server_hello)?;
                if hello_retry { return Ok(()); }
            }
            MessageParsed::Certificate(v) => {
                param.conn.update_session(HandshakeType::Certificate, message.encoded.as_ref())?;
                let config = config.as_mut().and_then(|x| x.client_mut())
                    .ok_or(HandShakeError::MissingClientConfig)?;
                param.conn.set_by_certificate(v, config.ca_certs, config.sni)?;
            }
            MessageParsed::CertificateStatus(_) => param.conn.update_session(HandshakeType::CertificateStatus, message.encoded.as_ref())?,
            MessageParsed::ServerKeyExchange(v) => {
                param.conn.update_session(HandshakeType::ServerKeyExchange, message.encoded.as_ref())?;
                param.conn.set_by_server_exchange_key(v)?
            }
            MessageParsed::ServerHelloDone(_) => {
                param.conn.update_session(HandshakeType::ServerHelloDone, message.encoded)?;
                let config = config.as_mut().and_then(|x| x.client_mut())
                    .ok_or(HandShakeError::MissingClientConfig)?;
                Self::handle_server_hello_done(param, config)?;
                *param.handshake_finish = true;
                return Ok(());
            }
            MessageParsed::ClientHello(v) => {
                param.conn.update_session(HandshakeType::ClientHello, message.encoded.as_ref())?;
                let config = config.as_mut().and_then(|x| x.server_mut())
                    .ok_or(HandShakeError::MissingClientConfig)?;
                let reader = Reader::from_ptr(v.extensions as *const u8, v.extend_len as usize);
                param.conn.handle_extension(reader)?;
                param.conn.handle_client_hello(param.write_buffer, config, v)?;
                return Ok(());
            }
            MessageParsed::ClientKeyExchange(v) => {
                param.conn.update_session(HandshakeType::ClientKeyExchange, message.encoded.as_ref())?;
                param.conn.set_by_client_exchange_key(v);
                param.conn.make_cipher(false)?;
            }
            MessageParsed::CertificateRequest(v) => {
                param.conn.update_session(HandshakeType::CertificateRequest, message.encoded.as_ref())?;
                let config = config.as_mut().and_then(|x| x.client_mut())
                    .ok_or(HandShakeError::MissingClientConfig)?;
                Self::handle_cert_req(param, config, v)?;
                // param.conn.set_by_cert_req(v, config.client_cert.first())?;
            }
            MessageParsed::NewSessionTicket(ticket) => {
                param.conn.update_session(HandshakeType::NewSessionTicket, message.encoded.as_ref())?;
                param.conn.set_by_session_ticket(ticket)
            }
            MessageParsed::Finished(_) => {
                param.conn.verify_finish(message.encoded.as_ref(), !param.conn.server())?;
                let mut session_hash = vec![0; param.conn.transcript.session.hash_size()];
                param.conn.transcript.session.current_hash_extract(&mut session_hash)?;
                *param.handshake_finish = true;
                if !(param.conn.version() == Version::TLS_1_3 && param.conn.server()) {
                    if !param.conn.transcript.derived.quic { param.write_buffer.write_slice(&Self::CHANGE_CIPHER_SPEC)?; }
                    let config = config.as_mut().and_then(|x| x.client_mut())
                        .ok_or(HandShakeError::MissingClientConfig)?;
                    let mut plaintext = match config.client_cert.is_empty() {
                        //注意：后量子mtls证书的buffer空间不足，需要回退TlsStream分批加密，单个Record不超16k
                        true => Writer::with_capacity(100 + 2048 * config.client_cert.len()),
                        false => Writer::with_capacity(100)
                    };
                    if param.conn.transcript.mtls_enable {
                        let start = plaintext.end();
                        Certificates::build(&mut plaintext, param.conn.version(), config.client_cert)?;
                        param.conn.update_session(HandshakeType::Certificate, plaintext.slice_at(start))?;
                        if !config.cert_key.is_empty() {
                            let start = plaintext.end();
                            plaintext.write_u8(HandshakeType::CertificateVerify.into_inner())?;
                            let len_offset = plaintext.end();
                            plaintext.write_u24(0)?;
                            plaintext.write_u16(param.conn.mtls_hash.inner())?;
                            let sign_len_offset = plaintext.end();
                            plaintext.write_u16(0)?;
                            let mut signer = AlgoSigner::new(config.cert_key, param.conn.mtls_hash, 1)?;
                            let len = signer.sign_extract(&mem::take(&mut param.conn.transcript.session_bytes), param.conn.sign_context, plaintext.unfilled())?;
                            plaintext.add_len(len);
                            plaintext.write_u16_in(sign_len_offset, (plaintext.end() - sign_len_offset - 2) as u16)?;
                            plaintext.write_u24_in(len_offset, (plaintext.end() - len_offset - 3) as u24)?;
                            param.conn.update_session(HandshakeType::CertificateVerify, param.write_buffer.slice_at(start))?;
                        }
                    }
                    let len = param.conn.make_finish_message(plaintext.unfilled(), false)?;
                    plaintext.add_len(len);
                    param.conn.transcript.derived.make_application_traffic_secret(&session_hash)?;
                    if !param.conn.transcript.derived.quic {
                        let len = param.conn.make_message(RecordType::HandShake, plaintext.filled(), param.write_buffer.unfilled())?;
                        param.write_buffer.add_len(len);
                    }else {
                        param.write_buffer.write_slice(plaintext.filled())?;
                    }
                }
            }
            MessageParsed::EncryptedExtension(ee) => {
                param.conn.handle_extension(Reader::from_ptr(ee.extension as *const u8, ee.ext_len as usize))?;
                param.conn.update_session(HandshakeType::EncryptedExtensions, message.encoded.as_ref())?;
            }
            MessageParsed::CompressedCertificate(cc) => {
                let config = config.as_mut().and_then(|x| x.client_mut())
                    .ok_or(HandShakeError::MissingClientConfig)?;
                param.conn.set_by_compressed_certificate(cc, config.ca_certs, config.sni)?;
                param.conn.update_session(HandshakeType::CompressedCertificate, message.encoded.as_ref())?;
            }
            MessageParsed::CertificateVerify(verify) => {
                param.conn.verify_cert(verify, true)?;
                param.conn.update_session(HandshakeType::CertificateVerify, message.encoded.as_ref())?;
            }
            _ => {
                #[cfg(all(debug_assertions, feature = "log"))]
                warn!("unhandled message: {:?}", message);
            }
        }
        Ok(())
    }


    fn handle_record(&mut self, record_len: usize, mut config: Option<&mut Config<'_>>, app_buf: &mut [u8]) -> Result<usize, RlsError> {
        let (read_buffer, mut param) = self.stream_param();
        let record = RecordLayer::from_bytes(read_buffer.filled(), param.conn.cipher_suite().exchange_alg(), *param.encrypted_channel)?;
        match record.content_type {
            RecordType::CipherSpec => {
                #[cfg(all(debug_assertions, feature = "log"))]
                trace!("[HandleRecord] {:?}", record);
                *param.encrypted_channel = !*param.hello_retrying;
                if param.conn.certs().is_empty() && param.conn.version() == Version::TLS_1_2 {
                    param.conn.make_cipher(true)?;
                }
            }
            RecordType::Alert => {
                #[cfg(all(debug_assertions, feature = "log"))]
                trace!("[HandleRecord] {:?}", record);
                return Err(RlsError::Alert(self.handle_by_alert()?));
            }
            RecordType::HandShake => match *param.encrypted_channel {
                true => {
                    #[cfg(all(debug_assertions, feature = "log"))]
                    trace!("[HandleRecord] {:?}", record);
                    let out = param.write_buffer.unfilled();
                    let len = param.conn.read_message(&read_buffer.filled()[..record_len], out)?;
                    param.conn.verify_finish(&out[..len], !param.conn.server())?;
                    Self::handle_finish(&mut param)?;
                }
                false => for message in record.messages {
                    Self::handle_handshake(&mut param, config.as_deref_mut(), message)?
                }
            }
            RecordType::ApplicationData => {
                #[cfg(all(debug_assertions, feature = "log"))]
                trace!("[HandleRecord] {:?}", record);
                return self.handle_by_application(record_len, config, app_buf);
            }
            _ => Err("unknown record type")?,
        }
        Ok(0)
    }


    fn handle_by_application(&mut self, record_len: usize, mut config: Option<&mut Config>, app_buf: &mut [u8]) -> Result<usize, RlsError> {
        let (read_buffer, mut param) = self.stream_param();
        let len = match param.conn.version() {
            Version::TLS_1_3 => {
                let len = param.conn.read_message(&read_buffer.filled()[..record_len], app_buf)?;
                let record_type = RecordType::new(app_buf[len - 1]);
                match record_type {
                    RecordType::Alert => return Err(RlsError::Alert(Alert::from_bytes(&app_buf[..len - 1])?)),
                    RecordType::HandShake => {
                        let mut msg_readers = Reader::from_slice(&app_buf[..len - 1]);
                        while msg_readers.unread_len() > 0 {
                            let message = Message::from_reader(&mut msg_readers, record_type, param.conn.cipher_suite().exchange_alg(), param.conn.version())?;
                            Self::handle_handshake(&mut param, config.as_deref_mut(), message)?;
                        }
                        0
                    }
                    RecordType::CipherSpec => {
                        *param.encrypted_channel = true;
                        0
                    }
                    RecordType::ApplicationData => len - 1,
                    _ => Err("unknown record type")?,
                }
            }
            _ => param.conn.read_message(&read_buffer.filled()[..record_len], app_buf)?
        };
        Ok(len)
    }
}


#[cfg(test)]
mod tests {
    use crate::{HandshakeType, HashType, Hasher, Hkdf};

    #[test]
    fn test_ech_trp() {
        let inner = hex::decode("010000000303946b31626ddcd0637b134ae6a106c9642c5c37bde4530c828e8f76446c7cbaf9000020dada130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f003501000099002d00020101003300260024001d002007a3c9d661aeeaadf1f781dd657771b9a8532ebd355c6cdcab62fd99f995370c0000001a001800001563727970746f2e636c6f7564666c6172652e636f6d002b0003020304000a000a000811ec001d00170018001b0003020002fe0d0001010010000e000c02683208687474702f312e31000d00140012040308040401050308050501080606010201").unwrap();
        let session_id = hex::decode("d139aeaf738c94275c779b3df10a642e8c254df3da6d2fdfd659fd06eea5e75c").unwrap();
        let mut hasher = Hasher::new(HashType::Sha256).unwrap();
        // println!("{:?}", &inner[..38]);
        // println!("{:?}", &inner[38..]);
        // hasher.update(&inner[..38]).unwrap();
        hasher.update(&inner[..1]).unwrap();
        // println!("{:?}", &(inner.len() as u32 + 32 - 4).to_be_bytes()[1..]);
        hasher.update(&(inner.len() as u32 + 32 - 4).to_be_bytes()[1..]).unwrap();
        // println!("{:?}", &inner[4..38]);
        hasher.update(&inner[4..38]).unwrap();
        hasher.update([32]).unwrap();
        hasher.update(&session_id).unwrap();
        hasher.update(&inner[39..]).unwrap();
        // hasher.update(hex::decode(inner).unwrap()).unwrap();
        let session_hash = hasher.current_hash().unwrap();
        let mut session_bytes = vec![HandshakeType::MessageHash.inner(), 0, 0, session_hash.len() as u8];
        session_bytes.extend_from_slice(session_hash);


        let server_hello = hex::decode("020000600303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c20d139aeaf738c94275c779b3df10a642e8c254df3da6d2fdfd659fd06eea5e75c1301000018002b000203040033000211ecfe0d00082a1a2563c78420e6").unwrap(); //5cecef4721814fcb
        let inner_random = hex::decode("946b31626ddcd0637b134ae6a106c9642c5c37bde4530c828e8f76446c7cbaf9").unwrap();
        let mut hasher = Hasher::new(HashType::Sha256).unwrap();
        hasher.update(&session_bytes).unwrap();
        hasher.update(&server_hello[..server_hello.len() - 8]).unwrap();
        hasher.update([0; 8]).unwrap();
        let mut hkdf = Hkdf::new(&[], &inner_random, HashType::Sha256).unwrap();
        // let mut hkdf = Hkdf::from_prk(inner_random, HashType::Sha256);
        let mut out = vec![0; 8];
        hkdf.hkdf("tls13 hrr ech accept confirmation", hasher.current_hash().unwrap(), &mut out).unwrap();
        assert_eq!(hex::encode(&out), "2a1a2563c78420e6");

        let mut hasher = Hasher::new(HashType::Sha256).unwrap();
        // println!("{}", session_bytes.len());
        hasher.update(session_bytes).unwrap();
        hasher.update(server_hello).unwrap();
        let inner_hello = hex::decode("010000000303946b31626ddcd0637b134ae6a106c9642c5c37bde4530c828e8f76446c7cbaf9000020dada130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f003501000539002d00020101003304c604c411ec04c0093c6f4a84ce592757fbfb1c1a769c4dfb8ae4334950d4037333c96455bd5ee14d79723de97bbb990cb1719a785a1b297fb00a88dc42c9f54823da389f966eb1740ad48b56d058a8dad7c75fb544771c08603c35915a44d72372ff1c7d34aa00fc8642a22aac221670c0397a9e38785b2596d75aa877c27c1cfcc36dd05252474d29466bf1e5adda79b78e1abf28913eecc1961a3b56cfb4aabe3c13cf09867e2224286b9ef8145bf0e92e015073c320cd1035c74b081db25833eba1c4bbd3b64a50576e9143737bbd20b9a869d5aacd0a1dfbfa59efe83142c0abec04866fd67a4c248994d6759dd5918fc671112a5bbf0c296ef32f01146126c7af0d1ca89e8264fbf3633af37e977bbb7ab9176e83b2c8b56f90b1437a21765dbac36720896fa51505f884d2176b2882c50805316e3bca32f40ede9978cd75772bc239d30638b34c58c4b0a63b6aaaf9d001aa06c2f518997006725f18547490a9069a1123f6bdebd104efd6bc352b522ee819dc9139f4c39dbb018915488ef1515962e9392a6a8e9938c0add21866e03fbac10d0be060e90c735f30b0ba49716bc393fa6b4c49683c794677b4b81ab7c36940ac5ad5d03142c850c715013d4858b9782d9f085aa581c4f9d812ca628ba7f8815ca151e8aa05d4a2656923bfda65332a324256935ae9d75d2308b857237ceeb72f87264c770b90618b46122a89d6b21184009ac4799a18229349d237e5f70c39f9c945da12cc797e51c376ac6336c0e30decdba8175a5277678f3cfb726a0973262b6a6c8406e6640a0598bade500d953084567484a45657e3b32c9f41000d6007e237b1eb0b011fc9ba376859d6176777a3b87f3893216bcac05b0648aaa1da9a034656737bea24ee82709be182cee32204b1a31423c409e1522a38c448d1b5d29487dc9c6be70ba222d664a3d21530c35c834b80c99525cd4b0dec2c8ef0859d3f058a353238b3fc7c4f972b46722d8a49a3879708a8212e67018e4de17d7027a65316669a1b8105712dd95b2069b393a60350ece6833a1b5addfa699bf8aeedb8790072ae8ff138c5f58da188a77bb6584e965b83e15de58573242318ae4c97af954a0cd6b2fcb28476634117cc80c57a944b140ad35cb4c8ca5c8595cbef29a91d8c93a8922d34066f1d751da9301920832f93360fa020c3ce40551b9173c6db1ff3e10e36a79495e9088efcaa1c3218490451e5d76e7b57b2ae547bedc9b2ea94662740240f221880b405ad4598ec9018679a56d10943ccbc1ab4c894544143c891a1041869ea5aca368985bcba09a0b2ba10bb77bc51b5368c3ba4f1b17d462d2ab72d3a2a04bc8836e31878931659f18084541095623c61ead9b8faa8267e733b43e3140a7a54ec3abff3bc94a882cb3c893295b206d68390b1278186e8a16ce843b5920e95a77f8c6592e378b3036c4d06a34abda7cca35998f27c854f512217254951248e010904f5ac9f676040ba74cc06802b6e831c21aa98b31a1b13082d3a74162760277ca788c6dcc81a35917be419cee076a506bf052a3c757a33be445e2c149f6e8a43d662b89b5109ed383eee2896e4f900ba3758f9a0495c019b3de6bac4a5c9ccac2afac09a2e04a00235853a0565283cdc6d402e1f889665e2401438218a9aead2d4e3b6639818e65a2f31b0a078a0ff51058b7d7259f740f4a40c0f43d508b816845754668a2c6f0000001a001800001563727970746f2e636c6f7564666c6172652e636f6d002b0003020304000a000a000811ec001d00170018001b0003020002fe0d0001010010000e000c02683208687474702f312e31000d00140012040308040401050308050501080606010201").unwrap();
        //                                                                                                        已修改ech_conf
        let server_hello = hex::decode("020004b603037f445e58b98aee21db42b296442a9cfc330032af3f9a6173000000000000000020d139aeaf738c94275c779b3df10a642e8c254df3da6d2fdfd659fd06eea5e75c130100046e0033046411ec04609d6e0fbe841b8d65ab16ba42c6baf8fcbf33514dba2cd2cf8ade5b0afea4bbc55fa305ab330c42da3b50e99a238aef9205a089a01d582b568f3acdb21dea3fa208ebe03a3478a8497a84a5666f0dfcea9be2983d947c3496f839ab307ca00f161b723b42392dd57a11537704dff1a5190ae3851c52a779007de4acf80e153c71615e5a1a7d3183271cf8e830abe3331e32134ff67b9df1d23d2f00c97df5474983b81f801e98f26282b43af22a4d1493c2f306190e99100c0fda90ff3621bf14c8dedf2e0edb2e5298c5693d418d940943123934623bbf12fc5c6bde09f20b5b2eb89d931b9468073c58de319b57caed0f31c0339d30bcee80c66459399888b57818b029124ecf6cece17cd1debeae13e2576c4631ad49bbae8fba74fd141b306bddcddb44ae4a1d7cf3ac02ad9cece82e564604eecbfa9a30256dc0ab49dfa724955850861412b241c2c36af9301cdbb8820a9f58ca4ab4e519faa25a4b579104204e4d2f5094d1744fcfebd980deb2365f5cf4c57b869310f0f6837e201cc490dde7430578b93082656e3b0764cdcd66d378c94a695d2a752004e1fcdc91c4d3e3bb51c8d18152d404176a377021851aa5628e024e32f1287f0ea6f409e745679d4bc2b8dae30b360e56359aa0d6f20be8f1e6a811c6c89a32f6066c1b194fde5d6a5b5c503931348e5b8341c3c8861b03e43d6835c83d3863294af7f173757af7ae7def335138fb42d9cf2f775d4bb18464cc5b1f284531d4e11c75310337caf38b3bdb40796cc563aa607874adccede01cbaf126383af83e16da68c1eeef2135497ba3929cdf64ce2cfb420211def99e749d7970578b6bca38110b1e38750925b2d118deb4d40a90a3ea7356185004013cd6c3d547fc2a407b4cf4feccd657be0eba0001e1659dee3159c37e11d0fcc8dcaf945725dcdbb281269da5c6688f70d0acb874591216219f32bef6ed9a2ae75aa4d75e56327ca567ad70066b0f13fb660d1a7911f3b4ef481fec78eab58ad16264f2a910990d40e7389443c1fe5bd2a9bf6b3ee76ecf19dc0d8793d94fef424802b8bad61f036d6d83184ebac696453480d857ace88655ac4fc71e1b2077b34bd0aa971da14520f533af798eb962e955135254948641ca4fb3df9f2566d4001d73b3a2181a7fd353c19f73375022d9047bf660ec653690fc7153fffa55749b123df662ee50df70729c466562672a6004a0fd476b6a325b0372a4d7b8b2df5bcffd8a89576f631e7f2f3c9a265ec02de1fe16ac310e2f39a9d3dcdfa8a2fe0db364ed5e747f6d47578d86dc7480f6189add4831dbcb963dfafca0adc3b9e96eb8de6b3fec0bfe76413ec48bb91662aa74b0e107be003a7562b31fa32f3cbf7176bfcc9f8e1d14d3dcbf4f7f6c4a14d966a358dd3f04d1f728cfabd9b680735516fc3fb6001a8df7e272bbaffb1651d1a004879b7d3d330a418a33e2f449067c58886af026952500f606024a41c14e9ba5669d32bc1e42c9dd56403a56aea399743906112dd7980e557064dcfacf296ea35ad0643fd4057f8b7ed0b165c0799fea4dfc23fab49733f9cda8500916002b00020304").unwrap();
        hasher.update(&inner_hello[..1]).unwrap();
        // println!("{:?}", &(inner_hello.len() as u32 + 32 - 4).to_be_bytes()[1..]);
        hasher.update(&(inner_hello.len() as u32 + 32 - 4).to_be_bytes()[1..]).unwrap();
        // println!("{:?}", &inner_hello[4..38]);
        hasher.update(&inner_hello[4..38]).unwrap();
        hasher.update([32]).unwrap();
        hasher.update(&session_id).unwrap();
        hasher.update(&inner_hello[39..]).unwrap();
        hasher.update(&server_hello[..30]).unwrap();
        hasher.update([0; 8]).unwrap();
        hasher.update(&server_hello[38..]).unwrap();

        let mut out = vec![0; 8];
        hkdf.hkdf("tls13 ech accept confirmation", hasher.current_hash().unwrap(), &mut out).unwrap();
        // println!("{:?}", hex::encode(&out)); //预期8b1b5173148c096d
        assert_eq!(hex::encode(&out), "8b1b5173148c096d");
    }
}