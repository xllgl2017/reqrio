use crate::boring::rsa::bindings::*;
use crate::error::RlsResult;
use crate::{Certificate, RlsError, Url};
#[cfg(feature = "log")]
use log::{debug, error};
use std::ffi::CStr;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::raw::{c_int, c_void};
use std::ptr::null_mut;
use std::sync::LazyLock;

pub static ROOT_STORES: LazyLock<CertStore> = LazyLock::new(CertStore::from_system);


unsafe extern "C" {
    fn CertStore_from_system(store: *mut CertStore);
    fn CertStore_verify_cert(
        store: *const CertStore,
        certs: *const Certificate,
        certs_count: usize,
        ext_cas: *const Certificate,
        ext_cas_count: usize,
    ) -> c_int;
}

#[repr(C)]
pub struct CertStore {
    inner: *mut c_void,
}

impl CertStore {
    pub fn from_system() -> CertStore {
        let mut store = CertStore {
            inner: null_mut()
        };
        unsafe { CertStore_from_system(&mut store); }
        store
    }

    pub fn verify_cert(&self, certs: &mut Vec<Certificate>, ext_cas: &[Certificate], sni: &str) -> RlsResult<()> {
        #[cfg(feature = "log")]
        debug!("[Verify] chain_certs={}; ext_cas={}; sni={}", certs.len(), ext_cas.len(), sni);
        debug_assert!(!self.inner.is_null());
        let ret = unsafe { CertStore_verify_cert(self, certs.as_ptr(), certs.len(), ext_cas.as_ptr(), ext_cas.len()) };
        if ret != 1 {
            if ret == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT || ret == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY {
                let mut aia = certs.last().ok_or("cert empty")?.aia()?;
                while let Some(url) = aia.next() {
                    let cert = download_cert(url)?;
                    certs.push(cert);
                }
                return self.verify_cert(certs, ext_cas, sni);
            }
            let msg = unsafe { CStr::from_ptr(X509_verify_cert_error_string(ret as _)) };
            #[cfg(feature = "log")]
            error!("[Verify] Verify failed: {}", msg.to_str()?);
            return Err(RlsError::from(msg.to_bytes()));
        };
        Ok(certs[0].verify_sni(sni)?)
    }
}

unsafe impl Sync for CertStore {}
unsafe impl Send for CertStore {}


pub fn download_cert(url: impl AsRef<str>) -> RlsResult<Certificate> {
    let url = Url::try_from(url.as_ref())?;
    let mut tcp = TcpStream::connect(url.addr().to_string())?;
    let context = format!("GET {} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\n\r\n", url.uri(), url.addr().host());
    tcp.write_all(context.into_bytes().as_ref())?;
    let mut res = vec![];
    let mut context_len = 0;
    loop {
        let mut buf = [0; 1024];
        let len = tcp.read(&mut buf)?;
        res.extend_from_slice(&buf[..len]);
        if context_len == 0 {
            if let Some(pos) = res.windows(4).position(|w| w == b"\r\n\r\n") {
                let header = String::from_utf8_lossy(&res[..pos]).to_string();
                for line in header.split("\r\n") {
                    if line.to_lowercase().starts_with("content-length") {
                        context_len = line.split(": ").last().ok_or("context-length empty")?.parse()?;
                        res.drain(0..pos + 4);
                        break;
                    }
                }
            }
        } else if res.len() >= context_len { break; }
    }
    Ok(Certificate::from_der(&res)?)
}