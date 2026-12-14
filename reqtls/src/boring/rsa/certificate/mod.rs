mod store;
mod siger;
mod cert_type;

use super::bindings::*;
use crate::base64;
use crate::boring::BoringResExt;
use crate::error::RlsResult;
use crate::ffi::c_struct_free;
pub use cert_type::CertType;
#[cfg(feature = "cert_signer")]
pub use siger::{BasicConstraint, CertExtend, CertSigner, DnType, KeyIdentifier, SubjectAltName};
pub use siger::KeyUsage;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::os::raw::{c_int, c_void};
use std::path::Path;
use std::ptr::null_mut;
use std::{fs, slice};
pub use store::{CertStore, ROOT_STORES};
use crate::buffer::BufPtr;

#[derive(Debug)]
pub enum CertError {
    VerifyCertHostFail,
    GetPubKeyFail,
    GetAiaFail,
    InvalidDer,
    InvalidPem,
    WritePemFail,
    WriteDerFail,
}

impl Display for CertError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl Error for CertError {}


unsafe extern "C" {
    fn Certificate_free(cert: *mut Certificate);
    fn Certificate_as_pem(cert: *mut Certificate, out_len: *mut usize) -> *const u8;
    fn Certificate_from_der(cert: *mut Certificate, der: *const u8, der_len: usize) -> c_int;
    fn Certificate_as_der(cert: *const Certificate, out: *mut *mut u8, out_len: *mut usize) -> c_int;
    fn Certificate_pubkey(cert: *const Certificate, pubkey: *mut *mut u8, len: *mut usize) -> c_int;
    fn Certificate_get_aia(cert: *const Certificate, cert_aia: *mut CertAia) -> c_int;
    fn Certificate_get_type(cert: *const Certificate) -> c_int;
    fn CertAia_free(cert_aia: *mut CertAia);
    fn CertAia_next(cert_aia: *mut CertAia, len: *mut usize) -> *const u8;
    fn X509_get_key_usage(x509: *const X509) -> u32;
}
c_struct_free!(CertAia, CertAia_free);
#[repr(C)]
pub struct CertAia {
    aia: *mut c_void,
    index: usize,
    count: usize,
}

impl CertAia {
    pub fn next(&mut self) -> Option<&str> {
        unsafe {
            let mut len = 0;
            let ptr = CertAia_next(self, &mut len);
            if ptr.is_null() { return None; }
            let slice = slice::from_raw_parts(ptr, len);
            str::from_utf8(slice).ok()
        }
    }
}

c_struct_free!(Certificate,  Certificate_free);
#[repr(C)]
pub struct Certificate {
    x509: *mut X509,
    pem: *mut c_void,
}

impl Certificate {
    pub fn none() -> Certificate {
        Certificate {
            x509: null_mut(),
            pem: null_mut(),
        }
    }

    pub fn from_der(der: impl AsRef<[u8]>) -> Result<Certificate, CertError> {
        let mut cert = Certificate::none();
        let der = der.as_ref();
        unsafe { Certificate_from_der(&mut cert, der.as_ptr(), der.len()) }
            .ok(CertError::InvalidDer)?;
        Ok(cert)
    }

    pub fn as_pem(&mut self) -> Result<&[u8], CertError> {
        let mut out_len = 0;
        let ptr = unsafe { Certificate_as_pem(self, &mut out_len) };
        if ptr.is_null() { return Err(CertError::WritePemFail); };
        Ok(unsafe { slice::from_raw_parts(ptr, out_len) })
    }

    pub fn from_pem(pems: impl AsRef<[u8]>) -> RlsResult<Vec<Certificate>> {
        let pems = pems.as_ref();
        let mut res = Vec::with_capacity(5);
        let mut index = 0;
        while index < pems.len() {
            let start = pems[index..].windows(27).position(|x| x == b"-----BEGIN CERTIFICATE-----");
            let end = pems[index..].windows(25).position(|x| x == b"-----END CERTIFICATE-----");
            match (start, end) {
                (Some(mut start), Some(end)) => {
                    if pems[index + start + 27] == b'\n' { start += 1; }
                    let pem = &pems[index + start + 27..index + end];
                    let der = base64::b64decode(pem)?;
                    res.push(Certificate::from_der(der.as_slice())?);
                    index = index + end + 25;
                }
                (Some(_), None) | (None, Some(_)) => return Err(CertError::InvalidPem.into()),
                (None, None) => break,
            }
        }
        Ok(res)
    }

    pub fn from_pem_file(fp: impl AsRef<Path>) -> RlsResult<Vec<Certificate>> {
        let pem = fs::read(fp.as_ref())?;
        Certificate::from_pem(pem)
    }

    pub fn pubkey(&self) -> RlsResult<BufPtr> {
        let mut len = 0;
        let mut pubkey = BufPtr::nullptr();
        unsafe { Certificate_pubkey(self, pubkey.ptr_mut(), &mut len) }.ok(CertError::GetPubKeyFail)?;
        pubkey.check_ptr(len)?;
        Ok(pubkey)
    }

    pub fn aia(&self) -> Result<CertAia, CertError> {
        let mut cert_aia = CertAia { aia: null_mut(), index: 0, count: 0 };
        unsafe { Certificate_get_aia(self, &mut cert_aia) }.ok(CertError::GetAiaFail)?;
        Ok(cert_aia)
    }

    pub fn verify_sni(&self, sni: &str) -> Result<(), CertError> {
        unsafe {
            X509_check_host(self.x509, sni.as_ptr().cast(), sni.len(), 0, null_mut())
        }.ok(CertError::VerifyCertHostFail)
    }

    pub fn key_usage(&self) -> Vec<KeyUsage> {
        KeyUsage::new(unsafe { X509_get_key_usage(self.x509) })
    }

    pub fn as_der(&self) -> Result<BufPtr, CertError> {
        let mut der = BufPtr::nullptr();
        unsafe { Certificate_as_der(self, der.ptr_mut(), der.len_mut()) }
            .ok(CertError::WriteDerFail)?;
        Ok(der)
    }

    pub fn cert_type(&self) -> CertType {
        let typ = unsafe { Certificate_get_type(self) };
        CertType::new(typ)
    }
}

#[cfg(test)]
mod test {
    use crate::boring::certificate::Certificate;

    #[test]
    fn test_certificate() {
        let der = [48, 130, 7, 130, 48, 130, 7, 7, 160, 3, 2, 1, 2, 2, 19, 87, 0, 1, 97, 7, 215, 192, 177, 130, 150, 125, 78, 106, 0, 0, 0, 1, 97, 7, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 3, 48, 87, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 85, 83, 49, 30, 48, 28, 6, 3, 85, 4, 10, 19, 21, 77, 105, 99, 114, 111, 115, 111, 102, 116, 32, 67, 111, 114, 112, 111, 114, 97, 116, 105, 111, 110, 49, 40, 48, 38, 6, 3, 85, 4, 3, 19, 31, 77, 105, 99, 114, 111, 115, 111, 102, 116, 32, 84, 76, 83, 32, 71, 50, 32, 69, 67, 67, 32, 67, 65, 32, 79, 67, 83, 80, 32, 48, 50, 48, 30, 23, 13, 50, 54, 48, 53, 49, 57, 49, 55, 52, 50, 51, 54, 90, 23, 13, 50, 54, 49, 50, 48, 51, 49, 55, 52, 50, 51, 54, 90, 48, 97, 49, 11, 48, 9, 6, 3, 85, 4, 6, 19, 2, 85, 83, 49, 11, 48, 9, 6, 3, 85, 4, 8, 19, 2, 87, 65, 49, 16, 48, 14, 6, 3, 85, 4, 7, 19, 7, 82, 101, 100, 109, 111, 110, 100, 49, 30, 48, 28, 6, 3, 85, 4, 10, 19, 21, 77, 105, 99, 114, 111, 115, 111, 102, 116, 32, 67, 111, 114, 112, 111, 114, 97, 116, 105, 111, 110, 49, 19, 48, 17, 6, 3, 85, 4, 3, 19, 10, 114, 46, 98, 105, 110, 103, 46, 99, 111, 109, 48, 89, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0, 4, 148, 209, 49, 244, 189, 252, 47, 240, 89, 6, 223, 246, 120, 194, 27, 249, 29, 251, 161, 8, 26, 69, 237, 34, 220, 73, 246, 106, 132, 13, 104, 161, 181, 169, 216, 153, 16, 222, 102, 14, 254, 25, 117, 136, 25, 150, 205, 168, 68, 147, 228, 65, 61, 90, 143, 105, 189, 23, 96, 207, 243, 213, 246, 168, 163, 130, 5, 166, 48, 130, 5, 162, 48, 130, 1, 126, 6, 10, 43, 6, 1, 4, 1, 214, 121, 2, 4, 2, 4, 130, 1, 110, 4, 130, 1, 106, 1, 104, 0, 119, 0, 216, 9, 85, 59, 148, 79, 122, 255, 200, 22, 25, 111, 148, 79, 133, 171, 176, 248, 252, 94, 135, 85, 38, 15, 21, 209, 46, 114, 187, 69, 75, 20, 0, 0, 1, 158, 65, 94, 85, 109, 0, 0, 4, 3, 0, 72, 48, 70, 2, 33, 0, 188, 119, 221, 20, 51, 144, 210, 140, 36, 230, 86, 242, 239, 98, 210, 35, 186, 142, 159, 27, 240, 113, 80, 83, 45, 253, 74, 97, 234, 16, 206, 174, 2, 33, 0, 131, 180, 235, 211, 105, 152, 36, 118, 68, 46, 218, 106, 37, 249, 66, 129, 160, 178, 28, 63, 150, 42, 61, 31, 32, 241, 246, 63, 170, 157, 210, 248, 0, 117, 0, 194, 49, 126, 87, 69, 25, 163, 69, 238, 127, 56, 222, 178, 144, 65, 235, 199, 194, 33, 90, 34, 191, 127, 213, 181, 173, 118, 154, 217, 14, 82, 205, 0, 0, 1, 158, 65, 94, 85, 37, 0, 0, 4, 3, 0, 70, 48, 68, 2, 32, 124, 36, 92, 35, 81, 92, 166, 220, 8, 18, 168, 1, 55, 155, 149, 42, 136, 108, 130, 94, 36, 175, 59, 146, 161, 128, 114, 167, 201, 246, 175, 33, 2, 32, 8, 128, 112, 142, 69, 175, 80, 107, 227, 219, 224, 102, 169, 76, 39, 48, 35, 95, 62, 116, 202, 125, 175, 76, 0, 135, 18, 217, 205, 75, 185, 224, 0, 118, 0, 200, 163, 196, 127, 199, 179, 173, 185, 53, 107, 1, 63, 106, 122, 18, 109, 227, 58, 78, 67, 165, 198, 70, 249, 151, 173, 57, 117, 153, 29, 207, 154, 0, 0, 1, 158, 65, 94, 85, 86, 0, 0, 4, 3, 0, 71, 48, 69, 2, 32, 83, 242, 121, 72, 58, 192, 171, 42, 60, 151, 88, 181, 168, 214, 49, 181, 44, 110, 17, 213, 135, 239, 95, 82, 138, 174, 134, 76, 86, 59, 255, 231, 2, 33, 0, 144, 173, 222, 120, 75, 108, 33, 247, 77, 178, 224, 62, 122, 5, 55, 73, 15, 236, 52, 65, 71, 11, 16, 119, 9, 98, 125, 213, 146, 34, 158, 92, 48, 27, 6, 9, 43, 6, 1, 4, 1, 130, 55, 21, 10, 4, 14, 48, 12, 48, 10, 6, 8, 43, 6, 1, 5, 5, 7, 3, 1, 48, 60, 6, 9, 43, 6, 1, 4, 1, 130, 55, 21, 7, 4, 47, 48, 45, 6, 37, 43, 6, 1, 4, 1, 130, 55, 21, 8, 135, 189, 215, 27, 129, 231, 235, 70, 130, 129, 157, 46, 142, 208, 12, 135, 240, 218, 29, 93, 129, 181, 221, 80, 133, 159, 253, 118, 2, 1, 0, 2, 1, 1, 48, 130, 1, 11, 6, 8, 43, 6, 1, 5, 5, 7, 1, 1, 4, 129, 254, 48, 129, 251, 48, 97, 6, 8, 43, 6, 1, 5, 5, 7, 48, 2, 134, 85, 104, 116, 116, 112, 58, 47, 47, 119, 119, 119, 46, 109, 105, 99, 114, 111, 115, 111, 102, 116, 46, 99, 111, 109, 47, 112, 107, 105, 111, 112, 115, 47, 99, 101, 114, 116, 115, 47, 77, 105, 99, 114, 111, 115, 111, 102, 116, 37, 50, 48, 84, 76, 83, 37, 50, 48, 71, 50, 37, 50, 48, 69, 67, 67, 37, 50, 48, 67, 65, 37, 50, 48, 79, 67, 83, 80, 37, 50, 48, 48, 50, 46, 99, 114, 116, 48, 103, 6, 8, 43, 6, 1, 5, 5, 7, 48, 2, 134, 91, 104, 116, 116, 112, 58, 47, 47, 99, 97, 105, 115, 115, 117, 101, 114, 115, 46, 109, 105, 99, 114, 111, 115, 111, 102, 116, 46, 99, 111, 109, 47, 112, 107, 105, 111, 112, 115, 47, 99, 101, 114, 116, 115, 47, 77, 105, 99, 114, 111, 115, 111, 102, 116, 37, 50, 48, 84, 76, 83, 37, 50, 48, 71, 50, 37, 50, 48, 69, 67, 67, 37, 50, 48, 67, 65, 37, 50, 48, 79, 67, 83, 80, 37, 50, 48, 48, 50, 46, 99, 114, 116, 48, 45, 6, 8, 43, 6, 1, 5, 5, 7, 48, 1, 134, 33, 104, 116, 116, 112, 58, 47, 47, 111, 110, 101, 111, 99, 115, 112, 46, 109, 105, 99, 114, 111, 115, 111, 102, 116, 46, 99, 111, 109, 47, 111, 99, 115, 112, 48, 29, 6, 3, 85, 29, 14, 4, 22, 4, 20, 58, 122, 49, 158, 170, 243, 103, 236, 155, 13, 207, 210, 65, 182, 88, 208, 192, 132, 234, 17, 48, 14, 6, 3, 85, 29, 15, 1, 1, 255, 4, 4, 3, 2, 7, 128, 48, 129, 228, 6, 3, 85, 29, 17, 4, 129, 220, 48, 129, 217, 130, 10, 42, 46, 98, 105, 110, 103, 46, 99, 111, 109, 130, 16, 42, 46, 98, 105, 110, 103, 115, 116, 97, 116, 105, 99, 46, 99, 111, 109, 130, 19, 42, 46, 101, 120, 112, 108, 105, 99, 105, 116, 46, 98, 105, 110, 103, 46, 110, 101, 116, 130, 13, 42, 46, 109, 109, 46, 98, 105, 110, 103, 46, 110, 101, 116, 130, 13, 97, 107, 97, 109, 46, 98, 105, 110, 103, 46, 99, 111, 109, 130, 10, 114, 46, 98, 105, 110, 103, 46, 99, 111, 109, 130, 16, 114, 46, 109, 115, 102, 116, 115, 116, 97, 116, 105, 99, 46, 99, 111, 109, 130, 13, 114, 97, 107, 97, 46, 98, 105, 110, 103, 46, 99, 111, 109, 130, 19, 114, 97, 107, 97, 46, 109, 115, 102, 116, 115, 116, 97, 116, 105, 99, 46, 99, 111, 109, 130, 11, 116, 104, 46, 98, 105, 110, 103, 46, 99, 111, 109, 130, 17, 116, 104, 46, 109, 115, 102, 116, 115, 116, 97, 116, 105, 99, 46, 99, 111, 109, 130, 14, 116, 104, 97, 107, 97, 46, 98, 105, 110, 103, 46, 99, 111, 109, 130, 20, 116, 104, 97, 107, 97, 46, 109, 115, 102, 116, 115, 116, 97, 116, 105, 99, 46, 99, 111, 109, 48, 12, 6, 3, 85, 29, 19, 1, 1, 255, 4, 2, 48, 0, 48, 129, 241, 6, 3, 85, 29, 31, 4, 129, 233, 48, 129, 230, 48, 129, 227, 160, 129, 224, 160, 129, 221, 134, 108, 104, 116, 116, 112, 58, 47, 47, 119, 119, 119, 46, 109, 105, 99, 114, 111, 115, 111, 102, 116, 46, 99, 111, 109, 47, 112, 107, 105, 111, 112, 115, 47, 99, 114, 108, 47, 112, 97, 114, 116, 105, 116, 105, 111, 110, 47, 77, 105, 99, 114, 111, 115, 111, 102, 116, 37, 50, 48, 84, 76, 83, 37, 50, 48, 71, 50, 37, 50, 48, 69, 67, 67, 37, 50, 48, 67, 65, 37, 50, 48, 79, 67, 83, 80, 37, 50, 48, 48, 50, 95, 80, 97, 114, 116, 105, 116, 105, 111, 110, 48, 48, 48, 53, 54, 46, 99, 114, 108, 134, 109, 104, 116, 116, 112, 58, 47, 47, 99, 114, 108, 50, 46, 109, 105, 99, 114, 111, 115, 111, 102, 116, 46, 99, 111, 109, 47, 112, 107, 105, 111, 112, 115, 47, 99, 114, 108, 47, 112, 97, 114, 116, 105, 116, 105, 111, 110, 47, 77, 105, 99, 114, 111, 115, 111, 102, 116, 37, 50, 48, 84, 76, 83, 37, 50, 48, 71, 50, 37, 50, 48, 69, 67, 67, 37, 50, 48, 67, 65, 37, 50, 48, 79, 67, 83, 80, 37, 50, 48, 48, 50, 95, 80, 97, 114, 116, 105, 116, 105, 111, 110, 48, 48, 48, 53, 54, 46, 99, 114, 108, 48, 102, 6, 3, 85, 29, 32, 4, 95, 48, 93, 48, 8, 6, 6, 103, 129, 12, 1, 2, 2, 48, 81, 6, 12, 43, 6, 1, 4, 1, 130, 55, 76, 131, 125, 1, 1, 48, 65, 48, 63, 6, 8, 43, 6, 1, 5, 5, 7, 2, 1, 22, 51, 104, 116, 116, 112, 58, 47, 47, 119, 119, 119, 46, 109, 105, 99, 114, 111, 115, 111, 102, 116, 46, 99, 111, 109, 47, 112, 107, 105, 111, 112, 115, 47, 68, 111, 99, 115, 47, 82, 101, 112, 111, 115, 105, 116, 111, 114, 121, 46, 104, 116, 109, 48, 31, 6, 3, 85, 29, 35, 4, 24, 48, 22, 128, 20, 229, 31, 196, 106, 9, 54, 226, 175, 225, 100, 110, 189, 252, 107, 233, 237, 197, 208, 42, 116, 48, 19, 6, 3, 85, 29, 37, 4, 12, 48, 10, 6, 8, 43, 6, 1, 5, 5, 7, 3, 1, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 3, 3, 105, 0, 48, 102, 2, 49, 0, 238, 53, 231, 183, 165, 160, 199, 211, 253, 135, 148, 8, 185, 46, 93, 161, 255, 194, 185, 253, 15, 105, 118, 155, 124, 112, 244, 43, 248, 240, 248, 124, 20, 131, 158, 90, 175, 154, 22, 4, 29, 245, 17, 75, 59, 129, 30, 153, 2, 49, 0, 161, 175, 161, 5, 204, 176, 133, 12, 212, 231, 218, 163, 216, 89, 242, 151, 20, 113, 16, 73, 18, 197, 31, 73, 24, 237, 206, 150, 76, 41, 139, 40, 141, 183, 164, 0, 193, 201, 1, 153, 227, 226, 162, 142, 178, 236, 163, 150];
        let cert = Certificate::from_der(der.as_slice()).unwrap();
        let mut aia = cert.aia().unwrap();
        assert_eq!(aia.next(), Some("http://www.microsoft.com/pkiops/certs/Microsoft%20TLS%20G2%20ECC%20CA%20OCSP%2002.crt"));
        assert_eq!(aia.next(), Some("http://caissuers.microsoft.com/pkiops/certs/Microsoft%20TLS%20G2%20ECC%20CA%20OCSP%2002.crt"));
        assert_eq!(cert.pubkey().unwrap().as_slice(), [48, 89, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0, 4, 148, 209, 49, 244, 189, 252, 47, 240, 89, 6, 223, 246, 120, 194, 27, 249, 29, 251, 161, 8, 26, 69, 237, 34, 220, 73, 246, 106, 132, 13, 104, 161, 181, 169, 216, 153, 16, 222, 102, 14, 254, 25, 117, 136, 25, 150, 205, 168, 68, 147, 228, 65, 61, 90, 143, 105, 189, 23, 96, 207, 243, 213, 246, 168]);
    }

    #[test]
    fn test_certificate_pem() {
        let pem = "-----BEGIN CERTIFICATE-----
MIICGTCCAZ+gAwIBAgIQCeCTZaz32ci5PhwLBCou8zAKBggqhkjOPQQDAzBOMQsw
CQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xJjAkBgNVBAMTHURp
Z2lDZXJ0IFRMUyBFQ0MgUDM4NCBSb290IEc1MB4XDTIxMDExNTAwMDAwMFoXDTQ2
MDExNDIzNTk1OVowTjELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJ
bmMuMSYwJAYDVQQDEx1EaWdpQ2VydCBUTFMgRUNDIFAzODQgUm9vdCBHNTB2MBAG
ByqGSM49AgEGBSuBBAAiA2IABMFEoc8Rl1Ca3iOCNQfN0MsYndLxf3c1TzvdlHJS
7cI7+Oz6e2tYIOyZrsn8aLN1udsJ7MgT9U7GCh1mMEy7H0cKPGEQQil8pQgO4CLp
0zVozptjn4S1mU1YoI71VOeVyaNCMEAwHQYDVR0OBBYEFMFRRVBZqz7nLFr6ICIS
B4CIfBFqMA4GA1UdDwEB/wQEAwIBhjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMDA2gAMGUCMQCJao1H5+z8blUD2WdsJk6Dxv3J+ysTvLd6jLRl0mlpYxNjOyZQ
LgGheQaRnUi/wr4CMEfDFXuxoJGZSZOoPHzoRgaLLPIxAJSdYsiJvRmEFOml+wG4
DXZDjC5Ty3zfDBeWUA==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFqTCCA5GgAwIBAgIQczswBEhb2U14LnNLyaHcZjANBgkqhkiG9w0BAQ0FADBI
MQswCQYDVQQGEwJERTEVMBMGA1UEChMMRC1UcnVzdCBHbWJIMSIwIAYDVQQDExlE
LVRSVVNUIEJSIFJvb3QgQ0EgMiAyMDIzMB4XDTIzMDUwOTA4NTYzMVoXDTM4MDUw
OTA4NTYzMFowSDELMAkGA1UEBhMCREUxFTATBgNVBAoTDEQtVHJ1c3QgR21iSDEi
MCAGA1UEAxMZRC1UUlVTVCBCUiBSb290IENBIDIgMjAyMzCCAiIwDQYJKoZIhvcN
AQEBBQADggIPADCCAgoCggIBAK7/CVmRgApKaOYkP7in5Mg6CjoWzckjYaCTcfKr
i3OPoGdlYNJUa2NRb0kz4HIHE304zQaSBylSa053bATTlfrdTIzZXcFhfUvnKLNE
gXtRr90zsWh81k5M/itoucpmacTsXld/9w3HnDY25QdgrMBM6ghs7wZ8T1soegj8
k12b9py0i4a6Ibn08OhZWiihNIQaJZG2tY/vsvmA+vk9PBFy2OMvhnbFeSzBqZCT
Rphny4NqoFAjpzv2gTng7fC5v2Xx2Mt6++9zA84A9H3X4F07ZrjcjrqDy4d2A/wl
2ecjbwb9Z/Pg/4S8R7+1FhhGaRTMBffb00msa8yr5LULQyReS2tNZ9/WtT5PeB+U
cSTq3nD88ZP+npNa5JRal1QMNXtfbO4AHyTsA7oC9Xb0n9Sa7YUsOCIvx9gvdhFP
/Wxc6PWOJ4d/GUohR5AdeY0cW/jPSoXk7bNbjb7EZChdQcRurDhaTyN0dKkSw/bS
uREVMweR2Ds3OmMwBtHFIjYoYiMQ4EbMl6zWK11kJNXuHA7e+whadSr2Y23OC0K+
0bpwHJwh5Q8xaRfX/Aq03u2AnMuStIv13lmiWAmlY0cL4UEyNEHZmrHZqLAbWt4N
DfTisl01gLmB1IRpkQLLddCNxbU9CZEJjxShFHR5PtbJFR2kWVki3PaKRT08EtY+
XTIvAgMBAAGjgY4wgYswDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUZ5Dw1t61
GNVGKX5cq/ieCLxklRAwDgYDVR0PAQH/BAQDAgEGMEkGA1UdHwRCMEAwPqA8oDqG
OGh0dHA6Ly9jcmwuZC10cnVzdC5uZXQvY3JsL2QtdHJ1c3RfYnJfcm9vdF9jYV8y
XzIwMjMuY3JsMA0GCSqGSIb3DQEBDQUAA4ICAQA097N3U9swFrktpSHxQCF16+tI
FoE9c+CeJyrrd6kTpGoKWloUMz1oH4Guaf2Mn2VsNELZLdB/eBaxOqwjMa1ef67n
riv6uvw8l5VAk1/DLQOj7aRvU9f6QA4w9QAgLABMjDu0ox+2v5Eyq6+SmNMW5tTR
VFxDWy6u71cqqLRvpO8NVhTaIasgdp4D/Ca4nj8+AybmTNudX0KEPUUDAxxZiMrc
LmEkWqTqJwtzEr5SswrPMhfiHocaFpVIbVrg0M8JkiZmkdijYQ6qgYF/6FKC0ULn
4B0Y+qSFNueG4A3rvNTJ1jxD8V1Jbn6Bm2m1iWKPiFLY1/4nwSPFyysCu7Ff/vtD
hQNGvl3GyiEm/9cCnnRK3PgTFbGBVzbLZVzRHTF36SXDw7IyN9XxmAnkbWOACKsG
koHU6XCPpz+y7YaMgmo1yEJagtFSGkUPFaUA8JR7ZSdXOUPPfH/mvTWze/EZTN46
ls/pdu4D58JDUjxqgejBWoC9EV2Ta/vH5mQ/u2kc6d0li690yVRAysuTEwrt+2aS
Ecr1wPrYg1UDfNPFIkZ1cGt5SAYqgpq/5usWDiJFAbzdNpQ0qTUmiteXue4Icr80
knCDgKs4qllo3UCkGJCy89UDyibK79XH4I9TjvAA46jtn/mtd+ArY0+ew+43u3gJ
hJ65bvspmZDogNOfJA==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFgDCCA2igAwIBAgIUHBjYz+VTPyI1RlNUJDxsR9FcSpwwDQYJKoZIhvcNAQEM
BQAwWDELMAkGA1UEBhMCQ04xJTAjBgNVBAoTHFRydXN0QXNpYSBUZWNobm9sb2dp
ZXMsIEluYy4xIjAgBgNVBAMTGVRydXN0QXNpYSBUTFMgUlNBIFJvb3QgQ0EwHhcN
MjQwNTE1MDU0MTU3WhcNNDQwNTE1MDU0MTU2WjBYMQswCQYDVQQGEwJDTjElMCMG
A1UEChMcVHJ1c3RBc2lhIFRlY2hub2xvZ2llcywgSW5jLjEiMCAGA1UEAxMZVHJ1
c3RBc2lhIFRMUyBSU0EgUm9vdCBDQTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCC
AgoCggIBAMMWuBtqpERz5dZO9LnPWwvB0ZqB9WOwj0PBuwhaGnrhB3YmH49pVr7+
NmDQDIPNlOrnxS1cLwUWAp4KqC/lYCZUlviYQB2srp10Zy9U+5RjmOMmSoPGlbYJ
Q1DNDX3eRA5gEk9bNb2/mThtfWza4mhzH/kxpRkQcwUqwzIZheo0qt1CHjCNP561
HmHVb70AcnKtEj+qpklz8oYVlQwQX1Fkzv93uMltrOXVmPGZLmzjyUT5tUMnCE32
ft5EebuyjBza00tsLtbDeLdM1aTk2tyKjg7/D8OmYCYozza/+lcK7Fs/6TAWe8Tb
xNRkoDD75f0dcZLdKY9BWN4ArTr9PXwaqLEX8E40eFgl1oUh63kd0Nyrz2I8sMeX
i9bQn9P+PN7F4/w6g3CEIR0JwqH8uyghZVNgepBtljhb//HXeltt08lwSUq6HTrQ
UNoyIBnkiz/r1RYmNzz7dZ6wB3C4FGB33PYPXFIKvF1tjVEK2sUYyJtt3LCDs3+j
TnhMmCWr8n4uIF6CFabW2I+s5c0yhsj55NqJ4js+k8UTav/H9xj8Z7XvGCxUq0DT
bE3txci3OE9kxJRMT6DNrqXGJyV1J23G2pyOsAWZ1SgRxSHUuPzHlqtKZFlhaxP8
S8ySpg+kUb8OWJDZgoM5pl+z+m6Ss80zDoWo8SnTq1mt1tve1CuBAgMBAAGjQjBA
MA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFLgHkXlcBvRG/XtZylomkadFK/hT
MA4GA1UdDwEB/wQEAwIBBjANBgkqhkiG9w0BAQwFAAOCAgEAIZtqBSBdGBanEqT3
Rz/NyjuujsCCztxIJXgXbODgcMTWltnZ9r96nBO7U5WS/8+S4PPFJzVXqDuiGev4
iqME3mmL5Dw8veWv0BIb5Ylrc5tvJQJLkIKvQMKtuppgJFqBTQUYo+IzeXoLH5Pt
7DlK9RME7I10nYEKqG/odv6LTytpEoYKNDbdgptvT+Bz3Ul/KD7JO6NXBNiT2Twp
2xIQaOHEibgGIOcberyxk2GaGUARtWqFVwHxtlotJnMnlvm5P1vQiJ3koP26TpUJ
g3933FEFlJ0gcXax7PqJtZwuhfG5WyRasQmr2soaB82G39tp27RIGAAtvKLEiUUj
pQ7hRGU+isFqMB3iYPg6qocJQrmBktwliJiJ8Xw18WLK7nn4GS/+X/jbh87qqA8M
pugLoDzga5SYnH+tBuYc6kIQX+ImFTw3OffXvO645e8D7r0i+yiGNFjEWn9hongP
XvPKnbwbPKfILfanIhHKA9jnZwqKDss1jjQ52MjqjZ9k4DewbNfFj8GQYSbbJIwe
SsCI3zWQzj8C9GRh3sfIB5XeMhg6j6JCQCTl1jNdfK7vsU1P1FeQNWrcrgSXSYk0
ly4wBOeY99sLAZDBHwo/+ML+TvrbmnNzFrwFuHnYWa8G5z9nODmxfKuU4CkUpijy
323imttUQ/hHWKNddBWcwauwxzQ=
-----END CERTIFICATE-----";
        let cert = Certificate::from_pem(pem).unwrap();
        assert_eq!(cert.len(), 3)
    }
}

