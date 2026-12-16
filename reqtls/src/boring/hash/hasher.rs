use super::super::bindings::*;
use super::HashType;
use super::error::DigestError;
use crate::boring::BoringResExt;
use crate::ffi::c_struct_free;
use std::ffi::c_void;
use std::os::raw::c_int;
use std::ptr::null_mut;

unsafe extern "C" {
    fn Hasher_init(hasher: *mut Hasher) -> c_int;
    fn Hasher_free(hasher: *mut Hasher);
    fn Hasher_clone(old: *const Hasher, new: *mut Hasher) -> c_int;
}

c_struct_free!(Hasher, Hasher_free);
#[repr(C)]
pub struct Hasher {
    ctx: *mut c_void,
    hash_type: HashType,
    buf: [u8; 64],
    len: usize,
    updated: bool,
}

impl Hasher {
    pub const fn uninit() -> Hasher {
        Hasher {
            ctx: null_mut(),
            hash_type: HashType::Sha256,
            buf: [0; 64],
            len: 0,
            updated: true,
        }
    }
    pub fn new(sha: HashType) -> Result<Hasher, DigestError> {
        let mut hasher = Hasher::uninit();
        hasher.init(sha)?;
        Ok(hasher)
    }

    pub fn init(&mut self, sha: HashType) -> Result<(), DigestError> {
        self.hash_type = sha;
        unsafe { Hasher_init(self) }.ok(DigestError::InitHasherError)
    }


    pub fn update(&mut self, buf: impl AsRef<[u8]>) -> Result<(), DigestError> {
        debug_assert!(!self.ctx.is_null());
        self.updated = true;
        unsafe {
            EVP_DigestUpdate(self.ctx, buf.as_ref().as_ptr() as *const _, buf.as_ref().len())
        }.ok(DigestError::DigestUpdateError)
    }

    pub fn try_clone(&self) -> Result<Hasher, DigestError> {
        let mut new = Hasher::uninit();
        new.hash_type = self.hash_type;
        unsafe { Hasher_clone(self, &mut new) }.ok(DigestError::HasherCloneFail)?;
        Ok(new)
    }

    pub fn current_hash(&mut self) -> Result<&[u8], DigestError> {
        debug_assert!(!self.ctx.is_null());
        let mut hasher = self.try_clone()?;
        self.len = hasher.current_hash_extract(&mut self.buf)?;
        self.updated = true;
        Ok(&self.buf[..self.len])
    }

    pub fn current_hash_extract(&mut self, buf: &mut [u8]) -> Result<usize, DigestError> {
        let hasher = self.try_clone()?;
        hasher.finalize_extract(buf)
    }

    pub fn finalize_extract(self, buf: &mut [u8]) -> Result<usize, DigestError> {
        debug_assert!(!self.ctx.is_null());
        let mut len = 0;
        unsafe { EVP_DigestFinal_ex(self.ctx, buf.as_mut_ptr(), &mut len) }.ok(DigestError::DigestFinalError)?;
        Ok(len as usize)
    }

    pub fn finalize(mut self) -> Result<Vec<u8>, DigestError> {
        debug_assert!(!self.ctx.is_null());
        let mut len = 0;
        unsafe { EVP_DigestFinal_ex(self.ctx, self.buf.as_mut_ptr(), &mut len) }.ok(DigestError::DigestFinalError)?;
        Ok(self.buf[..len as usize].to_vec())
    }

    pub const fn hash_type(&self) -> HashType {
        self.hash_type
    }

    pub const fn hash_size(&self) -> usize {
        self.hash_type.hash_size()
    }

    pub const fn initialed(&self) -> bool {
        !self.ctx.is_null()
    }
}

#[cfg(test)]
mod tests {
    use crate::boring::HashType;
    use crate::boring::hash::hasher::Hasher;

    #[test]
    fn test_hasher() {
        let mut hasher = Hasher::new(HashType::Sha256).unwrap();
        hasher.update(b"hello world").unwrap();
        assert_eq!(hasher.finalize().unwrap(), [185, 77, 39, 185, 147, 77, 62, 8, 165, 46, 82, 215, 218, 125, 171, 250, 196, 132, 239, 227, 122, 83, 128, 238, 144, 136, 247, 172, 226, 239, 205, 233]);
        assert_eq!(super::super::sha256("hello world").unwrap(), [185, 77, 39, 185, 147, 77, 62, 8, 165, 46, 82, 215, 218, 125, 171, 250, 196, 132, 239, 227, 122, 83, 128, 238, 144, 136, 247, 172, 226, 239, 205, 233]);


        let mut hash_md5 = Hasher::new(HashType::MD5).unwrap();
        hash_md5.update(b"hello world").unwrap();
        assert_eq!(hash_md5.finalize().unwrap(), [94, 182, 59, 187, 224, 30, 238, 208, 147, 203, 34, 187, 143, 90, 205, 195]);
        assert_eq!(super::super::md5("hello world").unwrap(), [94, 182, 59, 187, 224, 30, 238, 208, 147, 203, 34, 187, 143, 90, 205, 195]);
    }

    #[test]
    fn test_current_clone() {
        let mut hasher = Hasher::new(HashType::Sha256).unwrap();
        hasher.update((0..10).collect::<Vec<u8>>()).unwrap();
        let res = hasher.current_hash().unwrap();
        assert_eq!(res, [31, 130, 90, 162, 240, 2, 14, 247, 207, 145, 223, 163, 13, 164, 102, 141, 121, 28, 93, 72, 36, 252, 142, 65, 53, 75, 137, 236, 5, 121, 90, 179]);
        let hasher = hasher.try_clone().unwrap();
        assert_eq!(hasher.finalize().unwrap(), [31, 130, 90, 162, 240, 2, 14, 247, 207, 145, 223, 163, 13, 164, 102, 141, 121, 28, 93, 72, 36, 252, 142, 65, 53, 75, 137, 236, 5, 121, 90, 179]);
    }
}