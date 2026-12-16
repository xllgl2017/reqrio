use crate::boring::bindings::*;
use crate::boring::BoringResExt;
use crate::ffi::c_struct_free;
use crate::{DigestError, REVERSED};
#[cfg(debug_assertions)]
use std::fmt::{Debug, Formatter};
use std::os::raw::{c_int, c_void};
use std::ptr::null_mut;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignatureAlgorithm(u16);

impl SignatureAlgorithm {
    pub const fn new(v: u16) -> SignatureAlgorithm { SignatureAlgorithm(v) }

    pub const fn into_inner(self) -> u16 { self.0 }

    pub const fn inner(&self) -> u16 { self.0 }

    fn evp_md(&self) -> *const EVP_MD {
        match *self {
            SignatureAlgorithm::RSA_PSS_RSAE_SHA256 => unsafe { EVP_sha256() }
            SignatureAlgorithm::RSA_PSS_RSAE_SHA384 => unsafe { EVP_sha384() }
            SignatureAlgorithm::RSA_PSS_RSAE_SHA512 => unsafe { EVP_sha512() }
            SignatureAlgorithm::ECDSA_SECP256R1_SHA256 => unsafe { EVP_sha256() }
            SignatureAlgorithm::ECDSA_SECP384R1_SHA384 => unsafe { EVP_sha384() }
            SignatureAlgorithm::ECDSA_SECP521R1_SHA512 => unsafe { EVP_sha512() }
            SignatureAlgorithm::RSA_PKCS1_SHA1 => unsafe { EVP_sha1() }
            SignatureAlgorithm::RSA_PKCS1_SHA256 => unsafe { EVP_sha256() },
            SignatureAlgorithm::RSA_PKCS1_SHA384 => unsafe { EVP_sha384() }
            SignatureAlgorithm::RSA_PKCS1_SHA512 => unsafe { EVP_sha512() }
            SignatureAlgorithm::ECC_SM2_ASN1 => unsafe { EVP_sm3() }
            _ => null_mut(),
        }
    }

    pub fn is_reversed(&self) -> bool {
        REVERSED.contains(&self.0)
    }

    const fn padding(&self) -> i32 {
        match *self {
            SignatureAlgorithm::RSA_PSS_RSAE_SHA256 |
            SignatureAlgorithm::RSA_PSS_RSAE_SHA384 |
            SignatureAlgorithm::RSA_PSS_RSAE_SHA512 => RSA_PKCS1_PSS_PADDING,
            SignatureAlgorithm::RSA_PKCS1_SHA256 |
            SignatureAlgorithm::RSA_PKCS1_SHA384 |
            SignatureAlgorithm::RSA_PKCS1_SHA512 |
            SignatureAlgorithm::RSA_PKCS1_SHA1 => RSA_PKCS1_PADDING,
            _ => 0,
        }
    }

    fn is_rsa(&self) -> bool {
        self.spec().to_lowercase().starts_with("rsa")
    }


    const fn salt_len(&self) -> i32 {
        match *self {
            SignatureAlgorithm::RSA_PSS_RSAE_SHA256 => 32,
            SignatureAlgorithm::RSA_PSS_RSAE_SHA384 => 48,
            SignatureAlgorithm::RSA_PSS_RSAE_SHA512 => 64,
            _ => 0,
        }
    }

    pub const fn max_sign_len(&self) -> usize {
        match *self {
            SignatureAlgorithm::RSA_PKCS1_SHA1 |
            SignatureAlgorithm::RSA_PKCS1_SHA256 |
            SignatureAlgorithm::RSA_PKCS1_SHA384 |
            SignatureAlgorithm::RSA_PKCS1_SHA512 |
            SignatureAlgorithm::RSA_PSS_RSAE_SHA256 |
            SignatureAlgorithm::RSA_PSS_RSAE_SHA384 |
            SignatureAlgorithm::RSA_PSS_RSAE_SHA512 |
            SignatureAlgorithm::RSA_PSS_PSS_SHA256 |
            SignatureAlgorithm::RSA_PSS_PSS_SHA384 |
            SignatureAlgorithm::RSA_PSS_PSS_SHA512 => 512,
            SignatureAlgorithm::ECDSA_SHA1 |
            SignatureAlgorithm::ECDSA_SECP256R1_SHA256 |
            SignatureAlgorithm::ECDSA_SECP384R1_SHA384 |
            SignatureAlgorithm::ECDSA_SECP521R1_SHA512 => 132,
            SignatureAlgorithm::MLDSA44 => 2420,
            SignatureAlgorithm::MLDSA65 => 3293,
            SignatureAlgorithm::MLDSA87 => 4595,
            _ => unreachable!()
        }
    }
}

impl SignatureAlgorithm {
    pub const RSA_PKCS1_SHA1: SignatureAlgorithm = SignatureAlgorithm::new(0x0201);
    pub const RSA_PKCS1_SHA256: SignatureAlgorithm = SignatureAlgorithm::new(0x0401);
    pub const RSA_PKCS1_SHA384: SignatureAlgorithm = SignatureAlgorithm::new(0x0501);
    pub const RSA_PKCS1_SHA512: SignatureAlgorithm = SignatureAlgorithm::new(0x0601);
    pub const RSA_PSS_RSAE_SHA256: SignatureAlgorithm = SignatureAlgorithm::new(0x0804);
    pub const RSA_PSS_RSAE_SHA384: SignatureAlgorithm = SignatureAlgorithm::new(0x0805);
    pub const RSA_PSS_RSAE_SHA512: SignatureAlgorithm = SignatureAlgorithm::new(0x0806);
    pub const RSA_PSS_PSS_SHA256: SignatureAlgorithm = SignatureAlgorithm::new(0x0809);
    pub const RSA_PSS_PSS_SHA384: SignatureAlgorithm = SignatureAlgorithm::new(0x080a);
    pub const RSA_PSS_PSS_SHA512: SignatureAlgorithm = SignatureAlgorithm::new(0x080b);
    pub const ED25519: SignatureAlgorithm = SignatureAlgorithm::new(0x0807);
    pub const ED448: SignatureAlgorithm = SignatureAlgorithm::new(0x0808);
    pub const MLDSA44: SignatureAlgorithm = SignatureAlgorithm::new(0x0904);
    pub const MLDSA65: SignatureAlgorithm = SignatureAlgorithm::new(0x0905);
    pub const MLDSA87: SignatureAlgorithm = SignatureAlgorithm::new(0x0906);
    pub const ECDSA_SHA1: SignatureAlgorithm = SignatureAlgorithm::new(0x0203);
    pub const ECDSA_SECP256R1_SHA256: SignatureAlgorithm = SignatureAlgorithm::new(0x0403);
    pub const ECDSA_SECP384R1_SHA384: SignatureAlgorithm = SignatureAlgorithm::new(0x0503);
    pub const ECDSA_SECP521R1_SHA512: SignatureAlgorithm = SignatureAlgorithm::new(0x0603);
    pub const SHA1_DSA: SignatureAlgorithm = SignatureAlgorithm::new(0x0202);
    pub const SHA224_RSA: SignatureAlgorithm = SignatureAlgorithm::new(0x0301);
    pub const SHA224_DSA: SignatureAlgorithm = SignatureAlgorithm::new(0x0302);
    pub const SHA224_ECDSA: SignatureAlgorithm = SignatureAlgorithm::new(0x0303);
    pub const SHA256_DSA: SignatureAlgorithm = SignatureAlgorithm::new(0x0402);
    pub const SHA384_DSA: SignatureAlgorithm = SignatureAlgorithm::new(0x0502);
    pub const SHA512_DSA: SignatureAlgorithm = SignatureAlgorithm::new(0x0602);
    pub const SM2SIG_SM3: SignatureAlgorithm = SignatureAlgorithm::new(0x0708);
    pub const ECC_SM2_ASN1: SignatureAlgorithm = SignatureAlgorithm::new(0xFFFF);

    pub const ALL: [SignatureAlgorithm; 26] = [
        SignatureAlgorithm::RSA_PKCS1_SHA1,
        SignatureAlgorithm::RSA_PKCS1_SHA256,
        SignatureAlgorithm::RSA_PKCS1_SHA384,
        SignatureAlgorithm::RSA_PKCS1_SHA512,
        SignatureAlgorithm::RSA_PSS_RSAE_SHA256,
        SignatureAlgorithm::RSA_PSS_RSAE_SHA384,
        SignatureAlgorithm::RSA_PSS_RSAE_SHA512,
        SignatureAlgorithm::ED25519,
        SignatureAlgorithm::ED448,
        SignatureAlgorithm::RSA_PSS_PSS_SHA256,
        SignatureAlgorithm::RSA_PSS_PSS_SHA384,
        SignatureAlgorithm::RSA_PSS_PSS_SHA512,
        SignatureAlgorithm::ECDSA_SHA1,
        SignatureAlgorithm::ECDSA_SECP256R1_SHA256,
        SignatureAlgorithm::ECDSA_SECP384R1_SHA384,
        SignatureAlgorithm::ECDSA_SECP521R1_SHA512,
        SignatureAlgorithm::SHA1_DSA,
        SignatureAlgorithm::SHA224_RSA,
        SignatureAlgorithm::SHA224_DSA,
        SignatureAlgorithm::SHA224_ECDSA,
        SignatureAlgorithm::SHA256_DSA,
        SignatureAlgorithm::SHA384_DSA,
        SignatureAlgorithm::SHA512_DSA,
        SignatureAlgorithm::MLDSA44,
        SignatureAlgorithm::MLDSA65,
        SignatureAlgorithm::MLDSA87,
    ];
    pub const fn spec(&self) -> &'static str {
        match *self {
            SignatureAlgorithm::RSA_PKCS1_SHA1 => "RSA_PKCS1_SHA1",
            SignatureAlgorithm::RSA_PKCS1_SHA256 => "RSA_PKCS1_SHA256",
            SignatureAlgorithm::RSA_PKCS1_SHA384 => "RSA_PKCS1_SHA384",
            SignatureAlgorithm::RSA_PKCS1_SHA512 => "RSA_PKCS1_SHA512",
            SignatureAlgorithm::RSA_PSS_RSAE_SHA256 => "RSA_PSS_RSAE_SHA256",
            SignatureAlgorithm::RSA_PSS_RSAE_SHA384 => "RSA_PSS_RSAE_SHA384",
            SignatureAlgorithm::RSA_PSS_RSAE_SHA512 => "RSA_PSS_RSAE_SHA512",
            SignatureAlgorithm::RSA_PSS_PSS_SHA256 => "RSA_PSS_PSS_SHA256",
            SignatureAlgorithm::RSA_PSS_PSS_SHA384 => "RSA_PSS_PSS_SHA384",
            SignatureAlgorithm::RSA_PSS_PSS_SHA512 => "RSA_PSS_PSS_SHA512",
            SignatureAlgorithm::ED25519 => "ED25519",
            SignatureAlgorithm::ED448 => "ED448",
            SignatureAlgorithm::ECDSA_SHA1 => "ECDSA_SHA1",
            SignatureAlgorithm::ECDSA_SECP256R1_SHA256 => "ECDSA_SECP256R1_SHA256",
            SignatureAlgorithm::ECDSA_SECP384R1_SHA384 => "ECDSA_SECP384R1_SHA384",
            SignatureAlgorithm::ECDSA_SECP521R1_SHA512 => "ECDSA_SECP521R1_SHA512",
            SignatureAlgorithm::SHA1_DSA => "SHA1_DSA",
            SignatureAlgorithm::SHA224_RSA => "SHA224_RSA",
            SignatureAlgorithm::SHA224_DSA => "SHA224_DSA",
            SignatureAlgorithm::SHA224_ECDSA => "SHA224_ECDSA",
            SignatureAlgorithm::SHA256_DSA => "SHA256_DSA",
            SignatureAlgorithm::SHA384_DSA => "SHA384_DSA",
            SignatureAlgorithm::SHA512_DSA => "SHA512_DSA",
            SignatureAlgorithm::ECC_SM2_ASN1 => "ECC_SM2_ASN1",
            SignatureAlgorithm::MLDSA44 => "MLDSA44",
            SignatureAlgorithm::MLDSA65 => "MLDSA65",
            SignatureAlgorithm::MLDSA87 => "MLDSA87",
            _ => "Reserved"
        }
    }
}

#[cfg(debug_assertions)]
impl Debug for SignatureAlgorithm {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}(0x{:04x})", self.spec(), self.0)
    }
}

unsafe extern "C" {
    fn AlgoSigner_init(signer: *mut AlgoSigner, key: *const u8, key_len: usize) -> c_int;
    fn AlgoSigner_free(signer: *mut AlgoSigner);
    fn AlgoSigner_update(signer: *mut AlgoSigner, data: *const u8, len: usize) -> c_int;
    fn AlgoSigner_final(signer: *mut AlgoSigner, data: *mut u8, len: &mut usize) -> c_int;
    fn AlgoSigner_sign(
        signer: *mut AlgoSigner,
        msg: *const u8,
        msg_len: usize,
        context: *const u8,
        context_len: usize,
        out_sig: *mut u8,
        out_sig_len: *mut usize,
    ) -> c_int;
    fn AlgoSigner_verify(
        signer: *mut AlgoSigner,
        msg: *const u8,
        msg_len: usize,
        context: *const u8,
        context_len: usize,
        sig: *const u8,
        sig_len: usize,
    ) -> c_int;
}

c_struct_free!(AlgoSigner, AlgoSigner_free);
#[repr(C)]
pub struct AlgoSigner {
    md_ctx: *mut c_void,
    ///0-sign,1-verify
    enc: c_int,
    evp_md: *const EVP_MD,
    padding: i32,
    salt_len: i32,
    rsa: bool,
    algorithm: SignatureAlgorithm,
}

impl AlgoSigner {
    pub fn uninit() -> Self {
        AlgoSigner {
            md_ctx: null_mut(),
            enc: 0,
            evp_md: null_mut(),
            padding: 0,
            salt_len: 0,
            rsa: false,
            algorithm: SignatureAlgorithm(0),
        }
    }

    pub(crate) fn new(key: &[u8], algorithm: SignatureAlgorithm, enc: i32) -> Result<AlgoSigner, DigestError> {
        let mut signer = AlgoSigner {
            md_ctx: null_mut(),
            enc,
            evp_md: algorithm.evp_md(),
            padding: algorithm.padding(),
            salt_len: algorithm.salt_len(),
            rsa: algorithm.is_rsa(),
            algorithm,
        };
        unsafe {
            AlgoSigner_init(&mut signer, key.as_ptr(), key.len())
        }.ok(DigestError::InitDigestError)?;
        Ok(signer)
    }

    #[inline]
    pub fn update(&mut self, data: impl AsRef<[u8]>) -> Result<(), DigestError> {
        let data = data.as_ref();
        unsafe {
            AlgoSigner_update(self, data.as_ptr(), data.len())
        }.ok(DigestError::DigestSignError)
    }

    #[inline]
    pub fn verify_final(&mut self, sign: impl AsRef<[u8]>) -> Result<(), DigestError> {
        let sign = sign.as_ref();
        unsafe {
            AlgoSigner_final(self, sign.as_ptr().cast_mut(), &mut sign.len())
        }.ok(DigestError::DigestVerifyError)
    }

    pub fn sign_extract(&mut self, msg: &[u8], context: &[u8], out: &mut [u8]) -> Result<usize, DigestError> {
        let mut len = 0;
        unsafe {
            AlgoSigner_sign(
                self,
                msg.as_ptr(),
                msg.len(),
                context.as_ptr(),
                context.len(),
                out.as_mut_ptr(),
                &mut len,
            )
        }.ok(DigestError::DigestSignError)?;
        Ok(len)
    }

    pub fn verify(&mut self, msg: &[u8], context: &[u8], sig: &[u8]) -> Result<(), DigestError> {
        unsafe {
            AlgoSigner_verify(
                self,
                msg.as_ptr(),
                msg.len(),
                context.as_ptr(),
                context.len(),
                sig.as_ptr(),
                sig.len(),
            )
        }.ok(DigestError::DigestVerifyError)
    }

    pub(crate) fn sign(key: &[u8], algorithm: SignatureAlgorithm, data: &[u8]) -> Result<Vec<u8>, DigestError> {
        let mut signer = AlgoSigner::new(key, algorithm, 1)?;
        signer.update(data)?;
        signer.sign_final()
    }

    pub fn sign_final(&mut self) -> Result<Vec<u8>, DigestError> {
        let mut len = 512;
        let mut out = vec![0; len];
        unsafe {
            AlgoSigner_final(self, out.as_mut_ptr(), &mut len)
        }.ok(DigestError::DigestSignError)?;
        out.truncate(len);
        Ok(out)
    }

    pub fn is_inited(&self) -> bool {
        self.algorithm.0 != 0
    }
}

#[cfg(test)]
mod tests {
    use crate::boring::certificate::{Certificate, ROOT_STORES};
    use crate::{AlgoSigner, SignatureAlgorithm};
    use std::{fs, mem};

    #[test]
    fn test_sign() {
        let cert = include_str!("../../../data/certs/www.bing.com.pem");
        let mut cert = Certificate::from_pem(cert).unwrap();
        ROOT_STORES.verify_cert(&mut cert, &[], "www.bing.com").unwrap();

        let sign_data = [32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 84, 76, 83, 32, 49, 46, 51, 44, 32, 115, 101, 114, 118, 101, 114, 32, 67, 101, 114, 116, 105, 102, 105, 99, 97, 116, 101, 86, 101, 114, 105, 102, 121, 0, 228, 108, 89, 30, 10, 20, 30, 210, 236, 32, 193, 54, 153, 237, 70, 29, 180, 105, 130, 182, 9, 218, 124, 199, 31, 199, 114, 215, 126, 59, 75, 12, 28, 110, 3, 90, 149, 100, 238, 198, 132, 93, 254, 191, 141, 132, 108, 252];
        let sign = hex::decode("2bc628b1e50de0ad6ba33a3a4d758eec8377f8e86c9cf3d2eb6a8e965bb31666662d54f57b657a4f282e56469fcef3c4d711f261bc92b4356763f8f5b221512955ea66408eeb9be06c9863f8991ffc7a0ab97d1e8c3d2000941af32d06ef4ab18b593558a4be18c7baee807b8a8eb261b3001c07838ef6efe9ebaff0398ff86458551f45295adab38052e95e2ed5e3d435afcac41a38de68d0633b6c0c2aaabeacd8fd23630404a4407be2417df655c725321a2a231ef2700289bd2983ad0a6fe75c8dd6bcb07a55abbe2e0ef4aa695c1215df1b1451f1c7528a4b3596ebc055cdf2ca5994de33d7a3c33f591bc0b0e7e6feb603dce15f66577e8983abbc46a3").unwrap();
        let cert = "30820e1a30820c02a0030201020213430003a5985b1d66d63b2b202700000003a598300d06092a864886f70d01010c05003057310b3009060355040613025553311e301c060355040a13154d6963726f736f667420436f72706f726174696f6e312830260603550403131f4d6963726f736f667420544c5320473220525341204341204f435350203034301e170d3236303230323139313334345a170d3236303830313139313334345a3063310b3009060355040613025553310b30090603550408130257413110300e060355040713075265646d6f6e64311e301c060355040a13154d6963726f736f667420436f72706f726174696f6e311530130603550403130c7777772e62696e672e636f6d30820122300d06092a864886f70d01010105000382010f003082010a0282010100ba9f82f55d068058e5e7b31748607877e025681708129f2ab62139ba0c499d7733182fb3de60eefe8f9bb4b6d908f1bbb77f2f0a089caaf698d02f15c40d80b0c362b7c303fac7026fc1309705394b2cec12a0c5fdfebd77ae292b03b32e214ea572890a306f43c92595af8259156fae522e39e6504bb03b94c424d7ad218c626a0b38cb398dfd80ae82f284b7859e231c5352b55b880a06f763bbea70b797feb292692c9729bd2f608f5bd3c5c11d0f38ea17d80457a5845409b38c40ec56fcd0df28267fe8ab3f76be264252d3038cf61b2551db6dcfd99032e4ff76462c6fb408165cf851a4775e0046b1893124fe4e34842996614f1c82b88d0c246c52910203010001a38209d1308209cd3082017b060a2b06010401d6790204020482016b048201670165007500d76d7d10d1a7f577c2c7e95fd700bff982c9335a65e1d0b3017317c0c8c569770000019c1fcfac6e000004030046304402206da84d4b12f6df53f17193c5ef32bf8e35c07126ba7ffb7a4b58e775cb71c17a022044558592a9c1c0bcba8022957226b225d8da5cbe3fcd449335bdde9150aa01c7007500c2317e574519a345ee7f38deb29041ebc7c2215a22bf7fd5b5ad769ad90e52cd0000019c1fcfac78000004030046304402202fe0288452d45e426bbcddac6242de4504614916b96537274189547dc0a3902c022003b6cc523e15b5b250aadb7143c9bd7c2e042270478b0ce9ff0bafcf2cdd0e26007500c8a3c47fc7b3adb9356b013f6a7a126de33a4e43a5c646f997ad3975991dcf9a0000019c1fcfaca7000004030046304402206f683a1e5bb5222ade44461cfa69044d6d8178b4f3afcfca3f977da8e51af04d02200bbe45aa346f25081345f4b96cd9f290127fe43aef360d196be72ff616d3d61b301b06092b060104018237150a040e300c300a06082b06010505070301303c06092b0601040182371507042f302d06252b060104018237150887bdd71b81e7eb4682819d2e8ed00c87f0da1d5d83e9c36782b4a34c0201640201203082010b06082b060105050701010481fe3081fb306106082b060105050730028655687474703a2f2f7777772e6d6963726f736f66742e636f6d2f706b696f70732f63657274732f4d6963726f736f6674253230544c53253230473225323052534125323043412532304f43535025323030342e637274306706082b06010505073002865b687474703a2f2f6361697373756572732e6d6963726f736f66742e636f6d2f706b696f70732f63657274732f4d6963726f736f6674253230544c53253230473225323052534125323043412532304f43535025323030342e637274302d06082b060105050730018621687474703a2f2f6f6e656f6373702e6d6963726f736f66742e636f6d2f6f637370301d0603551d0e0416041451bafc0929e76e443d5eafa1e5bcad03b574b784300e0603551d0f0101ff0404030205a0308205110603551d11048205083082050482132a2e706c6174666f726d2e62696e672e636f6d820a2a2e62696e672e636f6d820862696e672e636f6d821669656f6e6c696e652e6d6963726f736f66742e636f6d82132a2e77696e646f77737365617263682e636f6d8219636e2e69656f6e6c696e652e6d6963726f736f66742e636f6d82112a2e6f726967696e2e62696e672e636f6d820d2a2e6d6d2e62696e672e6e6574820e2a2e6170692e62696e672e636f6d820d2a2e636e2e62696e672e6e6574820d2a2e636e2e62696e672e636f6d821073736c2d6170692e62696e672e636f6d821073736c2d6170692e62696e672e6e6574820e2a2e6170692e62696e672e6e6574820e2a2e62696e67617069732e636f6d820f62696e6773616e64626f782e636f6d8216666565646261636b2e6d6963726f736f66742e636f6d821b696e736572746d656469612e62696e672e6f66666963652e6e6574820e722e6261742e62696e672e636f6d82102a2e722e6261742e62696e672e636f6d820f2a2e646963742e62696e672e636f6d820e2a2e73736c2e62696e672e636f6d82102a2e61707065782e62696e672e636f6d82162a2e706c6174666f726d2e636e2e62696e672e636f6d820d77702e6d2e62696e672e636f6d820c2a2e6d2e62696e672e636f6d820f676c6f62616c2e62696e672e636f6d821177696e646f77737365617263682e636f6d820e7365617263682e6d736e2e636f6d82112a2e62696e6773616e64626f782e636f6d82192a2e6170692e74696c65732e646974752e6c6976652e636f6d82182a2e74302e74696c65732e646974752e6c6976652e636f6d82182a2e74312e74696c65732e646974752e6c6976652e636f6d82182a2e74322e74696c65732e646974752e6c6976652e636f6d82182a2e74332e74696c65732e646974752e6c6976652e636f6d820b33642e6c6976652e636f6d82136170692e7365617263682e6c6976652e636f6d8214626574612e7365617263682e6c6976652e636f6d8215636e7765622e7365617263682e6c6976652e636f6d820d646974752e6c6976652e636f6d821166617265636173742e6c6976652e636f6d820e696d6167652e6c6976652e636f6d820f696d616765732e6c6976652e636f6d82116c6f63616c2e6c6976652e636f6d2e617582146c6f63616c7365617263682e6c6976652e636f6d82146c7334642e7365617263682e6c6976652e636f6d820d6d61696c2e6c6976652e636f6d82116d6170696e6469612e6c6976652e636f6d820e6c6f63616c2e6c6976652e636f6d820d6d6170732e6c6976652e636f6d82106d6170732e6c6976652e636f6d2e6175820f6d696e6469612e6c6976652e636f6d820d6e6577732e6c6976652e636f6d821c6f726967696e2e636e7765622e7365617263682e6c6976652e636f6d8216707265766965772e6c6f63616c2e6c6976652e636f6d820f7365617263682e6c6976652e636f6d8212746573742e6d6170732e6c6976652e636f6d820e766964656f2e6c6976652e636f6d820f766964656f732e6c6976652e636f6d82157669727475616c65617274682e6c6976652e636f6d820c7761702e6c6976652e636f6d82127765626d61737465722e6c6976652e636f6d82157777772e6c6f63616c2e6c6976652e636f6d2e617582147777772e6d6170732e6c6976652e636f6d2e617582137765626d6173746572732e6c6976652e636f6d821865636e2e6465762e7669727475616c65617274682e6e6574820c7777772e62696e672e636f6d300c0603551d130101ff040230003081f10603551d1f0481e93081e63081e3a081e0a081dd866c687474703a2f2f7777772e6d6963726f736f66742e636f6d2f706b696f70732f63726c2f706172746974696f6e2f4d6963726f736f6674253230544c53253230473225323052534125323043412532304f43535025323030345f506172746974696f6e30303035332e63726c866d687474703a2f2f63726c322e6d6963726f736f66742e636f6d2f706b696f70732f63726c2f706172746974696f6e2f4d6963726f736f6674253230544c53253230473225323052534125323043412532304f43535025323030345f506172746974696f6e30303035332e63726c30660603551d20045f305d3008060667810c0102023051060c2b0601040182374c837d01013041303f06082b060105050702011633687474703a2f2f7777772e6d6963726f736f66742e636f6d2f706b696f70732f446f63732f5265706f7369746f72792e68746d301f0603551d23041830168014540cbcec18f77df103e284be34644467cf751f6530130603551d25040c300a06082b06010505070301300d06092a864886f70d01010c0500038202010039291b8c425b3e4e2cf124f6ffc35ae1f8b087ca96ecf0d12e890bf34ef361bd4a05a3eecc144b1b6a9dd1e243134c32fea8e9ab5f8ba4a34a4a21a558065a794ccf57e82829e1805d9c88d32dd22a50cfeb7f95a809f2cb475a8e5bcd86a9b4254c811e9d58308bf86481e305c522141ce03ebcb6ecc6abc53842ac603b8867423b986852b8b62950efcefcedaa893676789043e2bbd77950c45aeb17ae1643439036fc0f4b6b773904c43791f36901a393e9d94ef1fe86585792670f5686ee049244a1223b64bb0987c0593114711224cf90bb1ec78dc915179462a1fb3406d5571c60d65b195d083da5b3394ddbd650a00b11133ca30a5cc34df7870aa224e0817b7a71edea7330d4e5c6b96b7ec55502678ab836ddbf99279672fd3640b23495d39a399cfd6bf73e4e84123066c3d413d21f3cfa9cbc7a98e8a6e6353e6910ba093f7423dd774b2dc421accafa72f92f23ee7163435ecbaa64f63d1ff0f0ca9afc4065cfed6b7e6d2948f7329ac2f868c0388e94955672a946251501423eb744532dec346dd9ceca58b28560917a32960b0a288390dcafc6f954cc604be72ee33c40c7b3e6b93072e14afebed845e25c2a71011f49f499b5a8b1297ac81b0f169c72f4f4c5f60b9fe39d58fd911a3a434cf4958b54db69f8a5447010f057e43e7115a251d7f7d30bcf80aa21a7063daf2e449c1e669278ad64ab0dc0902e";
        let cert = hex::decode(cert).unwrap();
        fs::write("1.der", &cert).unwrap();
        let cert = Certificate::from_der(cert).unwrap();
        let mut signer = AlgoSigner::new(cert.pubkey().unwrap().as_slice(), SignatureAlgorithm::RSA_PSS_RSAE_SHA256, 0).unwrap();
        assert!(signer.update(sign_data).is_ok());
        assert!(signer.verify_final(&sign).is_ok());
        let mut signer = AlgoSigner::new(cert.pubkey().unwrap().as_slice(), SignatureAlgorithm::RSA_PSS_RSAE_SHA256, 0).unwrap();
        assert!(signer.verify(&sign_data, &[], &sign).is_ok());
    }

    #[test]
    fn test_algo_signer_struct() {
        assert_eq!(size_of::<AlgoSigner>(), 40);
        assert_eq!(align_of::<AlgoSigner>(), 8);
        assert_eq!(mem::offset_of!(AlgoSigner, md_ctx), 0);
        assert_eq!(mem::offset_of!(AlgoSigner, enc), 8);
        assert_eq!(mem::offset_of!(AlgoSigner, evp_md), 16);
        assert_eq!(mem::offset_of!(AlgoSigner, padding), 24);
        assert_eq!(mem::offset_of!(AlgoSigner, salt_len), 28);
        assert_eq!(mem::offset_of!(AlgoSigner, rsa), 32);
        assert_eq!(mem::offset_of!(AlgoSigner, algorithm), 34);
    }

    #[test]
    fn test_mldsa() {
        let key = [48, 130, 10, 50, 48, 11, 6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 19, 3, 130, 10, 33, 0, 82, 126, 172, 94, 101, 205, 238, 148, 165, 197, 206, 227, 130, 17, 84, 76, 234, 52, 199, 52, 39, 45, 76, 100, 143, 32, 59, 207, 45, 40, 220, 40, 192, 158, 25, 6, 14, 23, 5, 149, 127, 59, 127, 192, 219, 176, 112, 52, 19, 34, 4, 244, 120, 55, 155, 27, 188, 80, 243, 39, 86, 92, 18, 88, 101, 123, 178, 75, 25, 12, 77, 51, 190, 238, 5, 0, 121, 91, 128, 30, 131, 145, 33, 77, 180, 75, 165, 26, 180, 227, 10, 212, 20, 138, 126, 231, 28, 161, 49, 103, 88, 185, 207, 177, 139, 173, 34, 95, 221, 132, 9, 165, 2, 145, 27, 113, 193, 180, 187, 155, 234, 4, 70, 57, 102, 231, 241, 106, 52, 233, 66, 200, 190, 226, 71, 151, 208, 249, 49, 89, 195, 79, 135, 191, 80, 78, 131, 242, 118, 241, 171, 188, 244, 33, 243, 53, 169, 211, 34, 108, 59, 169, 166, 155, 129, 59, 226, 43, 179, 155, 183, 73, 197, 191, 198, 23, 81, 211, 199, 213, 227, 195, 135, 172, 236, 87, 37, 77, 225, 160, 237, 100, 99, 238, 90, 70, 172, 249, 46, 29, 118, 211, 51, 98, 153, 47, 197, 203, 238, 147, 221, 84, 144, 90, 33, 227, 103, 250, 95, 1, 10, 237, 79, 237, 76, 255, 1, 194, 186, 91, 144, 118, 64, 12, 137, 254, 214, 61, 129, 39, 34, 74, 88, 126, 20, 9, 143, 130, 237, 113, 253, 32, 105, 64, 13, 214, 14, 84, 47, 191, 105, 131, 191, 157, 99, 176, 75, 157, 108, 86, 131, 243, 22, 77, 161, 168, 161, 222, 48, 229, 42, 124, 243, 63, 2, 95, 30, 103, 235, 223, 231, 229, 173, 193, 132, 236, 149, 1, 245, 87, 71, 14, 225, 199, 6, 79, 195, 194, 57, 241, 223, 38, 109, 16, 215, 143, 170, 181, 193, 253, 74, 14, 98, 227, 229, 60, 152, 48, 4, 255, 239, 68, 19, 144, 173, 111, 238, 122, 144, 221, 56, 241, 31, 49, 125, 126, 188, 128, 132, 176, 163, 163, 103, 52, 109, 221, 119, 242, 11, 80, 121, 175, 54, 122, 93, 107, 123, 221, 71, 209, 206, 221, 209, 253, 249, 163, 44, 114, 103, 109, 76, 250, 216, 0, 181, 79, 237, 204, 88, 106, 140, 210, 83, 149, 249, 230, 137, 199, 3, 58, 6, 13, 75, 68, 201, 89, 97, 55, 0, 7, 102, 30, 0, 182, 118, 139, 226, 11, 40, 211, 99, 142, 10, 94, 156, 127, 146, 199, 194, 233, 136, 157, 55, 29, 136, 172, 209, 124, 71, 143, 180, 17, 36, 67, 90, 253, 229, 218, 238, 167, 19, 85, 115, 66, 149, 23, 156, 15, 254, 148, 24, 109, 151, 179, 180, 145, 225, 124, 247, 169, 245, 178, 163, 39, 211, 62, 242, 69, 1, 2, 123, 67, 169, 28, 92, 76, 86, 156, 212, 176, 118, 42, 193, 11, 28, 252, 145, 128, 203, 52, 34, 77, 124, 14, 215, 37, 84, 207, 139, 202, 148, 78, 202, 28, 3, 149, 43, 196, 249, 133, 164, 195, 196, 29, 35, 236, 90, 59, 20, 23, 227, 75, 145, 64, 28, 127, 34, 138, 182, 252, 234, 103, 238, 211, 159, 3, 97, 237, 227, 236, 175, 101, 239, 111, 133, 246, 96, 57, 176, 38, 135, 12, 95, 93, 207, 37, 139, 130, 202, 85, 255, 1, 52, 198, 220, 98, 18, 236, 67, 230, 221, 53, 131, 27, 84, 79, 74, 238, 32, 237, 35, 235, 183, 138, 235, 93, 150, 198, 200, 249, 185, 156, 81, 52, 48, 70, 207, 219, 84, 179, 162, 137, 177, 119, 198, 2, 36, 159, 157, 86, 139, 239, 189, 79, 110, 128, 108, 1, 61, 101, 88, 210, 178, 120, 231, 59, 243, 51, 148, 34, 190, 157, 238, 231, 222, 13, 212, 41, 73, 116, 208, 15, 170, 240, 30, 4, 19, 58, 131, 200, 140, 253, 188, 146, 222, 20, 103, 65, 102, 111, 254, 79, 146, 1, 251, 17, 243, 123, 205, 251, 72, 10, 191, 139, 88, 0, 229, 7, 122, 2, 152, 180, 35, 180, 130, 80, 0, 98, 75, 218, 135, 62, 60, 37, 199, 249, 34, 248, 69, 6, 237, 252, 225, 106, 22, 170, 114, 25, 120, 51, 101, 251, 210, 138, 100, 73, 148, 251, 94, 218, 166, 230, 231, 52, 45, 28, 87, 74, 14, 171, 61, 236, 35, 194, 169, 250, 118, 143, 61, 250, 80, 93, 152, 155, 104, 81, 60, 237, 155, 212, 92, 228, 235, 142, 20, 199, 175, 249, 81, 221, 96, 147, 24, 71, 13, 155, 101, 137, 194, 62, 217, 187, 23, 251, 133, 170, 209, 60, 139, 147, 168, 181, 15, 137, 54, 74, 8, 232, 8, 36, 197, 47, 196, 121, 143, 169, 212, 85, 90, 130, 212, 27, 10, 151, 50, 192, 230, 114, 154, 212, 172, 4, 32, 127, 146, 71, 28, 5, 234, 85, 42, 180, 74, 41, 211, 159, 113, 140, 67, 206, 86, 44, 159, 122, 109, 6, 210, 119, 194, 13, 127, 178, 195, 5, 90, 200, 171, 34, 48, 201, 48, 26, 182, 192, 57, 216, 203, 119, 214, 207, 202, 63, 88, 99, 229, 71, 97, 246, 1, 117, 13, 248, 164, 189, 68, 90, 5, 156, 3, 221, 6, 60, 22, 29, 76, 214, 233, 250, 138, 42, 214, 225, 34, 62, 152, 176, 250, 54, 209, 138, 185, 74, 132, 187, 116, 129, 30, 254, 109, 35, 191, 187, 241, 205, 130, 177, 55, 226, 74, 171, 120, 128, 141, 38, 152, 146, 86, 63, 241, 26, 130, 235, 159, 86, 16, 142, 222, 54, 106, 196, 156, 146, 175, 226, 128, 62, 255, 234, 113, 171, 98, 60, 213, 107, 49, 197, 163, 173, 251, 196, 231, 194, 109, 104, 144, 13, 59, 158, 22, 90, 42, 27, 200, 27, 240, 210, 25, 231, 10, 213, 2, 81, 53, 27, 168, 27, 233, 54, 105, 231, 195, 202, 187, 62, 120, 190, 249, 145, 9, 250, 70, 64, 255, 68, 229, 214, 161, 181, 93, 154, 17, 231, 181, 194, 31, 182, 195, 99, 248, 3, 219, 153, 67, 194, 186, 91, 124, 235, 129, 229, 233, 226, 12, 212, 75, 201, 180, 121, 9, 45, 209, 251, 36, 175, 63, 63, 92, 241, 65, 134, 87, 220, 217, 57, 248, 205, 51, 151, 32, 117, 238, 216, 143, 98, 62, 225, 196, 131, 146, 106, 253, 159, 250, 245, 215, 53, 140, 81, 190, 158, 131, 122, 80, 207, 150, 93, 190, 205, 195, 117, 246, 102, 222, 150, 62, 5, 126, 37, 96, 181, 204, 160, 106, 214, 249, 113, 253, 105, 116, 147, 49, 123, 154, 105, 238, 227, 59, 41, 95, 224, 214, 245, 230, 98, 113, 149, 165, 44, 209, 34, 44, 16, 194, 1, 67, 163, 249, 153, 196, 123, 188, 176, 8, 158, 148, 207, 91, 138, 242, 4, 203, 63, 207, 41, 128, 154, 20, 40, 105, 197, 190, 58, 224, 132, 18, 199, 9, 1, 141, 91, 214, 132, 22, 184, 46, 154, 177, 4, 172, 253, 64, 80, 92, 62, 231, 229, 161, 247, 54, 21, 15, 210, 127, 2, 189, 197, 37, 149, 166, 233, 138, 76, 126, 217, 98, 110, 124, 64, 226, 133, 197, 58, 128, 244, 11, 173, 76, 239, 96, 15, 155, 76, 171, 140, 117, 45, 193, 138, 77, 62, 229, 172, 131, 169, 151, 62, 123, 33, 102, 219, 217, 207, 59, 57, 159, 96, 181, 80, 42, 223, 39, 47, 45, 104, 13, 188, 88, 147, 55, 190, 225, 61, 12, 12, 46, 64, 229, 164, 158, 159, 80, 60, 122, 225, 108, 128, 46, 146, 225, 141, 145, 29, 61, 104, 17, 112, 96, 163, 35, 237, 36, 17, 165, 175, 237, 211, 41, 135, 217, 2, 162, 141, 147, 188, 54, 9, 25, 112, 243, 196, 56, 240, 205, 129, 67, 29, 199, 76, 238, 74, 254, 225, 31, 26, 164, 119, 58, 177, 171, 32, 185, 141, 60, 166, 148, 226, 111, 67, 124, 147, 205, 44, 41, 242, 249, 202, 191, 227, 229, 136, 246, 3, 172, 85, 72, 214, 203, 187, 5, 72, 160, 227, 173, 8, 244, 125, 250, 111, 31, 84, 145, 250, 241, 171, 236, 84, 120, 27, 169, 251, 215, 175, 110, 218, 253, 228, 91, 198, 20, 96, 143, 179, 96, 1, 52, 33, 168, 166, 14, 172, 241, 158, 119, 22, 166, 233, 141, 147, 37, 54, 102, 96, 158, 156, 45, 96, 207, 163, 251, 198, 88, 64, 181, 84, 142, 92, 235, 117, 155, 163, 87, 223, 110, 225, 183, 29, 125, 206, 12, 156, 62, 93, 109, 27, 239, 136, 255, 2, 57, 28, 11, 4, 36, 100, 199, 22, 88, 54, 33, 159, 39, 100, 16, 107, 92, 24, 66, 203, 124, 16, 78, 194, 127, 206, 118, 243, 231, 193, 30, 45, 41, 168, 160, 69, 197, 242, 133, 154, 129, 157, 228, 149, 154, 184, 0, 198, 188, 142, 187, 21, 27, 1, 173, 36, 230, 134, 51, 133, 146, 176, 91, 116, 52, 4, 152, 63, 160, 203, 119, 40, 226, 3, 245, 9, 119, 146, 28, 20, 158, 137, 137, 241, 161, 117, 99, 10, 252, 28, 17, 207, 45, 58, 73, 187, 139, 0, 0, 124, 190, 226, 144, 35, 127, 63, 239, 216, 17, 90, 42, 17, 69, 22, 19, 66, 244, 40, 252, 184, 245, 6, 122, 227, 121, 132, 2, 191, 184, 197, 75, 97, 37, 195, 19, 54, 129, 38, 196, 39, 174, 144, 40, 87, 72, 222, 180, 108, 27, 181, 166, 125, 49, 63, 37, 253, 241, 92, 203, 23, 143, 240, 57, 210, 161, 177, 84, 255, 142, 40, 147, 13, 170, 177, 205, 68, 113, 0, 72, 209, 109, 220, 232, 246, 23, 225, 118, 214, 107, 15, 22, 116, 44, 144, 241, 248, 172, 53, 159, 230, 99, 19, 174, 239, 165, 58, 0, 12, 135, 86, 92, 210, 39, 32, 235, 51, 218, 88, 39, 198, 23, 151, 186, 141, 28, 93, 77, 96, 75, 93, 19, 107, 239, 116, 207, 196, 114, 103, 187, 208, 58, 67, 17, 230, 206, 68, 112, 208, 76, 226, 1, 118, 216, 67, 8, 94, 64, 87, 37, 87, 199, 55, 30, 139, 227, 245, 66, 161, 73, 152, 41, 28, 109, 179, 52, 99, 196, 5, 178, 18, 85, 111, 229, 244, 111, 167, 93, 180, 31, 164, 221, 67, 238, 64, 224, 120, 64, 220, 174, 230, 134, 59, 59, 190, 229, 186, 86, 97, 14, 240, 2, 134, 169, 196, 15, 112, 108, 137, 15, 198, 151, 42, 208, 247, 68, 229, 1, 196, 144, 164, 107, 174, 22, 254, 16, 197, 123, 22, 53, 48, 200, 108, 76, 38, 42, 221, 253, 91, 216, 213, 230, 171, 244, 88, 224, 220, 22, 190, 142, 86, 42, 199, 198, 144, 201, 141, 79, 159, 134, 123, 61, 204, 199, 159, 197, 137, 79, 53, 64, 59, 88, 26, 95, 246, 59, 186, 248, 96, 117, 241, 254, 239, 84, 158, 106, 172, 217, 96, 213, 48, 53, 60, 16, 61, 241, 69, 22, 231, 170, 142, 20, 199, 183, 140, 185, 82, 10, 55, 171, 238, 81, 8, 160, 110, 78, 195, 84, 35, 51, 7, 150, 112, 238, 50, 46, 103, 230, 113, 104, 78, 246, 21, 49, 62, 199, 71, 4, 239, 201, 249, 122, 67, 21, 70, 99, 96, 26, 18, 15, 21, 23, 237, 149, 171, 227, 98, 238, 176, 115, 135, 90, 1, 106, 216, 73, 76, 63, 52, 230, 206, 35, 185, 227, 201, 60, 180, 156, 121, 103, 199, 234, 170, 19, 149, 162, 45, 23, 226, 66, 50, 219, 157, 53, 218, 241, 162, 222, 247, 144, 197, 207, 236, 62, 141, 244, 39, 33, 254, 107, 51, 149, 19, 168, 108, 252, 113, 187, 3, 92, 143, 224, 0, 6, 111, 7, 96, 131, 187, 21, 28, 219, 240, 215, 181, 4, 155, 108, 252, 141, 103, 155, 181, 241, 122, 60, 206, 99, 209, 220, 136, 242, 250, 154, 13, 38, 200, 190, 60, 120, 14, 241, 253, 148, 112, 234, 22, 105, 82, 96, 17, 66, 108, 61, 133, 64, 158, 21, 100, 248, 254, 158, 148, 219, 35, 102, 20, 181, 74, 213, 195, 148, 139, 110, 18, 43, 231, 46, 167, 137, 229, 43, 25, 188, 151, 51, 177, 152, 121, 148, 208, 126, 54, 12, 40, 60, 160, 99, 175, 213, 119, 249, 246, 118, 212, 241, 108, 117, 140, 179, 174, 62, 172, 77, 211, 189, 234, 101, 253, 183, 170, 217, 231, 63, 113, 120, 74, 30, 28, 99, 158, 197, 190, 226, 221, 247, 142, 113, 34, 159, 52, 205, 143, 63, 216, 151, 193, 173, 54, 33, 102, 209, 25, 27, 168, 247, 114, 127, 108, 149, 105, 211, 213, 35, 162, 231, 108, 159, 112, 40, 35, 151, 23, 31, 104, 238, 232, 102, 246, 12, 138, 54, 196, 140, 118, 44, 100, 68, 165, 149, 117, 41, 198, 246, 78, 209, 135, 193, 157, 176, 118, 103, 196, 6, 184, 172, 150, 91, 114, 80, 154, 157, 38, 141, 227, 56, 74, 41, 107, 122, 212, 234, 83, 36, 201, 53, 157, 26, 146, 42, 141, 140, 74, 27, 134, 138, 203, 156, 46, 187, 11, 134, 117, 64, 32, 29, 96, 129, 180, 203, 138, 20, 104, 227, 2, 111, 8, 107, 104, 232, 207, 144, 108, 187, 0, 199, 219, 243, 45, 101, 50, 42, 175, 154, 131, 85, 63, 121, 218, 97, 109, 245, 121, 229, 179, 92, 81, 71, 111, 47, 115, 210, 177, 202, 186, 148, 101, 59, 181, 18, 127, 46, 76, 146, 243, 46, 129, 153, 155, 30, 248, 200, 17, 40, 79, 152, 96, 90, 255, 20, 187, 0, 99, 39, 183, 239, 175, 228, 82, 45, 64, 45, 43, 235, 59, 29, 74, 104, 133, 28, 72, 87, 51, 9, 181, 226, 149, 87, 8, 202, 225, 3, 124, 65, 185, 84, 57, 178, 252, 41, 35, 50, 191, 149, 58, 181, 75, 125, 97, 253, 51, 56, 100, 175, 44, 149, 108, 212, 24, 38, 164, 160, 121, 72, 73, 8, 195, 209, 36, 197, 158, 2, 34, 33, 113, 51, 126, 31, 218, 63, 169, 135, 41, 115, 228, 180, 9, 50, 44, 166, 108, 232, 124, 13, 84, 21, 73, 140, 195, 229, 253, 13, 193, 113, 163, 242, 63, 89, 79, 32, 254, 237, 31, 35, 248, 185, 93, 58, 51, 168, 69, 88, 189, 136, 54, 227, 98, 55, 124, 190, 92, 238, 22, 250, 16, 174, 184, 134, 122, 147, 123, 175, 47, 235, 171, 137, 27, 25, 1, 73, 64, 5, 182, 202, 133, 45, 27, 143, 205, 251, 213, 219, 207, 112, 9, 145, 28, 83, 100, 156, 114, 169, 119, 251, 169, 217, 57, 82, 41, 155, 185, 140, 136, 217, 191, 11, 186, 5, 251, 0, 212, 131, 25, 38, 105, 68, 245, 2, 199, 82, 205, 96, 29, 69, 90, 126, 94, 117, 128, 132, 26, 198, 89, 92, 81, 84, 90, 145, 201, 33, 185, 115, 249, 123, 50, 198, 23, 207, 180, 102, 156, 63, 54, 206, 135, 185, 53, 194, 172, 6, 27, 210, 215, 229, 113, 149, 157, 183, 124, 222, 204, 82, 176, 242, 230, 166, 176, 69, 169, 238, 137, 73, 95, 79, 196, 68, 53, 114, 27, 188, 3, 204, 179, 91, 149, 253, 189, 104, 233, 4, 6, 166, 22, 96, 171];
        let mut signer = AlgoSigner::new(&key, SignatureAlgorithm::MLDSA87, 0).unwrap();
        let msg = [32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 84, 76, 83, 32, 49, 46, 51, 44, 32, 115, 101, 114, 118, 101, 114, 32, 67, 101, 114, 116, 105, 102, 105, 99, 97, 116, 101, 86, 101, 114, 105, 102, 121, 0, 127, 151, 45, 232, 95, 46, 246, 154, 179, 89, 193, 239, 224, 159, 61, 144, 217, 7, 216, 180, 229, 133, 111, 49, 241, 78, 43, 151, 83, 134, 160, 41, 9, 161, 127, 150, 216, 212, 36, 19, 153, 25, 171, 219, 51, 52, 219, 86];
        let sign = hex::decode("5cbfcd67c3a49e2c59f4f26bec8426cb04f19730b0754ee3e4ff790c921cf41afc313a70a8207d10b5bffb9cbc488f9384dcdecc2e25bdc55e38ee01cfa56e80d4c0f02baf6019e3d47cb291e80e500f80bfd3a99d28de5e854a9bdcb6f6f4b21fecc4221bdd434dc50b1009e31e895f3bf4a24c33a06e8db738853b0e1f9cd2b90d4dadb4b1880a7098bd560c2944522e3ed2059d67246605958f4a9b953eb7b5cdb416caf1e5658392e965122ddd63f4a8515cc143d6796346b5d407b3b59e544893927a54507155144d3e0118217c90335ee037b5b4fce2e6c7db1061f8b27796110fd8ed3fc9df033a103384fed20a7835a7eb7850a4c4c3fc72700d1612aabb38c5631b00dcea7acd7f623d03088b5c1061f6f0e2a785c20434680529d5fcb43b8bba65b4baacd6fde6ca2021cac388b578bd57669223a7a03da934be30f9dab779baeccf9c9aee13f5a676bec93abf164f0fbbafbf9a6a24c3e210fdd1727d85d018a75f29a747e965b99d8893740bccab5d9476e26d5b8f3f09d3a1682c52c637c3fe7474539100e270977a34ee4a369dffae5375c7ee63f094c30f2cf1fd0004d1e025dd06080a85b794120531befff6e53e3a0cfa67b8019de47820f32c296bd725b5e325786d211f21f5ee36487187e1357b7d0da255c3102b378a4d90533e9afd8b506e1fce890e3626c4aa46b2b66471330c0662101fd6dfd7fc94b23041ad5c8504c4c359df5caf33f368c6ac27491e715e8af9d88323904e7333923970148024e0b881aac659fd50564bec09667630ecddf07edc5916196ed7d1f8e0ae743d8e3d3c74dbbb18777efcf520fc167caab1fb3667a63b3002234108fb0dfa385a21a39f4a7b45978757aee0e09082617ba764b74b65e63d478d300b9bcafef35de1a90d2540e58e42a903c6f9124d153b7e78be46a508c2f7bb580311d34f253a06b0d97f34652cd18ed05a624cb6b84cbb9630d0a12dad98d9577add50d9383049dc1ee923f9bd33e0d881fd882b77cf59eeb13de0996cf53ed082ae0ec7c5894c58bcf343606ad77ba3e2651e87a89cf83043f08d5521b01e1920994e11f06e3206e775ceeb3e701580e5fb46b4aa003a13be87a3fe6ba10316667e18ee4d02c0c66dac2613373d6e0f558c922492faee52381fe1ebdb49293077ac0b9d211f621de00f7c4d82a751baf310cb1b7fcb84238949af1cb6b19c7c2dd4050682013c880205a393ae3c0c2ad46dd6a8df17da2073492497599d951ba3e6f39572ad686fa74c28b8af75f6cdfc4337b302f7ba1cb96f7c3afad2f42acf77f6c535aaef5dd8552c5802f3bb7a28f1c8e32806a32f6643a6070c5654f7b5d98bef7dd523d4aaacd9960f620d10ea69f1decdc160ba16da21a7792290cb615c74c64e93fd9c365053d3d6080dbc79a1d29e5cde7805ceb5e0d30d10e9be4e77771b000c721119b3ddf9bc7c87bf5ade1810928222d6b44adba392bb4245d2f9deaaf279496caf5fe0de1866e39b852cc44c6defcf3d191bed61795dbd05c0ee1da784b9a50b78220e53943a4203138b82553c6271f1f9001669b41e309dfd6ba4b9b7f426a7b841f9b91996cdf6f5897a834642bf19981123c8250d0b8ca65e2ba34c2ae9f4a41a6ef8bb0c8357837a7ac131af8f0fb3c384c4f777745fdaf54cf9415ad7bdcc373107b3f2e9add400c6adb9618a251fa9d6341c3e51acf136a69d0eb2dc3f2dfd44d2ab332158582479b37c379c2c2bd0342b75d6eb18a291fde4719616a3686cfca7a439187066cd0e06b3cd0550bd99da786fbeb8e4eb243c3e64c49ff72c8429b1b1dc4fd7b4b02725463ace4f15bca469bd1af795f0b750e5e3d09932178aa02a2078aa6694429dcd94685a15731daa9ba6d07c00d96ad2b77fa10ecc03e1136633d806017b1e3ac47ef231fac5ab8f663dc49d225007925acc1b2875a99d57889deaea4218bcf4df783a8c6cb0ccb30b34cb820b486b7ee78aac626d0065170737574578d295334d7f9fa54a49577e8b4bfab3079fd265b1140aa1ab758dfb95c6c2733b0fc64a56d7bda0eb0dbf06d78b0fd2707ad33a19bd66563fd9a5c60bfbeaa676b20fd1ca29ee32c749af5e196470d7d63518efa3cfcbc67cfd8c4156862331ea1be681066a089179d04c3612316199e2ff6ebace6e35f1beece8a9ff7c6ca5a8a6e9f6fbef7eb5acf28ace034fcf1d2d3cd8f462700f53057ace12649304e707ad02749d61d61558df2f7c945e8f0c3c67c846113426f73a2d7b39e0d791e388e48e6c574729120300de3aafb491f6d12bd914f4ad0599c136db2ace35fd1465f39da10c308a923a4aaf25bc0001aff887f14c4711cb8b19bf75361d86c232cbdce223c36d286c817f74af16d42cde019e12824e034960c66423b4e0a5e88a5bf1c943259cd91663b8db4c116b121bf7e3c27d75a624db78e780dc8cdc07779ea4da7a829d54302942744434c358b950f01cd76c7502b502aa5f296110debf9d9774878befb3d975c5438d71a752d0329b8c7497c210c11eb545b32f7217e611e2aeaab3bbe700ac498669772df2d00a33417e9a3effc30d67a8de9d27f754ca37bd2486906c4d8fe87a882cb9f85b24f4e70aa5f2682683e9c376bf16555fba09f634436bac103516fe1786ba27f5077e30f6457035402acc733520aae7e6db6ae4ad3e0fd714f8498a07e2fbfd9532d8b12ee6cc6d818cd8b06782bfe3eb0d05e5af6c0ac7d88ccb4fe4d90e687686894c49a2568ec55919d700e44bd504365aaf9f537a1d888093bc3eb6f97209ee37d3340beff0bc19fd8e74648cec0d59fe41ab91f4ee2277e48be45e92212c101c4f5ad07d33e1a3adcd185f09f5901d9824bab80e65e3973078bebefa496b5bd0c1bcbfb6704c1e764191b50aa2f891d9c995b1dbe5036c470bf9cb1a3bf3378368503a8b908fa0a8608794d5f0a64622e426223cd8bb9f7879a1728c7aa28650442c902a6914001bf8f10686ed8fae55699641272bfda808d47ff606ac438b29c89db99978d7224d9cc54b3dc1aa0e811073806ad0c06b9213a12ea3faa48ba8515bfc77ecd1106e061da88b30a2482ba67f0a975146d20dba7cc5c870f24e0167155d6e337b5bf8c74ea94b081aaf372d10f0bb48558a4ec0a96a5a7b8d8d2a778ad28491d149b8d496db872237933322ef69958c54f103e5114876bd15b655217cee76c72efc7157403ab251df161110452717ded57e588159b6be6a17a524dc714ad957f1647a40db4ce4049a0de3890483a866c7fbbe8ab1a45d2a4660603c62d395a233873ca767a22e6f475f8ab68ed4de9c6e32d7b1271fde8a51212677f7485ae51be735b35524c4e5379d1e5e85f80c9c5ae3697ae4049aa5d51cb353724c7d0d0b6f090c89de1c916aece8be10cbfc2b6f03b53c6f3e9478ada4ba82cc51c3dfeb271aa78173ef11401bf37d738a6cbe8cd1f2fcd74831fef86db978801304558bb612e3a8ff35f28e85f1ce432ffd6a5d8605ac806167b5bb3ebe4132fadb023bad99c8d4a1436390d4d679435a8449b715522a6b48c7ee89f74715ddea5130c47329a053bb84e5c502939072e20bfa5ff509d4852120c452f3716ea4e32a89625bf849c889f465f0f710203207fd69a2cf71fb62be73c6667ffba0c6cb72578e4048d4a197cbd4345d331418ec0576139b83ef45ba1d45f9ed5e073f80b1d8e62d8b9a057e1c0c5129d24613bbef74218552ffcbd8f92ee781c2c305952caaf54a797ecc17fb94ada58e2f1f1cab46c7c42afc5aec9279382da83cdc73badf463706cda76ae32e7c1ef23dc9eec1ccd384fa7565742aca08c3330a5dc83579707ed0b83fdc8dc1f08f19e1ebd0f80b242d239b205a6ede54f32d8f7e6fee81bc034c00e492898c2e9a6b7d6dfec1518504c08e74dd7e1af026fc008127b15bf2a4ca6828df22d29e926ac4ac6468f673db266a167fb4f010679fd4221f9f64efb7c800cd3ef505b9db091e529b268a17f026448c9f0d31abf8bb909bb041ec1929060f2c6fd8bf8c14dffdc0f5899bc7204ab2bee9402f4e01912ab4c1ae6120ac60a7087c534dd3080af7acb3e8ace4d487238498e9a1c8dd06ca2b9014f37b7d05dd1e5f0c3528feab1bbddd9827700274a19b14cbe5d17c24a2612c1d6b810a86cf8c99ef7623b9e43cf6cf5545fd04ac086fbeb43ea5838e901e5436fbade2cfcd92850d65ceea692c0ae7fb61aa2da99ecb7734f06d2b34fe2fc1292fee9a464707306b1a0a05032f0a2f48c140219c95abaa794e51e6d8f9652d6d4fc173b7813a65fc437c73c9196be58ab487f55f8119f06fb1e00641f98146890e0a57e09e0c997dd5f9c0005f2b2ac9498f70535073be133320278da030dc2fee64eaf22fe5b9cb0e124628c400b8e29c875343ac2b5912ac94ebfc89035f4eea7dab4ca2be6abb6b51dd34c58e9d909ed6254769b59f12207c5a47d5e66b958099b96b9e7e45854e28fca1c41a09be95619b8f94bbb635869c61cca33bf3e3ea7091247e5c282963f401794877f57af771db49d931e68c235c595ab156d7647393aa4c7c493eff670ecd36522c50bf44c98035d6229a4c1f2a897cdc503950388155ae969234126687447f678699be1a186043c86383d411e4ddb4909a77943c2edb589c982b4a99b204f4f442d3fdccbab065472316331f8cf70146a4ead4a19bc033efbdb085a1db39e28bff1c1fd859445b24356d52095c7ee52b1a23e9f0b1d167cb1450547c5314123118a09eb5066fcb715524bd3c9c919436595e8e19bf2a66ce570c487ff67c299e31a0a997a4a820fa01a3837a10a82205a3431ff4cda12fc607c25fc6004c5910002189ad162fa1dfdfd33f2d6255ec429fbbc926aaefc468956e7020e1f65666ade0e4cd84b06d7c58d125197664a388b1a6652be4035a75de29de0c0ce6089cecc05cdb764c6ce06189a9ea0e975b6f67fc217f1041d846689e24f0807012ba7cf58b858b8bea630b125faacc553477b389d11b86e35daf9440e00bdbc07c4ea54b9cfb91cf01f7180147b8b823ea09bca4f2246c133957896c45b8af4fb4c456813ea02ca2e9944ab3400642674b2cff4d45df1c0234dfb8fa36bb2089ba5ba10fc390c409f5d081b3433c77ed363cd97ac00c61fefd1a866c7bf2e14086dc799fa3421503e181fddf881d813dbfdfc291d47827142fa437c2ad984727546f6ec1d67749c5c130d6d3aca9472822931a6787fdf4eaeeedc2ff21c66bd7ff679c8501075c305bf8c6a33503fbdc4b96c62c5e3b318341352e701f50443c2ea923d3949a9a353ab67d954eedda1e5c5e3ea0c6fde5050c5ce50246bf0618b6f8aeeda88e21001579dc7f69219b0fd39ca4c7fb919a5eb451b61387527ebc7086a9fd816229e56341a6495de10a21ba7fff01127829c2ed81563ca411a9334ea5c349b61c829c1a3c7cb48cc0465b1ae6291084cbd7d261e9ad390204c8586a9d5cac6d97856857765d756b7017333408500e6dad5ca0c3fb446cc44db7aeff56f06912a7f2f3a9b2b524884d8d2120fc1a039e2ab1b109082f238ead6871249f53123b71ee35aaeef1c144af54218c86e63cf891c308668ad7220fdfe628c5b04915c39e57d959860d58e873be810331be9554a0e74bac76a3e1cb9cc97fa1ac22a87611c2b57062376697302dd6695f40b946dae46f2fdb4fc09e76c466260558778e3182e9e0adf9c538086643deb4acb182fdb6a4c7ee7ead8b3b523c77b4cfc7a598455edbc59ccb11d9a7ff794c27e61a340b54eb84bf5477cd94acc5e57a3938aa1c2e417b1dbfca08e46af0da335aa76b9160e9758f290f4c00de856388dba4088ae0df113dce118c6bcdc4dc8e2124a94de76cbff4d1165accdea629bab2302c2ab1e4ef7c753b6d26ce57edbdb880765219c864ea2f7b923b8302614c45dcd5eebc0abf055891458c63cfb62f8db0a52236e4f548f7c6d592ae3e49d9577c02e7379d6d8379c90565cd1d69e8e9d3fae0a2c6c587a2c5e3e409a1cab88b326455149c011157c6c57e6ba4ba79a67c2796661450cd75f5f38313d0e95c73685de5611790ad9b82c23e0e80ac58e218c64bc608f50357ddddc0beaa4dd074ac75e70e3d861230ff02715332e337f83b1863f26d381497cdd9e5103e96ad68b54067f53f13a7b7fe5b47edcd072f31a0308ace216d4aefce7868596612a8c8fe972f09676865c8badc484ad9a453bae991cee9ff217a8d2a734233194bfdc078f5490f44abf419af1c484e0bb519bcbcd15524cff280a723905cb44de03bb6ba4b35636299ca9319669e40ea1bb7eff64794a2c5b6010d676a598a0b790b4c32686cfae5a123937deebf54afeedbb648a5adf5be430f12100e904b119d4d423d9781db5598ddf95eb03f0463759597b0e33d83892433354264798da5e90f386c767e7f8ce1436c747b0205396c84a2cbfbfe0c3161656d7c83d2d7ed033a66c8f30000000000000000000000000000000000000000000609121a1e273136").unwrap();
        assert!(signer.verify(&msg, &[], &sign).is_ok())
    }
}