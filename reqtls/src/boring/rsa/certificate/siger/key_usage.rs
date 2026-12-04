#[derive(PartialEq)]
pub enum KeyUsage {
    DigitalSignature,
    ContentCommitment,
    KeyEncipherment,
    DataEncipherment,
    KeyAgreement,
    KeyCertSign,
    CrlSign,
    EncipherOnly,

    Critical,
    ServerAuth,
    ClientAuth,
    NonRepudiation,
}

impl KeyUsage {
    pub fn new(val: u32) -> Vec<KeyUsage> {
        let mut res = Vec::with_capacity(8);
        if val & 0x80 == 0x80 { res.push(KeyUsage::DigitalSignature); }
        if val & 0x40 == 0x40 { res.push(KeyUsage::ContentCommitment); }
        if val & 0x20 == 0x20 { res.push(KeyUsage::KeyEncipherment); }
        if val & 0x10 == 0x10 { res.push(KeyUsage::DataEncipherment); }
        if val & 0x08 == 0x08 { res.push(KeyUsage::KeyAgreement); }
        if val & 0x04 == 0x04 { res.push(KeyUsage::KeyCertSign); }
        if val & 0x02 == 0x02 { res.push(KeyUsage::CrlSign); }
        if val & 0x01 == 0x01 { res.push(KeyUsage::EncipherOnly); }
        res
    }

    #[cfg(feature = "cert_signer")]
    pub(crate) const fn value(&self) -> &str {
        match self {
            KeyUsage::DigitalSignature => "digitalSignature",
            KeyUsage::ContentCommitment => "contentCommitment",
            KeyUsage::KeyEncipherment => "keyEncipherment",
            KeyUsage::DataEncipherment => "dataEncipherment",
            KeyUsage::KeyAgreement => "keyAgreement",
            KeyUsage::KeyCertSign => "keyCertSign",
            KeyUsage::CrlSign => "cRLSign",
            KeyUsage::EncipherOnly => "encipherOnly",

            KeyUsage::Critical => "critical",

            KeyUsage::ServerAuth => "serverAuth",
            KeyUsage::ClientAuth => "clientAuth",
            KeyUsage::NonRepudiation => "nonRepudiation"
        }
    }
}