use std::error::Error;
use std::fmt::Display;

#[derive(Debug)]
pub enum DigestError {
    MustInitFirst,
    InitHasherError,
    InitDigestError,
    DigestUpdateError,
    DigestFinalError,
    DigestSignError,
    DigestVerifyError,
    HmacCtxNull,
    HmacInitError,
    HmacUpdateError,
    HmacFinalizeError,
    HmacHashError,
    HasherNoSecret,
    HasherCloneFail,
}

impl Display for DigestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl Error for DigestError {}