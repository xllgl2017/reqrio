use crate::error::HlsResult;
use crate::{Header, Method, json};
use reqrio_json::JsonValue;
use reqtls::{ALPN, Buffer, Uri, Writer};
use std::fmt::{Display, Formatter};
use std::str::Utf8Error;

pub struct Request {
    pub method: Method,
    pub uri: Uri,
    pub alpn: ALPN,
    pub header: Header,
    pub body: Buffer,
}

impl Default for Request {
    fn default() -> Self {
        Request {
            method: Method::GET,
            alpn: Default::default(),
            uri: Uri::default(),
            header: Header::default(),
            body: Writer::with_capacity(4096),
        }
    }
}

impl Request {
    pub fn json(self) -> HlsResult<JsonValue> { Ok(json::from_bytes(self.body.filled())?) }

    pub fn as_text(&self) -> Result<&str, Utf8Error> { std::str::from_utf8(self.body.filled()) }

    pub fn text(self) -> Result<String, Utf8Error> { Ok(self.as_text()?.to_owned()) }

    pub fn as_bytes(&self) -> &[u8] { self.body.filled() }

    pub fn bytes(self) -> Vec<u8> { self.body.filled().to_vec() }
}

impl Display for Request {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if !self.alpn.is_empty() {
            write!(f, "{} {} {}", self.method, self.uri, self.alpn)?;
            write!(f, "\r\n")?;
        }
        write!(f, "{}", self.header)?;
        let body = self.as_text().unwrap_or("(二进制数据)");
        if !body.is_empty() {
            write!(f, "\r\n\r\n")?;
            write!(f, "{}", body)?;
            write!(f, "\r\n")?;
        }
        Ok(())
    }
}