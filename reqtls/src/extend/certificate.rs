use std::fmt;
#[cfg(debug_assertions)]
use std::fmt::Debug;
use std::fmt::{Display, Formatter};
use crate::error::RlsResult;
use crate::{BufferError, Reader, Writer};

#[repr(C)]
#[derive(PartialEq, Copy, Clone)]
pub struct CompressionMethod(u16);

impl CompressionMethod {
    pub const NULL: CompressionMethod = CompressionMethod(0);
    pub const ZLIB: CompressionMethod = CompressionMethod(1);
    pub const BROTLI: CompressionMethod = CompressionMethod(2);
    pub const ZSTD: CompressionMethod = CompressionMethod(3);
    pub const GZIP: CompressionMethod = CompressionMethod(0xFFFF);
    pub const DEFLATE: CompressionMethod = CompressionMethod::new(0xFFFE);
    pub const fn new(value: u16) -> CompressionMethod {
        CompressionMethod(value)
    }

    pub fn from_bytes(bytes: impl AsRef<[u8]>) -> CompressionMethod {
        match bytes.as_ref() {
            b"deflate" => CompressionMethod::DEFLATE,
            b"br" => CompressionMethod::BROTLI,
            b"gzip" => CompressionMethod::GZIP,
            b"zstd" => CompressionMethod::ZSTD,
            _ => CompressionMethod::NULL
        }
    }

    pub const fn into_inner(self) -> u16 {
        self.0
    }

    pub const fn spec(&self) -> &str {
        match self.0 {
            0 => "null",
            1 => "zlib",
            2 => "brotli",
            3 => "zstd",
            0xFFFF => "gzip",
            0xFFFE => "deflate",
            _ => "reserved",
        }
    }
}

#[cfg(debug_assertions)]
impl Debug for CompressionMethod {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}(0x{:04x})", self.spec(), self.0)
    }
}

impl Display for CompressionMethod {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            CompressionMethod::DEFLATE => write!(f, "deflate"),
            CompressionMethod::BROTLI => write!(f, "br"),
            CompressionMethod::GZIP => write!(f, "gzip"),
            CompressionMethod::ZSTD => write!(f, "zstd"),
            _ => Err(fmt::Error),
        }
    }
}

impl From<u16> for CompressionMethod {
    fn from(value: u16) -> CompressionMethod {
        CompressionMethod::new(value)
    }
}

#[derive(Clone)]
#[cfg_attr(debug_assertions, derive(Debug))]
pub struct CompressCertificate {
    algorithms: Vec<CompressionMethod>,
}

impl CompressCertificate {
    pub fn new(algorithms: Vec<CompressionMethod>) -> CompressCertificate {
        CompressCertificate {
            algorithms,
        }
    }

    pub fn from_reader(mut reader: Reader<'_>) -> RlsResult<CompressCertificate> {
        let len = reader.read_u8()?;
        let mut methods = Vec::with_capacity(reader.unread_len());
        for _ in (0..len).step_by(2) {
            methods.push(CompressionMethod::new(reader.read_u16()?));
        }
        Ok(CompressCertificate {
            algorithms: methods
        })
    }

    pub fn len(&self) -> usize {
        self.algorithms.len() * 2 + 1
    }

    pub fn write_to(self, writer: &mut Writer) -> Result<(), BufferError> {
        writer.write_u8(self.len() as u8 - 1)?;
        for ty in self.algorithms {
            writer.write_u16(ty.0)?;
        }
        Ok(())
    }

    pub fn push(&mut self, ty: CompressionMethod) {
        self.algorithms.push(ty);
    }

    pub fn methods(&self) -> &[CompressionMethod] {
        &self.algorithms
    }
}



