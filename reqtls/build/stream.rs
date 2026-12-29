use crate::frame::Frame;
use crate::Reader;
use std::cmp::min;
use std::error::Error;
use std::fs;
use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::ops::Range;
use std::path::Path;
use std::process::Command;

struct FileHash {
    target: &'static str,
    dy_bcz: &'static str,
    bcz: &'static str,
}

const FILE_HASHES: [FileHash; 6] = [
    FileHash {
        target: "i686-windows-msvc",
        bcz: "97d9e47d12c5537f0661d272ea5cc843620a073fa742f39d88896a9e6ec565ba",
        dy_bcz: "6af70f85d687115e074e9130d802bda31ae97e8f6ed529f840bf05a541e6d9bc",
    },
    FileHash {
        target: "x86_64-windows-msvc",
        bcz: "e55a9a16b0a5f5793daada8158a109e417b5f060d4fcdd16ecf24b9d0b1b9b15",
        dy_bcz: "beabead4b3a14e1a0c5a46ee1d1896ceca3b44b3e7d981eb68d5e1ef85bb6ce8",
    },
    FileHash {
        target: "x86_64-windows-gnu",
        bcz: "e488264b895272ab23af61d7928aaf441a783792a1bb74374ecff6fd17e559ed",
        dy_bcz: "777530b1b5941ffc58b4353f555337071de779affb50c7e3f4e961d480fdac36",
    },
    FileHash {
        target: "x86_64-linux-gnu",
        bcz: "b103b13eb0f52a4a4e4a8e036cafebe81d9398372eae62ae4b808bb4fa49a2aa",
        dy_bcz: "6509fb09774f983ec20a85363fb539b768840edf732eca79fa6f995100d953b3",
    },
    FileHash {
        target: "aarch64-macos-",
        bcz: "640d6694d4d67bdb76d034a1eccf5f55fef94376aec4e02762a787a3ce13d48f",
        dy_bcz: "3aa75cc5ba162416316ce8460a8c209fae4147e01844e1195ea29cdcc8d5a785",
    },
    FileHash {
        target: "aarch64-linux-android",
        bcz: "e0d544f00d6ed9908a0775e11e6f7d8230794bc672b4f218fee6203b02312910",
        dy_bcz: "f06ee7eda91f4724348c04488727e851680c5f5fc81f1eff5e3e5d97b9139382",
    }
];

pub struct TkStream {
    stream: TcpStream,
    buffer: [u8; 4096],
    offset: Range<usize>,
}


impl TkStream {
    pub(crate) fn new(stream: TcpStream) -> TkStream {
        TkStream {
            stream,
            buffer: [0; 4096],
            offset: 0..0,
        }
    }

    fn read_size(&mut self, want: usize) -> Result<(), Box<dyn Error>> {
        let unfilled_size = self.buffer.len() - self.offset.end;
        if unfilled_size < want && self.offset.start != 0 {
            let filled = self.buffer[self.offset.clone()].to_vec();
            self.buffer[0..self.offset.len()].copy_from_slice(filled.as_slice());
            self.offset = 0..self.offset.len();
        }
        while self.offset.len() < want {
            let unfilled = &mut self.buffer[self.offset.end..];
            let len = self.stream.read(unfilled)?;
            if len == 0 && !unfilled.is_empty() { return Err("peer close".into()); }
            self.offset.end += len;
        }
        Ok(())
    }

    fn read_stream(&mut self) -> Result<usize, Box<dyn Error>> {
        if self.offset.len() < 4 { self.read_size(4)?; }
        let filled = &self.buffer[self.offset.clone()];
        let len = u32::from_be_bytes(filled[0..4].try_into()?) as usize + 4;
        self.read_size(len)?;
        Ok(len)
    }


    fn handle_stream(&mut self, tdr: &Path, target: &str) -> Result<(), Box<dyn Error>> {
        let len = self.read_stream()?;
        let off = self.offset.start..self.offset.start + len;
        let mut reader = Reader::from_slice(&self.buffer[off]);
        let frame_len = reader.read_u32()? as usize;
        let frame = Frame::from_reader(reader.read_reader(frame_len)?)?;
        match frame {
            Frame::Error { code, message } => return Err(format!("error: code={}; msg={}", code, message).into()),
            Frame::FileStream { filename, filesize } => {
                self.offset.start += reader.pos;
                let filesize = filesize as usize;
                println!("{}", tdr.display());
                let path = tdr.join("reqrio").join(filename);
                let dep_path = tdr.join("deps").join(filename);
                let exa_path = tdr.join("examples").join(target);
                let t_path = tdr.join(filename);
                let filename = filename.to_string();
                let mut f = File::create(&path)?;
                let mut read_size = 0;
                if !self.offset.is_empty() {
                    let len = min(filesize, self.offset.len());
                    let off = self.offset.start..self.offset.start + len;
                    let filled = &self.buffer[off];
                    f.write_all(filled)?;
                    read_size += filled.len();
                    self.offset.start += filled.len();
                }
                loop {
                    if read_size >= filesize { break; }
                    let chunk_size = min(filesize - read_size, 4096);
                    let len = self.stream.read(&mut self.buffer[..chunk_size])?;
                    if len == 0 { return Err("invalid eof".into()); }
                    let filled = &self.buffer[..len];
                    f.write_all(filled)?;
                    read_size += filled.len();
                }
                f.flush()?;
                drop(f);
                if !self.file_cmp(path.as_path(), target, &filename).unwrap() { return Err("File Hash not correct".into()); }
                if !cfg!(feature = "static_link") {
                    if dep_path.parent().map(|x| x.exists()).unwrap_or(false) {
                        fs::copy(&path, dep_path).unwrap();
                    }
                    fs::copy(&path, t_path).unwrap();
                    if exa_path.parent().map(|x| x.exists()).unwrap_or(false) {
                        fs::copy(&path, exa_path).unwrap();
                    }
                }
            }
            _ => unreachable!()
        };
        // self.offset.start += len;
        Ok(())
    }

    fn file_cmp(&self, path: &Path, target: &str, filename: &str) -> Result<bool, Box<dyn Error>> {
        let hash = FILE_HASHES.iter().find(|x| x.target == target);
        let Some(hash) = hash else { return Ok(false) };
        let dylib = !cfg!(feature = "static_link");
        if dylib && (filename == "bcz.lib") { return Ok(true); }
        let file_hash = if cfg!(target_os = "windows") {
            let res = Command::new("powershell").args(["-NoProfile", "-Command"])
                .arg(format!("certutil -hashfile {} SHA256 | Select-Object -Index 1", path.display()))
                .output()?;
            if !res.stderr.is_empty() {
                panic!("{}", String::from_utf8_lossy(&res.stderr));
            }
            String::from_utf8(res.stdout)?
        } else if cfg!(target_os = "linux") {
            let res = Command::new("sha256sum").arg(path.display().to_string()).output()?;
            println!("{}", String::from_utf8_lossy(&res.stdout));
            println!("{}", String::from_utf8_lossy(&res.stderr));
            String::from_utf8(res.stdout)?.split(" ").next().unwrap_or("").to_string()
        } else {
            let res = Command::new("shasum").args(["-a", "256"])
                .arg(path.display().to_string()).output()?;
            println!("{}", String::from_utf8_lossy(&res.stdout));
            println!("{}", String::from_utf8_lossy(&res.stderr));
            String::from_utf8(res.stdout)?.split(" ").next().unwrap_or("").to_string()
        };
        println!("{:?} {:?} {:?}", hash.dy_bcz, hash.bcz, file_hash);
        match filename.split('.').next().unwrap_or("") {
            "bcz" | "libbcz" => Ok(if dylib { hash.dy_bcz } else { hash.bcz } == file_hash.trim()),
            _ => Ok(false)
        }
    }

    pub fn fetch_lib(&mut self, frame: Frame, tdr: &Path, target: String) -> Result<(), Box<dyn Error>> {
        let mut buf = Vec::with_capacity(frame.len());
        frame.encode(&mut buf);
        self.stream.write_all(&buf)?;
        loop {
            if let Err(e) = self.handle_stream(tdr, &target) {
                if e.to_string().contains("peer close") { break; }
                println!("{}", e);
                return Err(e);
            }
        }
        Ok(())
    }
}