mod add;
mod query;
mod answer;
mod authoritative;
mod domain;
mod value;

pub use add::Additional;
use answer::DNSAnswer;
use authoritative::Authoritative;
use domain::Domain;
use query::DNSQuery;
use reqtls::{Buf, BufferError, Reader, Writer, rand};
use std::fmt::{Debug, Formatter};
pub use value::DNSValue;
use value::DnsType;


#[derive(Copy, Clone, PartialEq)]
pub struct SvcType(u16);
#[allow(unused)]
impl SvcType {
    pub const ALPN: SvcType = SvcType::new(0x0001);
    pub const IPV4: SvcType = SvcType::new(0x0004);
    pub const ECHO: SvcType = SvcType::new(0x0005);
    pub const IPV6: SvcType = SvcType::new(0x0006);

    pub const fn new(val: u16) -> SvcType {
        SvcType(val)
    }

    const fn spec(&self) -> &str {
        match *self {
            SvcType::ALPN => "ALPN",
            SvcType::IPV4 => "IPv4",
            SvcType::ECHO => "Echo",
            SvcType::IPV6 => "IPv6",
            _ => "Reserved"
        }
    }

    pub const fn inner(&self) -> u16 {
        self.0
    }

    pub const fn into_inner(self) -> u16 {
        self.0
    }
}

#[cfg(debug_assertions)]
impl Debug for SvcType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}(0x{:x})", self.spec(), self.0)
    }
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct SvcParam<'a> {
    typ: SvcType,
    len: u16,
    value: Buf<'a>,
}

impl<'a> SvcParam<'a> {
    fn from_reader(reader: &mut Reader<'a>) -> Result<SvcParam<'a>, BufferError> {
        let typ = SvcType::new(reader.read_u16()?);
        let len = reader.read_u16()?;
        /*
         while value_len > 0 {
            let value = match typ {
                SvcType::ALPN => {
                    let len = reader.read_u8()? as usize;
                    value_len -= 1 + len;
                    SvcParamValue::ALPN(reader.read_str(len)?)
                }
                SvcType::IPV4 => {
                    value_len -= 4;
                    SvcParamValue::IPV4(Ipv4Addr::from_bits(reader.read_u32_le()?))
                }
                SvcType::ECHO => {
                    let slice = reader.read_slice(value_len)?;
                    value_len = 0;
                    SvcParamValue::ECHO(slice)
                }
                SvcType::IPV6 => {
                    value_len -= 16;
                    let slice = reader.read_slice(16)?.try_into()?;
                    SvcParamValue::IPV6(Ipv6Addr::from_octets(slice))
                }
                #[cfg(debug_assertions)]
                _ => unreachable!("unknown svc typ-{:?}", typ),
                #[cfg(not(debug_assertions))]
                _ => continue,
            };
            values.push(value);
        }
         */
        Ok(SvcParam {
            typ,
            len,
            value: Buf::new_ref(reader.read_slice(len as usize)?),
        })
    }

    pub const fn typ(&self) -> SvcType {
        self.typ
    }

    pub fn value(&self) -> &Buf<'a> {
        &self.value
    }
}


#[derive(Copy, Clone, PartialEq)]
struct ReplyCode(u8);

impl ReplyCode {
    const NO_ERROR: ReplyCode = ReplyCode::new(0);
    const NO_SUCH_NAME: ReplyCode = ReplyCode::new(3);

    pub const fn new(val: u8) -> ReplyCode {
        ReplyCode(val)
    }

    const fn spec(&self) -> &str {
        match *self {
            ReplyCode::NO_ERROR => "NoError",
            ReplyCode::NO_SUCH_NAME => "NoSuchName",
            _ => "Reserved"
        }
    }

    pub const fn inner(&self) -> u8 {
        self.0
    }

    pub const fn into_inner(self) -> u8 {
        self.0
    }
}

#[cfg(debug_assertions)]
impl Debug for ReplyCode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}(0x{:x})", self.spec(), self.0)
    }
}


#[derive(Debug)]
struct DNSFlag {
    resp: bool,
    opcode: u8,
    authoritative: bool,
    truncated: bool,
    recursion_desired: bool,
    recursion_available: bool,
    z: bool,
    answer_authenticated: bool,
    non_authenticated: bool,
    reply_code: ReplyCode,
}

impl DNSFlag {
    pub fn from_reader(bytes: &[u8]) -> Self {
        DNSFlag {
            resp: bytes[0] & 0b1000_0000 == 0b1000_0000,
            opcode: bytes[0] & 0b111_1000,
            authoritative: bytes[0] & 0b100 == 0b100,
            truncated: bytes[0] & 0b10 == 0b10,
            recursion_desired: bytes[0] & 0b1 == 0b1,
            recursion_available: bytes[1] & 0b1000_0000 == 0b1000_0000,
            z: bytes[1] & 0b100_0000 == 0b100_0000,
            answer_authenticated: bytes[1] & 0b10_0000 == 0b10_0000,
            non_authenticated: bytes[1] & 0b1_0000 == 0b1_0000,
            reply_code: ReplyCode::new(bytes[1] & 0b1111),
        }
    }

    pub fn into_u16(self) -> u16 {
        (self.resp as u16) << 15 |
            (self.opcode as u16) << 11 |
            (self.authoritative as u16) << 10 |
            (self.truncated as u16) << 9 |
            (self.recursion_desired as u16) << 8 |
            (self.recursion_available as u16) << 7 |
            (self.z as u16) << 6 |
            (self.answer_authenticated as u16) << 5 |
            (self.non_authenticated as u16) << 4 |
            (self.reply_code.0 as u16)
    }
}

#[derive(Copy, Clone, PartialEq)]
struct DNSClass(u16);

impl DNSClass {
    const IN: DNSClass = DNSClass::new(0x0001);

    pub const fn new(val: u16) -> DNSClass {
        DNSClass(val)
    }

    const fn spec(&self) -> &str {
        match *self {
            DNSClass::IN => "IN",
            _ => "Reserved"
        }
    }

    pub const fn inner(&self) -> u16 { self.0 }

    pub const fn into_inner(self) -> u16 { self.0 }
}

impl Debug for DNSClass {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}(0x{:x})", self.spec(), self.0)
    }
}


#[derive(Debug)]
#[allow(dead_code)]
pub struct DNS<'a> {
    //transaction ID
    tid: u16,
    flag: DNSFlag,
    questions: u16,
    answer: u16,
    authority: u16,
    additional: u16,
    queries: Vec<DNSQuery<'a>>,
    answers: Vec<DNSAnswer<'a>>,
    authorities: Vec<Authoritative<'a>>,
    adds: Vec<Additional<'a>>,
}

impl<'a> DNS<'a> {
    pub fn new_query_https(domain: &'a str) -> DNS<'a> {
        DNS {
            tid: rand::random(),
            flag: DNSFlag {
                resp: false,
                opcode: 0,
                authoritative: false,
                truncated: false,
                recursion_desired: true,
                recursion_available: false,
                z: false,
                answer_authenticated: true,
                non_authenticated: false,
                reply_code: ReplyCode(0),
            },
            questions: 1,
            answer: 0,
            authority: 0,
            additional: 0,
            queries: vec![DNSQuery::new_query(DnsType::HTTPS, domain)],
            answers: vec![],
            authorities: vec![],
            adds: vec![],
        }
    }

    pub fn add_additional(&mut self, add: Additional<'a>) {
        self.additional += 1;
        self.adds.push(add);
    }

    pub fn from_bytes(reader: &'a [u8]) -> Result<DNS<'a>, BufferError> {
        let mut reader = Reader::from_slice(reader);
        if reader.size() < 12 { return Err(BufferError::Insufficient); }
        let tid = reader.read_u16().unwrap();
        let flag = DNSFlag::from_reader(reader.read_slice(2).unwrap());
        reader.set_position(4);
        let questions = reader.read_u16().unwrap();
        let answer = reader.read_u16().unwrap();
        let authority = reader.read_u16().unwrap();
        let additional = reader.read_u16().unwrap();


        //query
        let mut queries = vec![];
        for _ in 0..questions {
            let query = DNSQuery::from_bytes(&mut reader).unwrap();
            queries.push(query);
        }

        //answer
        let mut answers = vec![];
        for _ in 0..answer {
            let answer = DNSAnswer::from_reader(&mut reader).unwrap();
            answers.push(answer)
        }

        //authority
        let mut authorities = vec![];

        for _ in 0..authority {
            let authority = Authoritative::from_reader(&mut reader).unwrap();
            authorities.push(authority)
        }
        //add
        let mut adds = vec![];

        for _ in 0..additional {
            // println!("222={:x?}", &reader[reader.position()..]);
            let add = Additional::from_reader(&mut reader).unwrap();
            // println!("{:#?}", add);
            adds.push(add)
        }
        Ok(DNS {
            tid,
            flag,
            questions,
            answer,
            authority,
            additional,
            queries,
            answers,
            authorities,
            adds,
        })
    }

    pub fn write_to(self, writer: &mut Writer) -> Result<(), BufferError> {
        writer.write_u16(self.tid)?;
        writer.write_u16(self.flag.into_u16())?;
        writer.write_u16(self.questions)?;
        writer.write_u16(self.answer)?;
        writer.write_u16(self.authority)?;
        writer.write_u16(self.additional)?;
        for query in self.queries {
            query.write_to(writer)?;
        }
        for add in self.adds {
            add.write_to(writer)?;
        }
        Ok(())
    }

    pub fn answers(&self) -> &Vec<DNSAnswer<'a>> {
        &self.answers
    }

    pub fn into_answers(self) -> Vec<DNSAnswer<'a>> {
        self.answers
    }
}


#[cfg(test)]
mod tests {
    use crate::hex;
    use crate::packet::dns::DNS;

    #[test]
    fn test_query() {
        //https
        let data = "809f012000010000000000010663727970746f0a636c6f7564666c61726503636f6d0000410001000029100000000000000c000a00081b51b2e252f509b3";
        let bytes = hex::decode(data).unwrap();
        let dns = DNS::from_bytes(&bytes).unwrap();
        println!("{:#?}", dns);

        //A (Host Address)
        let data = "937801000001000000000000127870617977616c6c657463646e2d70726f6409617a75726565646765036e65740000010001";
        let bytes = hex::decode(data).unwrap();
        let dns = DNS::from_bytes(&bytes).unwrap();
        println!("{:#?}", dns);

        //AAAA (IPv6 Address)
        let data = "717d01000001000000000000127870617977616c6c657463646e2d70726f6409617a75726565646765036e657400001c0001";
        let bytes = hex::decode(data).unwrap();
        let dns = DNS::from_bytes(&bytes).unwrap();
        println!("{:#?}", dns);

        //PTR
        let data = "49130100000100000000000002313903313732033136380331393207696e2d61646472046172706100000c0001";
        let bytes = hex::decode(data).unwrap();
        let dns = DNS::from_bytes(&bytes).unwrap();
        println!("{:#?}", dns);
    }

    #[test]
    fn test_dns() {
        let data = "fcd98180000100020001000002636e0462696e6703636f6d0000410001c00c0005000100000258002709636e62696e672d636e0462696e6703636f6d0e747261666669636d616e61676572036e657400c02900050001000002580013056368696e610762696e6731323303636f6d00c0620006000100000020004d066e73312d303409617a7572652d646e7303636f6d0013617a757265646e732d686f73746d6173746572096d6963726f736f667403636f6d000000000100000e100000012c0024ea000000012c";
        let bytes = hex::decode(data).unwrap();
        let dns = DNS::from_bytes(&bytes).unwrap();
        println!("{:#?}", dns);

        let data = "eb1481800001000a000200070b6c66332d63646e2d746f73076279746573636d03636f6d0000010001c00c000500010000025800290b6c66332d63646e2d746f73076279746573636d03636f6d017709616c696b756e6c756e03636f6d00c035000500010000025800260b6c66332d63646e2d746f73076279746573636d03636f6d087175656e6975756603636f6d00c06a000100010000025800047ce10e2bc06a000100010000025800047ce10e2dc06a000100010000025800047ce10e2ec06a000100010000025800047ce10e2cc06a000100010000025800047ce10e2fc06a000100010000025800047ce10e2ac06a000100010000025800047ce10e31c06a00010001000002580004b703cd0b087175656e6975756603636f6d00000200010000019f0016067669706e7334097175656e6975646e7303636f6d00c110000200010000019f0016067669706e7334097175656e6975646e73036e657400c12800010001000001ee000408842278c12800010001000001ee0004088ff1f9c12800010001000001ee00042f768ab8c14a000100010000005e000408898ecbc14a000100010000005e0004089327b8c14a000100010000005e00042f78e238c128001c0001000001ee00102408400a101000000000000000001111";
        let bytes = hex::decode(data).unwrap();
        let dns = DNS::from_bytes(&bytes).unwrap();
        println!("{:#?}", dns);

        let data = "5867818000010001000500150663727970746f0a636c6f7564666c61726503636f6d0000410001c00c004100010000025800850001000001000302683200040008a29f874fa29f884f000500470045fe0d00414100200020901a4dfdb98bc0fd103a31dfe1bb4e5a7822ebc5ef49351ce4bd9469e7b1ce630004000100010012636c6f7564666c6172652d6563682e636f6d000000060020260647000007000000000000a29f874f260647000007000000000000a29f884fc01300020001000002010006036e7335c013c01300020001000002010006036e7333c013c01300020001000002010006036e7334c013c01300020001000002010006036e7336c013c01300020001000002010006036e7337c013c0d6000100010000008f0004a29f0021c0d6000100010000008f0004a29f07e2c0c400010001000001270004a29f0209c0c400010001000001270004a29f0937c0e8000100010000005b0004a29f0121c0e8000100010000005b0004a29f0837c0fa00010001000001e00004a29f030bc0fa00010001000001e00004a29f0506c10c00010001000000d70004a29f0408c10c00010001000000d70004a29f0606c0d6001c0001000001df00102400cb002049000100000000a29f0021c0d6001c0001000001df00102400cb002049000100000000a29f07e2c0c4001c00010000012700102400cb002049000100000000a29f0209c0c4001c00010000012700102400cb002049000100000000a29f0937c0e8001c00010000005b00102400cb002049000100000000a29f0121c0e8001c00010000005b00102400cb002049000100000000a29f0837c0fa001c0001000001df00102400cb002049000100000000a29f030bc0fa001c0001000001df00102400cb002049000100000000a29f0506c10c001c0001000000d700102400cb002049000100000000a29f0408c10c001c0001000000d700102400cb002049000100000000a29f060600002904d0000000000000";
        let bytes = hex::decode(data).unwrap();
        let dns = DNS::from_bytes(&bytes).unwrap();
        println!("{:#?}", dns);

        let data = "3c4a81800001000100000000036170690667697468756203636f6d0000010001c00c000100010000017c000414cdf3a8";
        let bytes = hex::decode(data).unwrap();
        let dns = DNS::from_bytes(&bytes).unwrap();
        println!("{:#?}", dns);
    }

    #[test]
    fn test_packet() {
        let data = "ceb3818000010002000500180663727970746f0a636c6f7564666c61726503636f6d0000410001c00c0041000100000258008500010000010003026832000400086812068968120789000500470045fe0d00415d00200020bc1fde6579e0b4ba9259e26999292f8612b8c2085b9ac37d3984a3b0aaf1602c0004000100010012636c6f7564666c6172652d6563682e636f6d0000000600202606470000000000000000006812068926064700000000000000000068120789c00c002e000100000258006900410d030000012c6b0d9aa96b0adb8986c90663727970746f0a636c6f7564666c61726503636f6d0068e1d8cdbe6a243abdc206b9a9d63394599d1bfb576c915a957cc890caf4ff676678d142cea45422150ef41bf030d80f615290f365321900af40c2878ff56ea1c0dd00020001000001e90006036e7335c0ddc0dd00020001000001e90006036e7336c0ddc0dd00020001000001e90006036e7333c0ddc0dd00020001000001e90006036e7334c0ddc0dd00020001000001e90006036e7337c0ddc15d000100010000012f0004a29f0021c15d000100010000012f0004a29f07e2c13900010001000001bf0004a29f0209c13900010001000001bf0004a29f0937c16f00010001000001660004a29f0121c16f00010001000001660004a29f0837c14b00010001000000bc0004a29f030bc14b00010001000000bc0004a29f0506c18100010001000000e60004a29f0408c18100010001000000e60004a29f0606c15d001c00010000012f00102400cb002049000100000000a29f0021c15d001c00010000012f00102400cb002049000100000000a29f07e2c139001c00010000018800102400cb002049000100000000a29f0209c139001c00010000018800102400cb002049000100000000a29f0937c16f001c0001000001e900102400cb002049000100000000a29f0121c16f001c0001000001e900102400cb002049000100000000a29f0837c14b001c0001000000ba00102400cb002049000100000000a29f030bc14b001c0001000000ba00102400cb002049000100000000a29f0506c181001c0001000000e600102400cb002049000100000000a29f0408c181001c0001000000e600102400cb002049000100000000a29f0606c15d002e00010000012f006200010d03000151516b0d99966b0ada7686c90a636c6f7564666c61726503636f6d00236834a47a72fbee11384445014abeeb3b755af6df82708fd7fb3e8d021aef19af98288778f1ecf2ef4c94bc154f36c4c19f77fc4ac9054b06a5dc6a0d3d3537c15d002e00010000012f0062001c0d03000151516b0d99966b0ada7686c90a636c6f7564666c61726503636f6d00aa161f9af281868bcad57787a2444d15a9d85195f31f2a29f2270853ec6863c731aca009dbe91df21af573051ddbf53185dc1c183fc5e7d1c92a158db0149b98c139002e0001000001bf006200010d03000151516b0d9a276b0adb0786c90a636c6f7564666c61726503636f6d007994f8d1677e1e5c6af2de65236b8a85ca0f670b49072e3c662b4cd796178288fb3a61d5bb2f83d0c7a9fa5a48feb16c164a09d0ecf678769b09e4ff73fba7d500002904d0000080000000";
        let bytes = hex::decode(data).unwrap();
        let dns = DNS::from_bytes(&bytes).unwrap();
        println!("{:#?}", dns);
    }
}