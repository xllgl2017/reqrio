use reqrio::*;
use std::sync::{Arc, LazyLock};
use std::{env, fs};
use std::thread::sleep;
use std::time::Duration;

#[allow(unused)]
static TOKEN: LazyLock<String> = LazyLock::new(|| fs::read_to_string("TOKEN").unwrap_or(env::var("REQRIO_TOKEN").unwrap_or("".to_string())));

#[allow(unused)]
static AUTH: LazyLock<String> = LazyLock::new(|| fs::read_to_string("../../AUTH1").unwrap_or(env::var("REQRIO_AUTH").unwrap_or("".to_string())));

#[cfg(feature = "log")]
const LOGER: Logger = Logger {
    module: &[],
    debug_file: None,
    info_file: None,
    warn_file: None,
    error_file: None,
    out_file: None,
};

#[cfg(feature = "log")]
fn test_log() {
    set_logger(&LOGER).unwrap();
    set_max_level(LevelFilter::Trace);
}

pub fn build_finger(
    suites: Vec<CipherSuite>,
    groups: Vec<NamedCurve>,
    sig_algs: Vec<SignatureAlgorithm>,
    alps: Vec<ALPN>,
    versions: Vec<Version>,
) -> Fingerprint {
    let tls = TlsFinger::Custom {
        record_version: Version::TLS_1_0,
        message_version: Version::TLS_1_2,
        suites,
        extensions: vec![
            Extension::StatusRequest(StatusRequest::OCSP),
            Extension::SupportedGroups(groups.clone()),
            Extension::EcPointFormats(vec![EcPointFormat::UNCOMPRESSED]),
            Extension::SignatureAlgorithms(sig_algs),
            Extension::SignedCertificateTimestamp,
            Extension::ExtendedMasterSecret,
            Extension::CompressionCertificate(vec![CompressionMethod::NULL]),
            Extension::SessionTicket,
            Extension::SupportedVersions(versions),
            Extension::PskKeyExchangeModes(vec![PskMode::PSK_DHE_KE]),
            Extension::KeyShare(groups.into_iter().map(KeyEntry::new).collect()),
            Extension::ApplicationSettings(alps.clone()),
            Extension::ServerName(vec![ServerName::HOSTNAME]),
            Extension::ApplicationLayerProtocolNegotiation(alps),
            Extension::PreShareKey
        ],
    };
    Fingerprint::new_tls(tls, TOKEN.as_str())
}

fn main() {
    #[cfg(feature = "log")]
    test_log();
    // let fingerprint = Fingerprint::from_idx(0, AUTH.as_str(), false).unwrap();
    // let fingerprint = Fingerprint::from_builtin("win-x64-chrome-152-h3", TOKEN.as_str(), false).unwrap();
    // return;
    // let url = "http://route.xiongmaodaili.com/xiongmao-web/sdApi/sdl?secret=c7dd71a2b921854eac0d15bb0b170178&orderNo=SDL20261108174614xftk036u&count=1&isTxt=1&proxyType=2&noTime=0&removal=0&provinceIds=&cityIds=&returnAccount=1";
    // let line = get(url, None).unwrap().text().unwrap();
    // let proxy = Proxy::try_from(format!(
    //     "socks5://{}:{}@{}",
    //     "202611061514333245",
    //     "lcrsko8g",
    //     "a329.zdtps.com:31166"
    // )).unwrap();
    // println!("{}", proxy);

    // let proxy = Proxy::try_from(format!(
    //     "socks5://{}",
    //     "a329.zdtps.com:31166"
    // )).unwrap();
    // println!("{}", proxy);


    // let ch = hex::decode("010001fc030336c13cb75e2cb58c62b77e37f8daa3bbaa6b1146d4ea92dcea6ae3cd6edac05e204f8d89e9e5f0a4b7adb37a403854dcc61f89e2c637b36ae98878ea3daf18345e0024130213031301c02cc030c02bc02fcca9cca8c024c028c023c027009f009e006b006700ff0100018f0000000e000c00000962622e636f6d2e6272000b000403000102000a00160014001d0017001e00190018010001010102010301040010000b000908687474702f312e31001600000017000000310000000d002a0028040305030603080708080809080a080b080408050806040105010601030303010302040205020602002b00050403040303002d00020101003300260024001d00204d584a5b16d4fc94d89aee57ede4dddb1d4cae2bcab820819b1f12f47462ac5c001500d5000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000").unwrap();
    // let fingerprint = Fingerprint::from_client_hello(Version::TLS_1_0, ch, TOKEN.as_str()).unwrap();
    let fingerprint = build_finger(vec![
        CipherSuite::TLS_AES_128_GCM_SHA256,
        CipherSuite::TLS_AES_256_GCM_SHA384,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    ], vec![
        NamedCurve::X25519,
        NamedCurve::X25519MLKEM768,
        NamedCurve::SecP256r1,
        NamedCurve::SecP384r1
    ], vec![
        SignatureAlgorithm::MLDSA44,
        SignatureAlgorithm::MLDSA65,
        SignatureAlgorithm::MLDSA87,
        SignatureAlgorithm::RSA_PKCS1_SHA1,
        SignatureAlgorithm::RSA_PKCS1_SHA256,
        SignatureAlgorithm::RSA_PKCS1_SHA384,
        SignatureAlgorithm::RSA_PKCS1_SHA512,
        SignatureAlgorithm::ECDSA_SECP256R1_SHA256,
        SignatureAlgorithm::ECDSA_SECP384R1_SHA384,
        SignatureAlgorithm::ECDSA_SECP521R1_SHA512,
        SignatureAlgorithm::RSA_PSS_PSS_SHA256,
        SignatureAlgorithm::RSA_PSS_PSS_SHA384,
        SignatureAlgorithm::RSA_PSS_PSS_SHA512,
        SignatureAlgorithm::RSA_PSS_RSAE_SHA256,
        SignatureAlgorithm::RSA_PSS_RSAE_SHA384,
        SignatureAlgorithm::RSA_PSS_RSAE_SHA512,
    ], vec![ALPN::HTTP20, ALPN::HTTP11], vec![Version::TLS_1_2, Version::TLS_1_3],
    );
    let mut req = ScReq::new()
        .with_alpn(ALPN::HTTP20)
        .with_verify(false)
        .with_timeout(Timeout::new_same(60000, 1))
        // .with_key_log("2.log")
        .with_ech(false)
        .with_auto_redirect(false)
        // .with_fingerprint(fingerprint)
        .with_env_key_log()
        // .with_proxy(proxy)
        // .with_proxy(Proxy::try_from("http://36.150.202.148:10951").unwrap())
        // .with_mtls(certs, key)
        // .with_proxy(Proxy::try_from("http://127.0.0.1:10280").unwrap())
        // .with_proxy(Proxy::try_from("socks5://127.0.0.1:10279").unwrap())
        ;
    let headers = json::object! {
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        "accept-language": "zh-CN,zh;q=0.9",
        "cache-control": "max-age=0",
        "priority": "u=0, i",
        "referer": "https://www.coupang.com/vp/products/9694611384",
        "sec-ch-ua": "\"Not;A=Brand\";v=\"8\", \"Chromium\";v=\"150\", \"Google Chrome\";v=\"150\"",
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": "\"Windows\"",
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "same-origin",
        "sec-fetch-user": "?1",
        "upgrade-insecure-requests": "1",
        "Accept-Encoding": "gzip,br,deflate",
        // "cookie": "x-coupang-target-market=KR; x-coupang-accept-language=ko-KR; PCID=17872459817849003608749; bm_mi=F7C64E8A7887F6DD80016A9188D8182D~YAAQj6UrFwrLgR6gAQAAJ3MpIADNYHG+CCLnd611+YRVIKHa1zxfI9OWRB8qhZCpfAvDKn40J9n5ZdsKRchTVttFJSjFB8XXO786NqvWJEVbWddLT54WGatIjWLhd72jOH8/+6ltGSaO2795cXG8IwKXchBZUCRFBh2tYCii8pmHk4DHwa8GUMn6prJ5fmEoHcLR7Irg51TRWB1K36GsXZnzBm2esPCGykyYAVCP+lqrwFJII8fd9ww+HBZn+jCsvwUAJQAFB3qWYMP69y0xe6iaZV8X6NpsPWSr/8V/qd430UbIqxbOyBSxIomfy6Yf6QSU9zjbtAvEh+bbTBvA7aC0VQ==~1; _abck=B78D35CF4F83A662248A7F2D5CEA5368~0~YAAQj6UrF9Yfgh6gAQAA2/YtIBAqEyW/t5ZPZv1KelyXJDyQ1WWMm1PVCDonOLbqx+dARiC9vqYF1NKRe/JwqMl5Zmd7ME4boTgU2jKZctfYkF5lT1p5BxbIK1jng8HV2I9fCShPvzNZ008Y0dJnYtFk1D8zka99YvhPXVCS4CVQ8ON/p6wuiJ+JVacFN6yeqS8doztkw5xTTiroojZV0r9vOine7E0u0myBdYsL+8GeiNQOxeibpjlN3A9XH/JFiURzt91wnFvayJw9DYLwyOw1yj/he21vN8ncZrXA+QsmBMCpPUotnyPzUSfBLQlOMZzTb2DhYiEveZ64WkytNfqk6bf75oo9hBhpuUk0VYlY/6aHXOyboTtgc0FtCAAhUsJGh3QofzCPm1/nb9kkSFjQhA3pzG6qQHhCWWlB4Gbq0Ugxo/6uXxUw6evfpWs+oKuZlQ6HVCDoOXzEM44mdIaZKQTtDWmkTP0B809/H7nmvmis0dzTLTYC4fj/WgZTj6Ei8i/cpi77R4tJCbup/yJZNuUexsZ2ELWSmARAByONSZNsf8/DtCbTezizH1JO6pA8VMx6ogm5MOy8Z6KblbE+XFUbAWBm3PFZnMuldIpD0smJkhKPxr70DNpKxp2H/7eh3iWCXeAVz3/pUq+E1Wc1B1A=~-1~-1~1787249580~AAQAAAAG%2f%2f%2f%2f%2fzOq7RjTdGT75tFxnB6wMxJgI7x2qCoKowDxOhMg9i2FOOouhvpIfGHiw52N+VgIJSMBBzvd8q7Pl%2f+g7DMKG5HIDYQ5%2fAXxM%2f6g~-1; ak_bmsc=1A5CA1DF18C96631131ABF16E428BC1F~000000000000000000000000000000~YAAQMQw0F+NmjfufAQAA9RMvIABQqXq+5aHoDi7T+NLGE0qO90RvOdRdCFEO03338oGMvcfJcqYHaEO2dxAjd56Bwi+ScyRYXi7EjGYvnOL0pJRE8KxrnItEdcmmYU0yn08oUj6DGi7upxyiM6YLGbWH7DEJBvgXOO/Hao7AtfOrQpiSj8NDbLBKFVYLmqq0h3SZJK48TKHelupD2ZxPxjrJo+e5QjKxK8vzb25srABS/olWvOkBRshzb9xztTHQ6NjRdUxMKFDl7sMlGy9+EvJYvQ3tA7v6QoGHY8W7ZLMxPJOmh2zEWWbtbdRmd5b8DeojU21GTFNHVln61mc+SGxyiEihRV0vThRgWRpZk3senRp6paGXEY5sdi7UU0Flrh9hSyd8+yssuH/c5ZgjrAMuel4VUNgvOv22Xp3xBM4lzkbGFyseFnN5iYtITlZNeL57aTpAY/JIpdB+lpd3pCdmhGPRFJEXUMndCocxrVk9dHAycV+4NOd3yT7jxlR3W2FH+hRD1t66+uiW; bm_sc=4~1~690404244~YAAQMQw0F+VmjfufAQAA9RMvIAkQ/wp6kUIxWG5sp8wV5H/lJ5DkXnW3mEMc5IPEF/7wRU5vlQObGZMM2WDfZpIzWLEGuqbUzLVbiX9/V3lIOP0iqj3BxBbWNm7MZ0uNNKwLIwKKeAqgZoMJY2IJ6pNZVxKmLYcE/LniBwHOx0nJcaxbRw9Sumu7tBpq3fFx3GU86ZdLpaJ6nwDKSmsCHD6OP4ULTOkkBJYe/iKYgOZzYBme6iPOreUnDBNujOqMnEIsTLxENWuLa89dpRU3ktWaV9FHwQM43AYkI1YbI9TktA2iZWEFaKVOGLmm1QBOLxHueJxi0+u0EykirGb5RiKYq2wqR/0kcO0HmGRanyKx1kTJePEzTyd3Qq1kIGdwMO0nSU6zvJzfaH1MDQ7hHRYbvmcvDqSjMFdXWFsif/C1OGK3Uh2PQnPLEkEVHeN/t6eXjdS7jyBn4ix+zW/qnvNlCHSDsW7OHhg+9DREmZn//itZ0FmdoPGB4nEW36pYc67Y0JpD90E2zOVes9keUJN/5UjA/03Ul63VPS6f8eiDGyQAp1oT5B9UzfdZk0CjHiwhVn0g+TeC01RdBNrmczMPLpFpchG5FYX3d9TYR4QeWDU76U0R7RxJaXqPwWj8m9Ozn7azN0fXLViy9n4NhqY=~0~0~0; bm_so=FF801D3AF15FC270A6F2A0A271EC3F97AA41613D674107B02FC8DF69D1E8EA2F~YAAQMQw0F+ZmjfufAQAA9RMvIAjr9BFFOxlX/Edwqwy5TQo3lZTLxwIWz9ltVqn3YUIjWuoJh8B7poV+3bdZM67dj6Pn7Gp/+OpzXZriZ1lCyHSkAbeuqLWoe7c+F6Z/1CuzEpmwnOTCTEAQl8ltad1294ph1OZWSx+TRMB+QqQoxpHHaLjLiwmH0SGAmufnx5X4WYo5bStmquu/8iOhvWxlI7ovguZsYhrv/4/aYV5Vhx33t6LQGx0Awnhqfe2QFa59k0LwvR00wlDjdfcxaZlsY1kH/jPRWEGEsGsQ6OxdTDwuY2TirR+mWP4fR624eibogcDt3LPj5s4ieBMaKJ/KLL2HGlAWehWefyFBDyxyYVT4s86yLggwAa/5sgi91Bwq7Xk7eiiYZ84E6dk9QgaGm76ZumSLh58+9UeT7Y6RRgngeTDCHkWUmct2+cyxPuZ0ZVdKpRGGyRH4CnHKb+uuAw==; bm_sz=0EC0FEB9F0263E55B081C7FAFBA9DED2~YAAQMQw0F+hmjfufAQAA9RMvIAAOGeLNEp40aXs9ilifjpHbgR8HiJ7pd7IXedBY20DGdC49PRzvtlCNm2+S8cJMxDM2TMEGKaMnC7D6/EWGiapukM5FDEqLgfIgbV611QFygngobhNbIgERTT+iCRd5uliBbTtdwE3JN+ViO/Kto0eqpLAsHTbiIFRIoUo1ThGbNYFeVVBn3zoTil/NlEs6SEPlROOKdyd2+f2LAYM/QY+fEjZaB/fhTOg5EGEfKawCclKPV7SeleCgx17mcrBPyBGj9iBjJkLcwi3wk2F7R2c6KxHRhOGF2klxtl26X4Ly0WBoErT9gE7Y61mX3dEHOWU4nL6ANhe3o7oEbDGnxYnUq21jWUU1aNkKe0NkcmIt6vgCYJAUbCOFalwFbE+WjoJWJXrtqVFiwi9gtJqisKJC0CTTBS5IG1/nrRC7Ue+7n4bwsteE0dnGm+c=~3486787~4469042; bm_lso=FF801D3AF15FC270A6F2A0A271EC3F97AA41613D674107B02FC8DF69D1E8EA2F~YAAQMQw0F+ZmjfufAQAA9RMvIAjr9BFFOxlX/Edwqwy5TQo3lZTLxwIWz9ltVqn3YUIjWuoJh8B7poV+3bdZM67dj6Pn7Gp/+OpzXZriZ1lCyHSkAbeuqLWoe7c+F6Z/1CuzEpmwnOTCTEAQl8ltad1294ph1OZWSx+TRMB+QqQoxpHHaLjLiwmH0SGAmufnx5X4WYo5bStmquu/8iOhvWxlI7ovguZsYhrv/4/aYV5Vhx33t6LQGx0Awnhqfe2QFa59k0LwvR00wlDjdfcxaZlsY1kH/jPRWEGEsGsQ6OxdTDwuY2TirR+mWP4fR624eibogcDt3LPj5s4ieBMaKJ/KLL2HGlAWehWefyFBDyxyYVT4s86yLggwAa/5sgi91Bwq7Xk7eiiYZ84E6dk9QgaGm76ZumSLh58+9UeT7Y6RRgngeTDCHkWUmct2+cyxPuZ0ZVdKpRGGyRH4CnHKb+uuAw==~1787246351253; bm_sv=7DADA63E2D6E36AFF224B46583ABA1E6~YAAQMQw0F0pnjfufAQAAuhcvIABM4aU31cxcq8XbybtXPmpkrhzfyuO1dG0gEjQiQR6zqdjJyBsIPaWowjp/Sqbl14Tlae1YB1Cwg6AH6GCQ8lLkqyvLeSFo7bO568C6DW5jgTujsQiPFiodn2XkYjd/u8PI/8fSOcQUFISj1U+Ys23c24RsAzBBAbh4NYARBCxdXhYepCUF4K0i4wrKHZEB/X19O7MiacUqdmWhUmvtM+Ei40uljpMu0/Bu+/CnsD0=~1; x-cp-s=YzE9MyZjMj0xLjIuNCZjMz0xNzg3MjQ2NDEwOTUxJmM0PWFVNW9LMmhKY1VWM2NIbFhkbkZTT0RoeWNXRnJjVk5GZEV4eVFYTk9OM013VDJGTGJVeDZkM3BJUzBsdWFqUm5TME54SzNGeU55c3hjR3BsWjNWSksydHlZbFZuZFhrNGFHZGlaM05LUXpoMGNWUnRkR3hCT0VkdFNrTlBhVFJSVW10Sk5GSm5hRWRrWjBwRGVFWlJPSGxwTlVOT2FUUm5aa2RTVFVwSGFHTkNhWGxKU1dsVGQzSnZTVEJJY1RZeVMweHhPSFp2YVVWb1NUZEomYzU9Y29tLmNvdXBhbmcud2ViJmM2PSZjNz0mYzg9ZTRjZmY5NDcwZDRkNGI5M2JkYzM2ZTU1NTNiNmQ3ZmUmYzk9MiZzMT1uU0IvWVMxQlF3T28waFBJdVozbTF5d2dPV2RYYXI5dXpna2J1K2tFTmdVPSZzMj0xLjEuMA==; bm_s=YAAQMQw0FyCPjfufAQAAK4cwIAW4dnuXqeQ5lnLFfUhaZ2R6K/S8oo+JjnUbR6BVm9hM3zI0AOXEDgGcpJOK5xbarUFEzMqyUuv9PN9rEuGgF7EtJMBnVmlFFqy5JVIbIANGjQuTXu7YdtEWYSeEaTnxnKbwK/ppta0t3yY96D4VBBOWrZeNs8J/lsWzNzGEkZpfEZ+xAWhXQHVM/rWF+rqamQzdCCl4ij7BgnPWWiWYPGQluhZZCn/MUPXi8eugzVirOE9kXgu/iQjv4ZcwFYXAtEHWT6BZKLvokjEqhQyzYceuR0HV0r85MKzJ7njQAyWzz9D5di6nJ13AIqI2jyhiZHUoW747tp3yrvVRdkPXp99DP98oa+dJc6XdoP84rWKw7wHjqTj6BhcMrd41UbybUqyKMM4vWo/Bi0LEhUT9fJSzUbXDTH6xBDB8kyuCNZ8GuisfxLTrV4fKNgvXY+oPMenL/iLrLXttJT0ukxFxDcUD2EDbVr9sGMLkRJi0zm9DKHLEtg3GEG3fRprH1c3DvIxP0iIIOYLYGfVxBilcrNqfw/6/yOBf5gJaQJqR/ArMiO488fb3wb6F+hDhzTzQRyVF3SFb9lBzJA1uzbjkEZh8vn49ozCRzohR5vxqlnP7wuzicPrvDo4pOAsrlF849CPayORPQzDbKhpgk/mdDkBrHRVHRQFPw8YrtVcKR4X5zMBdteNQa2IXM0fYSU1q3kVXhBqdKaQhCti4pAq1OlCnrMwe5MbRwRqIo7sNytzu6zeoYLUeKFCZvwkGwzSmpmbrxFKeruvSt8PbU4u8KoM/1AaAlDRsT8M1eGw6gYmqhji88Ejboh+AKX57UPHU3Ud67d71NO2DtC3V+896eSy1CF5YogcECZhPyyUq4ND2jyswqpKJpaWy4Fephj0uPhPHjs4R79vCUnPYft23roOA0g4eICfWH/heZmiI/X/UbC8QUxgRpFJSMUH5zsrgPXsujjOIwgYSvCFVTup4YQogM9VIzc8SR0hdygpYWRuGmDYJvvPnlI6mw56r0+Y1MLL8hzkG0qDOdQs1S5Zlk07y36b3ZT6sEuwQnyB8CQIdoflTPAgFs0qKqVVmypijf50c6PrcoSMlDm7HWfMcV8VUAur11iy+oAWtJzZ/tA8=",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
    };
    req.set_headers_json(headers);


    // let res1 = req.get("https://img-s-msn-com.akamaized.net", None).unwrap();
    // let url = "https://ts3.tc.mm.bing.net/th/id/ODF.dsR0yzVOEBuWxCU9cjAM4Q?w=32&h=32&qlt=96&pcl=fffffa&o=6&pid=1.2";
    // let sid1 = req.send(Method::GET, url, None).unwrap();
    // let url = "https://ts3.tc.mm.bing.net/th/id/ODF.pnhuF5msYDWgeLYHsiLTig?w=32&h=32&qlt=95&pcl=fffffa&o=6&pid=1.2";
    // let sid2 = req.send(Method::GET, url, None).unwrap();

    // let res1 = req.get("https://docs.rs", None).unwrap();
    // let res1 = req.get("https://www.rfc-editor.org/info/rfc9001/#section-5.8", None).unwrap();
    // let sid1 = req.send(Method::GET, "https://cn.bing.com/search?q=http%3A%2F%2Fwww.oiedrani.com%2Farticle%2F996e199002.html", None).unwrap();


    // sleep(Duration::from_secs(5));
    // let sid2 = req.send(Method::GET, "https://cn.bing.com/?scope=web&FORM=SUPEDD&pc=U531", None).unwrap();
    // let res1 = req.get("https://docs.rs", None).unwrap();
    // let res1 = req.get("https://www.wireshark.org/", None).unwrap();
    // let res1 = req.get("https://www.coupang.com/np/categories/400536?eventCategory=breadcrumb", None).unwrap();
    // println!("{}", res1.raw_string());
    // let res1 = req.get("https://www.dickssportinggoods.com/p/2026-topps-flagship-football-mega-box-26topufang4p4ib5vqjhq/26topufang4p4ib5vqjhq", None).unwrap();
    // let res1 = req.get("https://www.coupang.com/np/categories/400536?eventCategory=breadcrumb", None).unwrap();
    // println!("{}", res1.raw_string());
    // println!("{}", res2.raw_string());

    // let res1 = req.recv(sid1).unwrap();
    // println!("{}", res1.raw_string());

    // let res1 = req.get("https://www.baidu.com/", None).unwrap();
    // let res1=req.get("https://h5.moutai519.com.cn",None).unwrap();
    // let res1 = req.get("https://m.sogou.com", None).unwrap();
    // let res1 = req.get("https://127.0.0.1:7878", None).unwrap();
    // let res1 = req.get("https://m.so.com", None).unwrap();

    // let res1 = req.get("https://bb.com.br/", None).unwrap();

    // let res1 = req.get("https://pqc.pqcrypta.com/", None).unwrap();
    // let res1 = req.get("https://cn.bing.com", None).unwrap();
    // let res1 = req.get("https://bing.com/", None).unwrap();
    // let res1 = req.get("https://crypto.cloudflare.com/", None).unwrap();
    req.re_conn(Some(&Url::try_from("https://assets.msn.cn/").unwrap())).unwrap();
    let t = Time::now_mills();
    let res1 = req.get("https://assets.msn.cn/", None).unwrap();
    while Time::now_mills() - t < 1050 {
        sleep(Duration::from_millis(1))
    }
    println!("{}", Time::now_mills() - t);
    // let session = req.tls_session().cloned();
    // println!("{:#?}", session);
    // req.set_tls_session(session);
    // req.re_conn(None).unwrap();
    // let res1 = req.get("https://signin.aws.amazon.com/signup?request_type=register", None).unwrap();
    // assert_eq!(res1.status(), HttpStatus::OK);
    // let j = res1.json().unwrap();ip.dst == 192.168.34.19
    // assert!(j["slideshow"].is_object());

    println!("{:#?}", req.tls_session());
    let mut session = req.tls_session().cloned().unwrap();
    session.set_session_id(&rand::random::<[u8;32]>());
    req.set_tls_session(Some(session));
    req.set_fingerprint(fingerprint);
    req.re_conn(None).unwrap();


    // println!("{}", res1);

    // let sid2 = req.send(Method::GET, "https://cn.bing.com/search?q=3516541635&rdr=1&rdrig=4B500EC883E54B3881736EA98E8C2AF4", None).unwrap();
    // let res2 = req.recv(sid2).unwrap();
    // let res2 = req.post("https://www.dola.com/passport/web/send_code", None).unwrap();
    // println!("{}", res2.raw_string());
    // let res2=req.get("https://docs.rs/fluidattacks-blends/0.7.0/fluidattacks_blends/",None).unwrap();
    // println!("{}", res2.raw_string());
    // println!("{}", res2.raw_string());
    // println!("{}", Time::now().as_mills() - t.as_mills())
    // fs::write("data/coder/chunk_gzip.bin", res.raw_body()).unwrap();
    // println!("{} {:?}", res.raw_body().len(), res.raw_body());
    // let res = req.get("https://117.89.181.21".sni("m.sogou.com"), None).unwrap();
    // println!("111={}", res.header());
    // let res = req.get("https://h5.moutai519.com.cn".sni("h5.moutai519.com.cn"), None).unwrap();
    // let res = req.get("https://aswbe.ana.co.jp/webapps/reservation/flight-search", None).await.unwrap();
    // req.re_conn(None).unwrap();
    // let res = req.get("https://aswbe.ana.co.jp/webapps/reservation/flight-search", None).await.unwrap();
    // let res = req.get("https://oauth.hubei.gov.cn:8443/", None).await.unwrap();
    // let res = req.get("https://104.18.34.137".sni("whatnot.com"), None).await.unwrap();
    // let res = req.get("https://150.139.229.223".sni("h5.moutai519.com.cn"), None).unwrap();
    // let res = req.get("https://117.89.181.21".sni("m.sogou.com"), None).unwrap();

}