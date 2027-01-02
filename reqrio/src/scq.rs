use crate::body::Body;
use crate::ext::{ReqPriExt, ReqUrl};
use crate::stream::{CertAuth, HTTPStream, SendParam, Stream};
use crate::*;
use json::JsonValue;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Reusable synchronous HTTP client session.
pub struct ScReq {
    header: Header,
    stream: HTTPStream,
    timeout: Timeout,
    proxy: Proxy,
    fingerprint: Fingerprint,
    verify: bool,
    auto_redirect: bool,
    redirect_times: i32,
    ech: bool,
    client_auth: Arc<CertAuth>,
    alpn: ALPN,
    key_log: Option<Arc<String>>,
    url: Url,
    tls_session: Option<TlsSession>,
    responses: HashMap<u64, StreamMessage>,
    recv_ids: HashSet<u64>,
    version: Version,
    sig_context: &'static [u8],
}

impl Default for ScReq {
    fn default() -> Self {
        ScReq {
            header: Header::default(),
            stream: HTTPStream::NonConnection,
            timeout: Timeout::default(),
            proxy: Proxy::Null,
            fingerprint: Fingerprint::default(),
            verify: true,
            auto_redirect: true,
            ech: false,
            redirect_times: i32::MAX,
            client_auth: Arc::new(CertAuth::default()),
            alpn: ALPN::HTTP20,
            key_log: None,
            url: Url::default(),
            tls_session: None,
            responses: HashMap::with_capacity(20),
            recv_ids: HashSet::new(),
            version: Version::TLS_1_3,
            sig_context: &[],
        }
    }
}


impl ScReq {
    /// Create a new request session with default settings.
    pub fn new() -> ScReq {
        ScReq::default()
    }

    pub fn get<'a>(&mut self, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<Response> {
        self.fetch(Method::GET, url, body)
    }

    pub fn post<'a>(&mut self, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<Response> {
        self.fetch(Method::POST, url, body)
    }

    pub fn put<'a>(&mut self, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<Response> {
        self.fetch(Method::PUT, url, body)
    }

    pub fn options<'a>(&mut self, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<Response> {
        self.fetch(Method::OPTIONS, url, body)
    }

    pub fn delete<'a>(&mut self, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<Response> {
        self.fetch(Method::DELETE, url, body)
    }

    pub fn head<'a>(&mut self, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<Response> {
        self.fetch(Method::HEAD, url, body)
    }

    pub fn trace<'a, E>(&mut self, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<Response> {
        self.fetch(Method::TRACE, url, body)
    }

    pub fn patch<'a, E>(&mut self, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<Response> {
        self.fetch(Method::PATCH, url, body)
    }

    pub fn query<'a>(&mut self, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<Response> {
        self.fetch(Method::QUERY, url, body)
    }

    pub fn send_raw<'a, U, B>(&mut self, method: Method, url: U, body: B, header: &Header) -> HlsResult<u64>
    where
        U: Into<ReqUrl<'a>>,
        B: Into<Body<'a>>,
    {
        let url = url.into().build()?;
        self.set_url(url.as_ref())?;
        let sid = self.stream.send_sync(SendParam {
            method,
            url: url.as_ref(),
            body: body.into(),
            priority: self.fingerprint.h2().priority,
            weight: self.fingerprint.h2().weight,
            header,
        })?;
        self.responses.insert(sid, StreamMessage::new(sid, method));
        Ok(sid)
    }

    /// Send a request and return its request id.
    ///
    /// * `method` - HTTP method.
    /// * `url` - request URL.
    /// * `body` - request body.
    pub fn send<'a>(&mut self, method: Method, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<u64> {
        let url = url.into().build()?;
        self.set_url(url.as_ref())?;
        let sid = self.stream.send_sync(SendParam {
            method,
            url: url.as_ref(),
            header: &self.header,
            body: body.into(),
            priority: self.fingerprint.h2().priority,
            weight: self.fingerprint.h2().weight,
        })?;
        self.responses.insert(sid, StreamMessage::new(sid, method));
        Ok(sid)
    }

    /// Receive a response for a request id.
    ///
    /// * `sid` - request id returned by `send`.
    pub fn recv(&mut self, sid: u64) -> HlsResult<Response> {
        if self.recv_ids.remove(&sid) && let Some(resp) = self.get_resp(sid) { return Ok(resp); }
        loop {
            let ids = self.stream.recv_sync(&mut self.responses)?;
            ids.into_iter().for_each(|id| { self.recv_ids.insert(id); });
            if self.recv_ids.remove(&sid) && let Some(resp) = self.get_resp(sid) { return Ok(resp); }
        }
    }

    pub fn recv_stream(&mut self, sid: u64) -> HlsResult<&StreamMessage> {
        loop {
            let resp = self.responses.get(&sid).ok_or("response not inited or finished")?;
            if !resp.header.is_empty() || self.recv_ids.remove(&sid) { break; }
            let ids = self.stream.recv_sync(&mut self.responses)?;
            ids.into_iter().for_each(|id| { self.recv_ids.insert(id); });
        }
        let resp = self.responses.get(&sid).ok_or("response not inited or finished")?;
        Ok(resp)
    }

    pub fn next_chunk(&mut self, sid: u64) -> HlsResult<Option<&[u8]>> {
        loop {
            let resp = self.responses.get(&sid).ok_or("response not inited or finished")?;
            if !resp.body.is_empty() { break; }
            if self.recv_ids.remove(&sid) {
                self.responses.remove(&sid);
                return Ok(None);
            }
            let ids = self.stream.recv_sync(&mut self.responses)?;
            ids.into_iter().for_each(|id| { self.recv_ids.insert(id); });
        }
        let resp = self.responses.get_mut(&sid).ok_or("response not inited or finished")?;
        let offset = resp.body.offset();
        resp.body.reset();
        Ok(Some(resp.body.slice(offset)))
    }

    /// Streaming request; returns only the headers, and the request body must be consumed via `next_chunk`.
    pub fn send_stream<'a>(&mut self, method: Method, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<&StreamMessage> {
        let sid = self.send(method, url, body)?;
        self.recv_stream(sid)
    }

    ///超过最大自动跳转，返回最后一个响应
    fn handle_recv(&mut self, mut sid: u64) -> HlsResult<Response> {
        let mut redirect_times = 0;
        let mut resp = self.recv(sid)?;
        if self.tls_session.is_none() { self.tls_session = self.stream.tls_session().cloned() }
        while redirect_times < self.redirect_times {
            let code = resp.status.code();
            if self.auto_redirect && (300..400).contains(&code) {
                let location = resp.header.location().ok_or("missing location")?;
                let location = match location.starts_with("http") {
                    true => Cow::Borrowed(location),
                    false => Cow::Owned(format!("{}://{}{}", self.url.scheme(), self.url.addr(), location))
                };
                sid = self.send(Method::GET, location.as_ref(), Body::none())?;
                resp = self.recv(sid)?;
                redirect_times += 1;
                continue;
            }
            return Ok(resp);
        }
        Ok(resp)
    }

    fn check_recv(&mut self, i: i32, sid: u64) -> HlsResult<Option<Response>> {
        let res = self.handle_recv(sid);
        match res {
            Ok(res) => return Ok(Some(res)),
            Err(e) => if i >= self.timeout.handle_times() {
                return Err(e);
            } else if self.timeout.is_peer_closed(e.to_string()) {
                self.re_conn(None)?;
            }
        }
        Ok(None)
    }

    pub fn fetch_raw<'a, U, B>(&mut self, method: Method, url: U, body: B, header: &Header) -> HlsResult<Response>
    where
        U: Into<ReqUrl<'a>>,
        B: Into<Body<'a>>,
    {
        let body = body.into();
        let url = url.into().build()?;
        for i in 0..self.timeout.handle_times() {
            let sid = self.send_raw(method, url.as_ref(), &body, header)?;
            if let Some(resp) = self.check_recv(i + 1, sid)? { return Ok(resp); }
        }
        Err("stream io error".into())
    }

    pub fn fetch<'a>(&mut self, method: Method, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<Response> {
        let body = body.into();
        let url = url.into().build()?;
        for i in 0..self.timeout.handle_times() {
            let sid = self.send(method, url.as_ref(), &body)?;
            if let Some(resp) = self.check_recv(i + 1, sid)? { return Ok(resp); }
        }
        Err("stream io error".into())
    }

    pub fn connect<'a>(mut self, url: impl Into<ReqUrl<'a>>) -> HlsResult<ScReq> {
        let url = url.into().build()?;
        self.re_conn(Some(url.as_ref()))?;
        Ok(self)
    }

    pub fn re_conn(&mut self, url: Option<&Url>) -> HlsResult<()> {
        self.recv_ids.clear();
        self.responses.clear();
        for i in 1..=self.timeout.connect_times() {
            let config = ClientConfig {
                sni: url.unwrap_or(&self.url).sni(),
                alpn: &self.alpn,
                fingerprint: self.fingerprint.tls(),
                client_cert: &self.client_auth.cert,
                cert_key: &self.client_auth.key,
                verify: self.verify,
                ca_certs: &self.client_auth.ca,
                key_log: self.key_log.clone(),
                session: self.tls_session.take(),
                version: self.version,
                sig_context: self.sig_context,
            };
            let param = ConnParam {
                url: url.unwrap_or(&self.url),
                proxy: &self.proxy,
                timeout: &self.timeout,
                ech: self.ech,
            };
            match self.stream.conn_sync(config, param, &self.fingerprint) {
                Ok(alpn) => {
                    #[cfg(feature = "log")]
                    debug!(
                        "[AcReq] Connected | ALPN: {} | RemoteAddr: {}",
                        alpn,
                        url.unwrap_or(&self.url).addr(),
                    );
                    self.header.init_by_alpn(alpn);
                    if let Some(url) = url { self.url = url.clone(); }
                    return Ok(());
                }
                Err(e) => if i >= self.timeout.connect_times() {
                    return Err(e);
                }
            }
        }
        Err("[ScReq] connection error".into())
    }

    pub(crate) fn set_url(&mut self, url: &Url) -> HlsResult<()> {
        if !self.url.addr().host().eq_ignore_ascii_case(url.addr().host()) ||
            self.url.addr().port() != url.addr().port() ||
            self.url.scheme() != self.stream.scheme()
        {
            self.re_conn(Some(url))?;
        }
        Ok(())
    }

    /// Send a request and require an HTTP 200 status.
    ///
    /// * `method` - HTTP method.
    /// * `url` - request URL.
    /// * `body` - request body.
    pub fn send_check<'a>(&mut self, method: Method, url: impl Into<ReqUrl<'a>>, body: impl Into<Body<'a>>) -> HlsResult<Response> {
        let url = url.into().build()?;
        let response = self.fetch(method, url.as_ref(), body.into())?;
        self.check_status(url.as_ref(), &response)?;
        Ok(response)
    }

    /// Send a request and validate errors, including body errors, then return JSON.
    /// 1. Send the request and validate the HTTP status code; return an error if it is not 200.
    /// 2. Compare the provided value using the supplied key, for example: {"code":200,..}; pass `k` as `code` and `v` as `200`. If it does not match, return an error.
    pub fn send_check_json<'a>(
        &mut self,
        method: Method,
        url: impl Into<ReqUrl<'a>>,
        body: impl Into<Body<'a>>,
        k: impl AsRef<str>,
        v: impl ToString,
        e: Vec<impl AsRef<str>>,
    ) -> HlsResult<JsonValue> {
        let response = self.send_check(method, url, body.into())?;
        self.check_res(response, k, v, e)
    }
}

impl ReqStreamExt for ScReq {
    fn into_stream(self) -> HlsResult<Stream> {
        self.stream.into_stream()
    }

    fn http_stream_mut(&mut self) -> &mut HTTPStream {
        &mut self.stream
    }
}

impl ReqPriExt for ScReq {
    fn responses(&mut self) -> &mut HashMap<u64, StreamMessage> {
        &mut self.responses
    }
}

impl ReqExt for ScReq {
    fn header_mut(&mut self) -> &mut Header {
        &mut self.header
    }

    fn header(&self) -> &Header {
        &self.header
    }

    fn timeout(&self) -> &Timeout {
        &self.timeout
    }

    fn timeout_mut(&mut self) -> &mut Timeout {
        &mut self.timeout
    }

    fn set_proxy(&mut self, proxy: Proxy) {
        self.proxy = proxy;
    }

    fn set_verify(&mut self, verify: bool) {
        self.verify = verify;
    }

    fn proxy(&self) -> &Proxy { &self.proxy }

    fn set_auto_redirect(&mut self, auto_redirect: bool) {
        self.auto_redirect = auto_redirect;
    }

    fn set_max_redirect_exceeds(&mut self, max_redirect_exceeded: i32) {
        self.redirect_times = max_redirect_exceeded
    }

    fn set_key_log(&mut self, path: impl Into<String>) {
        self.key_log = Some(Arc::new(path.into()));
    }

    fn set_ech(&mut self, ech: bool) {
        self.ech = ech;
    }

    fn set_alpn(&mut self, alpn: ALPN) {
        self.alpn = alpn;
    }

    fn set_version(&mut self, version: Version) {
        self.version = version;
    }

    fn set_client_auth(&mut self, auth: Arc<CertAuth>) {
        self.client_auth = auth;
    }

    fn set_tls_session(&mut self, tls_session: Option<TlsSession>) {
        self.tls_session = tls_session;
    }

    fn tls_session(&self) -> Option<&TlsSession> {
        self.stream.tls_session()
    }
    fn fingerprint_mut(&mut self) -> &mut Fingerprint {
        &mut self.fingerprint
    }

    fn set_sig_ctx(&mut self, sig_ctx: &'static [u8]) {
        self.sig_context = sig_ctx;
    }
}