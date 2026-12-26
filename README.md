# 📦 reqrio

### Browser-grade TLS Fingerprinting & High Performance HTTP Client

[![Github](https://github.com/xllgl2017/reqrio/actions/workflows/main.yml/badge.svg)](https://github.com/xllgl2017/reqrio/actions/workflows/main.yml)
[![Github](https://img.shields.io/github/v/release/xllgl2017/reqrio?display_name=tag&logo=github&label=release)](https://github.com/xllgl2017/reqrio/actions/workflows/main.yml)
[![PyPI](https://img.shields.io/pypi/v/reqrio.svg?logo=pypi)](https://pypi.org/project/reqrio/)
[![Npm](https://img.shields.io/npm/v/reqrio.svg?logo=npm)](https://www.npmjs.org/package/reqrio)
[![Maven](https://img.shields.io/maven-central/v/io.github.xllgl2017/reqrio?logo=apachemaven&label=maven)](https://search.maven.org/artifact/io.github.xllgl2017/reqrio)
[![Go](https://img.shields.io/github/v/release/xllgl2017/reqrio?display_name=tag&logo=go&label=go)](https://pkg.go.dev/github.com/xllgl2017/reqrio-bindings/go/reqrio)

[![Apache](https://img.shields.io/badge/license-Apache2.0-blue.svg?logo=apache)](https://github.com/xllgl2017/reqrio/blob/main/LICENSE-APACHE)
[![Javadocs](https://javadoc.io/badge/io.github.xllgl2017/reqrio/latest.svg)](https://javadoc.io/doc/io.github.xllgl2017/reqrio/latest)
---

🌐 **Official Website**: [reqrio](https://www.reqrio.com/)

💡 **Application Cases**: [TLS Forward](https://tlsfoward.com/) — Advanced packet capture tool built on reqrio

✨ **Free to use**: [Token](https://github.com/xllgl2017/reqrio/issues/43)This repo occasionally gives out free TOKENs

## Overview

&nbsp;&nbsp;&nbsp; &nbsp;&nbsp;&nbsp;`reqrio` is an HTTP request library designed for **protocol research, TLS
fingerprinting control, high-concurrency data collection, and complex network environment simulation**. It is primarily
used in scenarios requiring precise control over network behavior, such as protocol research, fingerprint analysis,
high-concurrency data collection, and request construction in complex anti-scraping environments.

&nbsp;&nbsp;&nbsp; &nbsp;&nbsp;&nbsp;`reqrio` provides browser-level TLS fingerprinting capabilities, including JA3,
JA4, and custom ClientHello functionality.

&nbsp;&nbsp;&nbsp; &nbsp;&nbsp;&nbsp;It also supports synchronous and asynchronous interfaces, multi-language binding,
streaming upload and download, and a low-memory design.

&nbsp;&nbsp;&nbsp; &nbsp;&nbsp;&nbsp;`reqrio` is an HTTP client request library written in Rust and bound to multiple
languages via ffi. It supports HTTP/1.1, HTTP/2.0, and HTTP/3 over QUIC when the `quic` feature is enabled;
TLS supports TLS 1.2 and TLS 1.3.

&nbsp;&nbsp;&nbsp; &nbsp;&nbsp;&nbsp;It also provides privacy-enhancing ECH (Encrypted ClientHello) with HPKE, built-in DoH (DNS-over-HTTPS)
resolution, and post-quantum ML-DSA (MLDSA44/65/87) signatures.

## reqrio focuses on another type of issue:

- Is the TLS ClientHello consistent with the browser?

- Is the header order controllable?

- Is HTTP/2 behavior controllable?

- Can the fingerprint be reproduced?

- Is memory sufficient for high-concurrency scenarios? Is low-performance sufficient?

- Does it support both synchronous and asynchronous requests?

## 🔐 TLS Stack and Fingerprint System

`reqrio`'s TLS capabilities are supported by **reqtls**, which is the core module of the entire project.

### 🧩 `reqtls` — TLS core engine

`reqtls` Responsible for building and controlling the behavior of TLS handshake:

- TLS 1.2 / TLS 1.3 handshake construction
- Fully orchestratable ClientHello generation
- Cipher suites order and policy control
- TLS extensions management
- ALPN / SNI control
- Session Ticket / Resumption support
- JA3 / JA4 fingerprint generation foundation
- ECH (Encrypted ClientHello) with HPKE (RFC 9180)
- QUIC / TLS 1.3 support (with the `quic` feature), including 1-RTT and external PSK
- Post-quantum ML-DSA (MLDSA44/65/87) signatures
- TLCP / SM2 support for the GM

> ⚠️ reqtls is not a system TLS wrapper, but rather an orchestratable TLS handshake constructor.

---

## ✅ Capability Comparison (HTTP Client Libraries)

| Capability / Feature           | reqrio | requests          | request-go           | curl_cffi   | geektls | netty       |
|--------------------------------|--------|-------------------|----------------------|-------------|---------|-------------|
| HTTP/1                         | ✅     | ✅                | ✅                   | ✅          | ✅      | ✅          |
| HTTP/2                         | ✅     | ❌                | ✅                   | ✅          | ✅      | ✅          |
| HTTP/3 / QUIC                  | ✅     | ❌                | ❌                   | ⚠️(limited) | ✅      | ✅          |
| HTTPS / TLS                    | ✅     | ✅                | ✅                   | ✅          | ✅      | ✅          |
| Automatic Cookie Management    | ✅     | ✅                | ✅                   | ✅          | ✅      | ❌          |
| Proxy Support                  | ✅     | ✅                | ✅                   | ✅          | ✅      | ✅          |
| IP + Domain Mode               | ✅     | ⚠️(DNS)           | ⚠️(adaptation layer) | ✅          | ✅      | ❌          |
| Redirect Control               | ✅     | ✅                | ✅                   | ✅          | ✅      | ❌          |
| Custom Headers                 | ✅     | ✅                | ✅                   | ✅          | ✅      | ✅          |
| Header Order Control           | ✅     | ❌                | ✅                   | ✅          | ✅      | ⚠️(limited) |
| Connection Reuse (Keep-Alive)  | ✅     | ✅                | ✅                   | ✅          | ✅      | ✅          |
| Streaming Requests / Responses | ✅     | ✅                | ✅                   | ✅          | ✅      | ✅          |
| Ultra-low Latency Optimization | ✅     | ❌                | ❌                   | ⚠️(limited) | ✅      | ✅          |
| High Concurrency Support       | ✅     | ⚠️(limited)       | ✅                   | ⚠️(limited) | ✅      | ✅          |
| HTTP/2 Fingerprinting          | ✅     | ❌                | ✅                   | ⚠️(limited) | ✅      | ❌          |
| HTTP/3 Fingerprinting          | ✅     | ❌                | ❌                   | ❌          | ✅      | ⚠️(limited) |
| TLCP                           | ✅     | ❌                | ❌                   | ❌          | ❌      | ⚠️(limited) |
| TLS Version Control            | ✅     | ⚠️(min/max)       | ✅                   | ⚠️(limited) | ✅      | ❌          |
| Session Key Export             | ✅     | ⚠️(configuration) | ⚠️(configuration)    | ✅          | ✅      | ❌          |
| Timeout Control                | ✅     | ✅                | ✅                   | ✅          | ✅      | ✅          |
| File Upload and Download       | ✅     | ✅                | ✅                   | ✅          | ✅      | ✅          |
| Multi-language Support         | ✅     | ❌                | ✅                   | ✅          | ✅      | ❌          |
| TLS Session Resumption         | ✅     | ⚠️(limited)       | ⚠️(limited)          | ⚠️(limited) | ✅      | ⚠️(limited) |
| mTLS (HTTP, client cert)       | ✅     | ✅                | ✅                   | ✅          | ✅      | ✅          |
| UA / TLS Coordination          | ✅     | ❌                | ✅                   | ❌          | ✅      | ❌          |
| Built-in DoH (DNS-over-HTTPS)  | ✅     | ❌                | ❌                   | ❌          | ❌      | ❌          |

* The `geektls` project is entirely AI-generated, and the conclusions are for reference only

---

## 🔐 TLS / fingerprint capability

| Capability / Feature                  | reqrio | requests          | request-go        | uTLS         | curl_cffi   | geektls           | netty       |
|---------------------------------------|--------|-------------------|-------------------|--------------|-------------|-------------------|-------------|
| Fully Controllable ClientHello        | ✅     | ❌                | ✅                | ⚠️(limited)  | ❌          | ✅                | ❌          |
| Import Raw ClientHello Bytes          | ✅     | ❌                | ✅                | ⚠️(template) | ❌          | ✅                | ❌          |
| JA3 / JA4 Construction                | ✅     | ❌                | ✅                | ⚠️(template) | ⚠️(limited) | ✅                | ❌          |
| JA3 / JA4 Calculation                 | ❌     | ❌                | ❌                | ❌           | ⚠️(limited) | ✅                | ❌          |
| Cipher Suites Ordering Control        | ✅     | ❌                | ✅                | ⚠️(template) | ⚠️(limited) | ✅                | ❌          |
| Extension Ordering Control            | ✅     | ❌                | ✅                | ⚠️(template) | ⚠️(limited) | ✅                | ❌          |
| Fine-grained TLS 1.2 / 1.3 Control    | ✅     | ⚠️(min/max)       | ✅                | ⚠️(limited)  | ⚠️(limited) | ✅                | ❌          |
| TLS Version Control                   | ✅     | ⚠️(min/max)       | ✅                | ✅           | ⚠️(limited) | ✅                | ❌          |
| ALPN Control                          | ✅     | ⚠️(limited)       | ✅                | ✅           | ⚠️(limited) | ✅                | ✅          |
| SNI + IP + Domain Mode                | ✅     | ⚠️(customized)    | ✅                | ✅           | ✅          | ✅                | ✅          |
| TLS Fingerprint Randomization         | ✅     | ❌                | ✅                | ❌           | ❌          | ✅                | ❌          |
| Custom TLS Fingerprint                | ✅     | ❌                | ✅                | ⚠️(template) | ❌          | ✅                | ❌          |
| Browser-level TLS Simulation          | ✅     | ❌                | ✅                | ⚠️(limited)  | ✅          | ✅                | ❌          |
| Built-in Browser Fingerprint Library  | ✅     | ❌                | ✅                | ⚠️(template) | ✅          | ✅                | ❌          |
| Session Ticket Orchestration          | ✅     | ❌                | ⚠️(limited)       | ❌           | ❌          | ✅                | ❌          |
| HRR (HelloRetryRequest)               | ✅     | ❌                | ❌                | ❌           | ❌          | ✅                | ❌          |
| Certificate Compression (Brotli)      | ✅     | ❌                | ✅                | ❌           | ⚠️(limited) | ✅                | ❌          |
| mTLS Mutual Authentication            | ✅     | ✅                | ✅                | ✅           | ✅          | ✅                | ✅          |
| Custom CA / certificate verify switch | ✅     | ✅                | ✅                | ✅           | ✅          | ✅                | ✅          |
| TLS Session Resumption                | ✅     | ⚠️(limited)       | ⚠️(limited)       | ⚠️(limited)  | ⚠️(limited) | ✅                | ⚠️(limited) |
| TLS 1.3 PSK / 1-RTT                   | ✅     | ❌                | ❌                | ❌           | ❌          | ⚠️(need improved) | ❌          |
| SSLKEYLOGFILE                         | ✅     | ⚠️(configuration) | ⚠️(configuration) | ✅           | ✅          | ✅                | ❌          |
| ECH                                   | ✅     | ❌                | ❌                | ❌           | ❌          | ✅                | ❌          |
| ECH KEYLOG                            | ✅     | ❌                | ❌                | ❌           | ❌          | ❌                | ❌          |
| TLCP / SM                             | ✅     | ❌                | ❌                | ❌           | ❌          | ❌                | ❌          |
| ML-DSA (Post-Quantum)                 | ✅     | ❌                | ❌                | ❌           | ❌          | ❌                | ❌          |

* The `geektls` project is entirely AI-generated, and the conclusions are for reference only
* `reqrio` does not provide JA3/JA4 calculation methods, but you can use `session_bytes()` to perform calculations

---

> ⚠️ Some features are for paid use

---

### 🌊 Low copy

`reqrio` It is a low-copy request sending engine used to efficiently send user data or file data to TCP after encryption
via TLS.`reqrio`.User-input form-data, JSON, bytes, and text data are converted to bytes for storage. A copy is only
performed once during the TLS encryption phase; data is borrowed in other phases. File uploads are read using
`into_reader` to reduce memory overhead.

```text

        Form  ┌────────┐encode->bytes ┌──────────┐             ┌──────────┐
 User ───────►│        │─────────────►│          │             │          │
        Json  │ ScReq  │  into_bytes  │  Request │ copy slice  │ fragment │ write ┌───────┐
              │ AcReq  │              │  borrow  │────────────►│  TLS     │──────►│  TCP  │
       Files  │(Engine)│ into_reader  │  reader  │             │ Encrypt  │       └───────┘
 User ───────►│        │─────────────►│          │             │          │
              └────────┘              └──────────┘             └──────────┘
```

## 🧱 Architecture Design

reqrio adopts a layered network stack design:

```text
┌────────────────────────────┐
│ HTTP Layer                 │
│ req / res / cookie / etc   │
└────────────┬───────────────┘
             │
┌────────────▼───────────────┐
│ Request Engine Layer       │
│ header ordering / stream   │
└────────────┬───────────────┘
             │
┌────────────▼───────────────┐
│ TLS Layer (reqtls)         │
│ handshake / cipher / ALPN  │
│ ClientHello builder        │
└────────────┬───────────────┘
             │
┌────────────▼───────────────┐
│ Transport Layer            │
│ TCP / proxy / socket       │
└────────────────────────────┘
```

## Multilingual binding

| Language | Type     | Status | Doc                                                                                                  |
|----------|----------|--------|------------------------------------------------------------------------------------------------------|
| -        | Official | ✅     | [link](https://www.reqrio.com/docs.html)                                                             |
| Rust     | Native   | ✅     | [docs.rs](❌)                                                                                        |
| Python   | FFI      | ✅     | [pypi](https://pypi.org/project/reqrio/)                                                             |
| Java     | JNI      | ✅     | [Maven](https://javadoc.io/doc/io.github.xllgl2017/reqrio/latest/org/xllgl2017/package-summary.html) |
| Node.js  | FFI      | ✅     | [Node.js](https://www.npmjs.com/package/reqrio)                                                      |
| Go       | CGO      | ✅     |                                                                                                      |
| Qt/C++   | FFI      | ✅     |                                                                                                      |

## Roadmap

### v0.4

- [x] TLS 1.3 Fingerprint / ClientHello control
- [x] HTTP/3 support when the `quic` feature is enabled
- [x] QUIC transport support when the `quic` feature is enabled

---

### v0.5

- [x] ECH (Encrypted ClientHello) with HPKE
- [x] Built-in DoH (DNS-over-HTTPS) resolution
- [x] ML-DSA (MLDSA44/65/87) post-quantum signatures
- [x] QUIC 1-RTT and external PSK support

---

### v1.0

- [ ] API Stable

- [ ] Documentation Site

- [ ] Long Term Support Version

## 🚀 Quick Satrt

## License

This project is an open-source project under the Apache 2.0 license.

## Contribute

You are welcome to submit issues and pull requests.

## Contact information

* Telegram Group: https://t.me/+VVfbAeug-ohhZjU1
* QQ Group: 1083315546