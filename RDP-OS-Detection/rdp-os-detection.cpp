#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <sspi.h>
#include <schannel.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <fstream>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "secur32.lib")

static const uint32_t PROTOCOL_RDP = 0x00000000;
static const uint32_t PROTOCOL_SSL = 0x00000001;
static const uint32_t PROTOCOL_HYBRID = 0x00000002;
static const uint32_t PROTOCOL_HYBRID_EX = 0x00000008;

static const uint8_t TYPE_RDP_NEG_REQ = 0x01;
static const uint8_t TYPE_RDP_NEG_RSP = 0x02;
static const uint8_t TYPE_RDP_NEG_FAILURE = 0x03;

static const uint16_t MSV_AV_EOL = 0;
static const uint16_t MSV_AV_NB_COMPUTER_NAME = 1;
static const uint16_t MSV_AV_NB_DOMAIN_NAME = 2;
static const uint16_t MSV_AV_DNS_COMPUTER_NAME = 3;
static const uint16_t MSV_AV_DNS_DOMAIN_NAME = 4;
static const uint16_t MSV_AV_DNS_TREE_NAME = 5;
static const uint16_t MSV_AV_TIMESTAMP = 7;

static const uint32_t NTLMSSP_NEGOTIATE_VERSION = 0x02000000;

static const unsigned char CREDSSP_NTLM_NEGOTIATE_BLOB[] = {
    0x30,0x37,0xA0,0x03,0x02,0x01,0x60,0xA1,0x30,0x30,0x2E,0x30,0x2C,0xA0,0x2A,0x04,0x28,
    'N','T','L','M','S','S','P',0x00,
    0x01,0x00,0x00,0x00,
    0xB7,0x82,0x08,0xE2,
    0x00,0x00, 0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00, 0x00,0x00, 0x00,0x00,0x00,0x00,
    0x0A, 0x00, 0x63,0x45, 0x00,0x00,0x00, 0x0F
};

struct RdpNtlmError : public std::runtime_error {
    explicit RdpNtlmError(const std::string& m) : std::runtime_error(m) {}
};

static std::string hexStatus(const char* what, long status) {
    char buf[96];
    std::snprintf(buf, sizeof(buf), "%s (0x%08lX)", what, static_cast<unsigned long>(status));
    return buf;
}

static uint16_t rd_u16le(const unsigned char* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
static uint32_t rd_u32le(const unsigned char* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
        (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
static uint64_t rd_u64le(const unsigned char* p) {
    return static_cast<uint64_t>(rd_u32le(p)) | (static_cast<uint64_t>(rd_u32le(p + 4)) << 32);
}

static std::string utf16le_to_utf8(const unsigned char* data, size_t len) {
    if (len < 2) return std::string();
    int wlen = static_cast<int>(len / 2);
    const wchar_t* w = reinterpret_cast<const wchar_t*>(data);
    int n = WideCharToMultiByte(CP_UTF8, 0, w, wlen, NULL, 0, NULL, NULL);
    if (n <= 0) return std::string();
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, wlen, &out[0], n, NULL, NULL);
    return out;
}

struct RdpNtlmResult {
    std::string host;
    int port = 0;
    bool ok = false;
    std::string error;

    std::string target_name, netbios_domain_name, netbios_computer_name;
    std::string dns_domain_name, dns_computer_name, dns_tree_name;

    bool has_version = false;
    int major = 0, minor = 0, build = 0;

    bool has_timestamp = false;
    std::string timestamp_utc;
};

static void setSocketTimeout(SOCKET s, int timeoutSec) {
    DWORD tv = static_cast<DWORD>(timeoutSec * 1000);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
}

static SOCKET tcpConnect(const std::string& host, int port, int timeoutSec) {
    addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* res = NULL;
    std::string portStr = std::to_string(port);
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 || !res)
        throw RdpNtlmError("DNS/resolve failure for " + host);

    SOCKET sock = INVALID_SOCKET;
    for (addrinfo* p = res; p; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock == INVALID_SOCKET) continue;
        setSocketTimeout(sock, timeoutSec);
        if (connect(sock, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) {
            freeaddrinfo(res);
            return sock;
        }
        closesocket(sock);
        sock = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    throw RdpNtlmError("Could not connect to " + host + ":" + portStr);
}

static void sendAll(SOCKET s, const unsigned char* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = send(s, reinterpret_cast<const char*>(data + sent), static_cast<int>(len - sent), 0);
        if (n <= 0) throw RdpNtlmError("send() failed");
        sent += static_cast<size_t>(n);
    }
}

static void recvExact(SOCKET s, std::vector<unsigned char>& buf, size_t n) {
    size_t have = buf.size();
    buf.resize(have + n);
    size_t got = 0;
    while (got < n) {
        int r = recv(s, reinterpret_cast<char*>(&buf[have + got]), static_cast<int>(n - got), 0);
        if (r == 0)
            throw RdpNtlmError("Server closed the connection without answering the RDP request (" +
                std::to_string(have + got) + " bytes received). The port may not be RDP, "
                "or a firewall/proxy/gateway is dropping it");
        if (r < 0) {
            int e = WSAGetLastError();
            if (e == WSAETIMEDOUT)
                throw RdpNtlmError("Timed out: TCP connected but the server never replied to the RDP "
                    "request (try -t 15). The port may not be RDP");
            if (e == WSAECONNRESET)
                throw RdpNtlmError("Connection reset by peer right after the RDP request. "
                    "The port may not be RDP, or a firewall/IPS reset it");
            throw RdpNtlmError("recv() failed, WSA error " + std::to_string(e));
        }
        got += static_cast<size_t>(r);
    }
}

class SchannelConn {
public:
    explicit SchannelConn(SOCKET s) : sock_(s), haveCred_(false), haveCtx_(false) {
        std::memset(&cred_, 0, sizeof(cred_));
        std::memset(&ctx_, 0, sizeof(ctx_));
        std::memset(&sizes_, 0, sizeof(sizes_));
    }
    ~SchannelConn() {
        if (haveCtx_) DeleteSecurityContext(&ctx_);
        if (haveCred_) FreeCredentialsHandle(&cred_);
    }

    void handshake() {
        SCHANNEL_CRED sc;
        std::memset(&sc, 0, sizeof(sc));
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        // RDP servers use self-signed certs: skip validation (recon tool).
        sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION |
            SCH_CRED_NO_SERVERNAME_CHECK;

        TimeStamp ts;
        SECURITY_STATUS ss = AcquireCredentialsHandleA(
            NULL, const_cast<LPSTR>(UNISP_NAME_A), SECPKG_CRED_OUTBOUND,
            NULL, &sc, NULL, NULL, &cred_, &ts);
        if (ss != SEC_E_OK) throw RdpNtlmError(hexStatus("AcquireCredentialsHandle failed", ss));
        haveCred_ = true;

        const DWORD reqFlags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
            ISC_REQ_CONFIDENTIALITY | ISC_RET_EXTENDED_ERROR |
            ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM |
            ISC_REQ_MANUAL_CRED_VALIDATION;
        DWORD outFlags = 0;

        SecBuffer outBuf;
        SecBufferDesc outDesc;
        resetOut(outBuf, outDesc);
        ss = InitializeSecurityContextA(&cred_, NULL, NULL, reqFlags, 0, 0, NULL, 0,
            &ctx_, &outDesc, &outFlags, &ts);
        if (ss != SEC_I_CONTINUE_NEEDED)
            throw RdpNtlmError(hexStatus("TLS ClientHello generation failed", ss));
        haveCtx_ = true;
        sendAndFree(outBuf);

        std::vector<unsigned char> enc;
        bool needRead = true;
        for (;;) {
            if (needRead) recvMore(enc);

            SecBuffer inBufs[2];
            inBufs[0].BufferType = SECBUFFER_TOKEN;
            inBufs[0].cbBuffer = static_cast<ULONG>(enc.size());
            inBufs[0].pvBuffer = enc.data();
            inBufs[1].BufferType = SECBUFFER_EMPTY;
            inBufs[1].cbBuffer = 0;
            inBufs[1].pvBuffer = NULL;
            SecBufferDesc inDesc;
            inDesc.ulVersion = SECBUFFER_VERSION;
            inDesc.cBuffers = 2;
            inDesc.pBuffers = inBufs;

            resetOut(outBuf, outDesc);
            ss = InitializeSecurityContextA(&cred_, &ctx_, NULL, reqFlags, 0, 0, &inDesc, 0,
                NULL, &outDesc, &outFlags, &ts);
            sendAndFree(outBuf);

            if (ss == SEC_E_INCOMPLETE_MESSAGE) { needRead = true; continue; }

            if (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED) {
                std::vector<unsigned char> extra;
                if (inBufs[1].BufferType == SECBUFFER_EXTRA && inBufs[1].cbBuffer > 0)
                    extra.assign(enc.end() - inBufs[1].cbBuffer, enc.end());
                enc.swap(extra);
                if (ss == SEC_E_OK) { encBuf_ = enc; break; }
                needRead = enc.empty();
                continue;
            }
            throw RdpNtlmError(hexStatus("TLS handshake failed", ss));
        }

        ss = QueryContextAttributes(&ctx_, SECPKG_ATTR_STREAM_SIZES, &sizes_);
        if (ss != SEC_E_OK) throw RdpNtlmError(hexStatus("QueryContextAttributes failed", ss));
    }

    void write(const unsigned char* data, size_t len) {
        if (len > sizes_.cbMaximumMessage) throw RdpNtlmError("TLS message too large");
        std::vector<unsigned char> buf(sizes_.cbHeader + len + sizes_.cbTrailer);
        std::memcpy(&buf[sizes_.cbHeader], data, len);

        SecBuffer b[4];
        b[0].BufferType = SECBUFFER_STREAM_HEADER;
        b[0].cbBuffer = sizes_.cbHeader;
        b[0].pvBuffer = buf.data();
        b[1].BufferType = SECBUFFER_DATA;
        b[1].cbBuffer = static_cast<ULONG>(len);
        b[1].pvBuffer = buf.data() + sizes_.cbHeader;
        b[2].BufferType = SECBUFFER_STREAM_TRAILER;
        b[2].cbBuffer = sizes_.cbTrailer;
        b[2].pvBuffer = buf.data() + sizes_.cbHeader + len;
        b[3].BufferType = SECBUFFER_EMPTY;
        b[3].cbBuffer = 0;
        b[3].pvBuffer = NULL;
        SecBufferDesc desc;
        desc.ulVersion = SECBUFFER_VERSION;
        desc.cBuffers = 4;
        desc.pBuffers = b;

        SECURITY_STATUS ss = EncryptMessage(&ctx_, 0, &desc, 0);
        if (ss != SEC_E_OK) throw RdpNtlmError(hexStatus("EncryptMessage failed", ss));
        sendAll(sock_, buf.data(), b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer);
    }

    std::vector<unsigned char> read() {
        for (;;) {
            if (encBuf_.empty()) recvMore(encBuf_);

            SecBuffer b[4];
            b[0].BufferType = SECBUFFER_DATA;
            b[0].cbBuffer = static_cast<ULONG>(encBuf_.size());
            b[0].pvBuffer = encBuf_.data();
            for (int i = 1; i < 4; ++i) {
                b[i].BufferType = SECBUFFER_EMPTY;
                b[i].cbBuffer = 0;
                b[i].pvBuffer = NULL;
            }
            SecBufferDesc desc;
            desc.ulVersion = SECBUFFER_VERSION;
            desc.cBuffers = 4;
            desc.pBuffers = b;

            SECURITY_STATUS ss = DecryptMessage(&ctx_, &desc, 0, NULL);
            if (ss == SEC_E_INCOMPLETE_MESSAGE) { recvMore(encBuf_); continue; }
            if (ss != SEC_E_OK)
                throw RdpNtlmError(hexStatus("DecryptMessage failed", ss));

            std::vector<unsigned char> plain, extra;
            for (int i = 0; i < 4; ++i) {
                if (b[i].BufferType == SECBUFFER_DATA && b[i].cbBuffer > 0) {
                    const unsigned char* p = static_cast<const unsigned char*>(b[i].pvBuffer);
                    plain.assign(p, p + b[i].cbBuffer);
                }
                else if (b[i].BufferType == SECBUFFER_EXTRA && b[i].cbBuffer > 0) {
                    const unsigned char* p = static_cast<const unsigned char*>(b[i].pvBuffer);
                    extra.assign(p, p + b[i].cbBuffer);
                }
            }
            encBuf_.swap(extra);
            if (!plain.empty()) return plain;
        }
    }

private:
    SOCKET sock_;
    CredHandle cred_;
    CtxtHandle ctx_;
    bool haveCred_, haveCtx_;
    SecPkgContext_StreamSizes sizes_;
    std::vector<unsigned char> encBuf_;

    static void resetOut(SecBuffer& buf, SecBufferDesc& desc) {
        buf.BufferType = SECBUFFER_TOKEN;
        buf.cbBuffer = 0;
        buf.pvBuffer = NULL;
        desc.ulVersion = SECBUFFER_VERSION;
        desc.cBuffers = 1;
        desc.pBuffers = &buf;
    }

    void sendAndFree(SecBuffer& buf) {
        if (buf.cbBuffer > 0 && buf.pvBuffer) {
            sendAll(sock_, static_cast<const unsigned char*>(buf.pvBuffer), buf.cbBuffer);
            FreeContextBuffer(buf.pvBuffer);
            buf.pvBuffer = NULL;
            buf.cbBuffer = 0;
        }
    }

    void recvMore(std::vector<unsigned char>& dst) {
        unsigned char tmp[16384];
        int n = recv(sock_, reinterpret_cast<char*>(tmp), sizeof(tmp), 0);
        if (n <= 0) throw RdpNtlmError("Connection closed or timed out during TLS");
        dst.insert(dst.end(), tmp, tmp + n);
    }
};

static std::vector<unsigned char> buildX224ConnRequest(uint32_t requestedProtocol) {
    static const char cookie[] = "Cookie: mstshash=nse\r\n";
    const size_t cookieLen = sizeof(cookie) - 1;

    unsigned char rdpNegReq[8] = {
        TYPE_RDP_NEG_REQ, 0x00, 0x08, 0x00,
        static_cast<unsigned char>(requestedProtocol & 0xFF),
        static_cast<unsigned char>((requestedProtocol >> 8) & 0xFF),
        static_cast<unsigned char>((requestedProtocol >> 16) & 0xFF),
        static_cast<unsigned char>((requestedProtocol >> 24) & 0xFF)
    };

    std::vector<unsigned char> variablePart;
    variablePart.insert(variablePart.end(), cookie, cookie + cookieLen);
    variablePart.insert(variablePart.end(), rdpNegReq, rdpNegReq + sizeof(rdpNegReq));

    unsigned char fixedPart[6] = { 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00 };
    size_t li = sizeof(fixedPart) + variablePart.size();

    std::vector<unsigned char> x224;
    x224.push_back(static_cast<unsigned char>(li));
    x224.insert(x224.end(), fixedPart, fixedPart + sizeof(fixedPart));
    x224.insert(x224.end(), variablePart.begin(), variablePart.end());

    uint16_t totalLen = static_cast<uint16_t>(4 + x224.size());
    std::vector<unsigned char> tpkt;
    tpkt.push_back(3);
    tpkt.push_back(0);
    tpkt.push_back(static_cast<unsigned char>((totalLen >> 8) & 0xFF));
    tpkt.push_back(static_cast<unsigned char>(totalLen & 0xFF));
    tpkt.insert(tpkt.end(), x224.begin(), x224.end());
    return tpkt;
}

static std::vector<unsigned char> recvTpkt(SOCKET s) {
    std::vector<unsigned char> buf;
    recvExact(s, buf, 4);
    uint16_t length = static_cast<uint16_t>((buf[2] << 8) | buf[3]);
    if (length < 4) throw RdpNtlmError("Invalid TPKT length");
    recvExact(s, buf, length - 4u);
    return buf;
}

static uint32_t parseX224ConnConfirm(const std::vector<unsigned char>& data) {
    if (data.size() < 11) throw RdpNtlmError("Connection confirm too short");
    if (data[0] != 3) throw RdpNtlmError("Not a TPKT packet (is this really RDP?)");
    if (data.size() < 11 + 8) return PROTOCOL_RDP; // legacy RDP security only

    const unsigned char* neg = &data[11];
    uint8_t negType = neg[0];
    uint32_t value = rd_u32le(neg + 4);

    if (negType == TYPE_RDP_NEG_FAILURE) {
        char msg[80];
        std::snprintf(msg, sizeof(msg), "Server sent RDP_NEG_FAILURE, failureCode=0x%08X", value);
        throw RdpNtlmError(msg);
    }
    if (negType == TYPE_RDP_NEG_RSP) return value;

    char msg[80];
    std::snprintf(msg, sizeof(msg), "Unexpected negotiation response type 0x%02X", negType);
    throw RdpNtlmError(msg);
}


static void parseAvPairs(const unsigned char* data, size_t len, RdpNtlmResult& r) {
    size_t pos = 0;
    while (pos + 4 <= len) {
        uint16_t avId = rd_u16le(data + pos);
        uint16_t avLen = rd_u16le(data + pos + 2);
        pos += 4;
        if (pos + avLen > len) break;
        const unsigned char* v = data + pos;
        pos += avLen;

        if (avId == MSV_AV_EOL) break;
        switch (avId) {
        case MSV_AV_NB_COMPUTER_NAME:  r.netbios_computer_name = utf16le_to_utf8(v, avLen); break;
        case MSV_AV_NB_DOMAIN_NAME:    r.netbios_domain_name = utf16le_to_utf8(v, avLen); break;
        case MSV_AV_DNS_COMPUTER_NAME: r.dns_computer_name = utf16le_to_utf8(v, avLen); break;
        case MSV_AV_DNS_DOMAIN_NAME:   r.dns_domain_name = utf16le_to_utf8(v, avLen); break;
        case MSV_AV_DNS_TREE_NAME:     r.dns_tree_name = utf16le_to_utf8(v, avLen); break;
        case MSV_AV_TIMESTAMP:
            if (avLen == 8) {
                uint64_t ft = rd_u64le(v);
                if (ft) {
                    int64_t unixTs = static_cast<int64_t>(ft / 10000000ULL) - 11644473600LL;
                    std::time_t t = static_cast<std::time_t>(unixTs);
                    struct tm tmBuf;
                    if (gmtime_s(&tmBuf, &t) == 0) {
                        char out[32];
                        std::strftime(out, sizeof(out), "%Y-%m-%dT%H:%M:%SZ", &tmBuf);
                        r.timestamp_utc = out;
                        r.has_timestamp = true;
                    }
                }
            }
            break;
        default: break;
        }
    }
}

static void parseNtlmChallenge(const std::vector<unsigned char>& blob, RdpNtlmResult& r) {
    static const unsigned char sig[8] = { 'N','T','L','M','S','S','P',0x00 };
    size_t start = blob.size();
    for (size_t i = 0; i + 8 <= blob.size(); ++i) {
        if (std::memcmp(&blob[i], sig, 8) == 0) { start = i; break; }
    }
    if (start == blob.size()) throw RdpNtlmError("No NTLMSSP signature found in response");

    const unsigned char* msg = &blob[start];
    size_t msgLen = blob.size() - start;
    if (msgLen < 32) throw RdpNtlmError("NTLM message too short");
    if (rd_u32le(msg + 8) != 2) throw RdpNtlmError("Expected NTLM CHALLENGE (type 2)");

    uint16_t tnLen = rd_u16le(msg + 12);
    uint32_t tnOff = rd_u32le(msg + 16);
    uint32_t flags = rd_u32le(msg + 20);

    if (tnLen && static_cast<size_t>(tnOff) + tnLen <= msgLen)
        r.target_name = utf16le_to_utf8(msg + tnOff, tnLen);

    if (msgLen >= 48) {
        uint16_t tiLen = rd_u16le(msg + 40);
        uint32_t tiOff = rd_u32le(msg + 44);
        if (tiLen && static_cast<size_t>(tiOff) + tiLen <= msgLen)
            parseAvPairs(msg + tiOff, tiLen, r);
    }

    if ((flags & NTLMSSP_NEGOTIATE_VERSION) && msgLen >= 56) {
        uint8_t major = msg[48], minor = msg[49];
        uint16_t build = rd_u16le(msg + 50);
        if (major || minor || build) {
            r.has_version = true;
            r.major = major; r.minor = minor; r.build = build;
        }
    }
}

static RdpNtlmResult queryTarget(const std::string& host, int port, int timeoutSec) {
    RdpNtlmResult result;
    result.host = host;
    result.port = port;

    SOCKET sock = INVALID_SOCKET;
    try {
        sock = tcpConnect(host, port, timeoutSec);

        std::vector<unsigned char> req =
            buildX224ConnRequest(PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX);
        sendAll(sock, req.data(), req.size());

        uint32_t selected = parseX224ConnConfirm(recvTpkt(sock));
        if (!(selected & (PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX))) {
            char msg[96];
            std::snprintf(msg, sizeof(msg),
                "Target does not support CredSSP/NLA (selectedProtocol=0x%08X)", selected);
            throw RdpNtlmError(msg);
        }

        SchannelConn tls(sock);
        tls.handshake();
        tls.write(CREDSSP_NTLM_NEGOTIATE_BLOB, sizeof(CREDSSP_NTLM_NEGOTIATE_BLOB));
        std::vector<unsigned char> resp = tls.read();

        parseNtlmChallenge(resp, result);
        result.ok = true;
    }
    catch (const std::exception& e) {
        result.ok = false;
        result.error = e.what();
    }

    if (sock != INVALID_SOCKET) closesocket(sock);
    return result;
}

static std::mutex g_printMutex;

static void printResult(const RdpNtlmResult& r) {
    std::lock_guard<std::mutex> lock(g_printMutex);
    std::cout << r.host << ":" << r.port << "\n";
    if (!r.ok) { std::cout << "  ERROR: " << r.error << "\n\n"; return; }
    if (!r.target_name.empty())           std::cout << "  Target_Name:           " << r.target_name << "\n";
    if (!r.netbios_domain_name.empty())   std::cout << "  NetBIOS_Domain_Name:   " << r.netbios_domain_name << "\n";
    if (!r.netbios_computer_name.empty()) std::cout << "  NetBIOS_Computer_Name: " << r.netbios_computer_name << "\n";
    if (!r.dns_domain_name.empty())       std::cout << "  DNS_Domain_Name:       " << r.dns_domain_name << "\n";
    if (!r.dns_computer_name.empty())     std::cout << "  DNS_Computer_Name:     " << r.dns_computer_name << "\n";
    if (!r.dns_tree_name.empty())         std::cout << "  DNS_Tree_Name:         " << r.dns_tree_name << "\n";
    if (r.has_version)                    std::cout << "  Product_Version:       " << r.major << "." << r.minor << "." << r.build << "\n";
    if (r.has_timestamp)                  std::cout << "  System_Time:           " << r.timestamp_utc << "\n";
    std::cout << "\n";
}

static void runPool(const std::vector<std::string>& targets, int port, int timeoutSec, int workers) {
    std::deque<std::string> queue(targets.begin(), targets.end());
    std::mutex queueMutex;

    auto worker = [&]() {
        for (;;) {
            std::string host;
            {
                std::lock_guard<std::mutex> lock(queueMutex);
                if (queue.empty()) return;
                host = queue.front();
                queue.pop_front();
            }
            printResult(queryTarget(host, port, timeoutSec));
        }
        };

    int n = workers > 0 ? workers : 1;
    if (static_cast<size_t>(n) > targets.size()) n = static_cast<int>(targets.size());
    if (n < 1) n = 1;

    std::vector<std::thread> pool;
    for (int i = 0; i < n; ++i) pool.emplace_back(worker);
    for (size_t i = 0; i < pool.size(); ++i) pool[i].join();
}

static void printUsage(const char* prog) {
    std::cerr << "Usage: " << prog << " [-p port] [-t timeoutSec] [-w workers] [-i host[,host2,...]] [-f targetsFile] [host ...]\n"
        << "  -i host        single target IP/hostname (repeatable, or comma-separated)\n"
        << "  -p port        RDP port (default 3389)\n"
        << "  -t timeoutSec  connect/recv timeout in seconds (default 5)\n"
        << "  -w workers     concurrent worker threads (default 20)\n"
        << "  -f file        file with one target per line\n";
}

int main(int argc, char** argv) {
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        std::cerr << "WSAStartup failed\n";
        return 1;
    }

    int port = 3389, timeoutSec = 5, workers = 5;
    std::string targetsFile;
    std::vector<std::string> targets;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-p" && i + 1 < argc) port = std::atoi(argv[++i]);
        else if (arg == "-t" && i + 1 < argc) timeoutSec = std::atoi(argv[++i]);
        else if (arg == "-w" && i + 1 < argc) workers = std::atoi(argv[++i]);
        else if (arg == "-f" && i + 1 < argc) targetsFile = argv[++i];
        else if (arg == "-i" && i + 1 < argc) {

            std::string list = argv[++i];
            size_t start = 0;
            while (start <= list.size()) {
                size_t comma = list.find(',', start);
                std::string item = list.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
                while (!item.empty() && item.front() == ' ') item.erase(item.begin());
                while (!item.empty() && item.back() == ' ') item.pop_back();
                if (!item.empty()) targets.push_back(item);
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
        }
        else if (arg == "-h" || arg == "--help") { printUsage(argv[0]); WSACleanup(); return 0; }
        else targets.push_back(arg);
    }

    if (!targetsFile.empty()) {
        std::ifstream fh(targetsFile.c_str());
        if (!fh) { std::cerr << "Could not open " << targetsFile << "\n"; WSACleanup(); return 1; }
        std::string line;
        while (std::getline(fh, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
            if (!line.empty() && line[0] != '#') targets.push_back(line);
        }
    }

    if (targets.empty()) { printUsage(argv[0]); WSACleanup(); return 1; }

    runPool(targets, port, timeoutSec, workers);
    WSACleanup();
    return 0;
}