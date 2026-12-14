#include "v8trace/core.h"
#include <atomic>
#include <cstring>
#include <sstream>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidSock = INVALID_SOCKET;
inline void close_sock(NativeSocket s) { if (s != INVALID_SOCKET) closesocket(s); }
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using NativeSocket = int;
constexpr NativeSocket kInvalidSock = -1;
inline void close_sock(NativeSocket s) { if (s >= 0) ::close(s); }
#endif

namespace v8trace {
namespace {

struct ParsedProxy {
  bool has_auth = false;
  std::string scheme;  // http, https, socks5, socks5h
  std::string user;
  std::string pass;
  std::string host;
  uint16_t port = 0;
};

std::string url_decode_part(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  auto hexv = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      int hi = hexv(s[i + 1]), lo = hexv(s[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(char((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

bool parse_auth_proxy(std::string_view raw, ParsedProxy& out) {
  out = ParsedProxy{};
  std::string s = trim(std::string(raw));
  if (s.empty()) return false;
  auto scheme_pos = s.find("://");
  std::string rest = s;
  if (scheme_pos != std::string::npos) {
    out.scheme = lower(s.substr(0, scheme_pos));
    rest = s.substr(scheme_pos + 3);
  } else {
    out.scheme = "http";
  }
  auto slash = rest.find('/');
  if (slash != std::string::npos) rest = rest.substr(0, slash);
  auto at = rest.rfind('@');
  if (at == std::string::npos) return false;
  std::string userinfo = rest.substr(0, at);
  std::string hostport = rest.substr(at + 1);
  auto colon = userinfo.find(':');
  if (colon == std::string::npos) {
    out.user = url_decode_part(userinfo);
  } else {
    out.user = url_decode_part(userinfo.substr(0, colon));
    out.pass = url_decode_part(userinfo.substr(colon + 1));
  }
  if (hostport.empty()) return false;
  if (hostport.front() == '[') {
    auto rb = hostport.find(']');
    if (rb == std::string::npos) return false;
    out.host = hostport.substr(1, rb - 1);
    if (rb + 1 < hostport.size() && hostport[rb + 1] == ':') {
      out.port = uint16_t(decimal(hostport.substr(rb + 2)));
    }
  } else {
    auto hp_colon = hostport.rfind(':');
    if (hp_colon == std::string::npos) {
      out.host = hostport;
      out.port = (out.scheme == "socks5" || out.scheme == "socks5h") ? 1080 : 8080;
    } else {
      out.host = hostport.substr(0, hp_colon);
      out.port = uint16_t(decimal(hostport.substr(hp_colon + 1)));
    }
  }
  if (out.host.empty() || out.port == 0) return false;
  out.has_auth = true;
  return true;
}

bool send_all(NativeSocket s, const char* data, size_t len) {
  size_t off = 0;
  while (off < len) {
    int n = ::send(s, data + off, int(std::min<size_t>(len - off, 65536)), 0);
    if (n <= 0) return false;
    off += size_t(n);
  }
  return true;
}

void set_socket_timeouts(NativeSocket s, int ms) {
#ifdef _WIN32
  DWORD tv = DWORD(ms);
  ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
  ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
  timeval tv{ms / 1000, (ms % 1000) * 1000};
  ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

bool wait_readable(NativeSocket s, const std::atomic_bool& stop, int max_ms) {
  int waited = 0;
  while (waited < max_ms && !stop.load(std::memory_order_relaxed)) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    timeval tv{0, 150000};
#ifdef _WIN32
    int ready = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
    int ready = ::select(s + 1, &rfds, nullptr, nullptr, &tv);
#endif
    if (ready > 0) return true;
    if (ready < 0) return false;
    waited += 150;
  }
  return false;
}

bool recv_exact(NativeSocket s, uint8_t* buf, size_t len, const std::atomic_bool& stop) {
  size_t off = 0;
  while (off < len) {
    if (!wait_readable(s, stop, 10000)) return false;
    int n = ::recv(s, reinterpret_cast<char*>(buf + off), int(len - off), 0);
    if (n <= 0) return false;
    off += size_t(n);
  }
  return true;
}

NativeSocket connect_tcp(const std::string& host, uint16_t port) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  std::string port_s = std::to_string(port);
  if (::getaddrinfo(host.c_str(), port_s.c_str(), &hints, &res) != 0 || !res) return kInvalidSock;
  NativeSocket sock = kInvalidSock;
  for (addrinfo* cur = res; cur != nullptr; cur = cur->ai_next) {
    sock = ::socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
    if (sock == kInvalidSock) continue;
    if (::connect(sock, cur->ai_addr, int(cur->ai_addrlen)) == 0) {
      set_socket_timeouts(sock, 10000);
      break;
    }
    close_sock(sock);
    sock = kInvalidSock;
  }
  ::freeaddrinfo(res);
  return sock;
}

void relay_bidirectional(NativeSocket a, NativeSocket b, const std::atomic_bool& stop) {
  char buf[16384];
  while (!stop.load(std::memory_order_relaxed)) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(a, &rfds);
    FD_SET(b, &rfds);
    timeval tv{0, 200000};
#ifdef _WIN32
    int ready = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
    int nfds = std::max(a, b) + 1;
    int ready = ::select(nfds, &rfds, nullptr, nullptr, &tv);
#endif
    if (ready < 0) break;
    if (ready == 0) continue;
    if (FD_ISSET(a, &rfds)) {
      int n = ::recv(a, buf, sizeof(buf), 0);
      if (n <= 0 || !send_all(b, buf, size_t(n))) break;
    }
    if (FD_ISSET(b, &rfds)) {
      int n = ::recv(b, buf, sizeof(buf), 0);
      if (n <= 0 || !send_all(a, buf, size_t(n))) break;
    }
  }
}

bool socks5_connect_target(NativeSocket upstream, const ParsedProxy& cfg,
                           const std::string& target_host, uint16_t target_port,
                           const std::atomic_bool& stop) {
  // Greeting: VER=5, NMETHODS=2 (0x00 NoAuth, 0x02 UserPass)
  const uint8_t greet[4] = {0x05, 0x02, 0x00, 0x02};
  if (!send_all(upstream, reinterpret_cast<const char*>(greet), 4)) return false;
  uint8_t method_resp[2] = {};
  if (!recv_exact(upstream, method_resp, 2, stop) || method_resp[0] != 0x05) return false;
  if (method_resp[1] == 0x02) {
    if (cfg.user.size() > 255 || cfg.pass.size() > 255) return false;
    std::string auth;
    auth.push_back(0x01);
    auth.push_back(char(cfg.user.size()));
    auth.append(cfg.user);
    auth.push_back(char(cfg.pass.size()));
    auth.append(cfg.pass);
    if (!send_all(upstream, auth.data(), auth.size())) return false;
    uint8_t auth_resp[2] = {};
    if (!recv_exact(upstream, auth_resp, 2, stop) || auth_resp[1] != 0x00) return false;
  } else if (method_resp[1] != 0x00) {
    return false;
  }
  if (target_host.size() > 255) return false;
  std::string req;
  req.push_back(0x05);  // VER
  req.push_back(0x01);  // CONNECT
  req.push_back(0x00);  // RSV
  req.push_back(0x03);  // ATYP=DOMAINNAME
  req.push_back(char(target_host.size()));
  req.append(target_host);
  req.push_back(char((target_port >> 8) & 0xFF));
  req.push_back(char(target_port & 0xFF));
  if (!send_all(upstream, req.data(), req.size())) return false;
  uint8_t head[4] = {};
  if (!recv_exact(upstream, head, 4, stop) || head[0] != 0x05 || head[1] != 0x00) return false;
  if (head[3] == 0x01) {
    uint8_t skip[6];
    if (!recv_exact(upstream, skip, 6, stop)) return false;
  } else if (head[3] == 0x04) {
    uint8_t skip[18];
    if (!recv_exact(upstream, skip, 18, stop)) return false;
  } else if (head[3] == 0x03) {
    uint8_t dlen = 0;
    if (!recv_exact(upstream, &dlen, 1, stop)) return false;
    std::vector<uint8_t> skip(size_t(dlen) + 2);
    if (!recv_exact(upstream, skip.data(), skip.size(), stop)) return false;
  } else {
    return false;
  }
  return true;
}

void handle_client_socket(NativeSocket client, ParsedProxy cfg, const std::atomic_bool& stop) {
  set_socket_timeouts(client, 10000);
  std::string head;
  char buf[4096];
  size_t hdr_end = std::string::npos;
  while (head.size() < 65536 && !stop.load(std::memory_order_relaxed)) {
    if (!wait_readable(client, stop, 15000)) { close_sock(client); return; }
    int n = ::recv(client, buf, sizeof(buf), 0);
    if (n <= 0) { close_sock(client); return; }
    head.append(buf, size_t(n));
    hdr_end = head.find("\r\n\r\n");
    if (hdr_end != std::string::npos) break;
  }
  if (hdr_end == std::string::npos) { close_sock(client); return; }
  auto line_end = head.find("\r\n");
  std::string first_line = head.substr(0, line_end);
  std::istringstream iss(first_line);
  std::string method, target, proto;
  iss >> method >> target >> proto;
  if (method.empty() || target.empty()) { close_sock(client); return; }

  NativeSocket upstream = connect_tcp(cfg.host, cfg.port);
  if (upstream == kInvalidSock) {
    const char* err = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    send_all(client, err, std::strlen(err));
    close_sock(client);
    return;
  }

  const bool upstream_socks = (cfg.scheme == "socks5" || cfg.scheme == "socks5h");
  if (upstream_socks) {
    std::string dst_host;
    uint16_t dst_port = 80;
    if (method == "CONNECT") {
      auto colon = target.rfind(':');
      if (colon != std::string::npos) {
        dst_host = target.substr(0, colon);
        dst_port = uint16_t(decimal(target.substr(colon + 1)));
      } else {
        dst_host = target;
        dst_port = 443;
      }
      if (!dst_host.empty() && dst_host.front() == '[' && dst_host.back() == ']') {
        dst_host = dst_host.substr(1, dst_host.size() - 2);
      }
      if (!socks5_connect_target(upstream, cfg, dst_host, dst_port, stop)) {
        const char* err = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        send_all(client, err, std::strlen(err));
        close_sock(upstream);
        close_sock(client);
        return;
      }
      const char* ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
      if (!send_all(client, ok, std::strlen(ok))) {
        close_sock(upstream);
        close_sock(client);
        return;
      }
      if (head.size() > hdr_end + 4) {
        send_all(upstream, head.data() + hdr_end + 4, head.size() - (hdr_end + 4));
      }
      relay_bidirectional(client, upstream, stop);
    } else {
      // Plain HTTP over SOCKS5: parse absolute URL host & port, rewrite request-target to origin-form.
      std::string url = target;
      std::string path_part = "/";
      auto sp = url.find("://");
      if (sp != std::string::npos) {
        auto rest = url.substr(sp + 3);
        auto sl = rest.find('/');
        std::string hp = sl == std::string::npos ? rest : rest.substr(0, sl);
        if (sl != std::string::npos) path_part = rest.substr(sl);
        auto cl = hp.rfind(':');
        if (cl != std::string::npos) {
          dst_host = hp.substr(0, cl);
          dst_port = uint16_t(decimal(hp.substr(cl + 1)));
        } else {
          dst_host = hp;
          dst_port = 80;
        }
      }
      if (dst_host.empty() || !socks5_connect_target(upstream, cfg, dst_host, dst_port, stop)) {
        const char* err = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        send_all(client, err, std::strlen(err));
        close_sock(upstream);
        close_sock(client);
        return;
      }
      std::string rewritten = method + " " + path_part + " " + proto + head.substr(line_end);
      if (send_all(upstream, rewritten.data(), rewritten.size())) {
        relay_bidirectional(client, upstream, stop);
      }
    }
  } else {
    // Upstream HTTP proxy: inject Proxy-Authorization: Basic header.
    const std::string auth_hdr = "Proxy-Authorization: Basic " + base64(cfg.user + ":" + cfg.pass) + "\r\n";
    std::string patched = head.substr(0, hdr_end + 2) + auth_hdr + "\r\n" + head.substr(hdr_end + 4);
    if (send_all(upstream, patched.data(), patched.size())) {
      relay_bidirectional(client, upstream, stop);
    }
  }
  close_sock(upstream);
  close_sock(client);
}

}  // namespace

std::string redact_proxy_credentials(std::string_view spec) {
  ParsedProxy parsed;
  if (!parse_auth_proxy(spec, parsed)) return std::string(spec);
  return parsed.scheme + "://***@" + parsed.host + ":" + std::to_string(parsed.port);
}

struct LocalAuthProxy::Impl {
  ParsedProxy cfg;
  NativeSocket listener = kInvalidSock;
  uint16_t port = 0;
  std::atomic_bool stop{false};
  std::thread accept_thread;
  std::vector<std::thread> workers;
#ifdef _WIN32
  bool wsa_started = false;
#endif

  ~Impl() { shutdown(); }

  void shutdown() {
    stop.store(true, std::memory_order_release);
    if (listener != kInvalidSock) {
      close_sock(listener);
      listener = kInvalidSock;
    }
    if (accept_thread.joinable()) accept_thread.join();
    for (auto& t : workers) if (t.joinable()) t.join();
    workers.clear();
#ifdef _WIN32
    if (wsa_started) {
      WSACleanup();
      wsa_started = false;
    }
#endif
  }
};

LocalAuthProxy::LocalAuthProxy() : impl_(std::make_unique<Impl>()) {}
LocalAuthProxy::~LocalAuthProxy() = default;

bool LocalAuthProxy::start_if_needed(std::string_view proxy_spec) {
  ParsedProxy parsed;
  if (!parse_auth_proxy(proxy_spec, parsed)) return false;
  impl_->cfg = parsed;
#ifdef _WIN32
  WSADATA wsa{};
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) throw std::runtime_error("LocalAuthProxy WSAStartup failed");
  impl_->wsa_started = true;
#endif
  impl_->listener = ::socket(AF_INET, SOCK_STREAM, 0);
  if (impl_->listener == kInvalidSock) throw std::runtime_error("LocalAuthProxy socket failed");
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (::bind(impl_->listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
      ::listen(impl_->listener, 64) != 0) {
    impl_->shutdown();
    throw std::runtime_error("LocalAuthProxy bind/listen failed");
  }
  socklen_t alen = sizeof(addr);
  if (::getsockname(impl_->listener, reinterpret_cast<sockaddr*>(&addr), &alen) != 0) {
    impl_->shutdown();
    throw std::runtime_error("LocalAuthProxy getsockname failed");
  }
  impl_->port = ntohs(addr.sin_port);
  impl_->accept_thread = std::thread([this]() {
    while (!impl_->stop.load(std::memory_order_acquire)) {
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(impl_->listener, &rfds);
      timeval tv{0, 100000};
#ifdef _WIN32
      int ready = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
      int ready = ::select(impl_->listener + 1, &rfds, nullptr, nullptr, &tv);
#endif
      if (ready <= 0) continue;
      NativeSocket client = ::accept(impl_->listener, nullptr, nullptr);
      if (client == kInvalidSock) continue;
      if (impl_->workers.size() >= 128) {
        close_sock(client);
        continue;
      }
      auto cfg_copy = impl_->cfg;
      impl_->workers.emplace_back([client, cfg_copy, this]() {
        handle_client_socket(client, cfg_copy, impl_->stop);
      });
    }
  });
  return true;
}

std::string LocalAuthProxy::local_proxy_url() const {
  return impl_->port ? ("http://127.0.0.1:" + std::to_string(impl_->port)) : std::string();
}

void LocalAuthProxy::stop() {
  if (impl_) impl_->shutdown();
}

}  // namespace v8trace
