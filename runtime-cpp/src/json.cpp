#include "v8trace/core.h"
#include <algorithm>
#include <charconv>
#include <cmath>
#include <unordered_set>

namespace v8trace {
namespace {
void encode(std::string& out, uint32_t c) {
  if (c < 0x80) out += char(c);
  else if (c < 0x800) { out += char(0xc0 | (c >> 6)); out += char(0x80 | (c & 63)); }
  else if (c < 0x10000) { out += char(0xe0 | (c >> 12)); out += char(0x80 | ((c >> 6) & 63)); out += char(0x80 | (c & 63)); }
  else { out += char(0xf0 | (c >> 18)); out += char(0x80 | ((c >> 12) & 63)); out += char(0x80 | ((c >> 6) & 63)); out += char(0x80 | (c & 63)); }
}
uint32_t decode(std::string_view input, size_t& i) {
  auto a = uint8_t(input.at(i++));
  if (a < 128) return a;
  unsigned count = a >= 0xf0 ? 3 : a >= 0xe0 ? 2 : a >= 0xc2 ? 1 : 99;
  if (count == 99 || i + count > input.size()) throw std::runtime_error("Invalid UTF-8 input");
  uint32_t c = a & (count == 3 ? 7 : count == 2 ? 15 : 31);
  for (unsigned n = 0; n < count; ++n) { auto b = uint8_t(input[i++]); if ((b & 0xc0) != 0x80) throw std::runtime_error("Invalid UTF-8 continuation"); c = (c << 6) | (b & 63); }
  if (c > 0x10ffff || (count == 1 && c < 0x80) || (count == 2 && c < 0x800) || (count == 3 && c < 0x10000)) throw std::runtime_error("Noncanonical UTF-8 input");
  return c;
}
void quote(std::string& out, std::string_view s) {
  constexpr char hex[] = "0123456789abcdef";
  out += '"';
  for (size_t i = 0; i < s.size();) {
    size_t start = i; auto c = decode(s, i);
    if (c == '"' || c == '\\') { out += '\\'; out += char(c); }
    else if (c < 32 || (c >= 0xd800 && c <= 0xdfff)) { out += "\\u"; for (int shift = 12; shift >= 0; shift -= 4) out += hex[(c >> shift) & 15]; }
    else out.append(s.substr(start, i - start));
  }
  out += '"';
}
void serialize(std::string& out, const Json& value, int indent, int depth) {
  auto pad = [&](int level) { if (indent >= 0) { out += '\n'; out.append(size_t(level) * size_t(indent), ' '); } };
  if (value.is_string()) quote(out, value.get_ref<const std::string&>());
  else if (value.is_object() || value.is_array()) {
    const bool object = value.is_object(); out += object ? '{' : '['; bool first = true;
    for (auto it = value.begin(); it != value.end(); ++it) {
      if (!first) out += ','; pad(depth + 1); first = false;
      if (object) { quote(out, it.key()); out += indent >= 0 ? ": " : ":"; }
      serialize(out, it.value(), indent, depth + 1);
    }
    if (!first) pad(depth); out += object ? '}' : ']';
  } else out += value.dump();
}
template <class Reader>
std::string parse_string(Reader& reader) {
  reader.expect('"');
  std::string out;
  auto unit = [&]() {
    uint32_t c = 0;
    for (int n = 0; n < 4; ++n) {
      int h = reader.get();
      int d = h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 : h >= 'A' && h <= 'F' ? h - 'A' + 10 : -1;
      if (d < 0) throw std::runtime_error("Invalid JSON Unicode escape");
      c = c * 16 + d;
    }
    return c;
  };
  std::optional<uint32_t> high;
  auto append = [&](uint32_t c) {
    if (high) {
      if (c >= 0xdc00 && c <= 0xdfff) { encode(out, 0x10000 + ((*high - 0xd800) << 10) + c - 0xdc00); high.reset(); return; }
      encode(out, *high); high.reset();
    }
    if (c >= 0xd800 && c <= 0xdbff) high = c;
    else encode(out, c);
  };
  while (true) {
    if (!high) {
      const auto plain = reader.take_plain_run();
      if (!plain.empty()) out.append(plain);
    }
    int c = reader.get();
    if (c == EOF || c < 32) throw std::runtime_error("Unfinished JSON string");
    if (c == '"') break;
    if (c == '\\') {
      c = reader.get();
      if (c == 'u') append(unit());
      else {
        std::string_view keys = "\"\\/bfnrt", vals = "\"\\/\b\f\n\r\t";
        auto at = keys.find(char(c));
        if (c == EOF || at == keys.npos) throw std::runtime_error("Invalid JSON escape");
        append(uint8_t(vals[at]));
      }
    } else {
      if (high) { encode(out, *high); high.reset(); }
      out += char(c);
    }
  }
  if (high) encode(out, *high);
  for (size_t i = 0; i < out.size();) decode(out, i);
  return out;
}
template <class Reader>
Json parse_value(Reader& reader, size_t& depth) {
  reader.white();
  if (++depth > 512) throw std::runtime_error("JSON nesting exceeds 512");
  struct Depth { size_t& n; ~Depth() { --n; } } guard{depth};
  int first = reader.peek();
  if (first == '"') return parse_string(reader);
  if (first == '{' || first == '[') {
    const bool object = first == '{';
    reader.get();
    Json out = object ? Json::object() : Json::array();
    reader.white();
    if (reader.peek() == (object ? '}' : ']')) { reader.get(); return out; }
    auto* obj_vec = object ? static_cast<Json::object_t::Container*>(out.get_ptr<Json::object_t*>()) : nullptr;
    std::optional<std::unordered_set<std::string>> seen_keys;
    while (true) {
      if (object) {
        auto key = parse_string(reader);
        reader.expect(':');
        if (!seen_keys) {
          for (const auto& kv : *obj_vec) {
            if (kv.first == key) throw std::runtime_error("Duplicate JSON object key");
          }
          if (obj_vec->size() >= 16) {
            seen_keys.emplace();
            seen_keys->reserve(32);
            for (const auto& kv : *obj_vec) seen_keys->insert(kv.first);
            seen_keys->insert(key);
          }
        } else if (!seen_keys->insert(key).second) {
          throw std::runtime_error("Duplicate JSON object key");
        }
        auto val = parse_value(reader, depth);
        obj_vec->emplace_back(std::move(key), std::move(val));
      } else {
        out.push_back(parse_value(reader, depth));
      }
      reader.white();
      if (reader.peek() == (object ? '}' : ']')) { reader.get(); return out; }
      reader.expect(',');
    }
  }
  if (first == 't' || first == 'f' || first == 'n') {
    std::string_view literal = first == 't' ? "true" : first == 'f' ? "false" : "null";
    for (char c : literal) if (reader.get() != c) throw std::runtime_error("Invalid JSON literal");
    return first == 'n' ? Json(nullptr) : Json(first == 't');
  }
  char number_buf[1025];
  size_t number_len = 0;
  bool float_chars = false;
  while (true) {
    const int c = reader.peek();
    if (c == '.' || c == 'e' || c == 'E' || c == '+') float_chars = true;
    else if (c != '-' && (c < '0' || c > '9')) break;
    if (number_len >= 1024) throw std::runtime_error("JSON number exceeds 1024 bytes");
    number_buf[number_len++] = char(reader.get());
  }
  if (number_len == 0) throw std::runtime_error("Invalid or unfinished JSON value");
  const std::string_view token(number_buf, number_len);
  if (!float_chars) {
    if (token[0] >= '0' && token[0] <= '9' && (token.size() == 1 || token[0] != '0')) {
      uint64_t u = 0;
      const auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), u);
      if (ec == std::errc{} && ptr == token.data() + token.size()) return Json(u);
    } else if (token[0] == '-' && token.size() >= 2 && token[1] >= '1' && token[1] <= '9') {
      int64_t s = 0;
      const auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), s);
      if (ec == std::errc{} && ptr == token.data() + token.size()) return Json(s);
    }
  }
  return Json::parse(token.begin(), token.end());
}
}

JsonReader::JsonReader(std::istream& input) : input_(input), buffer_(new char[buffer_size_]) {}
bool JsonReader::fill() {
  if (eof_) return false;
  position_ = 0;
  available_ = 0;
  input_.read(buffer_.get(), std::streamsize(buffer_size_));
  if (input_.bad()) throw std::runtime_error("JSON stream read I/O failure");
  const std::streamsize read = input_.gcount();
  if (read <= 0) { eof_ = true; return false; }
  available_ = size_t(read);
  if (size_t(read) < buffer_size_) eof_ = true;
  return true;
}
int JsonReader::peek() {
  if (position_ == available_ && !fill()) return EOF;
  return static_cast<unsigned char>(buffer_[position_]);
}
int JsonReader::get() {
  if (position_ == available_ && !fill()) return EOF;
  ++consumed_;
  return static_cast<unsigned char>(buffer_[position_++]);
}
std::string_view JsonReader::take_plain_run() {
  if (position_ == available_ && !fill()) return {};
  const size_t start = position_;
  while (position_ < available_) {
    const auto b = static_cast<unsigned char>(buffer_[position_]);
    if (b < 32 || b == '"' || b == '\\') break;
    ++position_;
  }
  const size_t len = position_ - start;
  consumed_ += len;
  return std::string_view(buffer_.get() + start, len);
}
void JsonReader::white() {
  while (position_ < available_ || fill()) {
    const char c = buffer_[position_];
    if (c != ' ' && c != '\r' && c != '\n' && c != '\t') return;
    ++position_;
    ++consumed_;
  }
}
void JsonReader::expect(char c) { white(); if (get() != static_cast<unsigned char>(c)) throw std::runtime_error("Invalid or unfinished JSON: expected " + std::string(1, c)); }
bool JsonReader::ended() { white(); return peek() == EOF; }
std::string JsonReader::string() { return parse_string(*this); }
Json JsonReader::value() { return parse_value(*this, depth_); }

void MemoryJsonReader::white() noexcept {
  while (position_ < input_.size()) {
    const char c = input_[position_];
    if (c != ' ' && c != '\r' && c != '\n' && c != '\t') return;
    ++position_;
  }
}
int MemoryJsonReader::peek() const noexcept {
  return position_ < input_.size() ? static_cast<unsigned char>(input_[position_]) : EOF;
}
int MemoryJsonReader::get() noexcept {
  return position_ < input_.size() ? static_cast<unsigned char>(input_[position_++]) : EOF;
}
std::string_view MemoryJsonReader::take_plain_run() noexcept {
  const size_t start = position_;
  while (position_ < input_.size()) {
    const auto b = static_cast<unsigned char>(input_[position_]);
    if (b < 32 || b == '"' || b == '\\') break;
    ++position_;
  }
  return input_.substr(start, position_ - start);
}
void MemoryJsonReader::expect(char c) {
  white();
  if (get() != static_cast<unsigned char>(c)) throw std::runtime_error("Invalid or unfinished JSON: expected " + std::string(1, c));
}
bool MemoryJsonReader::ended() noexcept { white(); return position_ == input_.size(); }
Json MemoryJsonReader::value() { return parse_value(*this, depth_); }

Json parse(std::string_view data) {
  MemoryJsonReader reader(data);
  auto result = reader.value();
  if (!reader.ended()) throw std::runtime_error("Trailing JSON input");
  return result;
}
std::string dump(const Json& value, int indent) { std::string out; serialize(out, value, indent, 0); return out; }
Json load_json(const fs::path& file, uint64_t maximum) { return parse(read_file(file, maximum)); }
void lines(const fs::path& file, const Sink& visit) {
  if (!fs::exists(file)) return;
  std::ifstream input(file, std::ios::binary);
  if (!input) throw std::runtime_error("Open JSONL failed: " + utf8(file));
  std::string line;
  while (std::getline(input, line)) {
    if (line.find_first_not_of(" \r\n\t") != std::string::npos) visit(parse(line));
  }
  if (input.bad()) throw std::runtime_error("JSONL read failed");
}
std::string utf16le(std::string_view input) { std::string out; auto append = [&](uint32_t c) { out += char(c & 255); out += char(c >> 8); }; for (size_t i = 0; i < input.size();) { auto c = decode(input, i); if (c > 0xffff) { c -= 0x10000; append(0xd800 | (c >> 10)); append(0xdc00 | (c & 1023)); } else append(c); } return out; }
std::string replacement_utf8(std::string_view input) { std::string out; for (size_t i = 0; i < input.size();) { auto c = decode(input, i); encode(out, c >= 0xd800 && c <= 0xdfff ? 0xfffd : c); } return out; }
std::string sanitize_utf8(std::string_view raw, size_t max_bytes) {
  if (raw.empty() || max_bytes == 0) return {};
  std::string out;
  out.reserve(std::min(raw.size(), max_bytes));
  for (size_t i = 0; i < raw.size();) {
    const auto a = static_cast<uint8_t>(raw[i]);
    if (a < 0x80) {
      if (out.size() + 1 > max_bytes) break;
      out += static_cast<char>(a);
      ++i;
      continue;
    }
    size_t seq_len = 0;
    if (a >= 0xc2 && a <= 0xdf) seq_len = 2;
    else if (a >= 0xe0 && a <= 0xef) seq_len = 3;
    else if (a >= 0xf0 && a <= 0xf4) seq_len = 4;
    if (seq_len >= 2 && i + seq_len <= raw.size()) {
      bool valid_cont = true;
      uint32_t c = a & (seq_len == 4 ? 0x07u : seq_len == 3 ? 0x0fu : 0x1fu);
      for (size_t k = 1; k < seq_len; ++k) {
        const auto b = static_cast<uint8_t>(raw[i + k]);
        if ((b & 0xc0u) != 0x80u) { valid_cont = false; break; }
        c = (c << 6) | (b & 0x3fu);
      }
      const bool valid_scalar = valid_cont &&
          ((seq_len == 2 && c >= 0x80u) ||
           (seq_len == 3 && c >= 0x800u && (c < 0xd800u || c > 0xdfffu)) ||
           (seq_len == 4 && c >= 0x10000u && c <= 0x10ffffu));
      if (valid_scalar) {
        if (out.size() + seq_len > max_bytes) break;
        out.append(raw.data() + i, seq_len);
        i += seq_len;
        continue;
      }
      if (valid_cont && seq_len == 3 && c >= 0xd800u && c <= 0xdfffu) {
        if (out.size() + 3 > max_bytes) break;
        out.append("\xef\xbf\xbd", 3);
        i += 3;
        continue;
      }
    }
    if (out.size() + 3 > max_bytes) break;
    out.append("\xef\xbf\xbd", 3);
    if (seq_len >= 2) {
      size_t step = 1;
      while (step < seq_len && i + step < raw.size()) {
        const auto b = static_cast<uint8_t>(raw[i + step]);
        if ((b & 0xc0u) != 0x80u) break;
        if (step == 1 && ((a == 0xe0 && b < 0xa0) || (a == 0xed && b >= 0xa0) || (a == 0xf0 && b < 0x90) || (a == 0xf4 && b > 0x8f))) break;
        ++step;
      }
      i += step;
    } else {
      ++i;
    }
  }
  return out;
}
const Json* find_field(const Json& value, std::string_view key) {
  if (const auto* obj = value.get_ptr<const Json::object_t*>()) {
    for (const auto& entry : *obj) {
      if (entry.first == key) return &entry.second;
    }
  }
  return nullptr;
}
std::string text(const Json& value) { return value.is_string() ? value.get<std::string>() : dump(value); }
Json field(const Json& value, std::string_view key, Json fallback) {
  const auto* item = find_field(value, key);
  return item ? *item : std::move(fallback);
}
std::string str(const Json& value, std::string_view key, std::string fallback) {
  const auto* item = find_field(value, key);
  return item && item->is_string() ? item->get_ref<const std::string&>() : std::move(fallback);
}
std::vector<std::string> split(std::string_view value, char separator) { std::vector<std::string> out; size_t at = 0; while (true) { auto end = value.find(separator, at); out.emplace_back(value.substr(at, end == value.npos ? value.size() - at : end - at)); if (end == value.npos) return out; at = end + 1; } }
std::string trim(std::string s) { auto first = s.find_first_not_of(" \r\n\t"); if (first == s.npos) return ""; return s.substr(first, s.find_last_not_of(" \r\n\t") - first + 1); }
std::string lower(std::string s) { for (char& c : s) if (c >= 'A' && c <= 'Z') c += 'a' - 'A'; return s; }
bool match_pattern_or_substr(std::string_view text, std::string_view pattern) {
  if (pattern.empty()) return true;
  if (pattern.find('*') == std::string_view::npos && pattern.find('?') == std::string_view::npos) {
    return text.find(pattern) != std::string_view::npos;
  }
  size_t ti = 0, pi = 0, star = std::string_view::npos, match = 0;
  while (ti < text.size()) {
    if (pi < pattern.size() && (pattern[pi] == '?' || pattern[pi] == text[ti])) { ++ti; ++pi; }
    else if (pi < pattern.size() && pattern[pi] == '*') { star = pi++; match = ti; }
    else if (star != std::string_view::npos) { pi = star + 1; ti = ++match; }
    else return false;
  }
  while (pi < pattern.size() && pattern[pi] == '*') ++pi;
  return pi == pattern.size();
}
bool safe_uint(const Json& value, bool positive) { return value.is_number_integer() && value >= (positive ? 1 : 0) && value <= 9007199254740991ULL; }
uint64_t decimal(std::string_view s) {
  uint64_t n = 0;
  auto result = std::from_chars(s.data(), s.data() + s.size(), n);
  if (s.empty() || (s.size() > 1 && s[0] == '0') || result.ec != std::errc{} || result.ptr != s.data() + s.size()) {
    const auto preview = s.size() > 48 ? sanitize_utf8(s.substr(0, 48), 48) + "..." : sanitize_utf8(s);
    throw std::runtime_error("Invalid decimal counter: \"" + preview + "\" bytes=" + std::to_string(s.size()));
  }
  return n;
}
}
