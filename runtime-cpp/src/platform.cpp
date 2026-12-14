#include "v8trace/core.h"
#include <zlib.h>
#include <algorithm>
#include <chrono>
#include <array>
#include <cstring>
#include <iomanip>
#include <cmath>
#include <random>
#include <sstream>
#include <thread>
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>
#else
#include <csignal>
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;
#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
#include <mach-o/dyld.h>
#else
#include <openssl/evp.h>
#endif
#endif

namespace v8trace {
namespace {
#ifdef _WIN32
std::wstring wide(std::string_view s) { auto p = path(s); return p.native(); }
std::wstring argument(std::string_view s) {
  std::wstring out = L"\""; unsigned slashes = 0;
  for (auto c : wide(s)) { if (c == L'\\') ++slashes; else { out.append(c == L'"' ? slashes * 2 + 1 : slashes, L'\\'); slashes = 0; out += c; } }
  out.append(slashes * 2, L'\\'); return out + L'"';
}
void check(bool good, std::string_view operation) { if (!good) throw std::runtime_error(std::string(operation) + ": Win32 " + std::to_string(GetLastError())); }
#endif
#ifdef _WIN32
BCRYPT_ALG_HANDLE sha256_algorithm() {
  static BCRYPT_ALG_HANDLE handle = [] {
    BCRYPT_ALG_HANDLE value = nullptr;
    if (BCryptOpenAlgorithmProvider(&value, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 || !value)
      throw std::runtime_error("SHA256 initialization failed");
    return value;
  }();
  return handle;
}
#endif
class Digest {
 public:
  Digest() {
#ifdef _WIN32
    if (BCryptCreateHash(sha256_algorithm(), &hash_, nullptr, 0, nullptr, 0, 0) < 0) throw std::runtime_error("SHA256 initialization failed");
#elif defined(__APPLE__)
    CC_SHA256_Init(&context_);
#else
    context_ = EVP_MD_CTX_new();
    if (!context_ || EVP_DigestInit_ex(context_, EVP_sha256(), nullptr) != 1) {
      if (context_) EVP_MD_CTX_free(context_);
      throw std::runtime_error("SHA256 initialization failed");
    }
#endif
  }
  ~Digest() {
#ifdef _WIN32
    if (hash_) BCryptDestroyHash(hash_);
#elif !defined(__APPLE__)
    EVP_MD_CTX_free(context_);
#endif
  }
  void update(std::string_view data) {
#ifdef _WIN32
    if (data.size() > ULONG_MAX || BCryptHashData(hash_, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())), ULONG(data.size()), 0) < 0) throw std::runtime_error("SHA256 update failed");
#elif defined(__APPLE__)
    CC_SHA256_Update(&context_, data.data(), CC_LONG(data.size()));
#else
    if (EVP_DigestUpdate(context_, data.data(), data.size()) != 1) throw std::runtime_error("SHA256 update failed");
#endif
  }
  std::string finish() {
    std::array<unsigned char, 32> result{};
#ifdef _WIN32
    if (BCryptFinishHash(hash_, result.data(), ULONG(result.size()), 0) < 0) throw std::runtime_error("SHA256 finish failed");
#elif defined(__APPLE__)
    CC_SHA256_Final(result.data(), &context_);
#else
    unsigned length = 0; if (EVP_DigestFinal_ex(context_, result.data(), &length) != 1 || length != 32) throw std::runtime_error("SHA256 finish failed");
#endif
    constexpr char digits[] = "0123456789abcdef"; std::string out; for (auto b : result) { out += digits[b >> 4]; out += digits[b & 15]; } return out;
  }
 private:
#ifdef _WIN32
  BCRYPT_HASH_HANDLE hash_ = nullptr;
#elif defined(__APPLE__)
  CC_SHA256_CTX context_{};
#else
  EVP_MD_CTX* context_ = nullptr;
#endif
};
}
fs::path path(std::string_view value) { return fs::path(std::u8string(reinterpret_cast<const char8_t*>(value.data()), value.size())); }
std::string utf8(const fs::path& value) { auto s = value.generic_u8string(); return {reinterpret_cast<const char*>(s.data()), s.size()}; }
fs::path logical_path(const fs::path& value) {
#ifdef _WIN32
  auto preferred = value; preferred.make_preferred(); const auto& name = preferred.native();
  if (name.size() >= 8 && CompareStringOrdinal(name.c_str(), 8, L"\\\\?\\UNC\\", 8, TRUE) == CSTR_EQUAL) return fs::path(L"\\\\" + name.substr(8));
  if (name.size() >= 7 && name.starts_with(L"\\\\?\\") && name[5] == L':' && name[6] == L'\\') return fs::path(name.substr(4));
#endif
  return value;
}
fs::path io_path(const fs::path& value) {
#ifdef _WIN32
  if (value.empty()) throw std::runtime_error("Empty filesystem path");
  auto absolute = fs::absolute(logical_path(value)).lexically_normal(); absolute.make_preferred(); auto name = absolute.native();
  if (name.find(L'\0') != name.npos || name.starts_with(L"\\\\.\\") || name.starts_with(L"\\\\?\\")) throw std::runtime_error("Unsupported Windows filesystem namespace");
  if (name.starts_with(L"\\\\")) name = L"\\\\?\\UNC\\" + name.substr(2);
  else if (name.size() >= 3 && name[1] == L':' && name[2] == L'\\') name = L"\\\\?\\" + name;
  else throw std::runtime_error("Expected an absolute drive or UNC filesystem path");
  if (name.size() >= 32767) throw std::runtime_error("Windows filesystem path exceeds Unicode length limit");
  return fs::path(name);
#else
  return value;
#endif
}
bool inside(const fs::path& root, const fs::path& file) { auto r = fs::weakly_canonical(io_path(root)), f = fs::weakly_canonical(io_path(file)); auto ri = r.begin(), fi = f.begin(); for (; ri != r.end(); ++ri, ++fi) { if (fi == f.end()) return false;
#ifdef _WIN32
  if (lower(utf8(*ri)) != lower(utf8(*fi))) return false;
#else
  if (*ri != *fi) return false;
#endif
  } return fi != f.end(); }
std::string read_file(const fs::path& file, uint64_t maximum) { auto length = fs::file_size(file); if (length > maximum || length > SIZE_MAX) throw std::runtime_error("File exceeds byte budget: " + utf8(file)); std::ifstream input(file, std::ios::binary); if (!input) throw std::runtime_error("Open failed: " + utf8(file)); std::string data(size_t(length), '\0'); input.read(data.data(), std::streamsize(length)); if (uint64_t(input.gcount()) != length) throw std::runtime_error("Short file read"); return data; }
void write_file(const fs::path& file, std::string_view data, bool exclusive) {
  if (exclusive && fs::exists(file)) throw std::runtime_error("Output already exists: " + utf8(file));
  fs::create_directories(file.parent_path()); std::ofstream output(file, std::ios::binary | std::ios::trunc); if (!output) throw std::runtime_error("Open output failed: " + utf8(file)); output.write(data.data(), std::streamsize(data.size())); output.flush(); if (!output) throw std::runtime_error("Short file write: " + utf8(file));
}
void write_json(const fs::path& file, const Json& value) {
  auto temp = file; temp += ".tmp-" + uuid(); write_file(temp, dump(value, 2) + "\n", true);
#ifdef _WIN32
  if (!MoveFileExW(temp.c_str(), file.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) { fs::remove(temp); throw std::runtime_error("Atomic JSON replacement failed"); }
#else
  fs::rename(temp, file);
#endif
}
std::string now() { auto point = std::chrono::system_clock::now(); auto time = std::chrono::system_clock::to_time_t(point); std::tm result{};
#ifdef _WIN32
  gmtime_s(&result, &time);
#else
  gmtime_r(&time, &result);
#endif
  std::ostringstream out; out << std::put_time(&result, "%Y-%m-%dT%H:%M:%S") << '.' << std::setw(3) << std::setfill('0') << (std::chrono::duration_cast<std::chrono::milliseconds>(point.time_since_epoch()).count() % 1000) << 'Z'; return out.str(); }
std::string uuid() { std::random_device random; std::array<unsigned char, 16> bytes{}; for (auto& c : bytes) c = static_cast<unsigned char>(random()); bytes[6] = (bytes[6] & 15) | 64; bytes[8] = (bytes[8] & 63) | 128; std::string out; constexpr char h[] = "0123456789abcdef"; for (size_t i = 0; i < bytes.size(); ++i) { if (i == 4 || i == 6 || i == 8 || i == 10) out += '-'; out += h[bytes[i] >> 4]; out += h[bytes[i] & 15]; } return out; }
std::string sha256(std::string_view data) { Digest digest; digest.update(data); return digest.finish(); }
std::string reader_sha256(const std::function<size_t(char*, size_t)>& reader) { std::array<char, 65536> buffer; Digest digest; size_t count; while ((count = reader(buffer.data(), buffer.size()))) { if (count > buffer.size()) throw std::runtime_error("Hash reader exceeded requested capacity"); digest.update({buffer.data(), count}); } return digest.finish(); }
std::string file_sha256(const fs::path& file) { std::ifstream input(file, std::ios::binary); if (!input) throw std::runtime_error("Hash open failed: " + utf8(file)); std::array<char, 65536> buffer; Digest digest; while (input) { input.read(buffer.data(), buffer.size()); digest.update({buffer.data(), size_t(input.gcount())}); } if (!input.eof()) throw std::runtime_error("Hash read failed"); return digest.finish(); }
std::string base64(std::string_view data) { constexpr char h[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; std::string out; for (size_t i = 0; i < data.size(); i += 3) { uint32_t n = uint8_t(data[i]) << 16; if (i + 1 < data.size()) n |= uint8_t(data[i + 1]) << 8; if (i + 2 < data.size()) n |= uint8_t(data[i + 2]); out += h[(n >> 18) & 63]; out += h[(n >> 12) & 63]; out += i + 1 < data.size() ? h[(n >> 6) & 63] : '='; out += i + 2 < data.size() ? h[n & 63] : '='; } return out; }
std::string unbase64(std::string_view data) { if (data.size() % 4) throw std::runtime_error("Invalid base64 length"); std::string out; constexpr std::string_view h = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; for (size_t i = 0; i < data.size(); i += 4) { uint32_t n = 0; for (int j = 0; j < 4; ++j) { auto c = data[i + j]; auto at = h.find(c); if (at == h.npos && c != '=') throw std::runtime_error("Invalid base64 character"); n = (n << 6) | uint32_t(c == '=' ? 0 : at); } out += char(n >> 16); if (data[i + 2] != '=') out += char(n >> 8); if (data[i + 3] != '=') out += char(n); } if (base64(out) != data) throw std::runtime_error("Noncanonical base64"); return out; }

struct Process::Impl {
  uint64_t pid = 0; std::optional<Json> exit;
#ifdef _WIN32
  HANDLE process = nullptr, job = nullptr;
#endif
};
Process::Process() : impl_(std::make_unique<Impl>()) {}
Process::~Process() { if (impl_->pid && !poll()) { try { kill(); } catch (...) {} }
#ifdef _WIN32
  if (impl_->process) CloseHandle(impl_->process); if (impl_->job) CloseHandle(impl_->job);
#endif
}
void Process::start(const fs::path& executable, const std::vector<std::string>& args, const fs::path& directory, const fs::path& stdout_file, const fs::path& stderr_file) {
  if (impl_->pid) throw std::runtime_error("Process already started");
  std::map<std::string, std::string> observations;
  for (auto& arg : args) for (auto [flag, name] : std::vector<std::pair<std::string, std::string>>{{"--v8-trace-object-depth=", "V8_TRACE_OBJECT_DEPTH"}, {"--v8-trace-object-nodes=", "V8_TRACE_OBJECT_NODES"}, {"--v8-trace-object-properties=", "V8_TRACE_OBJECT_PROPERTIES"}}) if (arg.starts_with(flag)) observations[name] = arg.substr(flag.size());
#ifdef _WIN32
  std::wstring environment;
  auto inherited = GetEnvironmentStringsW();
  if (!inherited) throw std::runtime_error("Child environment lookup failed");
  struct EnvStringsGuard { LPWCH ptr; ~EnvStringsGuard() { if (ptr) FreeEnvironmentStringsW(ptr); } } env_guard{inherited};
  std::map<std::wstring, std::wstring> variables;
  for (auto item = inherited; *item; item += wcslen(item) + 1) { std::wstring value(item); auto equal = value.find(L'=', value[0] == L'=' ? 1 : 0); if (equal == value.npos) continue; auto name = value.substr(0, equal); auto normalized = lower(utf8(name)); if (normalized != "v8_trace_object_depth" && normalized != "v8_trace_object_nodes" && normalized != "v8_trace_object_properties") variables[name] = value.substr(equal + 1); }
  FreeEnvironmentStringsW(inherited); env_guard.ptr = nullptr;
  for (auto& [name, value] : observations) variables[wide(name)] = wide(value);
  for (auto& [name, value] : variables) { environment += name + L'=' + value; environment += L'\0'; }
  environment += L'\0';
  struct HandleGuard {
    HANDLE h = INVALID_HANDLE_VALUE;
    ~HandleGuard() { if (h != nullptr && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
  };
  SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
  HandleGuard output{CreateFileW(stdout_file.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &security, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)};
  HandleGuard error{CreateFileW(stderr_file.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &security, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)};
  HandleGuard input{CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &security, OPEN_EXISTING, 0, nullptr)};
  if (output.h == INVALID_HANDLE_VALUE || error.h == INVALID_HANDLE_VALUE || input.h == INVALID_HANDLE_VALUE) throw std::runtime_error("Browser stdio open failed");
  std::wstring command = argument(utf8(executable)); for (auto& arg : args) command += L" " + argument(arg);
  STARTUPINFOEXW startup{}; startup.StartupInfo.cb = sizeof(startup); startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES; startup.StartupInfo.hStdInput = input.h; startup.StartupInfo.hStdOutput = output.h; startup.StartupInfo.hStdError = error.h;
  SIZE_T length = 0; InitializeProcThreadAttributeList(nullptr, 1, 0, &length); std::vector<unsigned char> storage(length); startup.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
  check(InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &length), "Initialize handle list");
  struct AttrListGuard { LPPROC_THREAD_ATTRIBUTE_LIST list; ~AttrListGuard() { if (list) DeleteProcThreadAttributeList(list); } } attr_guard{startup.lpAttributeList};
  HANDLE handles[] = {input.h, output.h, error.h};
  check(UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, sizeof(handles), nullptr, nullptr), "Restrict inherited handles");
  PROCESS_INFORMATION information{}; auto ok = CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT, environment.data(), directory.c_str(), &startup.StartupInfo, &information); auto code = GetLastError();
  if (!ok) throw std::runtime_error("CreateProcess failed: " + std::to_string(code));
  impl_->process = information.hProcess; impl_->pid = information.dwProcessId; impl_->job = CreateJobObjectW(nullptr, nullptr);
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{}; limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if (!impl_->job || !SetInformationJobObject(impl_->job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) || !AssignProcessToJobObject(impl_->job, impl_->process)) {
    TerminateProcess(impl_->process, 1);
    CloseHandle(information.hThread);
    CloseHandle(impl_->process); impl_->process = nullptr;
    if (impl_->job) { CloseHandle(impl_->job); impl_->job = nullptr; }
    impl_->pid = 0;
    throw std::runtime_error("Owned browser job initialization failed");
  }
  ResumeThread(information.hThread); CloseHandle(information.hThread);
#else
  posix_spawn_file_actions_t actions; posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, stdout_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, stderr_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  posix_spawn_file_actions_addchdir_np(&actions, directory.c_str());
  posix_spawnattr_t attributes; posix_spawnattr_init(&attributes); posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP); posix_spawnattr_setpgroup(&attributes, 0);
  std::vector<std::string> values{utf8(executable)}; values.insert(values.end(), args.begin(), args.end()); std::vector<char*> arguments; for (auto& value : values) arguments.push_back(value.data()); arguments.push_back(nullptr);
  std::vector<std::string> environment; for (auto item = environ; *item; ++item) { std::string value(*item); auto name = value.substr(0, value.find('=')); if (name != "V8_TRACE_OBJECT_DEPTH" && name != "V8_TRACE_OBJECT_NODES" && name != "V8_TRACE_OBJECT_PROPERTIES") environment.push_back(std::move(value)); } for (auto& [name, value] : observations) environment.push_back(name + '=' + value); std::vector<char*> entries; for (auto& value : environment) entries.push_back(value.data()); entries.push_back(nullptr);
  pid_t pid = 0; auto result = posix_spawn(&pid, executable.c_str(), &actions, &attributes, arguments.data(), entries.data()); posix_spawn_file_actions_destroy(&actions); posix_spawnattr_destroy(&attributes); if (result) throw std::runtime_error("posix_spawn failed: " + std::to_string(result)); impl_->pid = uint64_t(pid);
#endif
}
std::optional<Json> Process::poll() { if (!impl_->pid) return std::nullopt; if (impl_->exit) return impl_->exit;
#ifdef _WIN32
  if (WaitForSingleObject(impl_->process, 0) == WAIT_TIMEOUT) return std::nullopt; DWORD code = 0; check(GetExitCodeProcess(impl_->process, &code), "Get process exit"); impl_->exit = Json{{"code", uint64_t(code)}, {"signal", nullptr}};
#else
  int status = 0; auto result = waitpid(pid_t(impl_->pid), &status, WNOHANG); if (!result) return std::nullopt; if (result < 0) throw std::runtime_error("waitpid failed"); impl_->exit = Json{{"code", WIFEXITED(status) ? Json(WEXITSTATUS(status)) : Json(nullptr)}, {"signal", WIFSIGNALED(status) ? Json(WTERMSIG(status)) : Json(nullptr)}};
#endif
  return impl_->exit; }
void Process::close() { if (!impl_->pid || poll()) return;
#ifdef _WIN32
  EnumWindows([](HWND window, LPARAM parameter) -> BOOL { auto pid = static_cast<DWORD>(parameter); DWORD owner = 0; GetWindowThreadProcessId(window, &owner); if (owner == pid) PostMessageW(window, WM_CLOSE, 0, 0); return TRUE; }, LPARAM(impl_->pid));
#else
  ::kill(-pid_t(impl_->pid), SIGTERM);
#endif
}
void Process::kill() { if (!impl_->pid) return;
#ifdef _WIN32
  if (impl_->job) check(TerminateJobObject(impl_->job, 1), "Terminate owned job");
#else
  if (::kill(-pid_t(impl_->pid), SIGKILL) && errno != ESRCH) throw std::runtime_error("Kill owned process group failed");
#endif
}
uint64_t Process::id() const { return impl_->pid; }
fs::path executable_path() {
#ifdef _WIN32
  std::wstring buffer(32768, L'\0'); auto n = GetModuleFileNameW(nullptr, buffer.data(), DWORD(buffer.size())); if (!n || n >= buffer.size()) throw std::runtime_error("Executable path lookup failed"); buffer.resize(n); return buffer;
#elif defined(__APPLE__)
  uint32_t length = 0; _NSGetExecutablePath(nullptr, &length); std::string buffer(length, '\0'); if (_NSGetExecutablePath(buffer.data(), &length)) throw std::runtime_error("Executable path lookup failed"); return fs::canonical(buffer.c_str());
#else
  return fs::canonical("/proc/self/exe");
#endif
}
std::vector<std::string> platform_arguments(int argc, char** argv) {
  std::vector<std::string> out;
#ifdef _WIN32
  int count = 0; auto args = CommandLineToArgvW(GetCommandLineW(), &count); if (!args) throw std::runtime_error("Argument decoding failed"); for (int i = 0; i < count; ++i) out.push_back(utf8(args[i])); LocalFree(args); (void)argc; (void)argv;
#else
  for (int i = 0; i < argc; ++i) out.emplace_back(argv[i]);
#endif
  return out;
}
std::string platform_name() {
#ifdef _WIN32
  return "windows";
#elif defined(__APPLE__)
  return "macos";
#else
  return "linux";
#endif
}
Json platform_memory_status() {
#ifdef _WIN32
  MEMORYSTATUSEX status{}; status.dwLength = sizeof(status);
  if (!GlobalMemoryStatusEx(&status)) return {{"supported", false}, {"error", "GlobalMemoryStatusEx failed: " + std::to_string(GetLastError())}};
  return {{"supported", true}, {"totalPhys", status.ullTotalPhys}, {"availPhys", status.ullAvailPhys},
          {"totalPageFile", status.ullTotalPageFile}, {"availPageFile", status.ullAvailPageFile},
          {"memoryLoad", status.dwMemoryLoad}};
#else
  return {{"supported", false}, {"reason", "platform memory query implemented for Windows only"}};
#endif
}
Json platform_disk_free(const fs::path& directory) {
#ifdef _WIN32
  ULARGE_INTEGER available{}, total{}, free{};
  if (!GetDiskFreeSpaceExW(directory.c_str(), &available, &total, &free))
    return {{"supported", false}, {"error", "GetDiskFreeSpaceExW failed: " + std::to_string(GetLastError())}};
  return {{"supported", true}, {"availBytes", available.QuadPart}, {"totalBytes", total.QuadPart}, {"freeBytes", free.QuadPart}};
#else
  (void)directory;
  return {{"supported", false}, {"reason", "platform disk query implemented for Windows only"}};
#endif
}
void prepare_permissions(const fs::path& executable) {
#ifdef _WIN32
  PSID sid = nullptr; if (!ConvertStringSidToSidW(L"S-1-15-2-2", &sid)) throw std::runtime_error("LPAC SID lookup failed");
  PACL acl = nullptr, updated = nullptr; PSECURITY_DESCRIPTOR security = nullptr; auto directory = executable.parent_path();
  auto result = GetNamedSecurityInfoW(directory.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &acl, nullptr, &security);
  bool permitted = false;
  if (!result && acl) {
    ACCESS_MASK inheritable = 0;
    GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    for (DWORD index = 0; index < acl->AceCount; ++index) {
      void* entry = nullptr; if (!GetAce(acl, index, &entry)) break;
      auto* header = static_cast<ACE_HEADER*>(entry);
      if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || (header->AceFlags & (CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE)) != (CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE)) continue;
      auto* allowed = static_cast<ACCESS_ALLOWED_ACE*>(entry);
      if (!EqualSid(&allowed->SidStart, sid)) continue;
      auto mask = allowed->Mask; MapGenericMask(&mask, &mapping); inheritable |= mask;
    }
    const ACCESS_MASK required = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    permitted = (inheritable & required) == required;
  }
  if (!result && !permitted) { EXPLICIT_ACCESSW access{}; access.grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE; access.grfAccessMode = GRANT_ACCESS; access.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT; access.Trustee.TrusteeForm = TRUSTEE_IS_SID; access.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sid); result = SetEntriesInAclW(1, &access, acl, &updated); if (!result) result = SetNamedSecurityInfoW(const_cast<LPWSTR>(directory.c_str()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, updated, nullptr); }
  if (updated) LocalFree(updated); if (security) LocalFree(security); LocalFree(sid); if (result) throw std::runtime_error("Browser LPAC ACL initialization failed: " + std::to_string(result));
#else
  if (::access(executable.c_str(), X_OK)) throw std::runtime_error("Browser executable lacks execute permission");
#endif
}
void grant_lpac_readonly(const fs::path& file) {
#ifdef _WIN32
  PSID sid = nullptr;
  if (!ConvertStringSidToSidW(L"S-1-15-2-2", &sid)) throw std::runtime_error("LPAC SID lookup failed");
  PACL acl = nullptr, updated = nullptr; PSECURITY_DESCRIPTOR security = nullptr;
  auto target = logical_path(fs::absolute(file).lexically_normal());
  target.make_preferred();
  auto result = GetNamedSecurityInfoW(target.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &acl, nullptr, &security);
  if (!result) {
    EXPLICIT_ACCESSW access{};
    access.grfAccessPermissions = FILE_GENERIC_READ;
    access.grfAccessMode = GRANT_ACCESS;
    access.grfInheritance = NO_INHERITANCE;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sid);
    result = SetEntriesInAclW(1, &access, acl, &updated);
    if (!result) {
      result = SetNamedSecurityInfoW(const_cast<LPWSTR>(target.c_str()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, updated, nullptr);
    }
  }
  if (updated) LocalFree(updated);
  if (security) LocalFree(security);
  LocalFree(sid);
  if (result) throw std::runtime_error("LPAC readonly file ACL failed: " + std::to_string(result));
#else
  (void)file;
#endif
}
#ifdef _WIN32
namespace {
struct PointerTarget {
  HWND window = nullptr;
  DWORD pid = 0;
  int width = 0, height = 0, screen_x = 0, screen_y = 0;
  std::string klass, title;
};
BOOL CALLBACK pointer_window_callback(HWND window, LPARAM parameter) {
  auto* target = reinterpret_cast<PointerTarget*>(parameter);
  DWORD owner = 0; GetWindowThreadProcessId(window, &owner);
  if (owner != target->pid || !IsWindowVisible(window) || GetWindow(window, GW_OWNER) != nullptr) return TRUE;
  wchar_t klass[128]{};
  if (!GetClassNameW(window, klass, 128)) return TRUE;
  if (std::wstring(klass).rfind(L"Chrome_WidgetWin_", 0) != 0) return TRUE;
  RECT client{}; if (!GetClientRect(window, &client)) return TRUE;
  const int width = int(client.right - client.left), height = int(client.bottom - client.top);
  if (width < 200 || height < 120) return TRUE;
  if (target->window && width * height <= target->width * target->height) return TRUE;
  POINT origin{0, 0}; if (!ClientToScreen(window, &origin)) return TRUE;
  target->window = window; target->width = width; target->height = height;
  target->screen_x = int(origin.x); target->screen_y = int(origin.y);
  target->klass = utf8(fs::path(klass));
  wchar_t title[512]{}; GetWindowTextW(window, title, 512); target->title = utf8(fs::path(title));
  return TRUE;
}
PointerTarget pointer_find(DWORD pid) {
  PointerTarget target; target.pid = pid; EnumWindows(pointer_window_callback, LPARAM(&target)); return target;
}
bool pointer_dwm_flush() {
  static HMODULE module = LoadLibraryW(L"dwmapi.dll");
  if (!module) return false;
  using Flush = HRESULT(WINAPI*)();
  static auto flush = reinterpret_cast<Flush>(GetProcAddress(module, "DwmFlush"));
  return flush && flush() == S_OK;
}
bool pointer_foreground_is(HWND window) { return GetForegroundWindow() == window; }
// Windows only lets a process take the foreground when its input queue is attached to the
// thread that currently owns it. Attach *this* thread to both queues, take focus, detach.
bool pointer_activate_once(HWND window) {
  if (pointer_foreground_is(window)) return true;
  const DWORD self_thread = GetCurrentThreadId();
  const HWND foreground_window = GetForegroundWindow();
  const DWORD foreground_thread = foreground_window ? GetWindowThreadProcessId(foreground_window, nullptr) : 0;
  const DWORD target_thread = GetWindowThreadProcessId(window, nullptr);
  const bool attached_foreground = foreground_thread != 0 && foreground_thread != self_thread
      && AttachThreadInput(self_thread, foreground_thread, TRUE) != 0;
  const bool attached_target = target_thread != 0 && target_thread != self_thread
      && AttachThreadInput(self_thread, target_thread, TRUE) != 0;
  AllowSetForegroundWindow(ASFW_ANY);
  ShowWindow(window, SW_RESTORE);
  SetWindowPos(window, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
  SetWindowPos(window, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
  BringWindowToTop(window);
  SetForegroundWindow(window);
  SetFocus(window);
  pointer_dwm_flush();
  if (attached_target) AttachThreadInput(self_thread, target_thread, FALSE);
  if (attached_foreground) AttachThreadInput(self_thread, foreground_thread, FALSE);
  return pointer_foreground_is(window);
}
bool pointer_activate(HWND window, bool& foreground) {
  ShowWindow(window, SW_RESTORE);
  const auto wait = [](int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); };
  for (int attempt = 0; attempt < 8; ++attempt) {
    if (pointer_activate_once(window)) { foreground = true; return true; }
    wait(60);
  }
  { // Legacy activation path exposed by user32.
    using SwitchToThisWindowFn = void(WINAPI*)(HWND, BOOL);
    static auto switch_to = reinterpret_cast<SwitchToThisWindowFn>(GetProcAddress(GetModuleHandleW(L"user32.dll"), "SwitchToThisWindow"));
    if (switch_to) { switch_to(window, TRUE); wait(120); if (pointer_foreground_is(window)) { foreground = true; return true; } }
  }
  { // Break the foreground lock with a benign Alt keypress, then retry.
    INPUT inputs[2]{};
    inputs[0].type = INPUT_KEYBOARD; inputs[0].ki.wVk = VK_MENU;
    inputs[1].type = INPUT_KEYBOARD; inputs[1].ki.wVk = VK_MENU; inputs[1].ki.dwFlags = KEYEVENTF_KEYUP;
    SendInput(2, inputs, sizeof(INPUT));
    wait(120);
    if (pointer_activate_once(window)) { foreground = true; return true; }
  }
  foreground = pointer_foreground_is(window);
  return foreground;
}
bool pointer_focus_guard(HWND window, int budget_ms, bool& foreground) {
  const auto began = std::chrono::steady_clock::now();
  for (;;) {
    if (pointer_activate_once(window)) { foreground = true; return true; }
    const auto spent = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - began).count();
    if (spent >= budget_ms) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
  }
  foreground = pointer_foreground_is(window);
  return foreground;
}
#ifndef PW_RENDERFULLCONTENT
#define PW_RENDERFULLCONTENT 0x00000002
#endif
double pointer_nonwhite_ratio(const void* pixels, size_t pixel_count) {
  const auto* bytes = static_cast<const uint8_t*>(pixels);
  size_t nonwhite = 0;
  for (size_t i = 0; i < pixel_count; ++i) {
    const uint8_t blue = bytes[i * 4], green = bytes[i * 4 + 1], red = bytes[i * 4 + 2];
    if (blue < 248 || green < 248 || red < 248) ++nonwhite;
  }
  return pixel_count ? double(nonwhite) / double(pixel_count) : 0.0;
}
double pointer_content_nonwhite_ratio(const void* pixels, int width, int height) {
  if (width <= 4 || height <= 4) return 0.0;
  const auto* bytes = static_cast<const uint8_t*>(pixels);
  const int x0 = width / 50, x1 = width - width / 50;
  const int y0 = height / 50, y1 = height - height / 50;
  size_t nonwhite = 0, total = 0;
  for (int y = y0; y < y1; ++y) {
    for (int x = x0; x < x1; ++x) {
      const size_t i = (size_t(y) * size_t(width) + size_t(x)) * 4;
      ++total;
      if (bytes[i] < 248 || bytes[i + 1] < 248 || bytes[i + 2] < 248) ++nonwhite;
    }
  }
  return total ? double(nonwhite) / double(total) : 0.0;
}
bool pointer_frame_blank(const void* pixels, size_t pixel_count, double& non_blank_ratio) {
  const auto* bytes = static_cast<const uint8_t*>(pixels);
  if (pixel_count == 0) { non_blank_ratio = 0.0; return true; }
  const uint8_t blue0 = bytes[0], green0 = bytes[1], red0 = bytes[2];
  size_t different = 0;
  for (size_t i = 1; i < pixel_count; ++i) {
    if (bytes[i * 4] != blue0 || bytes[i * 4 + 1] != green0 || bytes[i * 4 + 2] != red0) ++different;
  }
  non_blank_ratio = double(different) / double(pixel_count);
  const bool magenta = red0 >= 248 && blue0 >= 248 && green0 <= 12;
  const bool dark = blue0 < 16 && green0 < 16 && red0 < 16;
  return (dark && (different == 0 || non_blank_ratio < 0.002)) || (magenta && different == 0);
}
// Measured 2026-11-25 on the b87 GPU matrix: --in-process-gpu without
// --disable-gpu-compositing leaves the window on a GPU surface that GDI cannot
// read back. PrintWindow comes back stale and both BitBlt paths return one
// dithered fill of a single colour (+-1 noise). That frame is neither dark nor
// magenta, so the blank test misses it, and its inner content ratio is 1.0, so
// the luminance test accepts it: the widget is invisible to the detector while
// the evidence claims a healthy frame. Colour diversity separates the two.
void pointer_frame_flatness(const void* pixels, size_t pixel_count, double& dominant_ratio, int& distinct_buckets, bool& flat) {
  dominant_ratio = 0.0; distinct_buckets = 0; flat = false;
  if (pixel_count == 0) { flat = true; return; }
  const auto* bytes = static_cast<const uint8_t*>(pixels);
  size_t buckets[512] = {0};
  for (size_t i = 0; i < pixel_count; ++i) {
    const unsigned index = (unsigned(bytes[i * 4 + 2]) >> 5)
        | ((unsigned(bytes[i * 4 + 1]) >> 5) << 3)
        | ((unsigned(bytes[i * 4]) >> 5) << 6);
    ++buckets[index];
  }
  size_t top = 0; int used = 0;
  for (size_t count : buckets) { if (count) { ++used; if (count > top) top = count; } }
  dominant_ratio = double(top) / double(pixel_count);
  distinct_buckets = used;
  flat = used <= 2 || (dominant_ratio >= 0.995 && used <= 8);
}
bool pointer_send_mouse(DWORD flags, LONG dx = 0, LONG dy = 0) {
  INPUT input{};
  input.type = INPUT_MOUSE;
  input.mi.dx = dx; input.mi.dy = dy;
  input.mi.dwFlags = flags;
  return SendInput(1, &input, sizeof(INPUT)) == 1;
}
// The managed-challenge interstitial renders no Turnstile widget at all, so
// waiting on the same document never converges. Reload restarts the challenge
// on a fresh document without touching the profile or the tracing session.
bool pointer_send_key(WORD vk, bool up) {
  INPUT input{};
  input.type = INPUT_KEYBOARD;
  input.ki.wVk = vk;
  if (up) input.ki.dwFlags = KEYEVENTF_KEYUP;
  return SendInput(1, &input, sizeof(INPUT)) == 1;
}
bool pointer_send_reload() {
  const bool down = pointer_send_key(VK_F5, false);
  std::this_thread::sleep_for(std::chrono::milliseconds(60));
  const bool up = pointer_send_key(VK_F5, true);
  return down && up;
}
// Clicking the caption activates a background window without touching page content.
bool pointer_activation_click(HWND window) {
  RECT frame{};
  if (!GetWindowRect(window, &frame)) return false;
  const int x = (frame.left + frame.right) / 2;
  const int y = frame.top + 8;
  SetCursorPos(x, y);
  std::this_thread::sleep_for(std::chrono::milliseconds(80));
  const bool down = pointer_send_mouse(MOUSEEVENTF_LEFTDOWN);
  std::this_thread::sleep_for(std::chrono::milliseconds(40));
  const bool up = pointer_send_mouse(MOUSEEVENTF_LEFTUP);
  return down && up;
}
bool pointer_move_absolute(int screen_x, int screen_y) {
  const int origin_x = GetSystemMetrics(SM_XVIRTUALSCREEN), origin_y = GetSystemMetrics(SM_YVIRTUALSCREEN);
  const int span_x = GetSystemMetrics(SM_CXVIRTUALSCREEN), span_y = GetSystemMetrics(SM_CYVIRTUALSCREEN);
  if (span_x <= 1 || span_y <= 1) return false;
  const LONG dx = LONG(std::lround(double(screen_x - origin_x) * 65535.0 / double(span_x - 1)));
  const LONG dy = LONG(std::lround(double(screen_y - origin_y) * 65535.0 / double(span_y - 1)));
  return pointer_send_mouse(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK, dx, dy);
}
uint64_t pointer_frame_hash(const void* pixels, size_t count) {
  const auto* bytes = static_cast<const uint8_t*>(pixels);
  uint64_t hash = 1469598103934665603ULL;
  for (size_t i = 0; i < count; ++i) {
    const uint8_t* pixel = bytes + i * 4;
    hash = (hash ^ pixel[0]) * 1099511628211ULL;
    hash = (hash ^ pixel[1]) * 1099511628211ULL;
    hash = (hash ^ pixel[2]) * 1099511628211ULL;
  }
  return hash;
}
std::string pointer_hash_hex(uint64_t hash) {
  std::ostringstream out; out << std::hex << std::setfill('0') << std::setw(16) << hash; return out.str();
}
void write_bgra_image(const fs::path& output, int width, int height, const uint8_t* bgra) {
  const auto ext = lower(utf8(output.extension()));
  if (ext == ".png") {
    const size_t stride = size_t(width) * 4 + 1;
    std::vector<uint8_t> raw(stride * size_t(height), 0);
    for (int row = 0; row < height; ++row) {
      uint8_t* dst = raw.data() + size_t(row) * stride;
      dst[0] = 0;
      const uint8_t* src = bgra + size_t(row) * size_t(width) * 4;
      for (int col = 0; col < width; ++col) {
        dst[1 + size_t(col) * 4 + 0] = src[size_t(col) * 4 + 2];
        dst[1 + size_t(col) * 4 + 1] = src[size_t(col) * 4 + 1];
        dst[1 + size_t(col) * 4 + 2] = src[size_t(col) * 4 + 0];
        dst[1 + size_t(col) * 4 + 3] = 255;
      }
    }
    uLongf comp_bound = compressBound(uLong(raw.size()));
    std::vector<uint8_t> compressed(comp_bound);
    if (compress2(compressed.data(), &comp_bound, raw.data(), uLong(raw.size()), 1) == Z_OK) {
      compressed.resize(comp_bound);
      std::string png;
      png.reserve(64 + compressed.size());
      const uint8_t sig[8] = {137, 80, 78, 71, 13, 10, 26, 10};
      png.append(reinterpret_cast<const char*>(sig), 8);
      auto append_u32 = [&](uint32_t v) {
        char b[4] = {char((v >> 24) & 0xFF), char((v >> 16) & 0xFF), char((v >> 8) & 0xFF), char(v & 0xFF)};
        png.append(b, 4);
      };
      auto append_chunk = [&](const char type[4], const uint8_t* data, size_t len) {
        append_u32(uint32_t(len));
        png.append(type, 4);
        if (len > 0) png.append(reinterpret_cast<const char*>(data), len);
        uLong crc = crc32(0L, Z_NULL, 0);
        crc = crc32(crc, reinterpret_cast<const Bytef*>(type), 4);
        if (len > 0) crc = crc32(crc, data, uInt(len));
        append_u32(uint32_t(crc));
      };
      uint8_t ihdr[13] = {
          uint8_t((width >> 24) & 0xFF), uint8_t((width >> 16) & 0xFF), uint8_t((width >> 8) & 0xFF), uint8_t(width & 0xFF),
          uint8_t((height >> 24) & 0xFF), uint8_t((height >> 16) & 0xFF), uint8_t((height >> 8) & 0xFF), uint8_t(height & 0xFF),
          8, 6, 0, 0, 0};
      append_chunk("IHDR", ihdr, 13);
      append_chunk("IDAT", compressed.data(), compressed.size());
      append_chunk("IEND", nullptr, 0);
      write_file(output, png);
      return;
    }
  }
  const size_t length = size_t(width) * size_t(height) * 4;
  std::string bytes(sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER) + length, '\0');
  auto* file = reinterpret_cast<BITMAPFILEHEADER*>(bytes.data());
  file->bfType = 0x4D42; file->bfSize = DWORD(bytes.size()); file->bfOffBits = DWORD(sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER));
  BITMAPINFOHEADER header{};
  header.biSize = sizeof(BITMAPINFOHEADER); header.biWidth = width; header.biHeight = -height;
  header.biPlanes = 1; header.biBitCount = 32; header.biCompression = BI_RGB;
  std::memcpy(bytes.data() + sizeof(BITMAPFILEHEADER), &header, sizeof(BITMAPINFOHEADER));
  std::memcpy(bytes.data() + sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER), bgra, length);
  write_file(output, bytes);
}
bool pointer_bmp(HDC source, int x, int y, int width, int height, DWORD rop, const fs::path& output, std::string& error, double& nonwhite, double& nonblank, double& content, bool& blank, bool& flat, double& dominant, int& distinct, uint64_t& hash) {
  BITMAPINFO info{};
  info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  info.bmiHeader.biWidth = width; info.bmiHeader.biHeight = -height; info.bmiHeader.biPlanes = 1; info.bmiHeader.biBitCount = 32; info.bmiHeader.biCompression = BI_RGB;
  void* pixels = nullptr;
  HBITMAP bitmap = CreateDIBSection(source, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
  if (!bitmap || !pixels) { error = "CreateDIBSection failed: " + std::to_string(GetLastError()); return false; }
  HDC memory = CreateCompatibleDC(source); HGDIOBJ previous = SelectObject(memory, bitmap);
  const BOOL copied = BitBlt(memory, 0, 0, width, height, source, x, y, rop);
  const DWORD code = GetLastError();
  SelectObject(memory, previous); DeleteDC(memory);
  if (!copied) { DeleteObject(bitmap); error = "BitBlt failed: " + std::to_string(code); return false; }
  const size_t pixel_count = size_t(width) * size_t(height);
  nonwhite = pointer_nonwhite_ratio(pixels, pixel_count);
  content = pointer_content_nonwhite_ratio(pixels, width, height);
  blank = pointer_frame_blank(pixels, pixel_count, nonblank);
  pointer_frame_flatness(pixels, pixel_count, dominant, distinct, flat);
  hash = pointer_frame_hash(pixels, pixel_count);
  write_bgra_image(output, width, height, static_cast<const uint8_t*>(pixels));
  DeleteObject(bitmap);
  return true;
}
bool pointer_print_window(HWND window, int width, int height, const fs::path& output, std::string& error, double& nonwhite, double& nonblank, double& content, bool& blank, bool& flat, double& dominant, int& distinct, uint64_t& hash) {
  RECT frame{}; if (!GetWindowRect(window, &frame)) { error = "GetWindowRect failed: " + std::to_string(GetLastError()); return false; }
  POINT client{0, 0}; if (!ClientToScreen(window, &client)) { error = "ClientToScreen failed: " + std::to_string(GetLastError()); return false; }
  const int frame_width = int(frame.right - frame.left), frame_height = int(frame.bottom - frame.top);
  const int offset_x = client.x - int(frame.left), offset_y = client.y - int(frame.top);
  if (frame_width <= 0 || frame_height <= 0) { error = "invalid window rect"; return false; }
  BITMAPINFO info{};
  info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  info.bmiHeader.biWidth = frame_width; info.bmiHeader.biHeight = -frame_height; info.bmiHeader.biPlanes = 1; info.bmiHeader.biBitCount = 32; info.bmiHeader.biCompression = BI_RGB;
  void* pixels = nullptr;
  HDC screen = GetDC(nullptr);
  HBITMAP bitmap = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
  if (!bitmap || !pixels) { if (screen) ReleaseDC(nullptr, screen); error = "CreateDIBSection failed: " + std::to_string(GetLastError()); return false; }
  HDC memory = CreateCompatibleDC(screen); HGDIOBJ previous = SelectObject(memory, bitmap);
  const BOOL printed = PrintWindow(window, memory, PW_RENDERFULLCONTENT);
  const DWORD code = GetLastError();
  SelectObject(memory, previous); DeleteDC(memory); if (screen) ReleaseDC(nullptr, screen);
  if (!printed) { DeleteObject(bitmap); error = "PrintWindow failed: " + std::to_string(code); return false; }
  std::vector<uint8_t> cropped(size_t(width) * size_t(height) * 4, 0);
  const auto* source_bytes = static_cast<const uint8_t*>(pixels);
  uint8_t* target_bytes = cropped.data();
  for (int row = 0; row < height; ++row) {
    const int source_row = offset_y + row; if (source_row < 0 || source_row >= frame_height) continue;
    for (int column = 0; column < width; ++column) {
      const int source_column = offset_x + column; if (source_column < 0 || source_column >= frame_width) continue;
      const size_t source_index = (size_t(source_row) * size_t(frame_width) + size_t(source_column)) * 4;
      std::memcpy(target_bytes + (size_t(row) * size_t(width) + size_t(column)) * 4, source_bytes + source_index, 4);
    }
  }
  const size_t pixel_count = size_t(width) * size_t(height);
  nonwhite = pointer_nonwhite_ratio(target_bytes, pixel_count);
  content = pointer_content_nonwhite_ratio(target_bytes, width, height);
  blank = pointer_frame_blank(target_bytes, pixel_count, nonblank);
  pointer_frame_flatness(target_bytes, pixel_count, dominant, distinct, flat);
  hash = pointer_frame_hash(target_bytes, pixel_count);
  DeleteObject(bitmap);
  write_bgra_image(output, width, height, target_bytes);
  return true;
}
static bool pointer_dpi_ready() {
  static const bool ready = []() {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
      using SetContext = BOOL(WINAPI*)(HANDLE);
      auto set_context = reinterpret_cast<SetContext>(GetProcAddress(user32, "SetProcessDpiAwarenessContext"));
      if (set_context && set_context(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-4)))) return true;
    }
    return SetProcessDPIAware() != FALSE;
  }();
  return ready;
}
bool pointer_grab_bgra(HWND window, int width, int height, std::vector<uint8_t>& pixels) {
  if (width <= 0 || height <= 0) return false;
  HDC screen = GetDC(nullptr);
  if (!screen) return false;
  HDC memory = CreateCompatibleDC(screen);
  if (!memory) { ReleaseDC(nullptr, screen); return false; }
  BITMAPINFO info{};
  info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  info.bmiHeader.biWidth = width; info.bmiHeader.biHeight = -height; info.bmiHeader.biPlanes = 1;
  info.bmiHeader.biBitCount = 32; info.bmiHeader.biCompression = BI_RGB;
  void* bits = nullptr;
  HBITMAP bitmap = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
  bool ok = bitmap != nullptr && bits != nullptr;
  HGDIOBJ previous = nullptr;
  if (ok) { previous = SelectObject(memory, bitmap); ok = PrintWindow(window, memory, 2) != FALSE; }
  if (ok) { const auto* begin = static_cast<const uint8_t*>(bits); pixels.assign(begin, begin + size_t(width) * size_t(height) * 4); }
  if (previous) SelectObject(memory, previous);
  if (bitmap) DeleteObject(bitmap);
  DeleteDC(memory);
  ReleaseDC(nullptr, screen);
  return ok;
}
bool pointer_grab_bgra_from(HDC source, int x, int y, int width, int height, DWORD rop, std::vector<uint8_t>& pixels) {
  HDC memory = CreateCompatibleDC(source);
  if (!memory) return false;
  BITMAPINFO info{};
  info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  info.bmiHeader.biWidth = width; info.bmiHeader.biHeight = -height; info.bmiHeader.biPlanes = 1;
  info.bmiHeader.biBitCount = 32; info.bmiHeader.biCompression = BI_RGB;
  void* bits = nullptr;
  HBITMAP bitmap = CreateDIBSection(source, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
  bool ok = bitmap != nullptr && bits != nullptr;
  HGDIOBJ previous = nullptr;
  if (ok) { previous = SelectObject(memory, bitmap); ok = BitBlt(memory, 0, 0, width, height, source, x, y, rop) != FALSE; }
  if (ok) { const auto* begin = static_cast<const uint8_t*>(bits); pixels.assign(begin, begin + size_t(width) * size_t(height) * 4); }
  if (previous) SelectObject(memory, previous);
  if (bitmap) DeleteObject(bitmap);
  DeleteDC(memory);
  return ok;
}
// The detector and the success probe both used PrintWindow alone. On a
// GPU-composited window PrintWindow returns a stale frame, so the checkbox was
// reported missing while the page was on screen. Walk the same PrintWindow ->
// window DC -> screen chain the evidence path uses, and reject frames whose
// colour diversity collapses to a single fill (see pointer_frame_flatness).
bool pointer_grab_bgra_layered(HWND window, int width, int height, int screen_x, int screen_y,
                               std::vector<uint8_t>& pixels, std::string& method, bool& flat_seen) {
  flat_seen = false;
  if (width <= 0 || height <= 0) return false;
  const size_t count = size_t(width) * size_t(height);
  const auto usable = [&](const std::vector<uint8_t>& frame) {
    if (frame.size() < count * 4) return false;
    double dominant = 0.0; int distinct = 0; bool flat = false;
    pointer_frame_flatness(frame.data(), count, dominant, distinct, flat);
    if (flat) { flat_seen = true; return false; }
    return pointer_nonwhite_ratio(frame.data(), count) > 0.001;
  };
  if (pointer_grab_bgra(window, width, height, pixels) && usable(pixels)) { method = "printwindow-renderfullcontent"; return true; }
  HDC window_dc = GetDC(window);
  if (window_dc) {
    const bool ok = pointer_grab_bgra_from(window_dc, 0, 0, width, height, DWORD(SRCCOPY), pixels);
    ReleaseDC(window, window_dc);
    if (ok && usable(pixels)) { method = "window-dc-bitblt"; return true; }
  }
  HDC screen = GetDC(nullptr);
  if (screen) {
    const bool ok = pointer_grab_bgra_from(screen, screen_x, screen_y, width, height, DWORD(SRCCOPY | CAPTUREBLT), pixels);
    ReleaseDC(nullptr, screen);
    if (ok && usable(pixels)) { method = "screen-bitblt-captureblt"; return true; }
  }
  return false;
}
}
#endif
// Locates the Turnstile checkbox by its square outline inside the captured frame.
// The real widget is a hollow square with a 1-2 px stroke and chamfered corners,
// which defeats exact-corner sampling: the corner pixels read as background and an
// inset probe lands past a 2 px stroke. Every test below therefore runs through a
// summed-area table of the dark mask, so it tolerates chamfers, anti-aliasing and
// per-row stroke offsets while keeping each probe O(1). Several glyph apertures in
// the challenge text also read as small squares, so candidates are ranked by edge
// continuity, isolation from surrounding ink, and fit to the widget's real size.
struct PointerCheckbox {
  bool found = false; int x = 0, y = 0, size = 0;
  double score = 0.0, isolation = 0.0, left_clear = 0.0, confidence = 0.0; int candidates = 0;
};
PointerCheckbox pointer_detect_checkbox(const std::vector<uint8_t>& pixels, int width, int height) {
  PointerCheckbox box;
  if (width < 64 || height < 64 || pixels.size() < size_t(width) * size_t(height) * 4) return box;

  // Summed area table of the dark mask: dark = all three channels below 130.
  const int stride = width + 1;
  std::vector<uint32_t> sat(size_t(stride) * size_t(height + 1), 0u);
  for (int y = 0; y < height; ++y) {
    const uint8_t* p = pixels.data() + size_t(y) * size_t(width) * 4;
    const uint32_t* prev = sat.data() + size_t(y) * size_t(stride);
    uint32_t* cur = sat.data() + size_t(y + 1) * size_t(stride);
    uint32_t run = 0;
    for (int x = 0; x < width; ++x, p += 4) {
      if (p[0] < 130 && p[1] < 130 && p[2] < 130) ++run;
      cur[x + 1] = prev[x + 1] + run;
    }
  }
  const auto clip_box = [&](int x, int y, int w, int h, int& x0, int& y0, int& x1, int& y1) {
    if (w <= 0 || h <= 0) return false;
    x0 = x < 0 ? 0 : x; y0 = y < 0 ? 0 : y;
    x1 = x + w > width ? width : x + w; y1 = y + h > height ? height : y + h;
    return x1 > x0 && y1 > y0;
  };
  const auto dark_in = [&](int x, int y, int w, int h) -> uint32_t {
    int x0, y0, x1, y1;
    if (!clip_box(x, y, w, h, x0, y0, x1, y1)) return 0u;
    return sat[size_t(y1) * size_t(stride) + size_t(x1)] - sat[size_t(y0) * size_t(stride) + size_t(x1)]
         - sat[size_t(y1) * size_t(stride) + size_t(x0)] + sat[size_t(y0) * size_t(stride) + size_t(x0)];
  };
  const auto area_in = [&](int x, int y, int w, int h) -> uint32_t {
    int x0, y0, x1, y1;
    if (!clip_box(x, y, w, h, x0, y0, x1, y1)) return 0u;
    return uint32_t(x1 - x0) * uint32_t(y1 - y0);
  };
  const auto coverage = [&](int x, int y, int w, int h) -> double {
    const uint32_t total = area_in(x, y, w, h);
    return total == 0 ? 0.0 : double(dark_in(x, y, w, h)) / double(total);
  };

  struct Candidate { int x, y, size; double continuity, isolation, left_clear, confidence; };
  std::vector<Candidate> pool;
  const int first_y = std::max(72, height / 12);
  const int last_y = std::min(height - 2, int(double(height) * 0.85));
  const int last_x = std::min(width - 2, int(double(width) * 0.6));
  // Two rendered scales exist. The classic Turnstile square is 24 px wide with a
  // 2 px stroke. The managed-challenge interstitial that nopecha.com served on
  // 2026-11-25 draws a compact outline: 8x8 outer at page scale, 1 px grey-125
  // stroke, pure white interior on a 248 field. A band that starts at 18 skips
  // the compact variant entirely, so it gets its own inset arithmetic and its own
  // strictness gates while the 24 px path keeps its original numbers.
  for (int size = 8; size <= 32; ++size) {
    // Glyph counters ('o', 'e', 'a') land at 13-17 px at the default page zoom.
    // They clear the corner, edge and thin-stroke probes and score just under the
    // acceptance floor, which is exactly how the nopecha.com run of 2026-11-25
    // spent all three scheduled clicks on paragraph text: 13 px at (184,340),
    // confidence 0.640, while the Turnstile card was still unrendered. Neither
    // rendered widget scale lives in this band, so it is skipped before any
    // probe runs instead of being scored and ranked against the real square.
    if (size >= 13 && size <= 17) continue;
    const bool compact = size <= 12;
    const int inset = compact ? 2 : std::max(3, size / 8);
    const int span = size - 2 * inset;
    if (span < (compact ? 4 : 6)) continue;
    const int edge_off = size - 1;
    for (int y = first_y; y + edge_off < last_y; ++y) {
      for (int x = 4; x + edge_off < last_x; ++x) {
        // Chamfered corners: accept ink anywhere inside a 5x5 window per corner.
        if (dark_in(x - 2, y - 2, 5, 5) < 2) continue;
        if (dark_in(x + edge_off - 2, y - 2, 5, 5) < 2) continue;
        if (dark_in(x - 2, y + edge_off - 2, 5, 5) < 2) continue;
        if (dark_in(x + edge_off - 2, y + edge_off - 2, 5, 5) < 2) continue;
        // Each edge must have one almost fully inked line within 4 px of the
        // nominal outline: a thin stroke lands on one line, a glyph stem bleeds
        // across several lines but never stays unbroken over the whole span.
        double top = 0.0, bottom = 0.0, left = 0.0, right = 0.0;
        for (int d = 0; d <= 3; ++d) {
          top = std::max(top, coverage(x + inset, y + d, span, 1));
          bottom = std::max(bottom, coverage(x + inset, y + edge_off - d, span, 1));
          left = std::max(left, coverage(x + d, y + inset, 1, span));
          right = std::max(right, coverage(x + edge_off - d, y + inset, 1, span));
        }
        if (top < 0.85 || bottom < 0.85 || left < 0.85 || right < 0.85) continue;
        // Hollow interior: a checkbox stays blank until it is ticked.
        const int inner = compact ? inset : inset + 1;
        const int inner_w = size - 2 * inner;
        if (inner_w < 4) continue;
        if (dark_in(x + inner, y + inner, inner_w, inner_w) > 0.45 * double(area_in(x + inner, y + inner, inner_w, inner_w))) continue;
        // Thin stroke: below the top-edge midpoint the ink must stop within 4 px.
        const int mid_x = x + size / 2;
        int stroke = 0;
        for (int d = 0; d < 4; ++d) if (dark_in(mid_x, y + d, 1, 1) > 0) ++stroke;
        if (stroke > 3) continue;
        const double continuity = (top + bottom + left + right) / 4.0;
        // Ring band just outside the outline: a standalone checkbox sits on an
        // empty field, while a glyph aperture is wrapped by the strokes that form
        // the letter around it.
        const int ring = std::max(2, size / 8);
        uint32_t ring_total = 0, ring_dark = 0, left_total = 0, left_dark = 0;
        for (int ry = y - ring; ry <= y + edge_off + ring; ++ry) {
          if (ry < 0 || ry >= height) continue;
          if (ry >= y && ry <= y + edge_off) {
            const uint32_t l = dark_in(x - ring, ry, ring, 1);
            ring_total += uint32_t(2 * ring);
            ring_dark += l + dark_in(x + edge_off + 1, ry, ring, 1);
            left_total += uint32_t(ring); left_dark += l;
          } else {
            const int ring_w = edge_off + 1 + 2 * ring;
            const uint32_t l = dark_in(x - ring, ry, ring, 1);
            ring_total += uint32_t(ring_w);
            ring_dark += dark_in(x - ring, ry, ring_w, 1);
            left_total += uint32_t(ring); left_dark += l;
          }
        }
        const double isolation = ring_total > 0 ? 1.0 - double(ring_dark) / double(ring_total) : 0.0;
        // A real Turnstile checkbox sits alone at the left edge of its widget card:
        // the 24 px band to its left is empty, while a glyph aperture inside a word
        // always has neighbouring strokes there. The spinner page's "nopecha.com"
        // heading used to win the ranking and swallow a click attempt, so reject
        // any candidate whose left approach is inked.
        const int clear_w = 24;
        const int clear_inner = clear_w - ring;
        const uint32_t clear_area = area_in(x - clear_w, y + inset, clear_inner, span);
        const uint32_t clear_dark = dark_in(x - clear_w, y + inset, clear_inner, span);
        const double left_clear = clear_area > 0 ? 1.0 - double(clear_dark) / double(clear_area) : 0.0;
        const double left_isolation = left_total > 0 ? 1.0 - double(left_dark) / double(left_total) : 0.0;
        if (left_clear < 0.90 || left_isolation < 0.80) continue;
        // At 8-12 px a lowercase aperture ('o', 'e', 'a') is the same size as the
        // compact widget, so shape alone cannot separate them. The compact outline
        // is only trusted when its ring is untouched and the 24 px approach on its
        // left is completely blank; the measured nopecha widget scores 1.0 on all
        // three, while the nearest text aperture scores 0.69 ring isolation.
        if (compact && (continuity < 0.95 || isolation < 0.97 || left_clear < 0.98)) continue;
        const double offset = double(size - 24) / 5.0;
        const double big_fit = std::exp(-offset * offset);
        const double small_offset = double(size - 9) / 2.0;
        const double size_fit = compact ? std::max(big_fit, std::exp(-small_offset * small_offset)) : big_fit;
        const double confidence = 0.25 * continuity + 0.25 * isolation + 0.35 * size_fit + 0.15 * left_clear;
        pool.push_back({x + size / 2, y + size / 2, size, continuity, isolation, left_clear, confidence});
      }
    }
  }
  box.candidates = int(pool.size());
  if (pool.empty()) return box;
  std::stable_sort(pool.begin(), pool.end(), [width](const Candidate& a, const Candidate& b) {
    const double ca = std::round(a.confidence * 1000.0) / 1000.0;
    const double cb = std::round(b.confidence * 1000.0) / 1000.0;
    if (ca != cb) return ca > cb;
    const double ia = std::round(a.isolation * 1000.0) / 1000.0;
    const double ib = std::round(b.isolation * 1000.0) / 1000.0;
    if (ia != ib) return ia > ib;
    if (a.size != b.size) return a.size > b.size;
    return std::abs(a.x - width / 2) < std::abs(b.x - width / 2);
  });
  const Candidate& best = pool.front();
  if (best.confidence < 0.62) return box;
  box.found = true; box.x = best.x; box.y = best.y; box.size = best.size;
  box.score = best.continuity; box.isolation = best.isolation; box.confidence = best.confidence;
  box.left_clear = best.left_clear;
  return box;
}

// The released Turnstile state replaces the hollow square with a filled green
// disc that carries a white check. Some demo pages keep an identical document
// title before and after the challenge, so release has to be read from pixels:
// find 4-connected green components, keep square-ish ones inside the widget
// size band, then prefer the one that sits where the checkbox used to be.
static uint64_t pointer_last_pid = 0;
static bool pointer_last_checkbox_valid = false;
static int pointer_last_checkbox_x = 0;
static int pointer_last_checkbox_y = 0;
static uint64_t pointer_last_frame_hash = 0;
static bool pointer_last_frame_valid = false;
static int pointer_stale_streak = 0;
struct PointerSuccess {
  bool found = false; bool usedHint = false;
  int x = 0, y = 0, width = 0, height = 0, pixels = 0, clusters = 0;
  double fill = 0.0, confidence = 0.0;
};
PointerSuccess pointer_detect_success(const std::vector<uint8_t>& pixels, int width, int height,
                                      bool hint_valid, int hint_x, int hint_y) {
  PointerSuccess best;
  if (width < 64 || height < 64 || pixels.size() < size_t(width) * size_t(height) * 4) return best;
  const auto green_at = [&](int x, int y) {
    const uint8_t* p = pixels.data() + (size_t(y) * size_t(width) + size_t(x)) * 4;
    const int b = p[0], g = p[1], r = p[2];
    return g >= 120 && g > r + 30 && g > b + 25;
  };
  struct Hit { int cx, cy, w, h, pixels; double fill, confidence; };
  std::vector<Hit> hits;
  std::vector<uint8_t> visited(size_t(width) * size_t(height), 0);
  std::vector<int> stack;
  for (int y = 0; y < height; ++y) {
    for (int x = 0; x < width; ++x) {
      const size_t index = size_t(y) * size_t(width) + size_t(x);
      if (visited[index] || !green_at(x, y)) continue;
      stack.assign(1, int(index));
      visited[index] = 1;
      int count = 0, min_x = x, max_x = x, min_y = y, max_y = y;
      while (!stack.empty() && count <= 40000) {
        const int current = stack.back(); stack.pop_back();
        const int cx = current % width, cy = current / width;
        ++count;
        if (cx < min_x) min_x = cx; if (cx > max_x) max_x = cx;
        if (cy < min_y) min_y = cy; if (cy > max_y) max_y = cy;
        const int nx[4] = {cx - 1, cx + 1, cx, cx};
        const int ny[4] = {cy, cy, cy - 1, cy + 1};
        for (int i = 0; i < 4; ++i) {
          if (nx[i] < 0 || ny[i] < 0 || nx[i] >= width || ny[i] >= height) continue;
          const size_t next = size_t(ny[i]) * size_t(width) + size_t(nx[i]);
          if (visited[next] || !green_at(nx[i], ny[i])) continue;
          visited[next] = 1; stack.push_back(int(next));
        }
      }
      const int cx_all = (min_x + max_x) / 2, cy_all = (min_y + max_y) / 2;
      // The compact widget's release mark is a 7-10 px green disc drawn where the
      // 8x8 hollow square used to sit, so a fixed 60 px / 16 px bbox gate would
      // discard it. Small clusters are only accepted when they land on the
      // checkbox this run actually clicked; unanchored green stays untrusted.
      const bool compact_anchor = hint_valid && std::abs(cx_all - hint_x) <= 16 && std::abs(cy_all - hint_y) <= 16;
      if (count < (compact_anchor ? 20 : 60)) continue;
      ++best.clusters;
      const int w = max_x - min_x + 1, h = max_y - min_y + 1;
      const int bbox_min = compact_anchor ? 7 : 16;
      if (w < bbox_min || h < bbox_min || w > 88 || h > 88) continue;
      const double aspect = double(w) / double(h);
      if (aspect < 0.6 || aspect > 1.7) continue;
      const double fill = double(count) / double(w) / double(h);
      if (fill < 0.28 || fill > 1.0) continue;
      const double size_fit_big = std::exp(-std::pow((double(w) - 30.0) / 10.0, 2.0));
      const double size_fit_compact = std::exp(-std::pow((double(w) - 9.0) / 2.0, 2.0));
      const double size_fit = compact_anchor ? std::max(size_fit_big, size_fit_compact) : size_fit_big;
      hits.push_back({(min_x + max_x) / 2, (min_y + max_y) / 2, w, h, count, fill, 0.55 * size_fit + 0.45 * fill});
    }
  }
  if (hits.empty()) return best;
  std::vector<Hit> hinted;
  if (hint_valid) {
    for (const auto& hit : hits) {
      if (std::abs(hit.cx - hint_x) <= 110 && std::abs(hit.cy - hint_y) <= 110) hinted.push_back(hit);
    }
  }
  // b87: the released Turnstile disc only exists where the hollow checkbox was.
  // Without a checkbox anchor this same green-square test matches page chrome:
  // peet.ws b86 matched a 30x30 block at x=56 on the left page edge and reported
  // resolved=true with clicks=0. An unanchored frame is not release evidence.
  if (!hint_valid || hinted.empty()) return best;
  const std::vector<Hit>& pool = hinted;
  best.usedHint = true;
  for (const auto& hit : pool) {
    if (!best.found || hit.confidence > best.confidence) {
      best.found = true; best.x = hit.cx; best.y = hit.cy; best.width = hit.w; best.height = hit.h;
      best.pixels = hit.pixels; best.fill = hit.fill; best.confidence = hit.confidence;
    }
  }
  if (best.confidence < 0.5) best.found = false;
  return best;
}

std::vector<PointerTrajectoryPoint> generate_human_pointer_trajectory(int start_x, int start_y, int end_x, int end_y, uint64_t seed) {
  auto mix64 = [](uint64_t& s) -> uint64_t {
    s += 0x9e3779b97f4a7c15ULL;
    uint64_t z = s;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
  };
  auto unit_f = [&](uint64_t& s) -> double {
    return double(mix64(s) >> 11) * (1.0 / 9007199254740992.0);
  };
  uint64_t state = seed;
  if (state == 0) {
    state = uint64_t(std::chrono::steady_clock::now().time_since_epoch().count())
          ^ (uint64_t(uint32_t(start_x)) << 32) ^ uint64_t(uint32_t(end_y));
    if (state == 0) state = 0x517cc1b727220a95ULL;
  }
  const double dx = double(end_x - start_x);
  const double dy = double(end_y - start_y);
  const double dist = std::hypot(dx, dy);
  std::vector<PointerTrajectoryPoint> points;
  if (dist < 1.5) {
    points.push_back({end_x, end_y, 8});
    return points;
  }
  const double ux = dx / dist, uy = dy / dist;
  const double nx = -uy, ny = ux;
  const double side = unit_f(state) < 0.5 ? -1.0 : 1.0;
  const double bow1_mag = std::clamp(dist * (0.10 + unit_f(state) * 0.14), dist > 40.0 ? 6.0 : 2.0, 120.0);
  const double bow2_mag = std::clamp(dist * (0.04 + unit_f(state) * 0.11), 1.0, 85.0);
  const double s_bend = unit_f(state) < 0.35 ? -side : side;
  const double t1 = 0.24 + unit_f(state) * 0.14;
  const double t2 = 0.66 + unit_f(state) * 0.16;
  const double p1x = double(start_x) + dx * t1 + nx * side * bow1_mag;
  const double p1y = double(start_y) + dy * t1 + ny * side * bow1_mag;
  const double p2x = double(start_x) + dx * t2 + nx * s_bend * bow2_mag;
  const double p2y = double(start_y) + dy * t2 + ny * s_bend * bow2_mag;

  const bool do_overshoot = dist >= 80.0;
  const double ov_len = do_overshoot ? (2.0 + unit_f(state) * 4.0) : 0.0;
  const double ov_lat = do_overshoot ? ((unit_f(state) - 0.5) * 4.0) : 0.0;
  const double aim_x = double(end_x) + ux * ov_len + nx * ov_lat;
  const double aim_y = double(end_y) + uy * ov_len + ny * ov_lat;

  const int steps = std::clamp(int(std::lround(14.0 + dist / 18.0)), 14, 48);
  points.reserve(size_t(steps) + 6);
  for (int i = 1; i <= steps; ++i) {
    const double u = double(i) / double(steps);
    // C2-continuous Fitts's law smootherstep easing (slow start -> cruise -> decelerate)
    const double s = u * u * u * (u * (u * 6.0 - 15.0) + 10.0);
    const double inv = 1.0 - s;
    double bx = inv * inv * inv * double(start_x)
              + 3.0 * inv * inv * s * p1x
              + 3.0 * inv * s * s * p2x
              + s * s * s * aim_x;
    double by = inv * inv * inv * double(start_y)
              + 3.0 * inv * inv * s * p1y
              + 3.0 * inv * s * s * p2y
              + s * s * s * aim_y;
    // Physiological hand micro-tremor, damped smoothly to zero near endpoints
    const double tremor_env = std::sin(3.14159265358979323846 * u);
    if (i < steps - 1 && tremor_env > 0.15) {
      bx += (unit_f(state) - 0.5) * 2.4 * tremor_env;
      by += (unit_f(state) - 0.5) * 2.4 * tremor_env;
    }
    // Non-uniform HID-like cadence: faster mid-flight (6..12ms), slower at edges (12..24ms)
    const double edge_factor = 1.0 - tremor_env;
    const uint64_t delay_ms = uint64_t(std::lround(6.0 + edge_factor * 12.0 + unit_f(state) * 6.0));
    points.push_back({int(std::lround(bx)), int(std::lround(by)), std::clamp<uint64_t>(delay_ms, 5, 28)});
  }
  if (do_overshoot) {
    const int settle_steps = 3 + int(mix64(state) % 3);
    const double ox = double(points.back().x), oy = double(points.back().y);
    for (int k = 1; k <= settle_steps; ++k) {
      const double u = double(k) / double(settle_steps);
      const double ease = 1.0 - (1.0 - u) * (1.0 - u);
      const int sx = (k == settle_steps) ? end_x : int(std::lround(ox + (double(end_x) - ox) * ease));
      const int sy = (k == settle_steps) ? end_y : int(std::lround(oy + (double(end_y) - oy) * ease));
      const uint64_t settle_delay = 10 + (mix64(state) % 12);
      points.push_back({sx, sy, settle_delay});
    }
  } else {
    points.back().x = end_x;
    points.back().y = end_y;
  }
  return points;
}

Json pointer_control(uint64_t process_id, std::string_view action, int x, int y, const fs::path& output,
                     bool human_trajectory, uint64_t hold_ms) {
  Json result{{"action", std::string(action)}, {"processId", process_id}, {"ok", false}};
#ifndef _WIN32
  (void)x; (void)y; (void)output; (void)human_trajectory; (void)hold_ms;
  result["error"] = "pointer control requires Windows";
  return result;
#else
  if (process_id != pointer_last_pid) {
    pointer_last_pid = process_id;
    pointer_last_checkbox_valid = false;
    pointer_last_checkbox_x = 0;
    pointer_last_checkbox_y = 0;
    pointer_last_frame_valid = false;
    pointer_last_frame_hash = 0;
    pointer_stale_streak = 0;
  }
  auto target = pointer_find(DWORD(process_id));
  if (!target.window) { result["error"] = "pointer-window-not-found"; return result; }
  result["window"] = {{"handle", uint64_t(reinterpret_cast<uintptr_t>(target.window))}, {"className", target.klass}, {"title", target.title},
      {"clientWidth", target.width}, {"clientHeight", target.height}, {"screenX", target.screen_x}, {"screenY", target.screen_y}};
  result["dpiAwareness"] = pointer_dpi_ready();
  if (action == "probe") { result["ok"] = true; return result; }
  if (action == "success-probe") {
    // b87: PrintWindow reads the window without focus. b86 called
    // pointer_activate() on every deep probe (roughly every 1.5 s) and stole the
    // foreground, which is the most likely cause of the operator's broken
    // request bursts after a capture. Keep this probe passive.
    std::vector<uint8_t> pixels; std::string grab_method; bool grab_flat = false;
    PointerSuccess mark;
    for (int round = 0; round < 3 && !mark.found; ++round) {
      pointer_dwm_flush();
      pixels.clear();
      if (pointer_grab_bgra_layered(target.window, target.width, target.height, target.screen_x, target.screen_y, pixels, grab_method, grab_flat)) {
        result["grabMethod"] = grab_method;
        mark = pointer_detect_success(pixels, target.width, target.height, pointer_last_checkbox_valid, pointer_last_checkbox_x, pointer_last_checkbox_y);
      }
      if (grab_flat) result["grabFlat"] = true;
      if (!mark.found) std::this_thread::sleep_for(std::chrono::milliseconds(120));
    }
    result["detected"] = {{"found", mark.found}, {"x", mark.x}, {"y", mark.y}, {"width", mark.width}, {"height", mark.height}, {"pixels", mark.pixels}, {"fill", mark.fill}, {"confidence", mark.confidence}, {"clusters", mark.clusters}, {"usedCheckboxHint", mark.usedHint}, {"method", "frame-green-disc-floodfill"}, {"thresholds", {{"green", 120}, {"greenOverRed", 30}, {"greenOverBlue", 25}, {"minPixels", 60}, {"bboxMin", 16}, {"bboxMax", 88}, {"bboxMinCompact", 7}, {"minPixelsCompact", 20}}}};
    result["foreground"] = false;
    result["activation"] = "skipped-printwindow-passive";
    result["ok"] = mark.found;
    if (!mark.found) result["error"] = "pointer-success-mark-not-found";
    return result;
  }
  bool foreground = false; pointer_activate(target.window, foreground);
  result["foreground"] = foreground;
  result["activation"] = {{"attemptsEachMethod", {{"setforeground-window-pos", 5}, {"attached-focus", 1}, {"switch-to-this-window", 1}, {"alt-key-unlock", 1}}}, {"foregroundWindowAfterAttempt", uint64_t(reinterpret_cast<uintptr_t>(GetForegroundWindow()))}};
  if (action == "screenshot" || action == "frame") {
    pointer_dwm_flush();
    std::string method, error, effective; double nonwhite = 0.0, accepted_nonblank = 0.0, accepted_content = 0.0; bool ok = false;
    bool saw_stale = false, saw_blank = false, saw_flat = false; uint64_t frame_hash = 0;
    double last_nonblank = 0.0, last_dominant = 0.0; bool last_blank = false, last_flat = false; int blank_shots = 0, flat_shots = 0, rounds = 0;
    Json attempts = Json::array();
    const bool force_frame = action == "frame";
    const auto fresh = [&](uint64_t hash) { if (force_frame) return true; return !(pointer_last_frame_valid && hash != 0 && hash == pointer_last_frame_hash); };
    const auto record = [&](const char* name, bool captured, bool stale, bool blank, bool flat, bool accepted, double ratio, double nonblank_ratio, double content_ratio, double dominant_ratio, int distinct_buckets, uint64_t hash, const std::string& candidate_error) {
      attempts.push_back({{"method", name}, {"captured", captured}, {"stale", stale}, {"blank", blank}, {"flat", flat}, {"accepted", accepted},
                          {"nonWhiteRatio", ratio}, {"nonBlankRatio", nonblank_ratio}, {"contentNonWhiteRatio", content_ratio},
                          {"dominantBucketRatio", dominant_ratio}, {"distinctColorBuckets", distinct_buckets}, {"frameHash", pointer_hash_hex(hash)}, {"error", candidate_error}});
    };
    const auto keep = [&](const char* name, const fs::path& candidate, bool captured, bool stale, bool blank, bool flat,
                          double candidate_nonwhite, double candidate_nonblank, double candidate_content,
                          double candidate_dominant, int candidate_distinct, uint64_t candidate_hash,
                          const std::string& candidate_error) -> bool {
      last_nonblank = candidate_nonblank; last_blank = blank; last_dominant = candidate_dominant; last_flat = flat;
      if (blank) { saw_blank = true; ++blank_shots; }
      if (flat) { saw_flat = true; ++flat_shots; }
      bool used = false;
      const double accept_floor = force_frame ? 0.0005 : 0.002;
      const bool content_ok = candidate_content >= accept_floor;
      const bool painted_ok = candidate_nonblank >= 0.5 && candidate_nonwhite > 0.001;
      if (captured && !stale && !blank && !flat && (content_ok || painted_ok)) {
        std::error_code copy_error; fs::copy_file(candidate, output, fs::copy_options::overwrite_existing, copy_error);
        if (!copy_error) { ok = true; nonwhite = candidate_nonwhite; accepted_nonblank = candidate_nonblank; accepted_content = candidate_content;
                           method = name; effective = method; frame_hash = candidate_hash; used = true; }
        else if (error.empty()) error = std::string(name) + "-copy-failed";
      }
      record(name, captured, stale, blank, flat, used, candidate_nonwhite, candidate_nonblank, candidate_content, candidate_dominant, candidate_distinct, candidate_hash, candidate_error);
      if (stale) { saw_stale = true; if (error.empty()) error = std::string(name) + "-frame-stale"; }
      else if (blank) { if (error.empty()) error = std::string(name) + "-frame-blank"; }
      else if (flat) { if (error.empty()) error = std::string(name) + "-frame-flat"; }
      else if (!used && error.empty()) error = candidate_error;
      std::error_code remove_error; fs::remove(candidate, remove_error);
      return used;
    };
    while (!ok && rounds < 5) {
      if (rounds > 0) {
        bool retry_foreground = false; pointer_activate(target.window, retry_foreground);
        if (retry_foreground) result["foreground"] = true;
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        pointer_dwm_flush();
      }
      ++rounds;
      const auto out_ext = lower(utf8(output.extension())) == ".png" ? ".png" : ".bmp";
      if (!force_frame) {
        fs::path candidate = output; candidate += ".printwindow"; candidate += out_ext;
        std::string candidate_error; double candidate_nonwhite = 0.0, candidate_nonblank = 0.0, candidate_content = 0.0, candidate_dominant = 0.0; bool candidate_blank = false, candidate_flat = false; int candidate_distinct = 0; uint64_t candidate_hash = 0;
        const bool captured = pointer_print_window(target.window, target.width, target.height, candidate, candidate_error, candidate_nonwhite, candidate_nonblank, candidate_content, candidate_blank, candidate_flat, candidate_dominant, candidate_distinct, candidate_hash);
        keep("printwindow-renderfullcontent", candidate, captured, captured && !fresh(candidate_hash), candidate_blank, candidate_flat, candidate_nonwhite, candidate_nonblank, candidate_content, candidate_dominant, candidate_distinct, candidate_hash, candidate_error);
      }
      if (!ok && !force_frame) {
        fs::path candidate = output; candidate += ".windowdc"; candidate += out_ext;
        HDC window_dc = GetDC(target.window);
        std::string candidate_error; double candidate_nonwhite = 0.0, candidate_nonblank = 0.0, candidate_content = 0.0, candidate_dominant = 0.0; bool candidate_blank = false, candidate_flat = false; int candidate_distinct = 0; uint64_t candidate_hash = 0;
        const bool captured = window_dc != nullptr && pointer_bmp(window_dc, 0, 0, target.width, target.height, DWORD(SRCCOPY), candidate, candidate_error, candidate_nonwhite, candidate_nonblank, candidate_content, candidate_blank, candidate_flat, candidate_dominant, candidate_distinct, candidate_hash);
        keep("window-dc-bitblt", candidate, captured, captured && !fresh(candidate_hash), candidate_blank, candidate_flat, candidate_nonwhite, candidate_nonblank, candidate_content, candidate_dominant, candidate_distinct, candidate_hash, candidate_error);
        if (window_dc) ReleaseDC(target.window, window_dc);
      }
      if (!ok) {
        for (int variant = 0; variant < 2 && !ok; ++variant) {
          fs::path candidate = output; candidate += (variant == 0 ? ".screen" : ".screen-nocaptureblt"); candidate += out_ext;
          HDC screen = GetDC(nullptr);
          std::string candidate_error; double candidate_nonwhite = 0.0, candidate_nonblank = 0.0, candidate_content = 0.0, candidate_dominant = 0.0; bool candidate_blank = false, candidate_flat = false; int candidate_distinct = 0; uint64_t candidate_hash = 0;
          const DWORD rop = variant == 0 ? DWORD(SRCCOPY | CAPTUREBLT) : DWORD(SRCCOPY);
          const bool captured = screen != nullptr && pointer_bmp(screen, target.screen_x, target.screen_y, target.width, target.height, rop, candidate, candidate_error, candidate_nonwhite, candidate_nonblank, candidate_content, candidate_blank, candidate_flat, candidate_dominant, candidate_distinct, candidate_hash);
          keep(variant == 0 ? "screen-bitblt-captureblt" : "screen-bitblt-srccopy", candidate, captured, captured && !fresh(candidate_hash), candidate_blank, candidate_flat, candidate_nonwhite, candidate_nonblank, candidate_content, candidate_dominant, candidate_distinct, candidate_hash, candidate_error);
          if (screen) ReleaseDC(nullptr, screen);
        }
      }
    }
    const bool frame_stale = saw_stale;
    if (ok) { pointer_last_frame_hash = frame_hash; pointer_last_frame_valid = true; }
    pointer_stale_streak = frame_stale ? pointer_stale_streak + 1 : 0;
    result["ok"] = ok; result["method"] = method; result["captureMethodEffective"] = effective;
    result["frameStale"] = frame_stale; result["staleStreak"] = pointer_stale_streak; result["frameHash"] = pointer_hash_hex(frame_hash);
    result["frameBlank"] = last_blank; result["frameBlankShots"] = blank_shots; result["frameFlat"] = last_flat; result["frameFlatShots"] = flat_shots; result["dominantBucketRatio"] = last_dominant; result["captureRounds"] = rounds;
    result["captureAttempts"] = attempts;
    result["file"] = utf8(output); result["nonWhiteRatio"] = nonwhite; result["nonBlankRatio"] = accepted_nonblank; result["contentNonWhiteRatio"] = accepted_content;
    result["lastNonBlankRatio"] = last_nonblank;
    std::error_code exists_error; result["filePreserved"] = !ok && fs::exists(output, exists_error);
    if (!ok) result["error"] = error.empty() ? "screenshot-failed" : error;
    return result;
  }
  if (action == "reload") {
    bool focused = pointer_foreground_is(target.window);
    result["foregroundAtReload"] = focused;
    if (!focused) pointer_focus_guard(target.window, 3000, focused);
    result["foreground"] = focused;
    if (!focused) { result["error"] = "pointer-reload-window-not-foreground"; return result; }
    const bool sent = pointer_send_reload();
    result["sender"] = "SendInput"; result["key"] = "VK_F5";
    result["ok"] = sent;
    if (!sent) result["error"] = "pointer-reload-input-failed";
    return result;
  }
  if (action == "click-auto") {
    PointerCheckbox box;
    bool auto_flat = false; std::string auto_method;
    for (int round = 0; round < 4 && !box.found; ++round) {
      std::vector<uint8_t> pixels; std::string grab_method; bool grab_flat = false; pointer_dwm_flush();
      if (pointer_grab_bgra_layered(target.window, target.width, target.height, target.screen_x, target.screen_y, pixels, grab_method, grab_flat)) {
        auto_method = grab_method;
        box = pointer_detect_checkbox(pixels, target.width, target.height);
      }
      if (grab_flat) auto_flat = true;
      if (!box.found) std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    result["grabMethod"] = auto_method;
    result["grabFlat"] = auto_flat;
    // Click gate. The detector floor (0.62) only says "this outline is a shape
    // candidate". A rendered Turnstile square scores 0.98-1.0 at 18-32 px, while
    // a text glyph that survives the band skip scores 0.62-0.75; the compact
    // 8-12 px band keeps its own strict continuity/isolation/left-clear gates.
    // Anything under the floor is reported as not-found, so the caller holds the
    // document and polls again instead of spending a scheduled click on text.
    const bool raw_found = box.found;
    const bool band_ok = box.size <= 12 || box.size >= 18;
    const double click_floor = box.size <= 12 ? 0.65 : 0.85;
    const bool clickable = raw_found && band_ok && box.confidence >= click_floor;
    if (raw_found && !clickable) { box.found = false; result["rejected"] = "low-confidence-outline"; }
    result["detected"] = {{"found", box.found}, {"rawFound", raw_found}, {"x", box.x}, {"y", box.y}, {"size", box.size}, {"score", box.score}, {"isolation", box.isolation}, {"leftClear", box.left_clear}, {"confidence", box.confidence}, {"candidates", box.candidates}, {"method", "frame-square-sat-isolated"}, {"sizeBand", box.size <= 12 ? "compact" : (box.size >= 18 ? "standard" : "glyph-skipped")}, {"skipBand", Json::array({13, 17})}, {"clickFloor", click_floor}, {"clickable", clickable}};
    if (!box.found) { result["ok"] = false; result["error"] = auto_flat ? "pointer-auto-checkbox-frame-flat" : "pointer-auto-checkbox-not-found"; return result; }
    pointer_last_checkbox_valid = true; pointer_last_checkbox_x = box.x; pointer_last_checkbox_y = box.y;
    result["auto"] = true; action = "click"; x = box.x; y = box.y;
  }
  if (action == "click" || action == "move") {
    if (x < 0 || y < 0 || x >= target.width || y >= target.height) { result["error"] = "pointer-click-outside-window"; return result; }
    const int screen_x = target.screen_x + x, screen_y = target.screen_y + y;
    result["target"] = {{"clientX", x}, {"clientY", y}};
    result["screenTarget"] = {{"x", screen_x}, {"y", screen_y}};
    result["sender"] = "SendInput";
    { // Re-take the foreground immediately before injecting; the desktop may steal it mid-run.
      bool focused = pointer_foreground_is(target.window);
      result["foregroundAtClick"] = focused;
      if (!focused) pointer_focus_guard(target.window, 3000, focused);
      result["focusGuardMs"] = 3000;
      if (!focused) {
        const bool activation_click = pointer_activation_click(target.window);
        std::this_thread::sleep_for(std::chrono::milliseconds(220));
        focused = pointer_foreground_is(target.window);
        result["activationClick"] = {{"sent", activation_click}, {"foregroundAfter", focused}};
      }
      result["foreground"] = focused;
      result["clickWhileBackground"] = !focused;
      if (!focused) result["foregroundWindow"] = uint64_t(reinterpret_cast<uintptr_t>(GetForegroundWindow()));
    }
    uint64_t move_events = 0;
    uint64_t planned_moves = 0;
    uint64_t prng = uint64_t(std::chrono::steady_clock::now().time_since_epoch().count())
                  ^ (uint64_t(uint32_t(screen_x)) << 24) ^ uint64_t(uint32_t(screen_y));
    auto next_u64 = [&]() -> uint64_t {
      prng += 0x9e3779b97f4a7c15ULL;
      uint64_t z = prng;
      z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
      z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
      return z ^ (z >> 31);
    };
    if (human_trajectory) {
      POINT cur{};
      int start_x = std::max(0, screen_x - 160);
      int start_y = std::max(0, screen_y - 95);
      bool used_current_cursor = false;
      if (GetCursorPos(&cur)) {
        const double cur_dist = std::hypot(double(screen_x - cur.x), double(screen_y - cur.y));
        if (cur_dist > 24.0 && cur_dist < 2600.0) {
          start_x = cur.x;
          start_y = cur.y;
          used_current_cursor = true;
        }
      }
      if (!used_current_cursor) {
        const int off_x = 110 + int(next_u64() % 130);
        const int off_y = 65 + int(next_u64() % 105);
        const int sign_x = (next_u64() & 1) ? -1 : 1;
        const int sign_y = (next_u64() & 1) ? -1 : 1;
        start_x = std::clamp(screen_x + sign_x * off_x, target.screen_x + 12, std::max(target.screen_x + 12, target.screen_x + target.width - 12));
        start_y = std::clamp(screen_y + sign_y * off_y, target.screen_y + 12, std::max(target.screen_y + 12, target.screen_y + target.height - 12));
        pointer_move_absolute(start_x, start_y);
        std::this_thread::sleep_for(std::chrono::milliseconds(35 + (next_u64() % 45)));
      }
      const auto path_points = generate_human_pointer_trajectory(start_x, start_y, screen_x, screen_y, next_u64());
      planned_moves = uint64_t(path_points.size());
      for (const auto& pt : path_points) {
        if (pointer_move_absolute(pt.x, pt.y)) ++move_events;
        std::this_thread::sleep_for(std::chrono::milliseconds(pt.delay_ms));
      }
      result["trajectoryMode"] = "bezier-fitts";
      result["trajectoryStart"] = {{"x", start_x}, {"y", start_y}, {"fromCurrentCursor", used_current_cursor}};
      result["plannedMoveEvents"] = planned_moves;
    } else {
      const int start_x = std::max(0, screen_x - 120), start_y = std::max(0, screen_y - 80);
      SetCursorPos(start_x, start_y);
      std::this_thread::sleep_for(std::chrono::milliseconds(90));
      planned_moves = 3;
      for (int step = 1; step <= 3; ++step) {
        const int step_x = start_x + (screen_x - start_x) * step / 3;
        const int step_y = start_y + (screen_y - start_y) * step / 3;
        if (pointer_move_absolute(step_x, step_y)) ++move_events;
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
      }
      result["trajectoryMode"] = "linear-legacy";
      result["plannedMoveEvents"] = planned_moves;
    }
    result["moveEvents"] = move_events;
    if (action == "move") {
      const bool moved = move_events == planned_moves && planned_moves > 0;
      result["ok"] = moved;
      if (!moved) result["error"] = "SendInput move delivered " + std::to_string(move_events) + " of " + std::to_string(planned_moves) + " events";
      return result;
    }
    const uint64_t hover_ms = human_trajectory ? (95 + (next_u64() % 90)) : 150;
    std::this_thread::sleep_for(std::chrono::milliseconds(hover_ms));
    result["hoverMs"] = hover_ms;
    const uint64_t effective_hold_ms = hold_ms > 0 ? hold_ms : (human_trajectory ? (52 + (next_u64() % 56)) : 40);
    const bool down = pointer_send_mouse(MOUSEEVENTF_LEFTDOWN);
    if (down && effective_hold_ms > 0) {
      if (human_trajectory && effective_hold_ms >= 500) {
        // Subtle physiological micro-tremor during long Press & Hold challenges (e.g. PerimeterX)
        uint64_t remaining = effective_hold_ms;
        while (remaining > 0) {
          const uint64_t chunk = std::min<uint64_t>(remaining, 320 + (next_u64() % 220));
          std::this_thread::sleep_for(std::chrono::milliseconds(chunk));
          remaining -= chunk;
          if (remaining > 120) {
            const int jx = screen_x + int(next_u64() % 3) - 1;
            const int jy = screen_y + int(next_u64() % 3) - 1;
            pointer_move_absolute(jx, jy);
          }
        }
      } else {
        std::this_thread::sleep_for(std::chrono::milliseconds(effective_hold_ms));
      }
    }
    const bool up = pointer_send_mouse(MOUSEEVENTF_LEFTUP);
    result["holdMs"] = effective_hold_ms;
    result["ok"] = down && up;
    result["click"] = {{"clientX", x}, {"clientY", y}, {"screenX", screen_x}, {"screenY", screen_y}, {"down", down}, {"up", up}, {"holdMs", effective_hold_ms}};
    if (!result["ok"].get<bool>()) result["error"] = std::string("SendInput click failed: down=") + (down ? "true" : "false") + " up=" + (up ? "true" : "false");
    return result;
  }
  result["error"] = "unknown pointer action: " + std::string(action);
  return result;
#endif
}

Json input_action(uint64_t process_id, const Json& step, const fs::path& screenshot_output) {
  const std::string kind = str(step, "type");
  Json result{{"type", kind}, {"ok", false}, {"processId", process_id}};
#ifndef _WIN32
  (void)screenshot_output;
  result["error"] = "native-input-action-windows-only";
  return result;
#else
  if (kind == "moveClick" || kind == "pressHold") {
    const auto inspected = pointer_control(process_id, "probe", 0, 0, {}, true, 0);
    if (field(inspected, "ok", false) != true) return inspected;
    const int w = inspected.at("window").at("clientWidth").get<int>();
    const int h = inspected.at("window").at("clientHeight").get<int>();
    const double raw_x = step.at("x").get<double>();
    const double raw_y = step.at("y").get<double>();
    const int cx = (raw_x > 0.0 && raw_x <= 1.0 && !step.value("pixelCoords", false)) ? int(std::lround(raw_x * w)) : int(std::lround(raw_x));
    const int cy = (raw_y > 0.0 && raw_y <= 1.0 && !step.value("pixelCoords", false)) ? int(std::lround(raw_y * h)) : int(std::lround(raw_y));
    const bool human = field(step, "humanTrajectory", true) == true;
    const uint64_t hold = step.contains("holdMs") && safe_uint(step["holdMs"]) ? step["holdMs"].get<uint64_t>() : (kind == "pressHold" ? 1200ULL : 0ULL);
    return pointer_control(process_id, "click", std::clamp(cx, 0, std::max(0, w - 1)), std::clamp(cy, 0, std::max(0, h - 1)), {}, human, hold);
  }
  if (kind == "screenshot") {
    return pointer_control(process_id, "screenshot", 0, 0, screenshot_output, true, 0);
  }
  if (kind == "reload") {
    return pointer_control(process_id, "reload", 0, 0, {}, true, 0);
  }
  const auto target = pointer_find(static_cast<DWORD>(process_id));
  if (!target.window) {
    result["error"] = "no-chrome-window-found";
    return result;
  }
  bool focused = pointer_foreground_is(target.window);
  if (!focused) pointer_focus_guard(target.window, 3000, focused);
  result["foreground"] = focused;
  if (!focused) {
    result["error"] = "action-window-not-foreground";
    return result;
  }
  auto send_vk = [](WORD vk, bool up) -> bool {
    INPUT in{};
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = vk;
    in.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0;
    return SendInput(1, &in, sizeof(INPUT)) == 1;
  };
  auto send_unicode_text = [](const std::string& utf8_text) -> bool {
    const std::wstring wtext = wide(utf8_text);
    uint64_t prng = uint64_t(std::chrono::steady_clock::now().time_since_epoch().count());
    for (wchar_t ch : wtext) {
      INPUT pair[2]{};
      pair[0].type = INPUT_KEYBOARD;
      pair[0].ki.wScan = ch;
      pair[0].ki.dwFlags = KEYEVENTF_UNICODE;
      pair[1].type = INPUT_KEYBOARD;
      pair[1].ki.wScan = ch;
      pair[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
      if (SendInput(2, pair, sizeof(INPUT)) != 2) return false;
      prng = prng * 6364136223846793005ULL + 1442695040888963407ULL;
      std::this_thread::sleep_for(std::chrono::milliseconds(18 + ((prng >> 16) % 38)));
    }
    return true;
  };
  auto resolve_vk = [](const std::string& name) -> WORD {
    const auto k = lower(trim(name));
    if (k == "enter" || k == "return") return VK_RETURN;
    if (k == "tab") return VK_TAB;
    if (k == "escape" || k == "esc") return VK_ESCAPE;
    if (k == "backspace") return VK_BACK;
    if (k == "delete" || k == "del") return VK_DELETE;
    if (k == "space") return VK_SPACE;
    if (k == "arrowup" || k == "up") return VK_UP;
    if (k == "arrowdown" || k == "down") return VK_DOWN;
    if (k == "arrowleft" || k == "left") return VK_LEFT;
    if (k == "arrowright" || k == "right") return VK_RIGHT;
    if (k == "home") return VK_HOME;
    if (k == "end") return VK_END;
    if (k == "pageup") return VK_PRIOR;
    if (k == "pagedown") return VK_NEXT;
    if (k == "f5") return VK_F5;
    if (k.size() == 1 && k[0] >= 'a' && k[0] <= 'z') return static_cast<WORD>('A' + (k[0] - 'a'));
    if (k.size() == 1 && k[0] >= '0' && k[0] <= '9') return static_cast<WORD>(k[0]);
    return 0;
  };
  if (kind == "typeText") {
    const auto txt = str(step, "text");
    const bool ok = send_unicode_text(txt);
    result["ok"] = ok;
    result["chars"] = txt.size();
    if (!ok) result["error"] = "send-unicode-text-failed";
    return result;
  }
  if (kind == "keyPress") {
    std::string raw_key = str(step, "key");
    bool ctrl = false, shift = false, alt = false;
    while (true) {
      auto plus = raw_key.find('+');
      if (plus == std::string::npos) break;
      auto mod = lower(trim(raw_key.substr(0, plus)));
      if (mod == "ctrl" || mod == "control") ctrl = true;
      else if (mod == "shift") shift = true;
      else if (mod == "alt") alt = true;
      raw_key = raw_key.substr(plus + 1);
    }
    const WORD vk = resolve_vk(raw_key);
    if (!vk) { result["error"] = "unsupported-key: " + str(step, "key"); return result; }
    bool ok = true;
    if (ctrl) ok = ok && send_vk(VK_CONTROL, false);
    if (shift) ok = ok && send_vk(VK_SHIFT, false);
    if (alt) ok = ok && send_vk(VK_MENU, false);
    ok = ok && send_vk(vk, false);
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    ok = ok && send_vk(vk, true);
    if (alt) ok = ok && send_vk(VK_MENU, true);
    if (shift) ok = ok && send_vk(VK_SHIFT, true);
    if (ctrl) ok = ok && send_vk(VK_CONTROL, true);
    result["ok"] = ok;
    result["key"] = str(step, "key");
    if (!ok) result["error"] = "send-key-failed";
    return result;
  }
  if (kind == "scroll") {
    const int dy = step.contains("deltaY") && step["deltaY"].is_number_integer() ? step["deltaY"].get<int>() : 0;
    const int dx = step.contains("deltaX") && step["deltaX"].is_number_integer() ? step["deltaX"].get<int>() : 0;
    bool ok = true;
    if (dy != 0) {
      INPUT in{};
      in.type = INPUT_MOUSE;
      in.mi.dwFlags = MOUSEEVENTF_WHEEL;
      in.mi.mouseData = static_cast<DWORD>(dy);
      ok = ok && (SendInput(1, &in, sizeof(INPUT)) == 1);
    }
    if (dx != 0) {
      INPUT in{};
      in.type = INPUT_MOUSE;
      in.mi.dwFlags = MOUSEEVENTF_HWHEEL;
      in.mi.mouseData = static_cast<DWORD>(dx);
      ok = ok && (SendInput(1, &in, sizeof(INPUT)) == 1);
    }
    result["ok"] = ok;
    result["deltaX"] = dx;
    result["deltaY"] = dy;
    if (!ok) result["error"] = "send-scroll-failed";
    return result;
  }
  if (kind == "navigate") {
    const auto nav_url = str(step, "url");
    bool ok = send_vk(VK_CONTROL, false) && send_vk('L', false);
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
    ok = ok && send_vk('L', true) && send_vk(VK_CONTROL, true);
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    ok = ok && send_unicode_text(nav_url);
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    ok = ok && send_vk(VK_RETURN, false);
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
    ok = ok && send_vk(VK_RETURN, true);
    result["ok"] = ok;
    result["url"] = nav_url;
    if (!ok) result["error"] = "send-navigate-failed";
    return result;
  }
  result["error"] = "unsupported-input-action: " + kind;
  return result;
#endif
}
}
