#include "v8trace/index.h"
#include <sqlite3.h>
#include <algorithm>
#include <cmath>
#include <climits>
#include <stdexcept>

namespace v8trace {
struct DiskIndex::Impl {
  fs::path owner, directory, db_file;
  std::string persistent_key;
  bool persistent = false;
  bool reused_existing = false;
  sqlite3* database = nullptr;
  struct Prepared { sqlite3_stmt* statement = nullptr; bool busy = false; };
  std::map<std::string, Prepared> cache;
  uint64_t queries = 0, rows = 0, maximum_row_bytes = 0, full_scan_steps = 0;
  static void validate_key(std::string_view key) {
    if (key.empty() || key.size() > 128) throw std::runtime_error("Persistent index key must be 1..128 characters");
    for (unsigned char c : key) {
      if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
        throw std::runtime_error("Persistent index key contains invalid character");
      }
    }
  }
  void open_sqlite() {
    auto name = db_file.u8string();
    const char* vfs = nullptr;
#ifdef _WIN32
    vfs = "win32-longpath";
#endif
    if (sqlite3_open_v2(reinterpret_cast<const char*>(name.c_str()), &database, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX, vfs) != SQLITE_OK) fail("Open index");
    sqlite3_extended_result_codes(database, 1);
    sqlite3_db_config(database, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, nullptr);
    sqlite3_busy_timeout(database, 5000);
  }
  Impl(const fs::path& base, std::string key)
      : owner(io_path(fs::canonical(io_path(base)))), persistent_key(std::move(key)), persistent(!persistent_key.empty()) {
    if (!persistent) {
      directory = owner / ("analysis-cpp-" + uuid());
      if (!inside(owner, directory) || !fs::create_directory(directory)) throw std::runtime_error("Create owned index directory failed");
      db_file = directory / "index.sqlite";
    } else {
      validate_key(persistent_key);
      directory = owner / "persistent-cache";
      if (!inside(owner, directory)) throw std::runtime_error("Persistent cache leaves index owner");
      fs::create_directories(io_path(directory));
      db_file = directory / (persistent_key + ".sqlite");
    }
    try {
      const bool had_file = persistent && fs::is_regular_file(io_path(db_file));
      open_sqlite();
      if (had_file) {
        sqlite3_stmt* stmt = nullptr;
        int64_t tables = 0;
        if (sqlite3_prepare_v2(database, "SELECT count(*) FROM sqlite_master", -1, &stmt, nullptr) == SQLITE_OK &&
            sqlite3_step(stmt) == SQLITE_ROW) {
          tables = sqlite3_column_int64(stmt, 0);
        }
        if (stmt) sqlite3_finalize(stmt);
        if (tables > 0) {
          reused_existing = true;
        } else {
          close();
          std::error_code ec;
          fs::remove(io_path(db_file), ec);
          open_sqlite();
        }
      }
    } catch (...) { close(); cleanup(); throw; }
  }
  [[noreturn]] void fail(std::string_view operation) const { throw std::runtime_error(std::string(operation) + ": " + (database ? sqlite3_errmsg(database) : "SQLite allocation failed")); }
  void close() noexcept {
    if (persistent && database && sqlite3_get_autocommit(database) == 0) {
      sqlite3_exec(database, "COMMIT", nullptr, nullptr, nullptr);
    }
    for (auto& [key, entry] : cache) sqlite3_finalize(entry.statement);
    cache.clear(); if (database) sqlite3_close_v2(database); database = nullptr;
  }
  void cleanup() noexcept {
    if (persistent) return;
    std::error_code error;
    auto resolved = fs::weakly_canonical(directory, error);
    if (!error && inside(owner, resolved) && utf8(resolved.filename()).starts_with("analysis-cpp-")) fs::remove_all(io_path(resolved), error);
  }
  ~Impl() { close(); cleanup(); }
  Prepared& prepare(std::string_view sql) {
    auto key = std::string(sql); auto found = cache.find(key);
    if (found == cache.end()) {
      if (cache.size() >= 64) {
        auto idle = std::find_if(cache.begin(), cache.end(), [](const auto& item) { return !item.second.busy; });
        if (idle == cache.end()) throw std::runtime_error("Index prepared-statement budget exceeded");
        sqlite3_finalize(idle->second.statement);
        cache.erase(idle);
      }
      sqlite3_stmt* statement = nullptr;
      if (sqlite3_prepare_v3(database, key.c_str(), -1, SQLITE_PREPARE_PERSISTENT, &statement, nullptr) != SQLITE_OK) fail("Prepare index query");
      found = cache.emplace(std::move(key), Prepared{statement, false}).first;
    }
    if (found->second.busy) throw std::runtime_error("Recursive use of index cursor");
    return found->second;
  }
};
DiskIndex::DiskIndex(const fs::path& owner) : impl_(std::make_unique<Impl>(owner, "")) {
  exec("PRAGMA journal_mode=MEMORY; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-65536; PRAGMA mmap_size=0; PRAGMA trusted_schema=OFF; BEGIN");
}
DiskIndex::DiskIndex(const fs::path& owner, std::string persistent_key, bool* reused)
    : impl_(std::make_unique<Impl>(owner, std::move(persistent_key))) {
  if (reused) *reused = impl_->reused_existing;
  if (impl_->persistent) {
    exec("PRAGMA journal_mode=DELETE; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-65536; PRAGMA mmap_size=0; PRAGMA trusted_schema=OFF; BEGIN");
  } else {
    exec("PRAGMA journal_mode=MEMORY; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-65536; PRAGMA mmap_size=0; PRAGMA trusted_schema=OFF; BEGIN");
  }
}
DiskIndex::~DiskIndex() = default;
bool DiskIndex::is_persistent() const noexcept { return impl_->persistent; }
void DiskIndex::reset_persistent() {
  if (!impl_->persistent) throw std::runtime_error("reset_persistent requires a persistent DiskIndex");
  impl_->close();
  std::error_code ec;
  fs::remove(io_path(impl_->db_file), ec);
  fs::remove(io_path(fs::path(impl_->db_file.string() + "-journal")), ec);
  impl_->reused_existing = false;
  impl_->open_sqlite();
  exec("PRAGMA journal_mode=DELETE; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-65536; PRAGMA mmap_size=0; PRAGMA trusted_schema=OFF; BEGIN");
}
void DiskIndex::exec(std::string_view sql) {
  if (sqlite3_exec(impl_->database, std::string(sql).c_str(), nullptr, nullptr, nullptr) != SQLITE_OK) impl_->fail("Execute index operation");
}
void DiskIndex::each(std::string_view sql, const Json& parameters, const Sink& visit) {
  if (!parameters.is_array()) throw std::runtime_error("Index parameters must be an array");
  auto& prepared = impl_->prepare(sql); auto statement = prepared.statement;
  prepared.busy = true;
  struct Reset { Impl::Prepared& prepared; ~Reset() { sqlite3_reset(prepared.statement); sqlite3_clear_bindings(prepared.statement); prepared.busy = false; } } reset{prepared};
  if (parameters.size() != size_t(sqlite3_bind_parameter_count(statement))) throw std::runtime_error("Index parameter count mismatch");
  int index = 0;
  for (auto& value : parameters) {
    ++index; int status;
    if (value.is_null()) status = sqlite3_bind_null(statement, index);
    else if (value.is_boolean()) status = sqlite3_bind_int(statement, index, value.get<bool>() ? 1 : 0);
    else if (value.is_number_unsigned()) {
      if (value.get<uint64_t>() > INT64_MAX) throw std::runtime_error("Index numeric parameter exceeds int64; encode identities as BLOB");
      status = sqlite3_bind_int64(statement, index, int64_t(value.get<uint64_t>()));
    } else if (value.is_number_integer()) status = sqlite3_bind_int64(statement, index, value.get<int64_t>());
    else if (value.is_number_float()) { auto number = value.get<double>(); if (!std::isfinite(number)) throw std::runtime_error("Non-finite index parameter"); status = sqlite3_bind_double(statement, index, number); }
    else {
      auto bytes = value.is_string() ? text(value) : dump(value);
      status = sqlite3_bind_blob64(statement, index, bytes.data(), bytes.size(), SQLITE_TRANSIENT);
    }
    if (status != SQLITE_OK) impl_->fail("Bind index parameter");
  }
  ++impl_->queries;
  for (;;) {
    auto result = sqlite3_step(statement);
    if (result == SQLITE_DONE) break;
    if (result != SQLITE_ROW) impl_->fail("Read/write index");
    Json row = Json::array(); uint64_t bytes = 0;
    for (int column = 0; column < sqlite3_column_count(statement); ++column) {
      auto type = sqlite3_column_type(statement, column);
      if (type == SQLITE_NULL) row.push_back(nullptr);
      else if (type == SQLITE_INTEGER) row.push_back(sqlite3_column_int64(statement, column));
      else if (type == SQLITE_FLOAT) row.push_back(sqlite3_column_double(statement, column));
      else {
        auto data = static_cast<const char*>(sqlite3_column_blob(statement, column)); auto length = sqlite3_column_bytes(statement, column);
        bytes += uint64_t(length); row.push_back(std::string(data ? data : "", size_t(length)));
      }
    }
    ++impl_->rows; impl_->maximum_row_bytes = std::max(impl_->maximum_row_bytes, bytes); if (visit) visit(row);
  }
  impl_->full_scan_steps += uint64_t(sqlite3_stmt_status(statement, SQLITE_STMTSTATUS_FULLSCAN_STEP, 1));
}
void DiskIndex::run(std::string_view sql, const Json& parameters) { each(sql, parameters, {}); }
std::optional<Json> DiskIndex::one(std::string_view sql, const Json& parameters) {
  std::optional<Json> output;
  each(sql, parameters, [&](const Json& row) { if (output) throw std::runtime_error("Expected one index row"); output = row; }); return output;
}
int64_t DiskIndex::last_id() const { return sqlite3_last_insert_rowid(impl_->database); }
int64_t DiskIndex::changes() const { return sqlite3_changes64(impl_->database); }
void DiskIndex::checkpoint() { exec("COMMIT; BEGIN"); }
void DiskIndex::release_queries() {
  for (const auto& [key, entry] : impl_->cache) if (entry.busy) throw std::runtime_error("Release of active index cursor");
  for (auto& [key, entry] : impl_->cache) sqlite3_finalize(entry.statement);
  impl_->cache.clear();
}
Json DiskIndex::stats() const {
  int current = 0, high = 0; sqlite3_db_status(impl_->database, SQLITE_DBSTATUS_CACHE_USED, &current, &high, 0);
  return {{"protocol", "v8trace/disk-index/1"}, {"sqliteVersion", sqlite3_libversion()}, {"persistent", impl_->persistent}, {"reused", impl_->reused_existing}, {"cacheBudgetBytes", 67108864}, {"cacheUsedBytes", current}, {"maximumValueBytes", sqlite3_limit(impl_->database, SQLITE_LIMIT_LENGTH, -1)}, {"mmap", false}, {"tempStore", "memory"}, {"queries", impl_->queries}, {"rowsRead", impl_->rows}, {"fullScanSteps", impl_->full_scan_steps}, {"maximumRowBytes", impl_->maximum_row_bytes}, {"databaseBytes", fs::file_size(io_path(impl_->db_file))}, {"cleanup", impl_->persistent ? "persistent-cache-retained" : "owned-directory-only"}};
}

JsonArrayOutput::JsonArrayOutput(const fs::path& file, std::string_view prefix) : output_(file, std::ios::binary | std::ios::trunc) {
  if (!output_) throw std::runtime_error("Open streamed JSON output failed: " + utf8(file)); output_.write(prefix.data(), std::streamsize(prefix.size()));
}
JsonArrayOutput::~JsonArrayOutput() = default;
void JsonArrayOutput::raw_item(std::string_view value) {
  begin_item(); fragment(value);
}
void JsonArrayOutput::begin_item() {
  if (finished_) throw std::runtime_error("JSON array already finished");
  if (count_) output_ << ',';
  if (!output_) throw std::runtime_error("Streamed JSON write failed"); ++count_;
}
void JsonArrayOutput::fragment(std::string_view value) {
  if (finished_) throw std::runtime_error("JSON array already finished");
  output_.write(value.data(), std::streamsize(value.size()));
  if (!output_) throw std::runtime_error("Streamed JSON write failed");
}
void JsonArrayOutput::append(const Json& value) { raw_item(dump(value)); }
void JsonArrayOutput::finish(std::string_view suffix) {
  if (finished_) throw std::runtime_error("JSON array already finished"); output_.write(suffix.data(), std::streamsize(suffix.size())); output_.flush();
  if (!output_) throw std::runtime_error("Streamed JSON flush failed"); finished_ = true;
}
}
