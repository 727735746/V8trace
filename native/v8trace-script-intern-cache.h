#ifndef V8TRACE_SCRIPT_INTERN_CACHE_H_
#define V8TRACE_SCRIPT_INTERN_CACHE_H_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <map>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>

namespace v8trace_script_intern {

struct PairHash {
  static std::uint64_t Mix(std::uint64_t x) noexcept {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
  }
  std::size_t operator()(const std::pair<std::string, std::size_t>& key) const noexcept {
    std::uint64_t h = 0xcbf29ce484222325ULL;
    for (unsigned char byte : key.first) {
      h ^= byte;
      h *= 0x100000001b3ULL;
    }
    return static_cast<std::size_t>(Mix(h ^ Mix(static_cast<std::uint64_t>(key.second))));
  }
};

struct CacheTraits {
  static constexpr std::size_t kCapacity = 256;

  template <typename Key>
  class Index {
   public:
    bool LookUpOrInsert(std::size_t* iid, const Key& key) {
      if (clock_ == std::numeric_limits<std::size_t>::max())
        std::abort();
      const auto used = ++clock_;
      auto found = values_.find(key);
      if (found != values_.end()) {
        found->second.last_used = used;
        *iid = found->second.iid;
        return true;
      }
      if (next_ == std::numeric_limits<std::size_t>::max())
        std::abort();
      if (values_.size() == kCapacity) {
        auto oldest = std::min_element(values_.begin(), values_.end(),
            [](const auto& left, const auto& right) {
              return left.second.last_used < right.second.last_used;
            });
        values_.erase(oldest);
      }
      *iid = ++next_;
      values_.emplace(key, Entry{*iid, used});
      return false;
    }

   private:
    struct Entry { std::size_t iid, last_used; };
    using FastKey = std::pair<std::string, std::size_t>;
    using Storage = std::conditional_t<
        std::is_same_v<Key, FastKey>,
        std::unordered_map<Key, Entry, PairHash>,
        std::map<Key, Entry>>;
    Storage values_;
    std::size_t next_ = 0;
    std::size_t clock_ = 0;
  };
};

}

#endif
