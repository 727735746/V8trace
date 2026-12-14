#ifndef CHROME_BROWSER_V8TRACE_RECORDING_BROWSER_H_
#define CHROME_BROWSER_V8TRACE_RECORDING_BROWSER_H_
#include <cstdint>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>
#include "base/command_line.h"
#include "base/functional/bind.h"
#include "base/memory/weak_ptr.h"
#include "base/no_destructor.h"
#include "base/strings/string_util.h"
#include "chrome/browser/v8trace-recording-control.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/browser_window/public/global_browser_collection.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/browser_thread.h"
#include "content/public/browser/cookie_access_details.h"
#include "content/public/browser/global_request_id.h"
#include "content/public/browser/navigation_controller.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/storage_partition.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/web_contents_observer.h"
#include "mojo/public/cpp/bindings/pending_receiver.h"
#include "mojo/public/cpp/bindings/pending_remote.h"
#include "mojo/public/cpp/bindings/remote.h"
#include "mojo/public/cpp/bindings/self_owned_receiver.h"
#include "net/http/http_request_headers.h"
#include "net/http/http_response_headers.h"
#include "services/network/public/cpp/resource_request.h"
#include "services/network/public/cpp/self_deleting_url_loader_factory.h"
#include "services/network/public/cpp/url_loader_factory_builder.h"
#include "services/network/public/mojom/early_hints.mojom.h"
#include "services/network/public/mojom/fetch_api.mojom-shared.h"
#include "services/network/public/mojom/url_loader.mojom.h"
#include "services/network/public/mojom/url_loader_factory.mojom.h"
#include "services/network/public/mojom/url_response_head.mojom.h"
#include "third_party/blink/public/mojom/loader/resource_load_info.mojom.h"

namespace v8trace_recording {

inline bool IsScriptDestination(network::mojom::RequestDestination dest) {
  return dest == network::mojom::RequestDestination::kScript ||
         dest == network::mojom::RequestDestination::kWorker ||
         dest == network::mojom::RequestDestination::kSharedWorker ||
         dest == network::mojom::RequestDestination::kServiceWorker;
}

inline void ParseCookieHeaderNames(std::string_view value,
                                   std::vector<std::string>* out) {
  size_t pos = 0;
  while (pos < value.size()) {
    size_t semi = value.find(';', pos);
    std::string_view part =
        semi == std::string_view::npos ? value.substr(pos) : value.substr(pos, semi - pos);
    size_t eq = part.find('=');
    if (eq != std::string_view::npos) {
      std::string_view name = base::TrimWhitespaceASCII(part.substr(0, eq), base::TRIM_ALL);
      if (!name.empty()) out->emplace_back(name);
    }
    if (semi == std::string_view::npos) break;
    pos = semi + 1;
  }
}

inline void ParseSetCookieName(std::string_view value,
                               std::vector<std::string>* out) {
  size_t eq = value.find('=');
  if (eq == std::string_view::npos) return;
  std::string_view name = base::TrimWhitespaceASCII(value.substr(0, eq), base::TRIM_ALL);
  if (!name.empty()) out->emplace_back(name);
}

inline void DispatchTriggerObservation(TriggerObservation obs) {
  if (!Controller::Get().HasActiveTriggers()) return;
  if (content::BrowserThread::CurrentlyOn(content::BrowserThread::UI)) {
    Controller::Get().ObserveTriggerEvent(obs);
  } else {
    content::GetUIThreadTaskRunner({})->PostTask(
        FROM_HERE,
        base::BindOnce([](TriggerObservation o) {
          Controller::Get().ObserveTriggerEvent(o);
        }, std::move(obs)));
  }
}

class TriggerClientProxy final : public network::mojom::URLLoaderClient {
 public:
  TriggerClientProxy(std::string url, std::string request_key, bool is_script,
                     std::vector<std::string> req_headers_lower,
                     std::vector<std::string> req_cookies,
                     mojo::PendingRemote<network::mojom::URLLoaderClient> target)
      : url_(std::move(url)),
        request_key_(std::move(request_key)),
        is_script_(is_script),
        req_headers_lower_(std::move(req_headers_lower)),
        req_cookies_(std::move(req_cookies)),
        target_client_(std::move(target)) {}
  ~TriggerClientProxy() override = default;

  void OnReceiveEarlyHints(network::mojom::EarlyHintsPtr early_hints) override {
    target_client_->OnReceiveEarlyHints(std::move(early_hints));
  }
  void OnReceiveResponse(
      network::mojom::URLResponseHeadPtr head,
      mojo::ScopedDataPipeConsumerHandle body,
      std::optional<mojo_base::BigBuffer> cached_metadata) override {
    ObserveHeaders("response", head.get());
    target_client_->OnReceiveResponse(std::move(head), std::move(body),
                                      std::move(cached_metadata));
  }
  void OnReceiveRedirect(const net::RedirectInfo& redirect_info,
                         network::mojom::URLResponseHeadPtr head) override {
    ObserveHeaders("redirect", head.get());
    url_ = redirect_info.new_url.spec();
    target_client_->OnReceiveRedirect(redirect_info, std::move(head));
  }
  void OnUploadProgress(int64_t current_position, int64_t total_size,
                        OnUploadProgressCallback callback) override {
    target_client_->OnUploadProgress(current_position, total_size,
                                     std::move(callback));
  }
  void OnTransferSizeUpdated(int32_t transfer_size_diff) override {
    target_client_->OnTransferSizeUpdated(transfer_size_diff);
  }
  void OnComplete(const network::URLLoaderCompletionStatus& status) override {
    target_client_->OnComplete(status);
  }

 private:
  void ObserveHeaders(const char* source,
                      const network::mojom::URLResponseHead* head) {
    if (!Controller::Get().HasActiveTriggers()) return;
    TriggerObservation obs;
    obs.source = source;
    obs.request_key = request_key_;
    obs.url = url_;
    obs.is_script = is_script_;
    obs.header_names_lower = req_headers_lower_;
    obs.cookie_names = req_cookies_;
    if (head && head->headers) {
      obs.status_code = head->headers->response_code();
      size_t iter = 0;
      std::string name, value;
      while (head->headers->EnumerateHeaderLines(&iter, &name, &value)) {
        std::string lower_name = base::ToLowerASCII(name);
        if (lower_name == "set-cookie") {
          ParseSetCookieName(value, &obs.cookie_names);
        }
        obs.header_names_lower.push_back(std::move(lower_name));
      }
    }
    DispatchTriggerObservation(std::move(obs));
  }

  std::string url_;
  std::string request_key_;
  bool is_script_ = false;
  std::vector<std::string> req_headers_lower_;
  std::vector<std::string> req_cookies_;
  mojo::Remote<network::mojom::URLLoaderClient> target_client_;
};

class TriggerURLLoaderFactory final : public network::SelfDeletingURLLoaderFactory {
 public:
  TriggerURLLoaderFactory(
      mojo::PendingReceiver<network::mojom::URLLoaderFactory> loader_receiver,
      mojo::PendingRemote<network::mojom::URLLoaderFactory> target_factory_remote,
      base::SelfDeletingPassKey pass_key)
      : network::SelfDeletingURLLoaderFactory(std::move(loader_receiver), pass_key) {
    target_factory_.Bind(std::move(target_factory_remote));
    target_factory_.set_disconnect_handler(
        base::BindOnce(&TriggerURLLoaderFactory::OnTargetFactoryError,
                       base::Unretained(this)));
  }
  TriggerURLLoaderFactory(const TriggerURLLoaderFactory&) = delete;
  TriggerURLLoaderFactory& operator=(const TriggerURLLoaderFactory&) = delete;

  void CreateLoaderAndStart(
      mojo::PendingReceiver<network::mojom::URLLoader> loader_receiver,
      int32_t request_id,
      uint32_t options,
      const network::ResourceRequest& request,
      mojo::PendingRemote<network::mojom::URLLoaderClient> client,
      const net::MutableNetworkTrafficAnnotationTag& traffic_annotation) override {
    if (!Controller::Get().HasActiveTriggers()) {
      target_factory_->CreateLoaderAndStart(std::move(loader_receiver), request_id,
                                            options, request, std::move(client),
                                            traffic_annotation);
      return;
    }
    std::string url = request.url.spec();
    std::string req_key =
        "req:" + base::NumberToString(reinterpret_cast<uintptr_t>(this)) + ":" +
        base::NumberToString(request_id);
    bool is_script = IsScriptDestination(request.destination);
    std::vector<std::string> headers_lower;
    std::vector<std::string> cookies;
    auto collect = [&](const net::HttpRequestHeaders& map) {
      for (net::HttpRequestHeaders::Iterator it(map); it.GetNext();) {
        std::string lower_name = base::ToLowerASCII(it.name());
        if (lower_name == "cookie") {
          ParseCookieHeaderNames(it.value(), &cookies);
        }
        headers_lower.push_back(std::move(lower_name));
      }
    };
    collect(request.headers);
    collect(request.cors_exempt_headers);

    TriggerObservation req_obs;
    req_obs.source = "request";
    req_obs.request_key = req_key;
    req_obs.url = url;
    req_obs.is_script = is_script;
    req_obs.header_names_lower = headers_lower;
    req_obs.cookie_names = cookies;
    DispatchTriggerObservation(std::move(req_obs));

    mojo::PendingRemote<network::mojom::URLLoaderClient> proxy_remote;
    mojo::MakeSelfOwnedReceiver(
        std::make_unique<TriggerClientProxy>(
            std::move(url), std::move(req_key), is_script,
            std::move(headers_lower), std::move(cookies), std::move(client)),
        proxy_remote.InitWithNewPipeAndPassReceiver());
    target_factory_->CreateLoaderAndStart(std::move(loader_receiver), request_id,
                                          options, request, std::move(proxy_remote),
                                          traffic_annotation);
  }

 private:
  ~TriggerURLLoaderFactory() override = default;
  void OnTargetFactoryError() { DisconnectReceiversAndDestroy(); }
  mojo::Remote<network::mojom::URLLoaderFactory> target_factory_;
};

void MaybeProxyTriggerURLLoaderFactory(
    network::URLLoaderFactoryBuilder& factory_builder) {
  if (!base::CommandLine::InitializedForCurrentProcess()) return;
  const auto* cmd = base::CommandLine::ForCurrentProcess();
  if (!cmd || !cmd->HasSwitch("v8-trace-native-triggers")) return;
  auto [receiver, remote] = factory_builder.Append();
  base::MakeSelfDeleting<TriggerURLLoaderFactory>(std::move(receiver),
                                                  std::move(remote));
}

class TriggerWebContentsObserver;
inline std::set<TriggerWebContentsObserver*>& ActiveTriggerObservers() {
  static base::NoDestructor<std::set<TriggerWebContentsObserver*>> observers;
  return *observers;
}
inline std::set<uintptr_t>& ObservedTriggerWebContents() {
  static base::NoDestructor<std::set<uintptr_t>> contents;
  return *contents;
}

class TriggerWebContentsObserver final : public content::WebContentsObserver {
 public:
  explicit TriggerWebContentsObserver(content::WebContents* contents)
      : content::WebContentsObserver(contents),
        tracked_key_(reinterpret_cast<uintptr_t>(contents)) {
    ActiveTriggerObservers().insert(this);
    ObservedTriggerWebContents().insert(tracked_key_);
  }
  ~TriggerWebContentsObserver() override {
    ActiveTriggerObservers().erase(this);
    ObservedTriggerWebContents().erase(tracked_key_);
  }

  void DidFinishNavigation(content::NavigationHandle* navigation) override {
    if (!Controller::Get().HasActiveTriggers() || !navigation) return;
    TriggerObservation obs;
    obs.source = "navigation";
    obs.request_key = "nav:" + base::NumberToString(navigation->GetNavigationId());
    obs.url = navigation->GetURL().spec();
    for (net::HttpRequestHeaders::Iterator it(navigation->GetRequestHeaders());
         it.GetNext();) {
      std::string lower_name = base::ToLowerASCII(it.name());
      if (lower_name == "cookie") ParseCookieHeaderNames(it.value(), &obs.cookie_names);
      obs.header_names_lower.push_back(std::move(lower_name));
    }
    if (const auto* headers = navigation->GetResponseHeaders()) {
      obs.status_code = headers->response_code();
      size_t iter = 0;
      std::string name, value;
      while (headers->EnumerateHeaderLines(&iter, &name, &value)) {
        std::string lower_name = base::ToLowerASCII(name);
        if (lower_name == "set-cookie") ParseSetCookieName(value, &obs.cookie_names);
        obs.header_names_lower.push_back(std::move(lower_name));
      }
    }
    Controller::Get().ObserveTriggerEvent(obs);
  }

  void ResourceLoadComplete(
      content::RenderFrameHost*,
      const content::GlobalRequestID&,
      const blink::mojom::ResourceLoadInfo& info) override {
    if (!Controller::Get().HasActiveTriggers()) return;
    TriggerObservation obs;
    obs.source = "resource";
    obs.url = info.final_url.is_valid() ? info.final_url.spec() : info.original_url.spec();
    obs.is_script = IsScriptDestination(info.request_destination);
    obs.status_code = info.http_status_code;
    Controller::Get().ObserveTriggerEvent(obs);
  }

  void DidLoadResourceFromMemoryCache(
      content::RenderFrameHost*,
      const GURL& url,
      const std::string&,
      network::mojom::RequestDestination request_destination) override {
    if (!Controller::Get().HasActiveTriggers()) return;
    TriggerObservation obs;
    obs.source = "memory-cache";
    obs.url = url.spec();
    obs.is_script = IsScriptDestination(request_destination);
    obs.status_code = 200;
    Controller::Get().ObserveTriggerEvent(obs);
  }

  void OnCookiesAccessed(content::RenderFrameHost*,
                         const content::CookieAccessDetails& details) override {
    HandleCookieAccess(details);
  }
  void OnCookiesAccessed(content::NavigationHandle*,
                         const content::CookieAccessDetails& details) override {
    HandleCookieAccess(details);
  }

  void WebContentsDestroyed() override {
    Observe(nullptr);
    delete this;
  }

 private:
  void HandleCookieAccess(const content::CookieAccessDetails& details) {
    if (!Controller::Get().HasActiveTriggers()) return;
    TriggerObservation obs;
    obs.source = "cookie";
    obs.url = details.url.spec();
    for (const auto& entry : details.cookie_access_result_list) {
      obs.cookie_names.push_back(entry.cookie.Name());
    }
    if (!obs.cookie_names.empty()) {
      Controller::Get().ObserveTriggerEvent(obs);
    }
  }

  uintptr_t tracked_key_;
};

inline void SyncTriggerObservers() {
  auto* collection = GlobalBrowserCollection::GetInstance();
  if (!collection) return;
  collection->ForEach([](BrowserWindowInterface* browser) {
    if (auto* tabs = browser->GetTabStripModel()) {
      for (int index = 0; index < tabs->count(); ++index) {
        if (auto* contents = tabs->GetWebContentsAt(index)) {
          const uintptr_t key = reinterpret_cast<uintptr_t>(contents);
          if (ObservedTriggerWebContents().find(key) ==
              ObservedTriggerWebContents().end()) {
            new TriggerWebContentsObserver(contents);
          }
        }
      }
    }
    return true;
  });
}

inline void DetachTriggerObservers() {
  std::vector<TriggerWebContentsObserver*> list(
      ActiveTriggerObservers().begin(), ActiveTriggerObservers().end());
  for (auto* observer : list) {
    delete observer;
  }
}

inline content::WebContents* Contents() {
  content::WebContents* found = nullptr;
  auto* collection = GlobalBrowserCollection::GetInstance();
  if (!collection) return nullptr;
  collection->ForEach([&](BrowserWindowInterface* browser) {
    auto* tabs = browser->GetTabStripModel();
    if (tabs && tabs->GetActiveWebContents()) { found = tabs->GetActiveWebContents(); return false; }
    return true;
  });
  return found;
}
inline network::mojom::NetworkContext* GetNetworkContext() {
  auto* contents = Contents();
  return contents ? contents->GetBrowserContext()->GetDefaultStoragePartition()->GetNetworkContext() : nullptr;
}
inline bool Navigate(const GURL& url) {
  auto* contents = Contents();
  if (!contents) return false;
  content::NavigationController::LoadURLParams params(url);
  contents->GetController().LoadURLWithParams(params); return true;
}
class HttpDrainNavigation final : public content::WebContentsObserver {
 public:
  HttpDrainNavigation(content::WebContents* contents, base::OnceCallback<void(bool)> done)
      : content::WebContentsObserver(contents), done_(std::move(done)) {}
  void Start() {
    deadline_.Start(FROM_HERE, base::Seconds(30), base::BindOnce(&HttpDrainNavigation::Finish, base::Unretained(this), false));
    content::NavigationController::LoadURLParams params(GURL("about:blank"));
    web_contents()->GetController().LoadURLWithParams(params);
  }
  void DidFinishNavigation(content::NavigationHandle* navigation) override {
    if (!navigation->IsInPrimaryMainFrame()) return;
    if (navigation->GetURL() != GURL("about:blank")) return;
    if (!navigation->HasCommitted()) {
      Finish(false);
      return;
    }
    if (navigation->IsSameDocument()) return;
    Finish(!navigation->IsErrorPage());
  }
  void WebContentsDestroyed() override { Finish(false); }
 private:
  void Finish(bool success) {
    deadline_.Stop(); Observe(nullptr); auto done = std::move(done_); delete this;
    std::move(done).Run(success);
  }
  base::OnceCallback<void(bool)> done_;
  base::OneShotTimer deadline_;
};
inline bool DrainHttp(base::OnceCallback<void(bool)> done) {
  auto* collection = GlobalBrowserCollection::GetInstance();
  if (!collection) return false;
  std::vector<base::WeakPtr<content::WebContents>> pages;
  collection->ForEach([&](BrowserWindowInterface* browser) {
    if (auto* tabs = browser->GetTabStripModel())
      for (int index = 0; index < tabs->count(); ++index) if (auto* contents = tabs->GetWebContentsAt(index)) pages.push_back(contents->GetWeakPtr());
    return true;
  });
  if (pages.empty()) return false;
  auto remaining = std::make_shared<size_t>(pages.size());
  auto success = std::make_shared<bool>(true);
  auto completed = std::make_shared<base::OnceCallback<void(bool)>>(std::move(done));
  for (auto contents : pages) {
    auto callback = base::BindOnce([](std::shared_ptr<size_t> count, std::shared_ptr<bool> result,
        std::shared_ptr<base::OnceCallback<void(bool)>> complete, bool committed) {
      *result = *result && committed;
      if (!--*count) std::move(*complete).Run(*result);
    }, remaining, success, completed);
    if (contents) (new HttpDrainNavigation(contents.get(), std::move(callback)))->Start();
    else std::move(callback).Run(false);
  }
  return true;
}
}
#endif
