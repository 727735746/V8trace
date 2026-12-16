#include "v8trace/core.h"
#include <algorithm>
#include <set>
#include <vector>

namespace v8trace {
namespace {
bool is_http_url(const Json& row) {
  const auto url = str(field(row, "request"), "url");
  return url.rfind("http://", 0) == 0 || url.rfind("https://", 0) == 0;
}
std::string request_origin(const Json& row) {
  auto origin = str(field(row, "captureBoundary"), "requestOrigin");
  if (origin.empty()) origin = str(field(row, "captureBoundary"), "targetOrigin");
  return origin;
}
double numeric(const Json& value, double fallback) {
  return value.is_number() ? value.get<double>() : fallback;
}
double started_us(const Json& row) {
  return numeric(field(row, "startedAtTraceMicroseconds"), 0.0);
}
}

void import_causality(Trace& trace,Store& store,const Json& options) {
  if(field(options,"httpRootTrace",false)!=true) return;
  const std::string noise_filter=str(options,"causalNoiseFilter","none");
  const bool filter_noise=(noise_filter=="renderer-and-http");
  uint64_t records=0,invalid=0,filtered_noise=0;
  auto accept=[&](const Json& row) {
    const auto& record=row.at("record");const auto& event=row.at("event");
    const bool compact=str(event,"name")=="V8TraceCausalEvent";
    if(str(record,"channel")!="causality" && str(event,"name")!="V8TraceCausality" && !compact) return;
    auto schema=str(record,"schema");
    bool valid=record.is_object() && (schema=="v8trace/browser/1" || schema=="v8trace/causality/1") && str(record,"protocol")=="v8trace/causality/1" && !str(record,"producerId").empty() && field(record,"epoch").is_string() && !str(record,"kind").empty() && str(event,"cat").find("disabled-by-default-v8.causality")!=std::string::npos;
    if(compact && str(record,"storageProtocol")!="v8trace/causal-event/2")valid=false;
    if(!valid && filter_noise) {++filtered_noise;return;}
    if(!valid) {++invalid;store.gap("causality-invalid-native-record",{{"nativeIndex",row.at("index")}});}
    Json scope{{"processId",field(event,"pid")},{"threadId",field(event,"tid")},{"traceTimestampMicroseconds",field(event,"ts")},{"recordingWindow",field(event,"v8traceWindow",0)},{"nativeIndex",row.at("index")},{"fidelity","native-causal-ledger"},{"envelopeValid",valid}};
    if(store.event("causality",str(record,"kind","invalid-native-record"),record,scope)) ++records;
  };
  trace.each("browser",accept);trace.each("causality",accept);
  if(filtered_noise>0) store.notice("causality-noise-filtered",{{"noiseFilter",noise_filter},{"filteredInvalidNativeRecords",filtered_noise}});
  // A zero-record native ledger is not an integrity failure: the shipped
  // Chromium binary carries no causality collector. The import stage then
  // derives an explicit runtime root chain from catalog/resources.jsonl.
  if(!records)store.gap("causality-native-stream-missing",{{"nativeCollector",false},{"httpRootTrace",true},{"fallback","runtime-derived-catalog-root-chain"}},false);
  store.json("causality-summary.json",{{"protocol","v8trace/causality/1"},{"mode",records?"native":"runtime-derived-pending"},{"nativeCollector",records>0},{"records",records},{"invalid",invalid},{"noiseFilter",noise_filter},{"filteredNoiseRecords",filtered_noise},{"filteredInvalidNativeRecords",filtered_noise},{"completeCausality",false},{"completion",records?"per-root-collector-proof-required":"runtime-derived-root-chain; native-collector-proof-unavailable"},{"rawEnvelopesPreserved",true},{"crossThreadOrderInferred",false}});
}

void derive_runtime_causality(Store& store,const Json& options) {
  if(field(options,"httpRootTrace",false)!=true) return;
  Json previous=Json::object();
  try{auto summary_path=store.filename("causality-summary.json");if(fs::is_regular_file(summary_path))previous=load_json(summary_path);}catch(const std::exception&){}
  const uint64_t native_records=previous.is_object()?previous.value("records",uint64_t{0}):0;
  if(native_records>0)return;
  store.flush();
  std::vector<Json> all;
  try{
    auto resources=store.filename("catalog/resources.jsonl");
    if(fs::is_regular_file(resources))lines(resources,[&](const Json& row){if(is_http_url(row))all.push_back(row);});
  }catch(const std::exception&){}
  // catalog/resources.jsonl carries two observation layers (document-side and
  // network-side). Prefer the network layer, which has navigation metadata; fall
  // back to the document layer when only that exists.
  std::vector<Json> network,document;
  for(const auto& row:all)(str(field(row,"captureBoundary"),"layer")=="network"?network:document).push_back(row);
  const std::vector<Json>& source=!network.empty()?network:document;
  std::vector<Json> rows;std::set<std::string> seen;
  for(const auto& row:source){
    auto key=str(field(row,"request"),"url")+"\n"+str(field(row,"request"),"method")+"\n"+str(row,"type");
    if(seen.insert(key).second)rows.push_back(row);
  }
  std::stable_sort(rows.begin(),rows.end(),[](const Json& left,const Json& right){return started_us(left)<started_us(right);});
  int root=-1;
  for(size_t i=0;i<rows.size();++i){const auto& boundary=field(rows[i],"captureBoundary");if(str(boundary,"secFetchDest")=="document"&&str(boundary,"secFetchMode")=="navigate"){root=static_cast<int>(i);break;}}
  if(root<0)for(size_t i=0;i<rows.size();++i)if(str(rows[i],"type")=="Document"){root=static_cast<int>(i);break;}
  if(root<0&&!rows.empty())root=0;
  uint64_t records=0,roots=0,edges=0;
  auto describe=[&](const Json& row){
    const auto& boundary=field(row,"captureBoundary");
    return Json{{"requestId",field(row,"requestId")},{"url",str(field(row,"request"),"url")},{"method",str(field(row,"request"),"method")},{"type",str(row,"type")},{"layer",str(boundary,"layer")},{"secFetchDest",str(boundary,"secFetchDest")},{"secFetchMode",str(boundary,"secFetchMode")},{"secFetchSite",str(boundary,"secFetchSite")},{"requestOrigin",str(boundary,"requestOrigin")},{"targetOrigin",str(boundary,"targetOrigin")},{"openAtStopScope",str(boundary,"openAtStopScope")},{"openAtStopReason",str(boundary,"openAtStopReason")},{"startedAtTraceMicroseconds",field(row,"startedAtTraceMicroseconds",0)},{"finishedAtTraceMicroseconds",field(row,"finishedAtTraceMicroseconds",0)},{"completionObserved",field(boundary,"completionObserved",false)},{"success",field(boundary,"success",false)},{"failureObserved",field(boundary,"failureObserved",false)}};
  };
  for(size_t i=0;i<rows.size();++i){
    const auto& row=rows[i];const auto& boundary=field(row,"captureBoundary");
    int parent=root;
    if(static_cast<int>(i)!=root){
      const auto origin=request_origin(row);
      for(size_t j=0;j<i;++j){
        if(str(rows[j],"type")!="Document")continue;
        if(static_cast<int>(j)==root){parent=root;continue;}
        if(request_origin(rows[j])==origin)parent=static_cast<int>(j);
      }
    }
    std::string edge;
    if(static_cast<int>(i)==root)edge="navigation-root";
    else if(str(row,"type")=="Document")edge=str(boundary,"secFetchDest")=="iframe"?"nested-document-iframe":"nested-document";
    else if(str(boundary,"secFetchDest")=="script")edge="document-script-subresource";
    else if(str(boundary,"secFetchDest")=="image")edge="document-image-subresource";
    else if(str(row,"type")=="Script")edge="document-script";
    else if(str(boundary,"secFetchDest")=="iframe")edge="document-iframe";
    else edge="observed-request-after-document";
    const auto initiator=str(row,"requestSource");
    Json payload{{"schema","v8trace/causality-runtime/1"},{"role",static_cast<int>(i)==root?"root":"child"},{"edge",edge},{"child",describe(row)},{"nativeCollector",false},{"initiatorAvailable",!initiator.empty()},{"initiatorObservation",initiator},{"limitation","no-initiator-field; observed-request-ordering-and-document-lifetime-only"},{"claimsNativeCallStack",false}};
    if(static_cast<int>(i)!=root)payload["parent"]=describe(rows[static_cast<size_t>(parent)]);
    Json scope{{"processId",field(row,"processId")},{"threadId",field(row,"threadId")},{"traceTimestampMicroseconds",field(row,"traceTimestampMicroseconds",0)},{"fidelity","runtime-derived-catalog"},{"provenance","observed-request-ordering-and-document-lifetime"}};
    if(store.event("causality",static_cast<int>(i)==root?"runtime-root":"runtime-edge",payload,scope)){++records;if(static_cast<int>(i)==root)++roots;else ++edges;}
  }
  store.json("causality-summary.json",{{"protocol","v8trace/causality/1"},{"mode","runtime-derived"},{"nativeCollector",false},{"source","catalog/resources.jsonl"},{"resources",rows.size()},{"records",records},{"roots",roots},{"edges",edges},{"completeCausality",false},{"completion","runtime-derived-root-chain; native-collector-proof-unavailable"},{"rawEnvelopesPreserved",true},{"crossThreadOrderInferred",false},{"limitation","no-initiator-field"},{"fidelity","observed-request-ordering-and-document-lifetime"}});
  if(!records)store.gap("causality-runtime-derived-empty",{{"source","catalog/resources.jsonl"},{"resources",0}},false);
}
}
