"use strict";

function installDiagnosticHooks(bindingName, maxEvents, recordingGate) {
    "use strict";
    const global = globalThis;
    const emitBinding = global[bindingName];
    if (typeof emitBinding !== "function") return;
    delete global[bindingName];
    const apply = Reflect.apply;
    const construct = Reflect.construct;
    const stringify = JSON.stringify;
    const keys = Object.keys;
    const descriptorOf = Object.getOwnPropertyDescriptor;
    const define = Object.defineProperty;
    const isArray = Array.isArray;
    const finite = Number.isFinite;
    const is = Object.is;
    const ErrorCtor = Error;
    const origToString = Function.prototype.toString;
    const bigintToString = BigInt.prototype.toString;
    const weakGet = WeakMap.prototype.get;
    const weakHas = WeakMap.prototype.has;
    const weakSet = WeakMap.prototype.set;
    const arrayFilter = Array.prototype.filter;
    const arrayJoin = Array.prototype.join;
    const stringIncludes = String.prototype.includes;
    const stringSlice = String.prototype.slice;
    const stringSplit = String.prototype.split;
    const nowMs = Date.now;
    const HOOK_URL_A = "v8trace://diagnostic-hooks";
    const HOOK_URL_B = "v8trace://native-env-bootstrap";
    const STRING_LIMIT = 262144;
    const DEPTH_LIMIT = 6;
    const NODE_LIMIT = 512;
    const PER_BINDING_PER_SECOND = 300;
    const GLOBAL_PER_SECOND = 3000;
    const references = new WeakMap();
    const nativeStrings = new WeakMap();
    const sanitizedErrors = new WeakMap();
    let referenceId = 0;
    let sequence = 0;
    let spanSequence = 0;
    let currentSpan = null;
    let recording = false;
    let exhausted = false;
    let readySent = false;
    let windowStart = 0;
    let windowEvents = 0;
    let windowSuppressed = 0;
    let bindingWindows = Object.create(null);

    function isInternalFrameText(text) {
        return typeof text === "string" && (apply(stringIncludes, text, [HOOK_URL_A]) || apply(stringIncludes, text, [HOOK_URL_B]));
    }

    function cleanStackText(stack) {
        if (typeof stack !== "string" || (!apply(stringIncludes, stack, [HOOK_URL_A]) && !apply(stringIncludes, stack, [HOOK_URL_B]))) {
            return stack;
        }
        const lines = apply(stringSplit, stack, ["\n"]);
        const kept = apply(arrayFilter, lines, [(line, index) => index === 0 || !isInternalFrameText(line)]);
        return apply(arrayJoin, kept, ["\n"]);
    }

    function filterCallSites(sites) {
        if (!isArray(sites)) return sites;
        return apply(arrayFilter, sites, [(site) => {
            if (!site || (typeof site !== "object" && typeof site !== "function")) return true;
            try {
                if (typeof site.getFileName === "function" && isInternalFrameText(site.getFileName())) return false;
                if (typeof site.getScriptNameOrSourceURL === "function" && isInternalFrameText(site.getScriptNameOrSourceURL())) return false;
                if (typeof site.toString === "function" && isInternalFrameText(site.toString())) return false;
            } catch (_) {}
            return true;
        }]);
    }

    function copyFunctionIdentity(target, original, nativeText) {
        for (const key of ["length", "name"]) {
            const descriptor = descriptorOf(original, key);
            if (descriptor && "value" in descriptor) {
                try { define(target, key, descriptor); } catch (_) {}
            }
        }
        let text = nativeText;
        if (typeof text !== "string") {
            try { text = apply(origToString, original, []); }
            catch (_) { text = "function () { [native code] }"; }
        }
        apply(weakSet, nativeStrings, [target, text]);
        return target;
    }

    function wrapStackGetter(origStackGet) {
        const nameDesc = descriptorOf(origStackGet, "name");
        const fnName = nameDesc && typeof nameDesc.value === "string" ? nameDesc.value : "get stack";
        const getter = ({
            [fnName]() {
                const prepDesc = descriptorOf(ErrorCtor, "prepareStackTrace");
                const userPrep = prepDesc && "value" in prepDesc && typeof prepDesc.value === "function" ? prepDesc.value : null;
                let canRestore = false;
                if (userPrep && (prepDesc.writable || prepDesc.configurable)) {
                    const wrappedPrep = function (err, structured) {
                        return apply(userPrep, this, [err, filterCallSites(structured)]);
                    };
                    try {
                        define(ErrorCtor, "prepareStackTrace", {
                            value: wrappedPrep,
                            writable: prepDesc.writable,
                            enumerable: prepDesc.enumerable,
                            configurable: prepDesc.configurable
                        });
                        canRestore = true;
                    } catch (_) {}
                }
                try {
                    const value = apply(origStackGet, this, []);
                    return typeof value === "string" ? cleanStackText(value) : value;
                } finally {
                    if (canRestore) {
                        try { define(ErrorCtor, "prepareStackTrace", prepDesc); } catch (_) {}
                    }
                }
            }
        })[fnName];
        return copyFunctionIdentity(getter, origStackGet);
    }

    function sanitizeError(error) {
        if (!error || (typeof error !== "object" && typeof error !== "function")) return error;
        if (apply(weakHas, sanitizedErrors, [error])) return error;
        apply(weakSet, sanitizedErrors, [error, true]);
        try {
            const stackDesc = descriptorOf(error, "stack");
            if (!stackDesc) return error;
            if (typeof stackDesc.get === "function" && stackDesc.configurable) {
                define(error, "stack", {
                    get: wrapStackGetter(stackDesc.get),
                    set: stackDesc.set,
                    enumerable: stackDesc.enumerable,
                    configurable: true
                });
            } else if (typeof stackDesc.value === "string" && (stackDesc.writable || stackDesc.configurable)) {
                define(error, "stack", {
                    value: cleanStackText(stackDesc.value),
                    writable: stackDesc.writable,
                    enumerable: stackDesc.enumerable,
                    configurable: stackDesc.configurable
                });
            }
        } catch (_) {}
        return error;
    }

    function callOriginal(original, receiver, args) {
        try {
            return apply(original, receiver, args);
        } catch (error) {
            throw sanitizeError(error);
        }
    }

    const toStringDesc = descriptorOf(Function.prototype, "toString");
    if (toStringDesc && toStringDesc.configurable && typeof origToString === "function") {
        const wrappedToString = ({
            toString() {
                if (typeof this === "function" && apply(weakHas, nativeStrings, [this])) {
                    return apply(weakGet, nativeStrings, [this]);
                }
                return callOriginal(origToString, this, arguments);
            }
        }).toString;
        copyFunctionIdentity(wrappedToString, origToString);
        try {
            define(Function.prototype, "toString", {
                value: wrappedToString,
                writable: toStringDesc.writable,
                enumerable: toStringDesc.enumerable,
                configurable: toStringDesc.configurable
            });
        } catch (_) {}
    }

    if (typeof global.DOMException === "function" && global.DOMException.prototype) {
        const domStackDesc = descriptorOf(global.DOMException.prototype, "stack");
        if (domStackDesc && domStackDesc.configurable && typeof domStackDesc.get === "function") {
            try {
                define(global.DOMException.prototype, "stack", {
                    get: wrapStackGetter(domStackDesc.get),
                    set: domStackDesc.set,
                    enumerable: domStackDesc.enumerable,
                    configurable: true
                });
            } catch (_) {}
        }
    }

    function enabled() {
        if (recordingGate === undefined) return true;
        try { return recordingGate === true ? apply(emitBinding, global, []) === true : apply(recordingGate, global, []) === true; }
        catch (_) { return false; }
    }

    function announceReady() {
        if (readySent || !enabled()) return;
        readySent = emit({ kind: "ready", observation: "diagnostic-js-hooks", identityChanged: true, stackCaptured: false });
    }

    function shorten(value) {
        return value.length > STRING_LIMIT ? apply(stringSlice, value, [0, STRING_LIMIT]) : value;
    }

    function encodeKnown(value, depth, budget) {
        if (value === null) return "null";
        const type = typeof value;
        if (type === "string") return stringify(shorten(value));
        if (type === "boolean") return value ? "true" : "false";
        if (type === "number") return finite(value) ? `${value}` : "null";
        if (type !== "object") return "null";
        const level = depth === undefined ? 0 : depth;
        const nodes = budget === undefined ? { left: NODE_LIMIT } : budget;
        if (level >= DEPTH_LIMIT || nodes.left <= 0) return "\"[truncated]\"";
        if (isArray(value)) {
            let text = "[";
            for (let index = 0; index < value.length; index += 1) {
                if (nodes.left <= 0) {
                    text += `${index ? "," : ""}"[truncated-items]"`;
                    break;
                }
                nodes.left -= 1;
                text += `${index ? "," : ""}${encodeKnown(value[index], level + 1, nodes)}`;
            }
            return `${text}]`;
        }
        const names = keys(value);
        let text = "{";
        for (let index = 0; index < names.length; index += 1) {
            if (nodes.left <= 0) {
                text += `${index ? "," : ""}"[truncated-properties]"`;
                break;
            }
            nodes.left -= 1;
            const key = names[index];
            text += `${index ? "," : ""}${stringify(key)}:${encodeKnown(value[key], level + 1, nodes)}`;
        }
        return `${text}}`;
    }

    function allow(binding) {
        const stamp = apply(nowMs, Date, []);
        if (stamp - windowStart >= 1000) {
            windowStart = stamp;
            windowEvents = 0;
            bindingWindows = Object.create(null);
            if (windowSuppressed > 0 && !recording && !exhausted) {
                const suppressed = windowSuppressed;
                windowSuppressed = 0;
                emit({ kind: "throttle", windowMs: 1000, suppressed, limitPerBinding: PER_BINDING_PER_SECOND, limitGlobal: GLOBAL_PER_SECOND });
            }
        }
        const used = bindingWindows[binding] || 0;
        if (used >= PER_BINDING_PER_SECOND || windowEvents >= GLOBAL_PER_SECOND) {
            windowSuppressed += 1;
            return false;
        }
        bindingWindows[binding] = used + 1;
        windowEvents += 1;
        return true;
    }

    function valueRecord(value) {
        const type = typeof value;
        if (value === null) return { type: "null" };
        if (type === "undefined") return { type };
        if (type === "string") {
            const truncated = value.length > STRING_LIMIT;
            return { type, value: truncated ? apply(stringSlice, value, [0, STRING_LIMIT]) : value, length: value.length, truncated };
        }
        if (type === "boolean") return { type, value };
        if (type === "number") return { type, value: is(value, -0) ? "-0" : finite(value) ? value : value !== value ? "NaN" : value > 0 ? "Infinity" : "-Infinity" };
        if (type === "bigint") return { type, value: apply(bigintToString, value, []) };
        if (type === "symbol") return { type, opaque: true };
        let id = apply(weakGet, references, [value]);
        if (!id) { id = `object:${++referenceId}`; apply(weakSet, references, [value, id]); }
        return { type: "ref", id, callable: type === "function" };
    }

    function emit(record) {
        if (recording || exhausted || !enabled()) return false;
        recording = true;
        try {
            if (sequence >= maxEvents) {
                const accepted = apply(emitBinding, global, [encodeKnown({ kind: "gap", reason: "hook-event-budget", producerSeq: sequence + 1 })]);
                if (recordingGate === true && accepted !== true) return false;
                sequence += 1;
                exhausted = true;
            } else {
                define(record, "producerSeq", { value: sequence + 1, enumerable: true });
                const accepted = apply(emitBinding, global, [encodeKnown(record)]);
                if (recordingGate === true && accepted !== true) return false;
                sequence += 1;
            }
            return true;
        } catch (_) {
            exhausted = true;
            return false;
        } finally { recording = false; }
    }

    function invoke(original, receiver, args, binding, operation) {
        if (recording || exhausted || !enabled()) return callOriginal(original, receiver, args);
        announceReady();
        if (!readySent) return callOriginal(original, receiver, args);
        if (!allow(binding)) return callOriginal(original, receiver, args);
        const spanId = `hook:${++spanSequence}`;
        const parentSpanId = currentSpan;
        const values = [];
        for (let index = 0; index < args.length; index += 1) define(values, index, { value: valueRecord(args[index]), enumerable: true, configurable: true, writable: true });
        if (!emit({ kind: "enter", binding, operation, spanId, parentSpanId, receiver: valueRecord(receiver), arguments: values })) return callOriginal(original, receiver, args);
        currentSpan = spanId;
        try {
            const result = apply(original, receiver, args);
            emit({ kind: "return", binding, operation, spanId, parentSpanId, result: valueRecord(result) });
            return result;
        } catch (error) {
            emit({ kind: "throw", binding, operation, spanId, parentSpanId, exception: valueRecord(error) });
            throw sanitizeError(error);
        } finally { currentSpan = parentSpanId; }
    }

    function wrap(original, binding, operation) {
        const nameDesc = descriptorOf(original, "name");
        const fnName = nameDesc && typeof nameDesc.value === "string" ? nameDesc.value : "";
        const useMethod = operation === "get" || operation === "set" || !("prototype" in original);
        const wrapped = useMethod
            ? ({ [fnName]() { return invoke(original, this, arguments, binding, operation); } }[fnName])
            : function () {
                if (new.target) {
                    try {
                        return construct(original, arguments, new.target === wrapped ? original : new.target);
                    } catch (error) {
                        throw sanitizeError(error);
                    }
                }
                return invoke(original, this, arguments, binding, operation);
            };
        return copyFunctionIdentity(wrapped, original);
    }

    function install(owner, interfaceName, members) {
        if (!owner) return;
        for (let index = 0; index < members.length; index += 1) {
            const member = members[index];
            const descriptor = descriptorOf(owner, member);
            if (!descriptor || !descriptor.configurable) continue;
            const binding = `${interfaceName}.${member}`;
            if (typeof descriptor.get === "function") descriptor.get = wrap(descriptor.get, binding, "get");
            if (typeof descriptor.set === "function") descriptor.set = wrap(descriptor.set, binding, "set");
            if (typeof descriptor.value === "function") descriptor.value = wrap(descriptor.value, binding, "call");
            try { define(owner, member, descriptor); emit({ kind: "installed", binding }); }
            catch (_) { emit({ kind: "install-failed", binding }); }
        }
    }

    const specifications = [
        ["Navigator", ["userAgent", "platform", "language", "languages", "hardwareConcurrency", "deviceMemory", "webdriver", "cookieEnabled", "maxTouchPoints", "userAgentData"]],
        ["WorkerNavigator", ["userAgent", "platform", "language", "languages", "hardwareConcurrency", "deviceMemory", "userAgentData"]],
        ["Screen", ["width", "height", "availWidth", "availHeight", "colorDepth", "pixelDepth"]],
        ["Document", ["createElement", "createElementNS", "querySelector", "querySelectorAll", "getElementById", "URL", "referrer", "visibilityState", "readyState"]],
        ["Element", ["getAttribute", "setAttribute", "querySelector", "querySelectorAll", "getBoundingClientRect"]],
        ["HTMLCanvasElement", ["getContext", "toDataURL", "toBlob"]],
        ["CanvasRenderingContext2D", ["fillText", "measureText", "getImageData", "putImageData", "fillRect", "drawImage"]],
        ["WebGLRenderingContext", ["getParameter", "getExtension", "getSupportedExtensions", "readPixels", "getShaderPrecisionFormat"]],
        ["WebGL2RenderingContext", ["getParameter", "getExtension", "getSupportedExtensions", "readPixels", "getShaderPrecisionFormat"]],
        ["AudioContext", ["createOscillator", "createDynamicsCompressor", "createAnalyser"]],
        ["OfflineAudioContext", ["createOscillator", "createDynamicsCompressor", "createAnalyser", "startRendering"]],
        ["RTCPeerConnection", ["createOffer", "createAnswer", "setLocalDescription", "createDataChannel"]],
        ["BroadcastChannel", ["postMessage", "close"]],
        ["ServiceWorkerContainer", ["register", "getRegistration", "getRegistrations"]],
        ["Worker", ["postMessage", "terminate"]],
        ["SharedWorker", ["port"]],
        ["Performance", ["now", "getEntries", "getEntriesByType"]],
        ["Storage", ["getItem", "setItem", "removeItem", "clear", "key"]],
        ["XMLHttpRequest", ["open", "send", "setRequestHeader", "getResponseHeader", "getAllResponseHeaders"]],
        ["Crypto", ["getRandomValues", "randomUUID"]],
        ["SubtleCrypto", ["digest", "encrypt", "decrypt", "sign", "verify", "importKey", "deriveBits"]]
    ];
    for (let index = 0; index < specifications.length; index += 1) {
        const [name, members] = specifications[index];
        const descriptor = descriptorOf(global, name);
        const constructor = descriptor && descriptor.value;
        if (typeof constructor === "function") install(constructor.prototype, name, members);
    }
    if (typeof global.Document === "function") install(global.Document.prototype, "Document", ["cookie"]);
    install(global, "WindowOrWorkerGlobalScope", ["fetch", "setTimeout", "setInterval", "queueMicrotask", "atob", "btoa", "eval"]);
    install(Math, "Math", ["random"]);
    announceReady();
}

function createHookSource(bindingName, options = {}) {
    return `(${installDiagnosticHooks.toString()})(${JSON.stringify(bindingName)},${options.maxEvents || 20000});\n//# sourceURL=v8trace://diagnostic-hooks`;
}

module.exports = { createHookSource };
