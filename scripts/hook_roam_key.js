// ============================================================================
//  ARM64 Backup Key Extractor (Console-Only)
//
//  Features:
//   1. Single-pass masked scan for EVP GOT call sites (br/blr x16/x17, prefers shared thunk)
//   2. Per-segment-base XREF scan (all x0..x30 registers, no multi-segment underflow)
//   3. Verified 8-byte prologue matching + generic ARM64 prologue fallback
//   4. Fixed verified bridge ABI (x0=buf, x1=self, x2=key_id) + thread-safe onLeave harvest
//
//  Usage:
//   frida -U -p <process_id> -l hook_roam_key.js
//   frida -U -N <package_name> -l hook_roam_key.js
//   frida -U -n <process_name> -l hook_roam_key.js
// ============================================================================

'use strict';

// ---------------- Configuration ----------------
var CONFIG = {
    minDistinctIvs:        2,
    enableEvpHook:         true,
    enableBridgeHook:      true,
    enableBatchHarvest:    true,
    harvestKeyIds:         [], // Supports [], [1, 2, ...], '1-200'
    bridgePrimaryAnchor:   'GetRoamFileEncKey ret=%_',
    bridgeFallbackAnchors: [
        'key_id = %_',
        'enc_ids = %_',
        'new key is illegal',
    ],
    getEncKeyAnchor:       'CreateRoamFileEncKey succ, id = %_, create_time = %_',
    bridgePrologueSig:     [0xfd, 0x0f, 0x1a, 0xf8, 0xfe, 0x6f, 0x01, 0xa9],
    getEncKeyPrologueSig:  [0xfd, 0x0f, 0x1b, 0xf8, 0xfe, 0x67, 0x01, 0xa9],
};

var evpKeyStats = {};       // keyHex -> { ivs, useCount, flagged }
var harvestedKeysById = {}; // keyId  -> keyHex

// ---------------- Utilities ----------------
function formatTimestamp() {
    return new Date().toISOString().replace('T', ' ').substring(0, 23);
}

function logLine(message) {
    try { console.log('# ' + message); } catch (e) {}
}

function logKey(keyId, keyHex) {
    try { console.log(keyId + ' ' + keyHex); } catch (e) {}
}

function ptrToInt(pointer) {
    return parseInt(pointer.toString(), 16);
}

function intToPtr(address) {
    return ptr('0x' + address.toString(16));
}

function byteToHex(byteValue) {
    return ('0' + (byteValue & 0xff).toString(16)).slice(-2);
}

function readHexBytes(pointer, byteLength) {
    if (!pointer || pointer.isNull() || byteLength <= 0) return null;
    try {
        var bytes = new Uint8Array(pointer.readByteArray(byteLength));
        var hex = '';
        for (var i = 0; i < bytes.length; i++) hex += byteToHex(bytes[i]);
        return hex;
    } catch (e) { return null; }
}

// libc++ std::string (little-endian ARM64)
function readLibcxxString(stringPtr) {
    try {
        if (!stringPtr || stringPtr.isNull()) return null;
        var tagByte = stringPtr.readU8();
        if (tagByte & 1) {
            var longSize = stringPtr.add(8).readU64().toNumber();
            var dataPtr = stringPtr.add(16).readPointer();
            if (longSize === 0 || longSize > 65536 || dataPtr.isNull()) return null;
            return { size: longSize, data: dataPtr };
        }
        var shortSize = tagByte >> 1;
        return shortSize > 0 ? { size: shortSize, data: stringPtr.add(1) } : null;
    } catch (e) { return null; }
}

function readAesKeyString(stringPtr) {
    var str = readLibcxxString(stringPtr);
    if (!str || (str.size !== 16 && str.size !== 24 && str.size !== 32)) return null;
    var keyHex = readHexBytes(str.data, str.size);
    return keyHex ? { key: keyHex, len: str.size } : null;
}

// ---------------- ARM64 Scanning Primitives ----------------
function decodeAdrpInsn(insnAddr) {
    var insn;
    try { insn = intToPtr(insnAddr).readU32(); } catch (e) { return null; }
    if (((insn & 0x9F000000) >>> 0) !== 0x90000000) return null;
    var immPages = ((insn >>> 5) & 0x7FFFF) * 4 + ((insn >>> 29) & 3);
    if (immPages >= 0x100000) immPages -= 0x200000;
    return { targetPage: insnAddr - (insnAddr % 4096) + immPages * 4096, destReg: insn & 0x1F };
}

// Matches: ldr xT, [xRd, #slotLo] or add xRd, xRd, #slotLo; ldr xT, [xRd]
function resolveGotSlotAddress(adrpAddr, adrpInfo, branchAddr) {
    var baseReg = adrpInfo.destReg;
    for (var pc = adrpAddr + 4; pc < branchAddr; pc += 4) {
        var insn;
        try { insn = intToPtr(pc).readU32(); } catch (e) { return null; }
        // ldr xT, [xRd, #imm12*8]
        if (((insn & 0xFFC00000) >>> 0) === 0xF9400000 && ((insn >>> 5) & 0x1F) === baseReg) {
            return adrpInfo.targetPage + ((insn >>> 10) & 0xFFF) * 8;
        }
        // add xRd, xRd, #imm12; ldr xT, [xRd, #0]
        if (((insn & 0xFFC00000) >>> 0) === 0x91000000 &&
            (insn & 0x1F) === baseReg && ((insn >>> 5) & 0x1F) === baseReg && pc + 4 < branchAddr) {
            var nextInsn;
            try { nextInsn = intToPtr(pc + 4).readU32(); } catch (e) { return null; }
            if (((nextInsn & 0xFFC003E0) >>> 0) === (0xF9400000 | (baseReg << 5)) &&
                ((nextInsn >>> 10) & 0xFFF) === 0) {
                return adrpInfo.targetPage + ((insn >>> 10) & 0xFFF);
            }
        }
    }
    return null;
}

function toHexPattern(text) {
    var bytes = [];
    for (var i = 0; i < text.length; i++) bytes.push(byteToHex(text.charCodeAt(i)));
    return bytes.join(' ');
}

function findStringAddress(scanRanges, text) {
    var pattern = toHexPattern(text);
    for (var i = 0; i < scanRanges.length; i++) {
        var range = scanRanges[i];
        if (range.size <= 0 || range.size > 0x10000000) continue;
        try {
            var hits = Memory.scanSync(range.base, range.size, pattern);
            if (hits.length > 0) return ptrToInt(hits[0].address);
        } catch (e) {}
    }
    return null;
}

// Masked 4-byte scan for add xD, xD, #lo12 (x0..x30), resolving adrp within the same r-x segment.
function findStringXrefs(execRanges, strAddr, maxAdrpLookback) {
    var xrefs = [];
    var targetPage = strAddr - (strAddr % 4096);
    var pageOffset = strAddr % 4096;
    var byte1 = byteToHex((pageOffset & 0x3F) << 2);
    var byte2 = byteToHex((pageOffset >>> 6) & 0x3F);
    var addPattern = '00 ' + byte1 + ' ' + byte2 + ' 91 : 00 fc ff ff';

    for (var i = 0; i < execRanges.length && xrefs.length < 4; i++) {
        var range = execRanges[i];
        if (range.size <= 0) continue;
        var segmentBase = ptrToInt(range.base);
        var hits;
        try { hits = Memory.scanSync(range.base, range.size, addPattern); } catch (e) { continue; }
        for (var j = 0; j < hits.length && xrefs.length < 4; j++) {
            var addAddr = ptrToInt(hits[j].address);
            if (addAddr % 4 !== 0) continue;
            var addInsn;
            try { addInsn = intToPtr(addAddr).readU32(); } catch (e) { continue; }
            if ((addInsn & 0x1F) !== ((addInsn >>> 5) & 0x1F)) continue; // Rd == Rn
            var lookback = Math.min(maxAdrpLookback, Math.floor((addAddr - segmentBase) / 4));
            for (var step = 1; step <= lookback; step++) {
                var adrpAddr = addAddr - step * 4;
                var adrpInfo = decodeAdrpInsn(adrpAddr);
                if (adrpInfo && adrpInfo.targetPage === targetPage && adrpInfo.destReg === (addInsn & 0x1F)) {
                    xrefs.push({ refAddr: adrpAddr, segmentBase: segmentBase });
                    break;
                }
            }
        }
    }
    return xrefs;
}

function isFramePairStoreInsn(insn) {
    return ((insn >>> 22) === 0x2A4 || (insn >>> 22) === 0x2A6) &&
           (insn & 0x1F) === 29 && ((insn >>> 10) & 0x1F) === 30 && ((insn >>> 5) & 0x1F) === 31;
}

function isFunctionPrologueInsn(insn, prevInsn, hasFollowingFrameStore) {
    if (insn === 0xD503233F || insn === 0xD50324BF) return true; // paciasp / bti c
    // stp x29, x30, [sp, #imm]!
    if ((insn >>> 22) === 0x2A6 && (insn & 0x1F) === 29 &&
        ((insn >>> 10) & 0x1F) === 30 && ((insn >>> 5) & 0x1F) === 31) return true;
    // str x29, [sp, #imm]!
    if ((insn >>> 22) === 0x3E0 && (insn & 0x1F) === 29 && ((insn >>> 5) & 0x1F) === 31) return true;
    // sub sp, sp, #imm12 (accepted only after function boundary or followed by frame pair store)
    if (((insn & 0xFF8003FF) >>> 0) === 0xD10003FF) {
        var prevIsBoundary = prevInsn === 0 || prevInsn === 0xD65F03C0 ||
                             ((prevInsn & 0xFFE0001F) >>> 0) === 0xD4200000;
        return prevIsBoundary || hasFollowingFrameStore;
    }
    return false;
}

function findFunctionStart(refAddr, segmentBase, maxScanBackBytes, prologueSig, requirePrologueSig) {
    var scanStart = Math.max(segmentBase, refAddr - maxScanBackBytes);
    var scanSize = refAddr - scanStart;
    if (scanSize < 16) return null;
    var rawBytes;
    try { rawBytes = intToPtr(scanStart).readByteArray(scanSize); } catch (e) { return null; }
    if (!rawBytes) return null;

    if (prologueSig) {
        var byteView = new Uint8Array(rawBytes);
        for (var offset = byteView.length - prologueSig.length; offset >= 0; offset -= 4) {
            var matched = true;
            for (var b = 0; b < prologueSig.length; b++) {
                if (byteView[offset + b] !== prologueSig[b]) { matched = false; break; }
            }
            if (matched) return scanStart + offset;
        }
        if (requirePrologueSig) return null;
    }

    var insnView = new Uint32Array(rawBytes);
    for (var i = insnView.length - 1; i >= 0; i--) {
        var prevInsn = i > 0 ? insnView[i - 1] : 0;
        var hasFrameStore = false;
        for (var ahead = 1; ahead <= 6 && i + ahead < insnView.length; ahead++) {
            if (isFramePairStoreInsn(insnView[i + ahead])) { hasFrameStore = true; break; }
        }
        if (isFunctionPrologueInsn(insnView[i], prevInsn, hasFrameStore)) {
            if (i > 0 && (insnView[i - 1] === 0xD503233F || insnView[i - 1] === 0xD50324BF)) {
                return scanStart + (i - 1) * 4;
            }
            return scanStart + i * 4;
        }
    }
    return null;
}

// ---------------- [A] Scoped EVP Hook (Single-Pass Masked Scan) ----------------
function installScopedEvpHooks(bizModule, execRanges) {
    var wantedEvpSymbols = {
        'EVP_EncryptInit_ex':  'ENCRYPT',
        'EVP_DecryptInit_ex':  'DECRYPT',
        'EVP_CipherInit_ex':   'CIPHER',
        'EVP_EncryptInit_ex2': 'ENCRYPT',
        'EVP_DecryptInit_ex2': 'DECRYPT',
    };
    var imports = null;
    try { imports = bizModule.enumerateImports(); } catch (e) {}
    if (!imports) { logLine('[-] [A] enumerateImports failed'); return false; }

    var gotSlotMap = {};
    var slotCount = 0;
    var cryptoModule = null;
    for (var i = 0; i < imports.length; i++) {
        var imp = imports[i];
        if (wantedEvpSymbols[imp.name] && imp.slot) {
            if (!cryptoModule) {
                try { cryptoModule = Process.findModuleByAddress(imp.slot.readPointer()); } catch (e) {}
            }
            gotSlotMap[ptrToInt(imp.slot)] = {
                op:      wantedEvpSymbols[imp.name],
                name:    imp.name,
                stubs:   [],
                inlines: [],
                seen:    {},
            };
            slotCount++;
        }
    }
    if (slotCount === 0) { logLine('[-] [A] no EVP_* imports found'); return false; }
    if (!cryptoModule) cryptoModule = Process.findModuleByName('libcrypto.so');
    if (!cryptoModule) { logLine('[-] [A] libcrypto.so not loaded, skipped'); return false; }

    // Single masked pass matching: br x16, br x17, blr x16, blr x17
    var branchMaskPattern = '00 02 1f d6 : df ff df ff';
    for (var ri = 0; ri < execRanges.length; ri++) {
        var range = execRanges[ri];
        if (range.size <= 0) continue;
        var segmentBase = ptrToInt(range.base);
        var hits;
        try { hits = Memory.scanSync(range.base, range.size, branchMaskPattern); } catch (e) { continue; }
        for (var hi = 0; hi < hits.length; hi++) {
            var branchAddr = ptrToInt(hits[hi].address);
            if (branchAddr % 4 !== 0 || branchAddr < segmentBase + 24) continue;
            var branchInsn;
            try { branchInsn = intToPtr(branchAddr).readU32(); } catch (e) { continue; }
            var isBlr = ((branchInsn >>> 21) & 1) === 1;
            for (var back = 1; back <= 8; back++) {
                var adrpAddr = branchAddr - back * 4;
                var adrpInfo = decodeAdrpInsn(adrpAddr);
                if (!adrpInfo) continue;
                var gotSlot = resolveGotSlotAddress(adrpAddr, adrpInfo, branchAddr);
                if (gotSlot !== null && gotSlotMap[gotSlot] && !gotSlotMap[gotSlot].seen[adrpAddr]) {
                    gotSlotMap[gotSlot].seen[adrpAddr] = true;
                    if (isBlr) gotSlotMap[gotSlot].inlines.push(adrpAddr);
                    else gotSlotMap[gotSlot].stubs.push(adrpAddr);
                }
                break; // Inspect only the nearest adrp before branchAddr
            }
        }
    }

    var getCipherKeyLength = new NativeFunction(cryptoModule.getExportByName('EVP_CIPHER_key_length'), 'int', ['pointer']);
    var getCipherIvLength  = new NativeFunction(cryptoModule.getExportByName('EVP_CIPHER_iv_length'),  'int', ['pointer']);
    var cipherCtxCache = {};
    var hookedCount = 0;

    function recordEvpKeyUsage(op, keyHex, ivHex, keyLen, ivLen) {
        if (ivLen !== 12 || (keyLen !== 16 && keyLen !== 24 && keyLen !== 32) || !keyHex || !ivHex) return;
        var stats = evpKeyStats[keyHex];
        if (stats && stats.flagged) return;
        if (!stats) { stats = { ivs: {}, useCount: 0, flagged: false }; evpKeyStats[keyHex] = stats; }
        stats.useCount++;
        stats.ivs[ivHex] = true;
        var distinctIvCount = Object.keys(stats.ivs).length;
        if (distinctIvCount >= CONFIG.minDistinctIvs) {
            stats.flagged = true;
            logLine('[BACKUP-KEY] ' + formatTimestamp() + ' ' + op + ' keylen=' + keyLen + ' key=' + keyHex
                + ' (' + stats.useCount + ' calls / ' + distinctIvCount + ' distinct IVs)');
        } else if (stats.useCount <= 6) {
            logLine('[.] ' + formatTimestamp() + ' ' + op + ' keylen=' + keyLen + ' key=' + keyHex + ' iv=' + ivHex);
        }
    }

    var moduleBase = ptrToInt(bizModule.base);
    Object.keys(gotSlotMap).forEach(function (slotKey) {
        var slotInfo = gotSlotMap[slotKey];
        // Hook both shared stubs and inline -fno-plt blr sites (some builds have unused stubs alongside active inline calls).
        var targets = slotInfo.stubs.concat(slotInfo.inlines).slice(0, 32);
        if (targets.length === 0) return;
        for (var j = 0; j < targets.length; j++) {
            try {
                Interceptor.attach(intToPtr(targets[j]), {
                    onEnter: function (args) {
                        var ctxKey = args[0].toString();
                        var cipherPtr = args[1];
                        if (!cipherPtr.isNull()) {
                            try {
                                cipherCtxCache[ctxKey] = {
                                    keyLen: getCipherKeyLength(cipherPtr),
                                    ivLen:  getCipherIvLength(cipherPtr),
                                };
                            } catch (e) {}
                            if (args[3].isNull()) return;
                        }
                        var cached = cipherCtxCache[ctxKey];
                        if (!cached) return;
                        recordEvpKeyUsage(slotInfo.op, readHexBytes(args[3], cached.keyLen),
                            readHexBytes(args[4], cached.ivLen), cached.keyLen, cached.ivLen);
                    }
                });
                hookedCount++;
            } catch (e) { logLine('[-] [A] hook ' + slotInfo.name + ' failed: ' + e); }
        }
        logLine('[+] [A] ' + slotInfo.name + ' hooked ' + targets.length + ' site(s) (stubs='
            + slotInfo.stubs.length + ', inlines=' + slotInfo.inlines.length + ') @ +0x'
            + (targets[0] - moduleBase).toString(16));
    });

    return hookedCount > 0;
}

// ---------------- [B+E] Bridge / GetEncKey Hooks & Sync Harvest ----------------
var harvestState = {
    bridgeFuncAddr: null,
    managerSelfPtr: null,
    completed:      false,
    batchThreadId:  null,
};

function parseHarvestKeyIds() {
    var raw = CONFIG.harvestKeyIds;
    var items = Array.isArray(raw) ? raw : (typeof raw === 'string' ? [raw] : []);
    var ids = [], seen = {};
    for (var i = 0; i < items.length; i++) {
        var item = items[i];
        if (typeof item === 'number' && item > 0 && item <= 0xFFFFFFFF && !seen[item]) {
            seen[item] = true;
            ids.push(item);
        } else if (typeof item === 'string') {
            var rangeMatch = /^(\d+)-(\d+)$/.exec(item.trim());
            if (rangeMatch) {
                var startId = parseInt(rangeMatch[1], 10);
                var endId   = parseInt(rangeMatch[2], 10);
                for (var id = startId; id <= endId && ids.length < 4096; id++) {
                    if (id > 0 && !seen[id]) { seen[id] = true; ids.push(id); }
                }
            } else if (/^\d+$/.test(item.trim())) {
                var singleId = parseInt(item.trim(), 10);
                if (singleId > 0 && !seen[singleId]) { seen[singleId] = true; ids.push(singleId); }
            }
        }
    }
    return ids;
}

function harvestPendingKeyIds() {
    if (!CONFIG.enableBatchHarvest || harvestState.completed || !harvestState.managerSelfPtr || !harvestState.bridgeFuncAddr) {
        return;
    }
    harvestState.completed = true;
    var ids = parseHarvestKeyIds();
    if (ids.length === 0) return;

    logLine('[E] harvesting ' + ids.length + ' key_id(s)');
    var callBridge = new NativeFunction(intToPtr(harvestState.bridgeFuncAddr), 'void', ['pointer', 'pointer', 'uint64']);
    var sretBuffer = Memory.alloc(64);
    harvestState.batchThreadId = Process.getCurrentThreadId();
    try {
        for (var i = 0; i < ids.length; i++) {
            var keyId = ids[i];
            if (harvestedKeysById[keyId]) continue;
            try {
                sretBuffer.writeByteArray(new Uint8Array(64));
                callBridge(sretBuffer, harvestState.managerSelfPtr, keyId); // ABI: x0=buf, x1=self, x2=key_id
                var keyInfo = readAesKeyString(sretBuffer);
                if (keyInfo) {
                    harvestedKeysById[keyId] = keyInfo.key;
                    logKey(keyId, keyInfo.key);
                }
            } catch (e) { logLine('[HARVEST?] key_id=' + keyId + ' skipped: ' + e); }
        }
    } finally {
        harvestState.batchThreadId = null;
    }
    logLine('[E] harvest done, total ' + Object.keys(harvestedKeysById).length + ' key_id(s)');
}

function locateFunctionByAnchor(stringRanges, execRanges, anchorText, prologueSig, requirePrologueSig) {
    var strAddr = findStringAddress(stringRanges, anchorText);
    if (!strAddr) return null;
    var xrefs = findStringXrefs(execRanges, strAddr, 8);
    for (var i = 0; i < xrefs.length; i++) {
        var funcAddr = findFunctionStart(xrefs[i].refAddr, xrefs[i].segmentBase, 0x4000, prologueSig, requirePrologueSig);
        if (funcAddr) return funcAddr;
    }
    return null;
}

function installBridgeHooks(bizModule, execRanges) {
    var moduleBase = ptrToInt(bizModule.base);
    var roRanges = [];
    try { roRanges = bizModule.enumerateRanges('r--'); } catch (e) {}
    var stringRanges = roRanges.concat(execRanges);

    var matchedAnchor = CONFIG.bridgePrimaryAnchor;
    var bridgeAddr = locateFunctionByAnchor(stringRanges, execRanges, CONFIG.bridgePrimaryAnchor, CONFIG.bridgePrologueSig, false);
    for (var i = 0; !bridgeAddr && i < CONFIG.bridgeFallbackAnchors.length; i++) {
        // Fallback anchors must strictly match the verified prologue signature.
        matchedAnchor = CONFIG.bridgeFallbackAnchors[i];
        bridgeAddr = locateFunctionByAnchor(stringRanges, execRanges, matchedAnchor, CONFIG.bridgePrologueSig, true);
    }
    if (!bridgeAddr) { logLine('[-] [B] failed to locate bridge function'); return; }

    harvestState.bridgeFuncAddr = bridgeAddr;
    logLine('[+] [B] bridge @ 0x' + bridgeAddr.toString(16) + ' (+0x' + (bridgeAddr - moduleBase).toString(16)
        + ', anchor="' + matchedAnchor + '")');

    Interceptor.attach(intToPtr(bridgeAddr), {
        onEnter: function () {
            if (harvestState.batchThreadId === this.threadId) return;
            this.x0 = this.context.x0;
            this.x8 = this.context.x8;
            this.keyId = 0;
            try { this.keyId = ptrToInt(this.context.x2); } catch (e) {}
            if (!harvestState.managerSelfPtr) logLine('[+] [E] captured self = ' + this.context.x1);
            harvestState.managerSelfPtr = this.context.x1;
        },
        onLeave: function (retval) {
            if (harvestState.batchThreadId === this.threadId) return;
            var keyInfo = readAesKeyString(this.x0) || readAesKeyString(this.x8) || readAesKeyString(retval);
            if (keyInfo && this.keyId > 0) {
                if (!harvestedKeysById[this.keyId]) {
                    harvestedKeysById[this.keyId] = keyInfo.key;
                    logKey(this.keyId, keyInfo.key);
                }
            } else {
                logLine('[RESTORE-BRIDGE?] ' + formatTimestamp() + ' key_id=' + this.keyId + ' key=<unreadable>');
            }
            harvestPendingKeyIds();
        }
    });

    var getEncKeyAddr = locateFunctionByAnchor(stringRanges, execRanges, CONFIG.getEncKeyAnchor, CONFIG.getEncKeyPrologueSig, false);
    if (getEncKeyAddr) {
        logLine('[+] [B] GetEncKey @ 0x' + getEncKeyAddr.toString(16) + ' (+0x' + (getEncKeyAddr - moduleBase).toString(16) + ')');
        Interceptor.attach(intToPtr(getEncKeyAddr), {
            onEnter: function () { this.x0 = this.context.x0; this.x8 = this.context.x8; },
            onLeave: function (retval) {
                // GetEncKey returns struct { uint64_t key_id (+0); std::string key (+8); ... } via sret (x8 or x0).
                var sretCandidates = [this.x8, this.x0];
                for (var i = 0; i < sretCandidates.length; i++) {
                    var sret = sretCandidates[i];
                    if (!sret || sret.isNull()) continue;
                    try {
                        var structKey = readAesKeyString(sret.add(8));
                        if (structKey) {
                            var kid = sret.readU64().toNumber();
                            if (kid > 0 && kid <= 0xFFFFFFFF) {
                                if (!harvestedKeysById[kid]) {
                                    harvestedKeysById[kid] = structKey.key;
                                    logKey(kid, structKey.key);
                                }
                            } else {
                                logLine('[BACKUP-GETENCKEY] ' + formatTimestamp() + ' key=' + structKey.key + ' keylen=' + structKey.len);
                            }
                            return;
                        }
                    } catch (e) {}
                }
                var keyInfo = readAesKeyString(this.x0) || readAesKeyString(this.x8) || readAesKeyString(retval);
                logLine(keyInfo ? '[BACKUP-GETENCKEY] ' + formatTimestamp() + ' key=' + keyInfo.key + ' keylen=' + keyInfo.len
                                : '[BACKUP-GETENCKEY] ' + formatTimestamp() + ' key=<unreadable>');
            }
        });
    }
}

// ---------------- Entry Point ----------------
logLine('[*] backup key extractor started ' + formatTimestamp());

(function waitForBizModule() {
    var bizModule = Process.findModuleByName('libaff_biz.so');
    if (!bizModule) {
        setTimeout(waitForBizModule, 500);
        return;
    }
    var execRanges = [];
    try { execRanges = bizModule.enumerateRanges('r-x'); } catch (e) {}
    if (CONFIG.enableBridgeHook) installBridgeHooks(bizModule, execRanges);
    if (CONFIG.enableEvpHook) installScopedEvpHooks(bizModule, execRanges);
    logLine('[*] ready: trigger backup/restore and check console output');
})();
