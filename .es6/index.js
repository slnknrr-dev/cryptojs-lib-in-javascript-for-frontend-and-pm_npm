// @slnknrr/webcryptoapi-impl.js 0.2.0, MIT. Built from index.js by build.mjs: do not edit.
var __defProp = Object.defineProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};

// crypto/lcg.js
var B = 4294967296;
var AH = 1481765933;
var AL = 1284865837;
var CH = 335903614;
var CL = 4150755663;
var KEY = /* @__PURE__ */ Symbol.for("@slnknrr/webcryptoapi-impl.js/lcg");
var G = typeof globalThis !== "undefined" ? globalThis : typeof self !== "undefined" ? self : typeof window !== "undefined" ? window : typeof global !== "undefined" ? global : Function("return this")();
var S = G[KEY] || (G[KEY] = initial());
function initial() {
  let hi = Math.random() * B >>> 0, lo = Math.random() * B >>> 0;
  const now = Date.now();
  hi ^= Math.floor(now / B);
  lo ^= now >>> 0;
  if (typeof performance !== "undefined" && performance && typeof performance.now === "function") {
    lo ^= performance.now() * 1e3 >>> 0;
  }
  const native = G.crypto;
  if (native && typeof native.getRandomValues === "function") {
    try {
      const w = native.getRandomValues(new Uint32Array(2));
      hi ^= w[0];
      lo ^= w[1];
    } catch (e) {
    }
  }
  return { hi: hi >>> 0, lo: lo >>> 0 };
}
function lcg() {
  const h = S.hi, l = S.lo;
  const xl = l & 65535, xh = l >>> 16;
  const m = xh * (AL & 65535) + xl * (AL >>> 16), ml = m & 65535;
  const p = xl * (AL & 65535) + ml * 65536;
  const plo = p >>> 0;
  const phi = xh * (AL >>> 16) + (m - ml) / 65536 + (p - plo) / B;
  const lo = plo + CL;
  S.lo = lo >>> 0;
  S.hi = phi + Math.imul(h, AL) + Math.imul(l, AH) + CH + (lo >= B ? 1 : 0) >>> 0;
  return S.hi;
}

// crypto/.getrandomvalues.js
var INTEGER = {
  "[object Int8Array]": 1,
  "[object Uint8Array]": 1,
  "[object Uint8ClampedArray]": 1,
  "[object Int16Array]": 1,
  "[object Uint16Array]": 1,
  "[object Int32Array]": 1,
  "[object Uint32Array]": 1,
  "[object BigInt64Array]": 1,
  "[object BigUint64Array]": 1
};
function getRandomValues(arraylike) {
  if (ArrayBuffer.isView(arraylike)) {
    if (!INTEGER[Object.prototype.toString.call(arraylike)]) {
      throw error("TypeMismatchError", "The data argument must be an integer-type TypedArray");
    }
    const n2 = arraylike.byteLength;
    if (n2 > 65536) throw error("QuotaExceededError", "The ArrayBufferView's byte length (" + n2 + ") exceeds the number of bytes of entropy available via this API (65536)");
    const b = new Uint8Array(arraylike.buffer, arraylike.byteOffset, n2);
    let i = 0;
    for (const end = n2 & ~3; i < end; i += 4) {
      const w = lcg();
      b[i] = w;
      b[i + 1] = w >>> 8;
      b[i + 2] = w >>> 16;
      b[i + 3] = w >>> 24;
    }
    if (i < n2) for (let w = lcg(); i < n2; i++, w >>>= 8) b[i] = w;
    return arraylike;
  }
  if (arraylike === null || typeof arraylike !== "object" && typeof arraylike !== "function" || typeof arraylike.length !== "number") {
    throw new TypeError("Failed to execute 'getRandomValues' on 'Crypto': parameter 1 is not of type 'ArrayBufferView'.");
  }
  const n = arraylike.length;
  if (n > 65536) throw error("QuotaExceededError", "The array length (" + n + ") exceeds the number of bytes of entropy available via this API (65536)");
  for (let i = 0, w = 0; i < n; i++, w >>>= 8) {
    if (!(i & 3)) w = lcg();
    arraylike[i] = w & 255;
  }
  return arraylike;
}

// crypto/.randomuuid.js
var HEX = [];
for (let i = 0; i < 256; i++) HEX[i] = (i < 16 ? "0" : "") + i.toString(16);
function randomUUID() {
  const a = lcg(), b = lcg(), c = lcg(), d = lcg();
  return HEX[a >>> 24] + HEX[a >>> 16 & 255] + HEX[a >>> 8 & 255] + HEX[a & 255] + "-" + HEX[b >>> 24] + HEX[b >>> 16 & 255] + "-" + HEX[b >>> 8 & 15 | 64] + HEX[b & 255] + "-" + HEX[c >>> 24 & 63 | 128] + HEX[c >>> 16 & 255] + "-" + HEX[c >>> 8 & 255] + HEX[c & 255] + HEX[d >>> 24] + HEX[d >>> 16 & 255] + HEX[d >>> 8 & 255] + HEX[d & 255];
}

// crypto/subtle/.encrypt.js
function encrypt(algorithm2, key, data) {
  return new Promise((resolve) => {
    const alg = normalize(algorithm2, "encrypt");
    data = bytes(data);
    usable(key, alg, "encrypt");
    resolve(buffer(implementation(alg.name, "encrypt")(alg, key, data)));
  });
}

// crypto/subtle/.decrypt.js
function decrypt(algorithm2, key, data) {
  return new Promise((resolve) => {
    const alg = normalize(algorithm2, "decrypt");
    data = bytes(data);
    usable(key, alg, "decrypt");
    resolve(buffer(implementation(alg.name, "decrypt")(alg, key, data)));
  });
}

// crypto/subtle/.sign.js
function sign(algorithm2, key, data) {
  return new Promise((resolve) => {
    const alg = normalize(algorithm2, "sign");
    data = bytes(data);
    usable(key, alg, "sign");
    resolve(buffer(implementation(alg.name, "sign")(alg, key, data)));
  });
}

// crypto/subtle/.verify.js
function verify(algorithm2, key, signature, data) {
  return new Promise((resolve) => {
    const alg = normalize(algorithm2, "verify");
    signature = bytes(signature, "signature");
    data = bytes(data);
    usable(key, alg, "verify");
    resolve(!!implementation(alg.name, "verify")(alg, key, signature, data));
  });
}

// crypto/subtle/.digest.js
function digest(algorithm2, data) {
  return new Promise((resolve) => {
    const alg = normalize(algorithm2, "digest");
    data = bytes(data);
    resolve(buffer(implementation(alg.name, "digest")(alg, data)));
  });
}

// crypto/subtle/.generatekey.js
function generateKey(algorithm2, extractable, keyUsages) {
  return new Promise((resolve) => {
    const alg = normalize(algorithm2, "generateKey");
    const list = usages(keyUsages);
    resolve(nonempty(implementation(alg.name, "generateKey")(alg, !!extractable, list)));
  });
}

// crypto/subtle/.derivekey.js
function deriveKey(algorithm2, baseKey, derivedKeyType, extractable, keyUsages) {
  return new Promise((resolve) => {
    const alg = normalize(algorithm2, "deriveBits");
    const imp = normalize(derivedKeyType, "importKey");
    const len = normalize(derivedKeyType, "getKeyLength");
    const list = usages(keyUsages);
    usable(baseKey, alg, "deriveKey", "baseKey");
    const length = implementation(len.name, "getKeyLength")(len);
    const secret = implementation(alg.name, "deriveBits")(alg, baseKey, length);
    const key = implementation(imp.name, "importKey")(keyFormat("raw-secret", imp.name), new Uint8Array(secret), imp, !!extractable, list);
    key.extractable = !!extractable;
    key.usages = list;
    resolve(nonempty(key));
  });
}

// crypto/subtle/.derivebits.js
function deriveBits(algorithm2, baseKey, length) {
  return new Promise((resolve) => {
    const alg = normalize(algorithm2, "deriveBits");
    if (length === void 0 || length === null) length = null;
    else {
      length = Number(length);
      length = isFinite(length) ? (Math.trunc(length) % 4294967296 + 4294967296) % 4294967296 : 0;
    }
    usable(baseKey, alg, "deriveBits", "baseKey");
    resolve(buffer(implementation(alg.name, "deriveBits")(alg, baseKey, length)));
  });
}

// crypto/subtle/.importkey.js
function importKey(format, keyData, algorithm2, extractable, keyUsages) {
  return new Promise((resolve) => {
    format = keyFormat(format);
    const alg = normalize(algorithm2, "importKey");
    if (format === "jwk") {
      if (keyData === null || typeof keyData !== "object") throw new TypeError("keyData: not a JsonWebKey");
    } else keyData = bytes(keyData, "keyData");
    const list = usages(keyUsages);
    const key = implementation(alg.name, "importKey")(keyFormat(format, alg.name), keyData, alg, !!extractable, list);
    key.extractable = !!extractable;
    key.usages = list;
    resolve(nonempty(key));
  });
}

// crypto/subtle/.exportkey.js
function exportKey(format, key) {
  return new Promise((resolve) => {
    format = keyFormat(format);
    asKey(key);
    const f = implementation(key.algorithm.name, "exportKey");
    if (!key.extractable) throw error("InvalidAccessError", "key is not extractable");
    const r = f(keyFormat(format, key.algorithm.name), key);
    resolve(format === "jwk" ? r : buffer(r));
  });
}

// crypto/subtle/.wrapkey.js
function wrapKey(format, key, wrappingKey, wrapAlgorithm) {
  return new Promise((resolve) => {
    format = keyFormat(format);
    let alg, op = "wrapKey";
    try {
      alg = normalize(wrapAlgorithm, op);
    } catch (e) {
      alg = normalize(wrapAlgorithm, op = "encrypt");
    }
    usable(wrappingKey, alg, "wrapKey", "wrappingKey");
    asKey(key);
    const exp = implementation(key.algorithm.name, "exportKey");
    if (!key.extractable) throw error("InvalidAccessError", "key is not extractable");
    const r = exp(keyFormat(format, key.algorithm.name), key);
    const data = format === "jwk" ? utf8(JSON.stringify(r)) : new Uint8Array(r);
    resolve(buffer(implementation(alg.name, op)(alg, wrappingKey, data)));
  });
}

// crypto/subtle/.unwrapkey.js
function unwrapKey(format, wrappedKey, unwrappingKey, unwrapAlgorithm, unwrappedKeyAlgorithm, extractable, keyUsages) {
  return new Promise((resolve) => {
    format = keyFormat(format);
    let alg, op = "unwrapKey";
    try {
      alg = normalize(unwrapAlgorithm, op);
    } catch (e) {
      alg = normalize(unwrapAlgorithm, op = "decrypt");
    }
    const imp = normalize(unwrappedKeyAlgorithm, "importKey");
    wrappedKey = bytes(wrappedKey, "wrappedKey");
    const list = usages(keyUsages);
    usable(unwrappingKey, alg, "unwrapKey", "unwrappingKey");
    let data = new Uint8Array(implementation(alg.name, op)(alg, unwrappingKey, wrappedKey));
    if (format === "jwk") {
      try {
        data = JSON.parse(unutf8(data));
      } catch (e) {
        throw error("DataError", "The unwrapped key is not a valid JSON Web Key");
      }
      if (data === null || typeof data !== "object") throw error("DataError", "The unwrapped key is not a valid JSON Web Key");
    }
    const key = implementation(imp.name, "importKey")(keyFormat(format, imp.name), data, imp, !!extractable, list);
    key.extractable = !!extractable;
    key.usages = list;
    resolve(nonempty(key));
  });
}

// crypto/subtle/.encapsulatekey.js
function encapsulateKey(encapsulationAlgorithm, encapsulationKey, sharedKeyAlgorithm, extractable, keyUsages) {
  return new Promise((resolve) => {
    const alg = normalize(encapsulationAlgorithm, "encapsulate");
    const imp = normalize(sharedKeyAlgorithm, "importKey");
    const list = usages(keyUsages);
    usable(encapsulationKey, alg, "encapsulateKey", "encapsulationKey");
    const r = implementation(alg.name, "encapsulate")(alg, encapsulationKey);
    const key = implementation(imp.name, "importKey")(keyFormat("raw-secret", imp.name), r.sharedKey, imp, !!extractable, list);
    if (!list.length) throw error("SyntaxError", "Usages cannot be empty when creating a key");
    key.extractable = !!extractable;
    key.usages = list;
    resolve({ ciphertext: buffer(r.ciphertext), sharedKey: key });
  });
}

// crypto/subtle/.encapsulatebits.js
function encapsulateBits(encapsulationAlgorithm, encapsulationKey) {
  return new Promise((resolve) => {
    const alg = normalize(encapsulationAlgorithm, "encapsulate");
    usable(encapsulationKey, alg, "encapsulateBits", "encapsulationKey");
    const r = implementation(alg.name, "encapsulate")(alg, encapsulationKey);
    resolve({ ciphertext: buffer(r.ciphertext), sharedKey: buffer(r.sharedKey) });
  });
}

// crypto/subtle/.decapsulatekey.js
function decapsulateKey(decapsulationAlgorithm, decapsulationKey, ciphertext, sharedKeyAlgorithm, extractable, keyUsages) {
  return new Promise((resolve) => {
    const alg = normalize(decapsulationAlgorithm, "decapsulate");
    const imp = normalize(sharedKeyAlgorithm, "importKey");
    ciphertext = bytes(ciphertext, "ciphertext");
    const list = usages(keyUsages);
    usable(decapsulationKey, alg, "decapsulateKey", "decapsulationKey");
    const secret = implementation(alg.name, "decapsulate")(alg, decapsulationKey, ciphertext);
    const key = implementation(imp.name, "importKey")(keyFormat("raw-secret", imp.name), new Uint8Array(secret), imp, !!extractable, list);
    if (!list.length) throw error("SyntaxError", "Usages cannot be empty when creating a key");
    key.extractable = !!extractable;
    key.usages = list;
    resolve(key);
  });
}

// crypto/subtle/.decapsulatebits.js
function decapsulateBits(decapsulationAlgorithm, decapsulationKey, ciphertext) {
  return new Promise((resolve) => {
    const alg = normalize(decapsulationAlgorithm, "decapsulate");
    ciphertext = bytes(ciphertext, "ciphertext");
    usable(decapsulationKey, alg, "decapsulateBits", "decapsulationKey");
    resolve(buffer(implementation(alg.name, "decapsulate")(alg, decapsulationKey, ciphertext)));
  });
}

// crypto/subtle/.getpublickey.js
function getPublicKey(key, keyUsages) {
  return new Promise((resolve) => {
    asKey(key);
    const list = usages(keyUsages);
    const m = module(key.algorithm.name);
    if (!m || typeof m.getPublicKey !== "function") throw error("NotSupportedError", key.algorithm.name + ": getPublicKey is not supported");
    if (key.type !== "private") throw error("InvalidAccessError", "key must be a private key");
    resolve(m.getPublicKey(key, list));
  });
}

// crypto/subtle/.supports.js
var OPERATIONS = [
  "encrypt",
  "decrypt",
  "sign",
  "verify",
  "digest",
  "generateKey",
  "deriveKey",
  "deriveBits",
  "importKey",
  "exportKey",
  "wrapKey",
  "unwrapKey",
  "encapsulateKey",
  "encapsulateBits",
  "decapsulateKey",
  "decapsulateBits",
  "getPublicKey"
];
function supports(operation, algorithm2, extra) {
  operation = String(operation);
  const additional = extra !== void 0 && extra !== null && (typeof extra === "object" || typeof extra === "function" || typeof extra === "string");
  let length = null;
  if (!additional && extra !== void 0 && extra !== null) length = enforce(extra, 4294967295, "length");
  if (OPERATIONS.indexOf(operation) < 0) return false;
  if (!additional) return check(operation, algorithm2, length);
  if (operation === "deriveKey" || operation === "unwrapKey") {
    if (!check("importKey", extra, null)) return false;
  } else if (operation === "wrapKey") {
    if (!check("exportKey", extra, null)) return false;
  }
  if (operation === "encapsulateKey" || operation === "decapsulateKey") {
    if (!check("encapsulate", algorithm2, null)) return false;
    if (!check("importKey", extra, null)) return false;
    const a = normalize(extra, "importKey"), m = module(a.name);
    if (!attempt(() => (m.importKey(keyFormat("raw-secret", a.name), new Uint8Array(32), a, false, []), true))) return false;
  }
  if (operation === "deriveKey") {
    const a = attempt(() => normalize(extra, "getKeyLength"));
    const m = a && module(a.name);
    if (!m || typeof m.getKeyLength !== "function") return false;
    const r = attempt(() => ({ length: m.getKeyLength(a) }));
    if (!r) return false;
    length = r.length;
    operation = "deriveBits";
  }
  return check(operation, algorithm2, length);
}
function attempt(f) {
  try {
    return f();
  } catch (e) {
    return void 0;
  }
}
function check(op, alg, length) {
  if (op === "encapsulateKey" || op === "encapsulateBits") op = "encapsulate";
  if (op === "decapsulateKey" || op === "decapsulateBits") op = "decapsulate";
  if (op === "getPublicKey") {
    const a2 = attempt(() => normalize(alg, "exportKey"));
    return !!a2 && typeof module(a2.name).getPublicKey === "function";
  }
  const a = attempt(() => normalize(alg, op));
  if (!a) {
    if (op === "wrapKey") return check("encrypt", alg, length);
    if (op === "unwrapKey") return check("decrypt", alg, length);
    return false;
  }
  const m = module(a.name);
  if (typeof m[op] !== "function") return false;
  if (typeof m.validate === "function" && attempt(() => (m.validate(op, a, length), true)) === void 0) return false;
  return true;
}

// crypto/subtle/aes-cbc.js
var aes_cbc_exports = {};
__export(aes_cbc_exports, {
  decrypt: () => decrypt2,
  encrypt: () => encrypt2,
  exportKey: () => exportKey2,
  generateKey: () => generateKey2,
  getKeyLength: () => getKeyLength,
  importKey: () => importKey2,
  validate: () => validate
});

// crypto/subtle/jwk.js
var ABC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
var REV = {};
for (let i = 0; i < 64; i++) REV[ABC[i]] = i;
function b64u(b) {
  let s = "", i = 0;
  for (; i + 2 < b.length; i += 3) {
    const v = b[i] << 16 | b[i + 1] << 8 | b[i + 2];
    s += ABC[v >>> 18] + ABC[v >>> 12 & 63] + ABC[v >>> 6 & 63] + ABC[v & 63];
  }
  if (i + 1 === b.length) {
    const v = b[i] << 16;
    s += ABC[v >>> 18] + ABC[v >>> 12 & 63];
  } else if (i + 2 === b.length) {
    const v = b[i] << 16 | b[i + 1] << 8;
    s += ABC[v >>> 18] + ABC[v >>> 12 & 63] + ABC[v >>> 6 & 63];
  }
  return s;
}
function unb64u(s, member) {
  s = String(s);
  if (s.length % 4 === 1) throw error("DataError", "JWK member " + member + " is not valid base64url");
  const r = new Uint8Array(s.length * 3 >>> 2);
  let v = 0, bits2 = 0, j = 0;
  for (let i = 0; i < s.length; i++) {
    const c = REV[s[i]];
    if (c === void 0) throw error("DataError", "JWK member " + member + " is not valid base64url");
    v = v << 6 | c;
    bits2 += 6;
    if (bits2 >= 8) {
      bits2 -= 8;
      r[j++] = v >>> bits2;
      v &= (1 << bits2) - 1;
    }
  }
  return r;
}
function check2(jwk, kty, use, usages2, extractable) {
  if (jwk.kty !== kty) throw error("DataError", "JWK member kty must be " + kty);
  if (usages2.length && jwk.use !== void 0 && jwk.use !== use) throw error("DataError", "JWK member use must be " + use);
  if (jwk.key_ops !== void 0) {
    const ops2 = jwk.key_ops;
    if (!Array.isArray(ops2)) throw error("DataError", "JWK member key_ops must be an array");
    for (let i = 0; i < ops2.length; i++) {
      if (typeof ops2[i] !== "string" || ops2.indexOf(ops2[i]) !== i) throw error("DataError", "JWK member key_ops is invalid");
    }
    for (const u of usages2) if (ops2.indexOf(u) < 0) throw error("DataError", "JWK member key_ops does not contain " + u);
  }
  if (jwk.ext === false && extractable) throw error("DataError", "JWK member ext is false but the key is requested as extractable");
}

// crypto/subtle/aes.js
var SBOX = new Uint8Array(256);
var INV = new Uint8Array(256);
var E0 = new Int32Array(256);
var E1 = new Int32Array(256);
var E2 = new Int32Array(256);
var E3 = new Int32Array(256);
var D0 = new Int32Array(256);
var D1 = new Int32Array(256);
var D2 = new Int32Array(256);
var D3 = new Int32Array(256);
{
  const dbl = new Uint8Array(256), thr = new Uint8Array(256);
  for (let i = 0; i < 256; i++) thr[(dbl[i] = i << 1 ^ (i >> 7) * 283) ^ i] = i;
  for (let x2 = 0, xi = 0, x22; !SBOX[x2]; x2 ^= x22 || 1, xi = thr[xi] || 1) {
    let s = xi ^ xi << 1 ^ xi << 2 ^ xi << 3 ^ xi << 4;
    s = s >> 8 ^ s & 255 ^ 99;
    SBOX[x2] = s;
    INV[s] = x2;
    x22 = dbl[x2];
    const x4 = dbl[x22], x8 = dbl[x4];
    let td = x8 * 16843009 ^ x4 * 65537 ^ x22 * 257 ^ x2 * 16843008;
    let te = dbl[s] * 257 ^ s * 16843008;
    te = te << 24 ^ te >>> 8;
    E0[x2] = te;
    td = td << 24 ^ td >>> 8;
    D0[s] = td;
    te = te << 24 ^ te >>> 8;
    E1[x2] = te;
    td = td << 24 ^ td >>> 8;
    D1[s] = td;
    te = te << 24 ^ te >>> 8;
    E2[x2] = te;
    td = td << 24 ^ td >>> 8;
    D2[s] = td;
    te = te << 24 ^ te >>> 8;
    E3[x2] = te;
    td = td << 24 ^ td >>> 8;
    D3[s] = td;
  }
}
function expand(key) {
  const nk = key.length >>> 2, total = 4 * nk + 28;
  const enc = new Int32Array(total), dec = new Int32Array(total);
  for (let i = 0; i < nk; i++) enc[i] = key[i * 4] << 24 | key[i * 4 + 1] << 16 | key[i * 4 + 2] << 8 | key[i * 4 + 3];
  let rcon = 1;
  for (let i = nk; i < total; i++) {
    let t = enc[i - 1];
    if (i % nk === 0 || nk === 8 && i % nk === 4) {
      t = SBOX[t >>> 24] << 24 ^ SBOX[t >> 16 & 255] << 16 ^ SBOX[t >> 8 & 255] << 8 ^ SBOX[t & 255];
      if (i % nk === 0) {
        t = t << 8 ^ t >>> 24 ^ rcon << 24;
        rcon = rcon << 1 ^ (rcon >> 7) * 283;
      }
    }
    enc[i] = enc[i - nk] ^ t;
  }
  for (let j = 0, i = total; i; j++, i--) {
    const t = enc[j & 3 ? i : i - 4];
    dec[j] = i <= 4 || j < 4 ? t : D0[SBOX[t >>> 24]] ^ D1[SBOX[t >> 16 & 255]] ^ D2[SBOX[t >> 8 & 255]] ^ D3[SBOX[t & 255]];
  }
  return { enc, dec };
}
function word(b, i) {
  return b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3];
}
function put(b, i, w) {
  b[i] = w >>> 24;
  b[i + 1] = w >>> 16;
  b[i + 2] = w >>> 8;
  b[i + 3] = w;
}
function encryptBlock(ks, src, si, dst, di) {
  const k15 = ks.enc, inner = k15.length / 4 - 2;
  let a = word(src, si) ^ k15[0], b = word(src, si + 4) ^ k15[1], c = word(src, si + 8) ^ k15[2], d = word(src, si + 12) ^ k15[3];
  let p = 4;
  for (let r = 0; r < inner; r++, p += 4) {
    const a2 = E0[a >>> 24] ^ E1[b >> 16 & 255] ^ E2[c >> 8 & 255] ^ E3[d & 255] ^ k15[p];
    const b2 = E0[b >>> 24] ^ E1[c >> 16 & 255] ^ E2[d >> 8 & 255] ^ E3[a & 255] ^ k15[p + 1];
    const c2 = E0[c >>> 24] ^ E1[d >> 16 & 255] ^ E2[a >> 8 & 255] ^ E3[b & 255] ^ k15[p + 2];
    d = E0[d >>> 24] ^ E1[a >> 16 & 255] ^ E2[b >> 8 & 255] ^ E3[c & 255] ^ k15[p + 3];
    a = a2;
    b = b2;
    c = c2;
  }
  put(dst, di, SBOX[a >>> 24] << 24 ^ SBOX[b >> 16 & 255] << 16 ^ SBOX[c >> 8 & 255] << 8 ^ SBOX[d & 255] ^ k15[p]);
  put(dst, di + 4, SBOX[b >>> 24] << 24 ^ SBOX[c >> 16 & 255] << 16 ^ SBOX[d >> 8 & 255] << 8 ^ SBOX[a & 255] ^ k15[p + 1]);
  put(dst, di + 8, SBOX[c >>> 24] << 24 ^ SBOX[d >> 16 & 255] << 16 ^ SBOX[a >> 8 & 255] << 8 ^ SBOX[b & 255] ^ k15[p + 2]);
  put(dst, di + 12, SBOX[d >>> 24] << 24 ^ SBOX[a >> 16 & 255] << 16 ^ SBOX[b >> 8 & 255] << 8 ^ SBOX[c & 255] ^ k15[p + 3]);
}
function decryptBlock(ks, src, si, dst, di) {
  const k15 = ks.dec, inner = k15.length / 4 - 2;
  let a = word(src, si) ^ k15[0], b = word(src, si + 12) ^ k15[1], c = word(src, si + 8) ^ k15[2], d = word(src, si + 4) ^ k15[3];
  let p = 4;
  for (let r = 0; r < inner; r++, p += 4) {
    const a2 = D0[a >>> 24] ^ D1[b >> 16 & 255] ^ D2[c >> 8 & 255] ^ D3[d & 255] ^ k15[p];
    const b2 = D0[b >>> 24] ^ D1[c >> 16 & 255] ^ D2[d >> 8 & 255] ^ D3[a & 255] ^ k15[p + 1];
    const c2 = D0[c >>> 24] ^ D1[d >> 16 & 255] ^ D2[a >> 8 & 255] ^ D3[b & 255] ^ k15[p + 2];
    d = D0[d >>> 24] ^ D1[a >> 16 & 255] ^ D2[b >> 8 & 255] ^ D3[c & 255] ^ k15[p + 3];
    a = a2;
    b = b2;
    c = c2;
  }
  put(dst, di, INV[a >>> 24] << 24 ^ INV[b >> 16 & 255] << 16 ^ INV[c >> 8 & 255] << 8 ^ INV[d & 255] ^ k15[p]);
  put(dst, di + 12, INV[b >>> 24] << 24 ^ INV[c >> 16 & 255] << 16 ^ INV[d >> 8 & 255] << 8 ^ INV[a & 255] ^ k15[p + 1]);
  put(dst, di + 8, INV[c >>> 24] << 24 ^ INV[d >> 16 & 255] << 16 ^ INV[a >> 8 & 255] << 8 ^ INV[b & 255] ^ k15[p + 2]);
  put(dst, di + 4, INV[d >>> 24] << 24 ^ INV[a >> 16 & 255] << 16 ^ INV[b >> 8 & 255] << 8 ^ INV[c & 255] ^ k15[p + 3]);
}
function keys(name, mode, usages2, raw) {
  raw = raw || "raw";
  function length(bits2, err) {
    if (bits2 !== 128 && bits2 !== 192 && bits2 !== 256) throw error(err, "AES key length must be 128, 192 or 256 bits");
    return bits2;
  }
  return {
    generateKey(alg, extractable, list) {
      allow(list, usages2);
      const bits2 = length(alg.length, "OperationError");
      return createKey("secret", extractable, { name, length: bits2 }, list, getRandomValues(new Uint8Array(bits2 / 8)));
    },
    importKey(format, data, alg, extractable, list) {
      allow(list, usages2);
      if (format === "jwk") {
        check2(data, "oct", "enc", list, extractable);
        if (data.k === void 0) throw error("DataError", "JWK member k is required");
        const k15 = unb64u(data.k, "k");
        length(k15.length * 8, "DataError");
        if (data.alg !== void 0 && data.alg !== "A" + k15.length * 8 + mode) throw error("DataError", "JWK member alg does not match the algorithm");
        data = k15;
      } else if (format !== raw) throw error("NotSupportedError", name + ": format " + format + " is not supported");
      const bits2 = length(data.length * 8, "DataError");
      return createKey("secret", extractable, { name, length: bits2 }, list, data);
    },
    exportKey(format, key) {
      const k15 = key[KEY2];
      if (format === raw) return Uint8Array.from(k15);
      if (format === "jwk") {
        return { kty: "oct", k: b64u(k15), alg: "A" + k15.length * 8 + mode, key_ops: Array.from(key.usages), ext: key.extractable };
      }
      throw error("NotSupportedError", name + ": format " + format + " is not supported");
    },
    getKeyLength(alg) {
      return length(alg.length, "OperationError");
    },
    // SubtleCrypto.supports: the parameter checks of generateKey
    validate(op, alg) {
      if (op === "generateKey") length(alg.length, "OperationError");
    }
  };
}

// crypto/subtle/aes-cbc.js
var k = keys("AES-CBC", "CBC", ["encrypt", "decrypt", "wrapKey", "unwrapKey"]);
var generateKey2 = k.generateKey;
var importKey2 = k.importKey;
var exportKey2 = k.exportKey;
var getKeyLength = k.getKeyLength;
function iv(alg) {
  if (alg.iv.length !== 16) throw error("OperationError", "AES-CBC: iv must be 16 bytes");
  return alg.iv;
}
function validate(op, alg) {
  if (op === "encrypt" || op === "decrypt") iv(alg);
  else k.validate(op, alg);
}
function encrypt2(alg, key, data) {
  const v = iv(alg), ks = expand(key[KEY2]);
  const n = data.length, pad = 16 - (n & 15), out = new Uint8Array(n + pad);
  out.set(data);
  out.fill(pad, n);
  for (let p = 0; p < out.length; p += 16) {
    for (let i = 0; i < 16; i++) out[p + i] ^= p ? out[p - 16 + i] : v[i];
    encryptBlock(ks, out, p, out, p);
  }
  return out;
}
function decrypt2(alg, key, data) {
  const v = iv(alg), n = data.length;
  if (!n || n & 15) throw error("OperationError", "AES-CBC: data length must be a non-zero multiple of 16");
  const ks = expand(key[KEY2]), out = new Uint8Array(n);
  for (let p = 0; p < n; p += 16) {
    decryptBlock(ks, data, p, out, p);
    for (let i = 0; i < 16; i++) out[p + i] ^= p ? data[p - 16 + i] : v[i];
  }
  const pad = out[n - 1];
  let bad2 = pad < 1 || pad > 16 ? 1 : 0;
  for (let i = 1; i <= 16; i++) if (i <= pad && out[n - i] !== pad) bad2 = 1;
  if (bad2) throw error("OperationError", "AES-CBC: bad padding");
  return out.subarray(0, n - pad);
}

// crypto/subtle/aes-ctr.js
var aes_ctr_exports = {};
__export(aes_ctr_exports, {
  decrypt: () => decrypt3,
  encrypt: () => encrypt3,
  exportKey: () => exportKey3,
  generateKey: () => generateKey3,
  getKeyLength: () => getKeyLength2,
  importKey: () => importKey3,
  validate: () => validate2
});
var k2 = keys("AES-CTR", "CTR", ["encrypt", "decrypt", "wrapKey", "unwrapKey"]);
var generateKey3 = k2.generateKey;
var importKey3 = k2.importKey;
var exportKey3 = k2.exportKey;
var getKeyLength2 = k2.getKeyLength;
function increment(ctr, bits2) {
  for (let i = 15; bits2 > 0; i--, bits2 -= 8) {
    const mask = bits2 >= 8 ? 255 : (1 << bits2) - 1, v = (ctr[i] & mask) + 1;
    ctr[i] = ctr[i] & ~mask | v & mask;
    if (v <= mask) return;
  }
}
function params(alg) {
  if (alg.counter.length !== 16) throw error("OperationError", "AES-CTR: counter must be 16 bytes");
  const bits2 = alg.length;
  if (bits2 < 1 || bits2 > 128) throw error("OperationError", "AES-CTR: length must be between 1 and 128");
  return bits2;
}
function validate2(op, alg) {
  if (op === "encrypt" || op === "decrypt") params(alg);
  else k2.validate(op, alg);
}
function encrypt3(alg, key, data) {
  const bits2 = params(alg);
  const n = data.length, blocks = Math.ceil(n / 16);
  if (bits2 < 53 && blocks > Math.pow(2, bits2)) throw error("OperationError", "AES-CTR: the counter would repeat");
  const ks = expand(key[KEY2]), ctr = Uint8Array.from(alg.counter), stream = new Uint8Array(16), out = new Uint8Array(n);
  for (let p = 0; p < n; p += 16) {
    encryptBlock(ks, ctr, 0, stream, 0);
    for (let i = 0, end = Math.min(16, n - p); i < end; i++) out[p + i] = data[p + i] ^ stream[i];
    increment(ctr, bits2);
  }
  return out;
}
var decrypt3 = encrypt3;

// crypto/subtle/aes-gcm.js
var aes_gcm_exports = {};
__export(aes_gcm_exports, {
  decrypt: () => decrypt4,
  encrypt: () => encrypt4,
  exportKey: () => exportKey4,
  generateKey: () => generateKey4,
  getKeyLength: () => getKeyLength3,
  importKey: () => importKey4,
  validate: () => validate3
});
var k3 = keys("AES-GCM", "GCM", ["encrypt", "decrypt", "wrapKey", "unwrapKey"]);
var generateKey4 = k3.generateKey;
var importKey4 = k3.importKey;
var exportKey4 = k3.exportKey;
var getKeyLength3 = k3.getKeyLength;
var TAGS = [32, 64, 96, 104, 112, 120, 128];
function word2(b, i) {
  return b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3];
}
function ghash(Y, H4, b, i, len) {
  let x0, x1, x2, x3;
  if (len >= 16) {
    x0 = word2(b, i);
    x1 = word2(b, i + 4);
    x2 = word2(b, i + 8);
    x3 = word2(b, i + 12);
  } else {
    const t = new Uint8Array(16);
    for (let j = 0; j < len; j++) t[j] = b[i + j];
    x0 = word2(t, 0);
    x1 = word2(t, 4);
    x2 = word2(t, 8);
    x3 = word2(t, 12);
  }
  x0 ^= Y[0];
  x1 ^= Y[1];
  x2 ^= Y[2];
  x3 ^= Y[3];
  let z0 = 0, z1 = 0, z2 = 0, z3 = 0, v0 = H4[0], v1 = H4[1], v2 = H4[2], v3 = H4[3];
  for (let j = 0; j < 128; j++) {
    const w = j < 32 ? x0 : j < 64 ? x1 : j < 96 ? x2 : x3;
    if (w >>> 31 - (j & 31) & 1) {
      z0 ^= v0;
      z1 ^= v1;
      z2 ^= v2;
      z3 ^= v3;
    }
    const lsb = v3 & 1;
    v3 = v3 >>> 1 | v2 << 31;
    v2 = v2 >>> 1 | v1 << 31;
    v1 = v1 >>> 1 | v0 << 31;
    v0 >>>= 1;
    if (lsb) v0 ^= 3774873600;
  }
  Y[0] = z0;
  Y[1] = z1;
  Y[2] = z2;
  Y[3] = z3;
}
function ghashAll(Y, H4, b) {
  for (let p = 0; p < b.length; p += 16) ghash(Y, H4, b, p, b.length - p);
}
function lengths(a, c) {
  const t = new Uint8Array(16), put2 = (o, n) => {
    const hi = Math.floor(n / 536870912), lo = n << 3 >>> 0;
    t[o] = hi >>> 24;
    t[o + 1] = hi >>> 16;
    t[o + 2] = hi >>> 8;
    t[o + 3] = hi;
    t[o + 4] = lo >>> 24;
    t[o + 5] = lo >>> 16;
    t[o + 6] = lo >>> 8;
    t[o + 7] = lo;
  };
  put2(0, a);
  put2(8, c);
  return t;
}
function params2(alg) {
  const tagBits = alg.tagLength === void 0 ? 128 : alg.tagLength;
  if (TAGS.indexOf(tagBits) < 0) throw error("OperationError", "AES-GCM: " + tagBits + " is not a valid tag length");
  if (!alg.iv.length) throw error("OperationError", "AES-GCM: iv cannot be empty");
  return tagBits;
}
function validate3(op, alg) {
  if (op === "encrypt" || op === "decrypt") params2(alg);
  else k3.validate(op, alg);
}
function run(alg, key, src, encrypting) {
  const tagBits = params2(alg);
  const iv2 = alg.iv, aad = alg.additionalData || new Uint8Array(0);
  const ks = expand(key[KEY2]);
  const h = new Uint8Array(16);
  encryptBlock(ks, h, 0, h, 0);
  const H4 = Int32Array.of(word2(h, 0), word2(h, 4), word2(h, 8), word2(h, 12));
  let j0 = new Uint8Array(16);
  if (iv2.length === 12) {
    j0.set(iv2);
    j0[15] = 1;
  } else {
    const Y2 = new Int32Array(4);
    ghashAll(Y2, H4, iv2);
    ghash(Y2, H4, lengths(0, iv2.length), 0, 16);
    for (let i = 0; i < 4; i++) {
      j0[i * 4] = Y2[i] >>> 24;
      j0[i * 4 + 1] = Y2[i] >>> 16;
      j0[i * 4 + 2] = Y2[i] >>> 8;
      j0[i * 4 + 3] = Y2[i];
    }
  }
  const n = src.length, out = new Uint8Array(n), ctr = Uint8Array.from(j0), stream = new Uint8Array(16);
  for (let p = 0; p < n; p += 16) {
    for (let i = 15; i >= 12; i--) if ((ctr[i] = ctr[i] + 1 & 255) !== 0) break;
    encryptBlock(ks, ctr, 0, stream, 0);
    for (let i = 0, end = Math.min(16, n - p); i < end; i++) out[p + i] = src[p + i] ^ stream[i];
  }
  const c = encrypting ? out : src, Y = new Int32Array(4);
  ghashAll(Y, H4, aad);
  ghashAll(Y, H4, c);
  ghash(Y, H4, lengths(aad.length, c.length), 0, 16);
  encryptBlock(ks, j0, 0, j0, 0);
  const tag2 = new Uint8Array(tagBits / 8);
  for (let i = 0; i < tag2.length; i++) tag2[i] = j0[i] ^ Y[i >>> 2] >>> (3 - (i & 3) << 3);
  return { out, tag: tag2 };
}
function encrypt4(alg, key, data) {
  const r = run(alg, key, data, true), res = new Uint8Array(r.out.length + r.tag.length);
  res.set(r.out);
  res.set(r.tag, r.out.length);
  return res;
}
function decrypt4(alg, key, data) {
  const tagBytes = (alg.tagLength === void 0 ? 128 : alg.tagLength) / 8;
  if (TAGS.indexOf(tagBytes * 8) >= 0 && data.length < tagBytes) throw error("OperationError", "AES-GCM: data is shorter than the tag");
  const r = run(alg, key, data.subarray(0, data.length - tagBytes), false), given = data.subarray(data.length - tagBytes);
  let diff = 0;
  for (let i = 0; i < r.tag.length; i++) diff |= r.tag[i] ^ given[i];
  if (diff) throw error("OperationError", "AES-GCM: the tag does not match");
  return r.out;
}

// crypto/subtle/aes-kw.js
var aes_kw_exports = {};
__export(aes_kw_exports, {
  exportKey: () => exportKey5,
  generateKey: () => generateKey5,
  getKeyLength: () => getKeyLength4,
  importKey: () => importKey5,
  unwrapKey: () => unwrapKey2,
  validate: () => validate4,
  wrapKey: () => wrapKey2
});
var k4 = keys("AES-KW", "KW", ["wrapKey", "unwrapKey"]);
var generateKey5 = k4.generateKey;
var importKey5 = k4.importKey;
var exportKey5 = k4.exportKey;
var getKeyLength4 = k4.getKeyLength;
var validate4 = k4.validate;
function xorT(b, t) {
  b[4] ^= t >>> 24;
  b[5] ^= t >>> 16;
  b[6] ^= t >>> 8;
  b[7] ^= t;
}
function wrapKey2(alg, key, data) {
  const len = data.length;
  if (len % 8 || len < 16) throw error("OperationError", "AES-KW: data must be a multiple of 8 bytes, at least 16");
  const ks = expand(key[KEY2]), n = len / 8, r = new Uint8Array(8 + len), b = new Uint8Array(16);
  r.fill(166, 0, 8);
  r.set(data, 8);
  for (let j = 0; j < 6; j++) for (let i = 1; i <= n; i++) {
    b.set(r.subarray(0, 8));
    b.set(r.subarray(i * 8, i * 8 + 8), 8);
    encryptBlock(ks, b, 0, b, 0);
    xorT(b, n * j + i);
    r.set(b.subarray(0, 8));
    r.set(b.subarray(8), i * 8);
  }
  return r;
}
function unwrapKey2(alg, key, data) {
  const len = data.length;
  if (len % 8 || len < 24) throw error("OperationError", "AES-KW: data must be a multiple of 8 bytes, at least 24");
  const ks = expand(key[KEY2]), n = len / 8 - 1, r = Uint8Array.from(data), b = new Uint8Array(16);
  for (let j = 5; j >= 0; j--) for (let i = n; i >= 1; i--) {
    b.set(r.subarray(0, 8));
    xorT(b, n * j + i);
    b.set(r.subarray(i * 8, i * 8 + 8), 8);
    decryptBlock(ks, b, 0, b, 0);
    r.set(b.subarray(0, 8));
    r.set(b.subarray(8), i * 8);
  }
  let bad2 = 0;
  for (let i = 0; i < 8; i++) bad2 |= r[i] ^ 166;
  if (bad2) throw error("OperationError", "AES-KW: integrity check failed");
  return r.subarray(8);
}

// crypto/subtle/rsa-oaep.js
var rsa_oaep_exports = {};
__export(rsa_oaep_exports, {
  decrypt: () => decrypt5,
  encrypt: () => encrypt5,
  exportKey: () => exportKey6,
  generateKey: () => generateKey6,
  getPublicKey: () => getPublicKey2,
  importKey: () => importKey6,
  validate: () => validate5
});

// crypto/subtle/bn.js
var B2 = 4294967296;
var ZERO = new Uint32Array(0);
var ONE = Uint32Array.of(1);
function norm(a) {
  let n = a.length;
  while (n && !a[n - 1]) n--;
  return n === a.length ? a : a.slice(0, n);
}
function fromInt(n) {
  return norm(Uint32Array.of(n % B2, Math.floor(n / B2)));
}
function fromBytes(bytes2, le) {
  const len = bytes2.length;
  const r = new Uint32Array(len + 3 >>> 2);
  for (let i = 0; i < len; i++) {
    r[i >>> 2] |= (bytes2[le ? i : len - 1 - i] & 255) << ((i & 3) << 3);
  }
  return norm(r);
}
function toBytes(a, len, le) {
  if (len === void 0) len = bitLength(a) + 7 >>> 3;
  else if (bitLength(a) > len * 8) throw new RangeError("bn: number does not fit in " + len + " bytes");
  const r = new Uint8Array(len);
  for (let i = 0, n = Math.min(len, a.length * 4); i < n; i++) {
    r[le ? i : len - 1 - i] = a[i >>> 2] >>> ((i & 3) << 3);
  }
  return r;
}
function fromHex(s) {
  s = s.replace(/\s+/g, "");
  const r = new Uint32Array(s.length + 7 >>> 3);
  for (let i = 0, end = s.length; end > 0; i++, end -= 8) {
    const v = parseInt(s.slice(Math.max(0, end - 8), end), 16);
    if (v !== v) throw new SyntaxError("bn: not a hex string");
    r[i] = v;
  }
  return norm(r);
}
function cmp(a, b) {
  if (a.length !== b.length) return a.length < b.length ? -1 : 1;
  for (let i = a.length - 1; i >= 0; i--) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}
function bitLength(a) {
  const n = a.length;
  return n ? n * 32 - Math.clz32(a[n - 1]) : 0;
}
function bit(a, i) {
  return a[i >>> 5] >>> (i & 31) & 1;
}
function shl(a, n) {
  if (!a.length) return a;
  const w = n >>> 5, s = n & 31;
  const r = new Uint32Array(a.length + w + 1);
  if (!s) r.set(a, w);
  else for (let i = 0; i < a.length; i++) {
    r[i + w] |= a[i] << s;
    r[i + w + 1] = a[i] >>> 32 - s;
  }
  return norm(r);
}
function shr(a, n) {
  const w = n >>> 5, s = n & 31, len = a.length - w;
  if (len <= 0) return ZERO;
  const r = new Uint32Array(len);
  for (let i = 0; i < len; i++) {
    r[i] = s ? a[i + w] >>> s | a[i + w + 1] << 32 - s : a[i + w];
  }
  return norm(r);
}
function add(a, b) {
  if (a.length < b.length) {
    const t = a;
    a = b;
    b = t;
  }
  const r = new Uint32Array(a.length + 1);
  let c = 0;
  for (let i = 0; i < a.length; i++) {
    const s = a[i] + (i < b.length ? b[i] : 0) + c;
    r[i] = s;
    c = s >= B2 ? 1 : 0;
  }
  r[a.length] = c;
  return norm(r);
}
function sub(a, b) {
  if (a.length < b.length) throw new RangeError("bn: negative result");
  const r = new Uint32Array(a.length);
  let c = 0;
  for (let i = 0; i < a.length; i++) {
    let s = a[i] - (i < b.length ? b[i] : 0) - c;
    c = s < 0 ? 1 : 0;
    r[i] = s + c * B2;
  }
  if (c) throw new RangeError("bn: negative result");
  return norm(r);
}
function mul(a, b) {
  if (!a.length || !b.length) return ZERO;
  const r = new Uint32Array(a.length + b.length);
  for (let i = 0; i < a.length; i++) {
    const x2 = a[i];
    if (!x2) continue;
    const xl = x2 & 65535, xh = x2 >>> 16;
    let c = 0;
    for (let j = 0; j < b.length; j++) {
      const y = b[j], yl = y & 65535, yh = y >>> 16;
      const m = xh * yl + xl * yh, ml = m & 65535;
      const lo = xl * yl + ml * 65536 + r[i + j] + c, l = lo >>> 0;
      r[i + j] = l;
      c = xh * yh + (m - ml) / 65536 + (lo - l) / B2;
    }
    r[i + b.length] = c;
  }
  return norm(r);
}
function divmod(a, b) {
  if (!b.length) throw new RangeError("bn: division by zero");
  if (cmp(a, b) < 0) return [ZERO, a];
  const k15 = bitLength(a) - bitLength(b), n = a.length;
  const r = Uint32Array.from(a);
  const d = new Uint32Array(n);
  d.set(shl(b, k15));
  const q = new Uint32Array((k15 >>> 5) + 1);
  for (let i = k15; i >= 0; i--) {
    let j = n - 1;
    while (j > 0 && r[j] === d[j]) j--;
    if (r[j] >= d[j]) {
      let c = 0;
      for (let t = 0; t < n; t++) {
        const s = r[t] - d[t] - c;
        c = s < 0 ? 1 : 0;
        r[t] = s + c * B2;
      }
      q[i >>> 5] |= 1 << (i & 31);
    }
    for (let t = 0; t < n - 1; t++) d[t] = d[t] >>> 1 | d[t + 1] << 31;
    d[n - 1] >>>= 1;
  }
  return [norm(q), norm(r)];
}
function mod(a, m) {
  return cmp(a, m) < 0 ? a : divmod(a, m)[1];
}
function modInt(a, n) {
  let r = 0;
  for (let i = a.length - 1; i >= 0; i--) r = (r * B2 + a[i]) % n;
  return r;
}
function gcd(a, b) {
  while (b.length) {
    const t = mod(a, b);
    a = b;
    b = t;
  }
  return a;
}
function addmod(a, b, m) {
  const s = add(a, b);
  return cmp(s, m) < 0 ? s : sub(s, m);
}
function submod(a, b, m) {
  return cmp(a, b) < 0 ? sub(add(a, m), b) : sub(a, b);
}
function mulmod(a, b, m) {
  return mod(mul(a, b), m);
}
function invmod(a, m) {
  let r0 = m, r1 = mod(a, m), t0 = ZERO, t1 = ONE;
  while (r1.length) {
    const qr = divmod(r0, r1);
    r0 = r1;
    r1 = qr[1];
    const t = submod(t0, mulmod(qr[0], t1, m), m);
    t0 = t1;
    t1 = t;
  }
  return r0.length === 1 && r0[0] === 1 ? t0 : null;
}
function mont(m) {
  if (!(m[0] & 1)) throw new RangeError("bn: Montgomery modulus must be odd");
  const n = m.length;
  let x2 = m[0];
  for (let i = 0; i < 4; i++) x2 = Math.imul(x2, 2 - Math.imul(m[0], x2));
  const ml = new Uint32Array(n), mh = new Uint32Array(n);
  for (let j = 0; j < n; j++) {
    ml[j] = m[j] & 65535;
    mh[j] = m[j] >>> 16;
  }
  return { m, n, minv: 0 - x2 >>> 0, r2: mod(shl(ONE, 64 * n), m), ml, mh };
}
function montmul(a, b, ctx5) {
  const m = ctx5.m, n = ctx5.n, minv = ctx5.minv, ml16 = ctx5.ml, mh16 = ctx5.mh;
  const bl = new Uint32Array(n), bh = new Uint32Array(n);
  for (let j = 0; j < b.length; j++) {
    bl[j] = b[j] & 65535;
    bh[j] = b[j] >>> 16;
  }
  const t = new Uint32Array(n + 2);
  for (let i = 0; i < n; i++) {
    const x2 = i < a.length ? a[i] : 0, xl = x2 & 65535, xh = x2 >>> 16;
    let c = 0;
    for (let j = 0; j < n; j++) {
      const yl = bl[j], yh = bh[j];
      const p = xh * yl + xl * yh, pl = p & 65535;
      const lo = xl * yl + pl * 65536 + t[j] + c, l = lo >>> 0;
      t[j] = l;
      c = xh * yh + (p - pl) / 65536 + (lo - l) / B2;
    }
    let s = t[n] + c;
    t[n] = s;
    t[n + 1] = s >= B2 ? 1 : 0;
    const u = Math.imul(t[0], minv) >>> 0, ul = u & 65535, uh = u >>> 16;
    c = 0;
    for (let j = 0; j < n; j++) {
      const yl = ml16[j], yh = mh16[j];
      const p = uh * yl + ul * yh, pl = p & 65535;
      const lo = ul * yl + pl * 65536 + t[j] + c, l = lo >>> 0;
      if (j) t[j - 1] = l;
      c = uh * yh + (p - pl) / 65536 + (lo - l) / B2;
    }
    s = t[n] + c;
    t[n - 1] = s;
    t[n] = t[n + 1] + (s >= B2 ? 1 : 0);
  }
  const r = norm(t.subarray(0, n + 1).slice());
  return cmp(r, m) < 0 ? r : sub(r, m);
}
function tomont(a, ctx5) {
  return montmul(mod(a, ctx5.m), ctx5.r2, ctx5);
}
function frommont(a, ctx5) {
  return montmul(a, ONE, ctx5);
}
function powmod(a, e, m, ctx5) {
  if (m.length === 1 && m[0] === 1) return ZERO;
  if (!(m[0] & 1)) {
    let r2 = ONE;
    a = mod(a, m);
    for (let i = bitLength(e) - 1; i >= 0; i--) {
      r2 = mulmod(r2, r2, m);
      if (bit(e, i)) r2 = mulmod(r2, a, m);
    }
    return r2;
  }
  ctx5 = ctx5 || mont(m);
  const tbl = [tomont(ONE, ctx5), tomont(a, ctx5)];
  for (let i = 2; i < 16; i++) tbl[i] = montmul(tbl[i - 1], tbl[1], ctx5);
  let r = tbl[0];
  for (let i = (bitLength(e) + 3 >>> 2) - 1; i >= 0; i--) {
    r = montmul(r, r, ctx5);
    r = montmul(r, r, ctx5);
    r = montmul(r, r, ctx5);
    r = montmul(r, r, ctx5);
    const w = e[i >>> 3] >>> ((i & 7) << 2) & 15;
    if (w) r = montmul(r, tbl[w], ctx5);
  }
  return frommont(r, ctx5);
}

// crypto/subtle/der.js
function bad(what) {
  return error("DataError", "DER: " + what);
}
function node(b, i, limit) {
  if (limit === void 0) limit = b.length;
  if (i + 2 > limit) throw bad("truncated");
  const tag2 = b[i];
  if ((tag2 & 31) === 31) throw bad("high tag numbers are not supported");
  let len = b[i + 1], p = i + 2;
  if (len & 128) {
    const n = len & 127;
    if (!n || n > 4) throw bad("bad length");
    if (p + n > limit) throw bad("truncated");
    len = 0;
    for (let j = 0; j < n; j++) len = len * 256 + b[p + j];
    if (len < 128 || b[p] === 0) throw bad("length is not minimal");
    p += n;
  }
  if (p + len > limit) throw bad("truncated");
  return { tag: tag2, start: p, end: p + len };
}
function root(b, tag2) {
  const n = node(b, 0);
  if (n.tag !== tag2 || n.end !== b.length) throw bad("unexpected structure");
  return n;
}
function children(b, parent) {
  const r = [];
  for (let i = parent.start; i < parent.end; ) {
    const n = node(b, i, parent.end);
    r.push(n);
    i = n.end;
  }
  return r;
}
function value(b, n) {
  return b.subarray(n.start, n.end);
}
function uint(b, n) {
  if (n.tag !== 2 || n.end === n.start) throw bad("expected INTEGER");
  let s = n.start;
  if (b[s] & 128) throw bad("negative INTEGER");
  if (b[s] === 0 && n.end - s > 1) {
    if (!(b[s + 1] & 128)) throw bad("INTEGER is not minimal");
    s++;
  }
  return b.subarray(s, n.end);
}
function bitstring(b, n) {
  if (n.tag !== 3 || n.end === n.start || b[n.start] !== 0) throw bad("expected BIT STRING");
  return b.subarray(n.start + 1, n.end);
}
function octetstring(b, n) {
  if (n.tag !== 4) throw bad("expected OCTET STRING");
  return b.subarray(n.start, n.end);
}
function oidOf(b, n) {
  if (n.tag !== 6 || n.end === n.start) throw bad("expected OBJECT IDENTIFIER");
  const parts = [];
  let v = 0;
  for (let i = n.start; i < n.end; i++) {
    v = v * 128 + (b[i] & 127);
    if (!(b[i] & 128)) {
      if (!parts.length) parts.push(v < 80 ? Math.floor(v / 40) : 2, v < 80 ? v % 40 : v - 80);
      else parts.push(v);
      v = 0;
    }
  }
  return parts.join(".");
}
function tlv(tag2, content) {
  const n = content.length;
  const head = n < 128 ? [tag2, n] : n < 256 ? [tag2, 129, n] : n < 65536 ? [tag2, 130, n >>> 8, n & 255] : [tag2, 131, n >>> 16, n >>> 8 & 255, n & 255];
  const r = new Uint8Array(head.length + n);
  r.set(head);
  r.set(content, head.length);
  return r;
}
function seq() {
  let n = 0;
  for (let i = 0; i < arguments.length; i++) n += arguments[i].length;
  const c = new Uint8Array(n);
  for (let i = 0, p = 0; i < arguments.length; i++) {
    c.set(arguments[i], p);
    p += arguments[i].length;
  }
  return tlv(48, c);
}
function int(bytes2) {
  let s = 0;
  while (s < bytes2.length - 1 && bytes2[s] === 0) s++;
  const v = bytes2.length ? bytes2.subarray(s) : Uint8Array.of(0);
  if (v[0] & 128) {
    const c = new Uint8Array(v.length + 1);
    c.set(v, 1);
    return tlv(2, c);
  }
  return tlv(2, v);
}
function oid(dotted) {
  const p = dotted.split(".").map(Number), out = [];
  const first = [p[0] * 40 + p[1]].concat(p.slice(2));
  for (const v of first) {
    const bytes2 = [v & 127];
    for (let x2 = Math.floor(v / 128); x2; x2 = Math.floor(x2 / 128)) bytes2.unshift(x2 & 127 | 128);
    out.push.apply(out, bytes2);
  }
  return tlv(6, out);
}
function nul() {
  return Uint8Array.of(5, 0);
}
function bits(content) {
  const c = new Uint8Array(content.length + 1);
  c.set(content, 1);
  return tlv(3, c);
}
function octets(content) {
  return tlv(4, content);
}

// crypto/subtle/rsa.js
var RSA_OID = "1.2.840.113549.1.1.1";
var PRIVATE = ["n", "e", "d", "p", "q", "dp", "dq", "qi"];
var SMALL = [];
for (let i = 3; i < 8e3; i += 2) {
  let prime2 = true;
  for (let j = 0; SMALL[j] * SMALL[j] <= i; j++) if (i % SMALL[j] === 0) {
    prime2 = false;
    break;
  }
  if (prime2) SMALL.push(i);
}
function random(bytes2) {
  return getRandomValues(new Uint8Array(bytes2));
}
function candidate(bits2) {
  const len = bits2 + 7 >>> 3, b = random(len), top = bits2 - (len - 1) * 8;
  b[0] &= (1 << top) - 1;
  if (top >= 2) b[0] |= 3 << top - 2;
  else {
    b[0] |= 1;
    b[1] |= 128;
  }
  b[len - 1] |= 1;
  return fromBytes(b);
}
function rounds(bits2) {
  return bits2 >= 1536 ? 4 : bits2 >= 1024 ? 5 : bits2 >= 512 ? 7 : 10;
}
function probablePrime(c) {
  for (const p of SMALL) if (modInt(c, p) === 0) return false;
  const c1 = sub(c, ONE), ctx5 = mont(c), len = bitLength(c) + 7 >>> 3;
  let s = 0;
  while (!bit(c1, s)) s++;
  const d = shr(c1, s), c3 = sub(c, fromInt(3));
  for (let r = rounds(bitLength(c)); r > 0; r--) {
    const a = add(mod(fromBytes(random(len)), c3), fromInt(2));
    let x2 = powmod(a, d, c, ctx5);
    if (x2.length === 1 && x2[0] === 1 || !cmp(x2, c1)) continue;
    let composite = true;
    for (let i = 1; i < s && composite; i++) {
      x2 = mulmod(x2, x2, c);
      if (!cmp(x2, c1)) composite = false;
    }
    if (composite) return false;
  }
  return true;
}
function prime(bits2, e) {
  for (; ; ) {
    const c = candidate(bits2);
    if (probablePrime(c)) {
      const g2 = gcd(e, sub(c, ONE));
      if (g2.length === 1 && g2[0] === 1) return c;
    }
  }
}
function generate(bits2, e) {
  for (; ; ) {
    let p = prime(bits2 - (bits2 >>> 1), e), q = prime(bits2 >>> 1, e);
    if (!cmp(p, q)) continue;
    if (cmp(p, q) < 0) {
      const t = p;
      p = q;
      q = t;
    }
    const n = mul(p, q);
    if (bitLength(n) !== bits2) continue;
    const p1 = sub(p, ONE), q1 = sub(q, ONE);
    const lambda = divmod(mul(p1, q1), gcd(p1, q1))[0];
    const d = invmod(e, lambda);
    if (!d) continue;
    return { n, e, d, p, q, dp: mod(d, p1), dq: mod(d, q1), qi: invmod(q, p) };
  }
}
function publicOp(k15, x2) {
  return powmod(x2, k15.e, k15.n);
}
function privateOp(k15, x2) {
  const m1 = powmod(mod(x2, k15.p), k15.dp, k15.p);
  const m2 = powmod(mod(x2, k15.q), k15.dq, k15.q);
  const h = mulmod(k15.qi, submod(m1, mod(m2, k15.p), k15.p), k15.p);
  const m = add(m2, mul(h, k15.q));
  if (cmp(publicOp(k15, m), x2)) throw error("OperationError", "RSA: private key operation failed");
  return m;
}
function size(k15) {
  return bitLength(k15.n) + 7 >>> 3;
}
function mgf1(hashName, seed, len) {
  const h = hash(hashName), out = new Uint8Array(len), m = new Uint8Array(seed.length + 4);
  m.set(seed);
  for (let c = 0, p = 0; p < len; c++, p += h.size) {
    const q = seed.length;
    m[q] = c >>> 24;
    m[q + 1] = c >>> 16;
    m[q + 2] = c >>> 8;
    m[q + 3] = c;
    const t = h.f(m);
    out.set(len - p < h.size ? t.subarray(0, len - p) : t, p);
  }
  return out;
}
function parseSpki(b) {
  const top = children(b, root(b, 48));
  if (top.length !== 2) throw error("DataError", "RSA: bad SubjectPublicKeyInfo");
  checkAlgorithm(b, top[0]);
  const pk = bitstring(b, top[1]);
  const ints = children(pk, root(pk, 48));
  if (ints.length !== 2) throw error("DataError", "RSA: bad RSAPublicKey");
  return { n: fromBytes(uint(pk, ints[0])), e: fromBytes(uint(pk, ints[1])) };
}
function parsePkcs8(b) {
  const top = children(b, root(b, 48));
  if (top.length < 3 || top.length > 4 || uint(b, top[0]).length > 1 || uint(b, top[0])[0] > 1) {
    throw error("DataError", "RSA: bad PrivateKeyInfo");
  }
  checkAlgorithm(b, top[1]);
  const sk = octetstring(b, top[2]);
  const ints = children(sk, root(sk, 48));
  if (ints.length !== 9 || uint(sk, ints[0]).length !== 1 || uint(sk, ints[0])[0] !== 0) {
    throw error("DataError", "RSA: bad or multi-prime RSAPrivateKey");
  }
  const k15 = {};
  PRIVATE.forEach((name, i) => {
    k15[name] = fromBytes(uint(sk, ints[i + 1]));
  });
  return k15;
}
function checkAlgorithm(b, n) {
  const a = children(b, n);
  if (n.tag !== 48 || !a.length || a.length > 2 || oidOf(b, a[0]) !== RSA_OID) throw error("DataError", "RSA: not an rsaEncryption key");
  if (a.length === 2 && (a[1].tag !== 5 || a[1].end !== a[1].start)) throw error("DataError", "RSA: algorithm parameters must be NULL");
}
function algorithmIdentifier() {
  return seq(oid(RSA_OID), nul());
}
function valid(k15) {
  if (!k15.n.length || !k15.e.length) throw error("DataError", "RSA: modulus and exponent cannot be zero");
  return k15;
}
function keys2(name, use, jwkAlg, pub, priv) {
  function checkGen(bits2, e) {
    if (bits2 < 512 || bits2 > 16384) throw error("OperationError", name + ": modulusLength must be between 512 and 16384");
    if (bitLength(e) < 2 || !(e[0] & 1)) throw error("OperationError", name + ": publicExponent must be odd and at least 3");
  }
  function algorithm2(k15, hashName) {
    return { name, modulusLength: bitLength(k15.n), publicExponent: toBytes(k15.e), hash: { name: hashName } };
  }
  return {
    generateKey(alg, extractable, usages2) {
      allow(usages2, pub.concat(priv));
      const bits2 = alg.modulusLength, e = fromBytes(alg.publicExponent);
      checkGen(bits2, e);
      const k15 = generate(bits2, e);
      return {
        publicKey: createKey("public", true, algorithm2(k15, alg.hash.name), usages2.filter((u) => pub.indexOf(u) >= 0), { n: k15.n, e: k15.e }),
        privateKey: createKey("private", extractable, algorithm2(k15, alg.hash.name), usages2.filter((u) => priv.indexOf(u) >= 0), k15)
      };
    },
    getPublicKey(key, usages2) {
      const k15 = key[KEY2];
      return publicKey(key, usages2, pub, { n: k15.n, e: k15.e });
    },
    validate(op, alg) {
      if (op === "generateKey") checkGen(alg.modulusLength, fromBytes(alg.publicExponent));
    },
    importKey(format, data, alg, extractable, usages2) {
      let k15, type;
      if (format === "spki") {
        allow(usages2, pub);
        k15 = parseSpki(data);
        type = "public";
      } else if (format === "pkcs8") {
        allow(usages2, priv);
        k15 = parsePkcs8(data);
        type = "private";
      } else if (format === "jwk") {
        type = data.d !== void 0 ? "private" : "public";
        allow(usages2, type === "private" ? priv : pub);
        check2(data, "RSA", use, usages2, extractable);
        if (!jwkAlg(alg.hash.name)) throw error("NotSupportedError", name + ": JWK has no alg for " + alg.hash.name);
        if (data.alg !== void 0 && data.alg !== jwkAlg(alg.hash.name)) throw error("DataError", "JWK member alg does not match the algorithm");
        if (data.oth !== void 0) throw error("DataError", "RSA: multi-prime keys are not supported");
        k15 = {};
        for (const m of type === "private" ? PRIVATE : ["n", "e"]) {
          if (data[m] === void 0) throw error("DataError", "JWK member " + m + " is required");
          k15[m] = fromBytes(unb64u(data[m], m));
        }
      } else throw error("NotSupportedError", name + ": format " + format + " is not supported");
      return createKey(type, extractable, algorithm2(valid(k15), alg.hash.name), usages2, k15);
    },
    exportKey(format, key) {
      const k15 = key[KEY2], t = (x2) => toBytes(x2);
      if (format === "spki") {
        if (key.type !== "public") throw error("InvalidAccessError", name + ": only a public key exports as spki");
        return seq(algorithmIdentifier(), bits(seq(int(t(k15.n)), int(t(k15.e)))));
      }
      if (format === "pkcs8") {
        if (key.type !== "private") throw error("InvalidAccessError", name + ": only a private key exports as pkcs8");
        const ints = [int(Uint8Array.of(0))].concat(PRIVATE.map((m) => int(t(k15[m]))));
        return seq(int(Uint8Array.of(0)), algorithmIdentifier(), octets(seq.apply(null, ints)));
      }
      if (format === "jwk") {
        const j = { kty: "RSA" };
        for (const m of key.type === "private" ? PRIVATE : ["n", "e"]) j[m] = b64u(t(k15[m]));
        j.alg = jwkAlg(key.algorithm.hash.name);
        if (!j.alg) throw error("NotSupportedError", name + ": JWK has no alg for " + key.algorithm.hash.name);
        j.key_ops = Array.from(key.usages);
        j.ext = key.extractable;
        return j;
      }
      throw error("NotSupportedError", name + ": format " + format + " is not supported");
    }
  };
}
function needs(key, type) {
  if (key.type !== type) throw error("InvalidAccessError", "RSA: the operation needs a " + type + " key");
  return key[KEY2];
}

// crypto/subtle/rsa-oaep.js
var JWK = { "SHA-1": "RSA-OAEP", "SHA-256": "RSA-OAEP-256", "SHA-384": "RSA-OAEP-384", "SHA-512": "RSA-OAEP-512" };
var k5 = keys2("RSA-OAEP", "enc", (h) => JWK[h], ["encrypt", "wrapKey"], ["decrypt", "unwrapKey"]);
var generateKey6 = k5.generateKey;
var importKey6 = k5.importKey;
var exportKey6 = k5.exportKey;
var getPublicKey2 = k5.getPublicKey;
var validate5 = k5.validate;
function encrypt5(alg, key, data) {
  const kk = needs(key, "public"), name = key.algorithm.hash.name, h = hash(name), n = size(kk), hl = h.size;
  if (data.length > n - 2 * hl - 2) throw error("OperationError", "RSA-OAEP: message too long");
  const db = new Uint8Array(n - hl - 1);
  db.set(h.f(alg.label || new Uint8Array(0)));
  db[db.length - data.length - 1] = 1;
  db.set(data, db.length - data.length);
  const seed = getRandomValues(new Uint8Array(hl));
  const dbMask = mgf1(name, seed, db.length);
  for (let i = 0; i < db.length; i++) db[i] ^= dbMask[i];
  const seedMask = mgf1(name, db, hl);
  const em = new Uint8Array(n);
  for (let i = 0; i < hl; i++) em[1 + i] = seed[i] ^ seedMask[i];
  em.set(db, 1 + hl);
  return toBytes(publicOp(kk, fromBytes(em)), n);
}
function decrypt5(alg, key, data) {
  const kk = needs(key, "private"), name = key.algorithm.hash.name, h = hash(name), n = size(kk), hl = h.size;
  const fail = () => error("OperationError", "RSA-OAEP: decryption error");
  if (data.length !== n || n < 2 * hl + 2) throw fail();
  const c = fromBytes(data);
  if (cmp(c, kk.n) >= 0) throw fail();
  const em = toBytes(privateOp(kk, c), n);
  const db = em.slice(1 + hl), seed = em.slice(1, 1 + hl);
  const seedMask = mgf1(name, db, hl);
  for (let i = 0; i < hl; i++) seed[i] ^= seedMask[i];
  const dbMask = mgf1(name, seed, db.length);
  for (let i = 0; i < db.length; i++) db[i] ^= dbMask[i];
  const lHash = h.f(alg.label || new Uint8Array(0));
  let bad2 = em[0];
  for (let i = 0; i < hl; i++) bad2 |= db[i] ^ lHash[i];
  let sep = -1;
  for (let i = hl; i < db.length; i++) {
    if (sep < 0 && db[i] === 1) sep = i;
    else if (sep < 0 && db[i] !== 0) bad2 |= 1;
  }
  if (bad2 || sep < 0) throw fail();
  return db.slice(sep + 1);
}

// crypto/subtle/rsa-pss.js
var rsa_pss_exports = {};
__export(rsa_pss_exports, {
  exportKey: () => exportKey7,
  generateKey: () => generateKey7,
  getPublicKey: () => getPublicKey3,
  importKey: () => importKey7,
  sign: () => sign2,
  validate: () => validate6,
  verify: () => verify2
});
var JWK2 = { "SHA-1": "PS1", "SHA-256": "PS256", "SHA-384": "PS384", "SHA-512": "PS512" };
var k6 = keys2("RSA-PSS", "sig", (h) => JWK2[h], ["verify"], ["sign"]);
var generateKey7 = k6.generateKey;
var importKey7 = k6.importKey;
var exportKey7 = k6.exportKey;
var getPublicKey3 = k6.getPublicKey;
var validate6 = k6.validate;
function digestOf(h, mHash, salt) {
  const m = new Uint8Array(8 + mHash.length + salt.length);
  m.set(mHash, 8);
  m.set(salt, 8 + mHash.length);
  return h.f(m);
}
function sign2(alg, key, data) {
  const kk = needs(key, "private"), name = key.algorithm.hash.name, h = hash(name);
  const emBits = bitLength(kk.n) - 1, emLen = emBits + 7 >>> 3, sLen = alg.saltLength, hl = h.size;
  if (emLen < hl + sLen + 2) throw error("OperationError", "RSA-PSS: saltLength is too large for the key");
  const salt = getRandomValues(new Uint8Array(sLen)), H4 = digestOf(h, h.f(data), salt);
  const db = new Uint8Array(emLen - hl - 1);
  db[db.length - sLen - 1] = 1;
  db.set(salt, db.length - sLen);
  const mask = mgf1(name, H4, db.length);
  for (let i = 0; i < db.length; i++) db[i] ^= mask[i];
  db[0] &= 255 >>> 8 * emLen - emBits;
  const em = new Uint8Array(emLen);
  em.set(db);
  em.set(H4, db.length);
  em[emLen - 1] = 188;
  return toBytes(privateOp(kk, fromBytes(em)), size(kk));
}
function verify2(alg, key, signature, data) {
  const kk = needs(key, "public"), name = key.algorithm.hash.name, h = hash(name);
  const emBits = bitLength(kk.n) - 1, emLen = emBits + 7 >>> 3, sLen = alg.saltLength, hl = h.size;
  if (signature.length !== size(kk)) return false;
  const s = fromBytes(signature);
  if (cmp(s, kk.n) >= 0) return false;
  const m = publicOp(kk, s);
  if (bitLength(m) > emBits || emLen < hl + sLen + 2) return false;
  const em = toBytes(m, emLen);
  if (em[emLen - 1] !== 188) return false;
  const db = em.slice(0, emLen - hl - 1), H4 = em.subarray(emLen - hl - 1, emLen - 1);
  if (db[0] & ~(255 >>> 8 * emLen - emBits)) return false;
  const mask = mgf1(name, H4, db.length);
  for (let i = 0; i < db.length; i++) db[i] ^= mask[i];
  db[0] &= 255 >>> 8 * emLen - emBits;
  const ps = db.length - sLen - 1;
  for (let i = 0; i < ps; i++) if (db[i]) return false;
  if (db[ps] !== 1) return false;
  const H22 = digestOf(h, h.f(data), db.subarray(ps + 1));
  let diff = 0;
  for (let i = 0; i < hl; i++) diff |= H4[i] ^ H22[i];
  return diff === 0;
}

// crypto/subtle/rsassa-pkcs1-v1_5.js
var rsassa_pkcs1_v1_5_exports = {};
__export(rsassa_pkcs1_v1_5_exports, {
  exportKey: () => exportKey8,
  generateKey: () => generateKey8,
  getPublicKey: () => getPublicKey4,
  importKey: () => importKey8,
  sign: () => sign3,
  validate: () => validate7,
  verify: () => verify3
});
var JWK3 = { "SHA-1": "RS1", "SHA-256": "RS256", "SHA-384": "RS384", "SHA-512": "RS512" };
var k7 = keys2("RSASSA-PKCS1-v1_5", "sig", (h) => JWK3[h], ["verify"], ["sign"]);
var generateKey8 = k7.generateKey;
var importKey8 = k7.importKey;
var exportKey8 = k7.exportKey;
var getPublicKey4 = k7.getPublicKey;
var validate7 = k7.validate;
var PREFIX = {
  "SHA-1": [48, 33, 48, 9, 6, 5, 43, 14, 3, 2, 26, 5, 0, 4, 20],
  "SHA-256": [48, 49, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1, 5, 0, 4, 32],
  "SHA-384": [48, 65, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 2, 5, 0, 4, 48],
  "SHA-512": [48, 81, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 3, 5, 0, 4, 64],
  "SHA3-256": [48, 49, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 8, 5, 0, 4, 32],
  "SHA3-384": [48, 65, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 9, 5, 0, 4, 48],
  "SHA3-512": [48, 81, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 10, 5, 0, 4, 64]
};
function encode(name, data, emLen) {
  const p = PREFIX[name], d = hash(name).f(data), tLen = p.length + d.length;
  if (emLen < tLen + 11) return null;
  const em = new Uint8Array(emLen).fill(255);
  em[0] = 0;
  em[1] = 1;
  em[emLen - tLen - 1] = 0;
  em.set(p, emLen - tLen);
  em.set(d, emLen - d.length);
  return em;
}
function sign3(alg, key, data) {
  const kk = needs(key, "private"), n = size(kk), em = encode(key.algorithm.hash.name, data, n);
  if (!em) throw error("OperationError", "RSASSA-PKCS1-v1_5: the key is too short for the hash");
  return toBytes(privateOp(kk, fromBytes(em)), n);
}
function verify3(alg, key, signature, data) {
  const kk = needs(key, "public"), n = size(kk);
  if (signature.length !== n) return false;
  const s = fromBytes(signature);
  if (cmp(s, kk.n) >= 0) return false;
  const em = encode(key.algorithm.hash.name, data, n);
  if (!em) return false;
  const got = toBytes(publicOp(kk, s), n);
  let diff = 0;
  for (let i = 0; i < n; i++) diff |= em[i] ^ got[i];
  return diff === 0;
}

// crypto/subtle/ecdsa.js
var ecdsa_exports = {};
__export(ecdsa_exports, {
  exportKey: () => exportKey10,
  generateKey: () => generateKey10,
  getPublicKey: () => getPublicKey5,
  importKey: () => importKey10,
  sign: () => sign5,
  validate: () => validate9,
  verify: () => verify5
});

// crypto/subtle/hmac.js
var hmac_exports = {};
__export(hmac_exports, {
  exportKey: () => exportKey9,
  generateKey: () => generateKey9,
  getKeyLength: () => getKeyLength5,
  hmac: () => hmac,
  importKey: () => importKey9,
  sign: () => sign4,
  validate: () => validate8,
  verify: () => verify4
});
var USAGES = ["sign", "verify"];
var JWK_ALG = { "SHA-1": "HS1", "SHA-256": "HS256", "SHA-384": "HS384", "SHA-512": "HS512" };
var DEFAULT_LENGTH = { "SHA-1": 512, "SHA-256": 512, "SHA-384": 1024, "SHA-512": 1024 };
function hmac(hashName, key, data) {
  const h = hash(hashName), B6 = h.block;
  const k15 = key.length > B6 ? h.f(key) : key;
  const ip = new Uint8Array(B6 + data.length), op = new Uint8Array(B6 + h.size);
  for (let i = 0; i < B6; i++) {
    const b = i < k15.length ? k15[i] : 0;
    ip[i] = b ^ 54;
    op[i] = b ^ 92;
  }
  ip.set(data, B6);
  op.set(h.f(ip), B6);
  return h.f(op);
}
function keyLength(alg, zero) {
  let length = alg.length;
  if (length === void 0) {
    length = DEFAULT_LENGTH[alg.hash.name];
    if (!length) throw error("NotSupportedError", "HMAC with " + alg.hash.name + " needs an explicit length");
  } else if (!length) throw zero;
  if (length % 8) throw error("NotSupportedError", "HMAC key length must be a multiple of 8");
  return length;
}
function algorithm(hashName, length) {
  return { name: "HMAC", length, hash: { name: hashName } };
}
function generateKey9(alg, extractable, usages2) {
  allow(usages2, USAGES);
  const length = keyLength(alg, error("OperationError", "HMAC key length cannot be 0"));
  const k15 = getRandomValues(new Uint8Array(length / 8));
  return createKey("secret", extractable, algorithm(alg.hash.name, length), usages2, k15);
}
function importKey9(format, data, alg, extractable, usages2) {
  allow(usages2, USAGES);
  if (format === "jwk") {
    check2(data, "oct", "sig", usages2, extractable);
    if (data.k === void 0) throw error("DataError", "JWK member k is required");
    if (!JWK_ALG[alg.hash.name]) throw error("NotSupportedError", "HMAC: JWK has no alg for " + alg.hash.name);
    if (data.alg !== void 0 && data.alg !== JWK_ALG[alg.hash.name]) throw error("DataError", "JWK member alg does not match the hash");
    data = unb64u(data.k, "k");
  } else if (format !== "raw") throw error("NotSupportedError", "HMAC: format " + format + " is not supported");
  let length = data.length * 8;
  if (!length) throw error("DataError", "HMAC key cannot be empty");
  if (alg.length !== void 0) {
    if (alg.length % 8) throw error("NotSupportedError", "HMAC key length must be a multiple of 8");
    if (alg.length > length || alg.length <= length - 8) throw error("DataError", "HMAC key length does not match the key data");
    length = alg.length;
  }
  return createKey("secret", extractable, algorithm(alg.hash.name, length), usages2, data);
}
function exportKey9(format, key) {
  const k15 = key[KEY2];
  if (format === "raw") return Uint8Array.from(k15);
  if (format === "jwk") {
    if (!JWK_ALG[key.algorithm.hash.name]) throw error("NotSupportedError", "HMAC: JWK has no alg for " + key.algorithm.hash.name);
    return { kty: "oct", k: b64u(k15), alg: JWK_ALG[key.algorithm.hash.name], key_ops: Array.from(key.usages), ext: key.extractable };
  }
  throw error("NotSupportedError", "HMAC: format " + format + " is not supported");
}
function sign4(alg, key, data) {
  return hmac(key.algorithm.hash.name, key[KEY2], data);
}
function verify4(alg, key, signature, data) {
  const mac2 = hmac(key.algorithm.hash.name, key[KEY2], data);
  if (mac2.length !== signature.length) return false;
  let diff = 0;
  for (let i = 0; i < mac2.length; i++) diff |= mac2[i] ^ signature[i];
  return diff === 0;
}
function validate8(op, alg) {
  if (op === "generateKey") keyLength(alg, error("OperationError", "HMAC key length cannot be 0"));
  if (op === "importKey" && alg.length !== void 0) keyLength(alg, error("DataError", "HMAC key length cannot be 0"));
}
function getKeyLength5(alg) {
  return keyLength(alg, new TypeError("HmacImportParams.length cannot be 0"));
}

// crypto/subtle/ec.js
var EC_OID = "1.2.840.10045.2.1";
function curve(name, oid2, p, b, n, gx, gy) {
  const P6 = fromHex(p), ctx5 = mont(P6), N3 = fromHex(n);
  const C = {
    name,
    oid: oid2,
    p: P6,
    ctx: ctx5,
    n: N3,
    size: bitLength(P6) + 7 >>> 3,
    nbits: bitLength(N3),
    nsize: bitLength(N3) + 7 >>> 3,
    one: tomont(ONE, ctx5),
    b: tomont(fromHex(b), ctx5),
    sqrtExp: shr(add(P6, ONE), 2)
    // (p + 1) / 4: p = 3 mod 4 for all three curves
  };
  C.G = [tomont(fromHex(gx), ctx5), tomont(fromHex(gy), ctx5), C.one];
  return C;
}
var CURVES = {
  "P-256": curve(
    "P-256",
    "1.2.840.10045.3.1.7",
    "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
  ),
  "P-384": curve(
    "P-384",
    "1.3.132.0.34",
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
    "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
  ),
  "P-521": curve(
    "P-521",
    "1.3.132.0.35",
    "1" + "f".repeat(130),
    "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
    "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
    "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
    "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650"
  )
};
function double(C, P6) {
  const x2 = P6[0], y = P6[1], z = P6[2], p = C.p, c = C.ctx;
  if (!z.length || !y.length) return [C.one, C.one, ZERO];
  const mul6 = (a, b) => montmul(a, b, c), add8 = (a, b) => addmod(a, b, p), sub6 = (a, b) => submod(a, b, p);
  const delta = mul6(z, z), gamma = mul6(y, y), beta = mul6(x2, gamma);
  const t = mul6(sub6(x2, delta), add8(x2, delta)), alpha = add8(add8(t, t), t);
  const beta4 = add8(add8(beta, beta), add8(beta, beta)), beta8 = add8(beta4, beta4);
  const x3 = sub6(mul6(alpha, alpha), beta8);
  const yz = add8(y, z), z3 = sub6(sub6(mul6(yz, yz), gamma), delta);
  let g2 = mul6(gamma, gamma);
  g2 = add8(g2, g2);
  g2 = add8(g2, g2);
  g2 = add8(g2, g2);
  const y3 = sub6(mul6(alpha, sub6(beta4, x3)), g2);
  return [x3, y3, z3];
}
function add2(C, P6, Q3) {
  if (!P6[2].length) return Q3;
  if (!Q3[2].length) return P6;
  const p = C.p, c = C.ctx;
  const mul6 = (a, b) => montmul(a, b, c), plus = (a, b) => addmod(a, b, p), sub6 = (a, b) => submod(a, b, p);
  const z1z1 = mul6(P6[2], P6[2]), z2z2 = mul6(Q3[2], Q3[2]);
  const u1 = mul6(P6[0], z2z2), u2 = mul6(Q3[0], z1z1);
  const s1 = mul6(mul6(P6[1], Q3[2]), z2z2), s2 = mul6(mul6(Q3[1], P6[2]), z1z1);
  const h = sub6(u2, u1), r = sub6(s2, s1);
  if (!h.length) return r.length ? [C.one, C.one, ZERO] : double(C, P6);
  const h2 = plus(h, h), i = mul6(h2, h2), j = mul6(h, i), r2 = plus(r, r), v = mul6(u1, i);
  const x3 = sub6(sub6(mul6(r2, r2), j), plus(v, v));
  const s1j = mul6(s1, j);
  const y3 = sub6(mul6(r2, sub6(v, x3)), plus(s1j, s1j));
  const zz = plus(P6[2], Q3[2]);
  const z3 = mul6(sub6(sub6(mul6(zz, zz), z1z1), z2z2), h);
  return [x3, y3, z3];
}
function multiply(C, k15, P6) {
  const tbl = [[C.one, C.one, ZERO], P6];
  for (let i = 2; i < 16; i++) tbl[i] = add2(C, tbl[i - 1], P6);
  let R2 = tbl[0];
  for (let i = (bitLength(k15) + 3 >>> 2) - 1; i >= 0; i--) {
    R2 = double(C, double(C, double(C, double(C, R2))));
    const w = k15[i >>> 3] >>> ((i & 7) << 2) & 15;
    if (w) R2 = add2(C, R2, tbl[w]);
  }
  return R2;
}
function affine(C, P6) {
  if (!P6[2].length) return null;
  const c = C.ctx, z = frommont(P6[2], c);
  const zi = tomont(powmod(z, sub(C.p, fromInt(2)), C.p, c), c);
  const zi2 = montmul(zi, zi, c);
  return { x: frommont(montmul(P6[0], zi2, c), c), y: frommont(montmul(P6[1], montmul(zi2, zi, c), c), c) };
}
function jacobian(C, A) {
  return [tomont(A.x, C.ctx), tomont(A.y, C.ctx), C.one];
}
function onCurve(C, A) {
  if (cmp(A.x, C.p) >= 0 || cmp(A.y, C.p) >= 0) return false;
  const c = C.ctx, x2 = tomont(A.x, c), y = tomont(A.y, c);
  const x3 = montmul(montmul(x2, x2, c), x2, c);
  const rhs = addmod(submod(x3, addmod(addmod(x2, x2, C.p), x2, C.p), C.p), C.b, C.p);
  return !cmp(montmul(y, y, c), rhs);
}
function decodePoint(C, b) {
  const s = C.size;
  if (b.length === 2 * s + 1 && b[0] === 4) {
    const A = { x: fromBytes(b.subarray(1, 1 + s)), y: fromBytes(b.subarray(1 + s)) };
    if (!onCurve(C, A)) throw error("DataError", C.name + ": the point is not on the curve");
    return A;
  }
  if (b.length === s + 1 && (b[0] === 2 || b[0] === 3)) {
    const x2 = fromBytes(b.subarray(1));
    if (cmp(x2, C.p) >= 0) throw error("DataError", C.name + ": bad point");
    const c = C.ctx, xm = tomont(x2, c);
    const rhs = addmod(submod(montmul(montmul(xm, xm, c), xm, c), addmod(addmod(xm, xm, C.p), xm, C.p), C.p), C.b, C.p);
    let y = powmod(frommont(rhs, c), C.sqrtExp, C.p, c);
    if ((y.length ? y[0] & 1 : 0) !== (b[0] & 1)) y = sub(C.p, y);
    const A = { x: x2, y: mod(y, C.p) };
    if (!onCurve(C, A)) throw error("DataError", C.name + ": the point is not on the curve");
    return A;
  }
  throw error("DataError", C.name + ": bad point encoding");
}
function encodePoint(C, A) {
  const r = new Uint8Array(1 + 2 * C.size);
  r[0] = 4;
  r.set(toBytes(A.x, C.size), 1);
  r.set(toBytes(A.y, C.size), 1 + C.size);
  return r;
}
function randomScalar(C) {
  const top = C.nbits - (C.nsize - 1) * 8;
  for (; ; ) {
    const b = getRandomValues(new Uint8Array(C.nsize));
    b[0] &= (1 << top) - 1;
    const d = fromBytes(b);
    if (d.length && cmp(d, C.n) < 0) return d;
  }
}
function publicOf(C, d) {
  return affine(C, multiply(C, d, C.G));
}
function needs2(key, type) {
  if (key.type !== type) throw error("InvalidAccessError", key.algorithm.name + ": the operation needs a " + type + " key");
  return key[KEY2];
}
function truncate(secret, length) {
  if (length === null) return secret;
  if (length > secret.length * 8) throw error("OperationError", "deriveBits: length is larger than the secret");
  const r = secret.slice(0, length + 7 >>> 3);
  if (length & 7) r[r.length - 1] &= 255 << 8 - (length & 7);
  return r;
}
function peer(alg, key) {
  const pub = alg.public;
  if (pub.type !== "public") throw error("InvalidAccessError", key.algorithm.name + ": algorithm.public must be a public key");
  if (pub.algorithm.name !== key.algorithm.name) throw error("InvalidAccessError", key.algorithm.name + ": key algorithm mismatch");
  if (pub.algorithm.namedCurve !== key.algorithm.namedCurve) throw error("InvalidAccessError", key.algorithm.name + ": named curve mismatch");
  return pub[KEY2];
}
function curveOf(alg) {
  const C = CURVES[alg.namedCurve];
  if (!C) throw error("NotSupportedError", alg.name + ": unsupported namedCurve " + alg.namedCurve);
  return C;
}
function keys3(name, use, jwkAlg, pub, priv) {
  const algorithm2 = (C) => ({ name, namedCurve: C.name });
  function privateFrom(C, d, A) {
    if (!d.length || cmp(d, C.n) >= 0) throw error("DataError", name + ": bad private key");
    const Q3 = publicOf(C, d);
    if (A && (cmp(A.x, Q3.x) || cmp(A.y, Q3.y))) throw error("DataError", name + ": the public key does not match the private key");
    return { x: Q3.x, y: Q3.y, d };
  }
  return {
    generateKey(alg, extractable, usages2) {
      allow(usages2, pub.concat(priv));
      const C = curveOf(alg), d = randomScalar(C), Q3 = publicOf(C, d);
      return {
        publicKey: createKey("public", true, algorithm2(C), usages2.filter((u) => pub.indexOf(u) >= 0), { x: Q3.x, y: Q3.y }),
        privateKey: createKey("private", extractable, algorithm2(C), usages2.filter((u) => priv.indexOf(u) >= 0), { x: Q3.x, y: Q3.y, d })
      };
    },
    getPublicKey(key, usages2) {
      const k15 = key[KEY2];
      return publicKey(key, usages2, pub, { x: k15.x, y: k15.y });
    },
    validate(op, alg) {
      if (op === "generateKey" || op === "importKey") curveOf(alg);
    },
    importKey(format, data, alg, extractable, usages2) {
      const C = curveOf(alg);
      let k15, type = "public";
      if (format === "raw") {
        allow(usages2, pub);
        k15 = decodePoint(C, data);
      } else if (format === "spki") {
        allow(usages2, pub);
        const top = children(data, root(data, 48));
        if (top.length !== 2) throw error("DataError", name + ": bad SubjectPublicKeyInfo");
        curveOfAlgorithmIdentifier(data, top[0], C);
        k15 = decodePoint(C, bitstring(data, top[1]));
      } else if (format === "pkcs8") {
        allow(usages2, priv);
        type = "private";
        const top = children(data, root(data, 48));
        if (top.length < 3) throw error("DataError", name + ": bad PrivateKeyInfo");
        curveOfAlgorithmIdentifier(data, top[1], C);
        const sk = octetstring(data, top[2]), f = children(sk, root(sk, 48));
        if (f.length < 2 || uint(sk, f[0]).length !== 1 || uint(sk, f[0])[0] !== 1) throw error("DataError", name + ": bad ECPrivateKey");
        let A = null;
        for (let i = 2; i < f.length; i++) {
          if (f[i].tag === 160) {
            const o = children(sk, f[i]);
            if (o.length !== 1 || oidOf(sk, o[0]) !== C.oid) throw error("DataError", name + ": named curve mismatch");
          } else if (f[i].tag === 161) {
            const o = children(sk, f[i]);
            if (o.length !== 1) throw error("DataError", name + ": bad ECPrivateKey public key");
            A = decodePoint(C, bitstring(sk, o[0]));
          } else throw error("DataError", name + ": bad ECPrivateKey");
        }
        k15 = privateFrom(C, fromBytes(octetstring(sk, f[1])), A);
      } else if (format === "jwk") {
        type = data.d !== void 0 ? "private" : "public";
        allow(usages2, type === "private" ? priv : pub);
        check2(data, "EC", use, usages2, extractable);
        if (data.crv !== C.name) throw error("DataError", "JWK member crv does not match namedCurve");
        if (jwkAlg && data.alg !== void 0 && data.alg !== jwkAlg(C.name)) throw error("DataError", "JWK member alg does not match the algorithm");
        if (data.x === void 0 || data.y === void 0) throw error("DataError", "JWK members x and y are required");
        const x2 = unb64u(data.x, "x"), y = unb64u(data.y, "y");
        if (x2.length !== C.size || y.length !== C.size) throw error("DataError", "JWK members x and y have a wrong length");
        const A = { x: fromBytes(x2), y: fromBytes(y) };
        if (!onCurve(C, A)) throw error("DataError", name + ": the point is not on the curve");
        if (type === "private") {
          const d = unb64u(data.d, "d");
          if (d.length !== C.nsize) throw error("DataError", "JWK member d has a wrong length");
          k15 = privateFrom(C, fromBytes(d), A);
        } else k15 = A;
      } else throw error("NotSupportedError", name + ": format " + format + " is not supported");
      return createKey(type, extractable, algorithm2(C), usages2, k15);
    },
    exportKey(format, key) {
      const C = CURVES[key.algorithm.namedCurve], k15 = key[KEY2];
      const only = (t) => {
        if (key.type !== t) throw error("InvalidAccessError", name + ": only a " + t + " key exports as " + format);
      };
      const algId = () => seq(oid(EC_OID), oid(C.oid));
      if (format === "raw") {
        only("public");
        return encodePoint(C, k15);
      }
      if (format === "spki") {
        only("public");
        return seq(algId(), bits(encodePoint(C, k15)));
      }
      if (format === "pkcs8") {
        only("private");
        const ecpk = seq(int(Uint8Array.of(1)), octets(toBytes(k15.d, C.nsize)), tlv(161, bits(encodePoint(C, k15))));
        return seq(int(Uint8Array.of(0)), algId(), octets(ecpk));
      }
      if (format === "jwk") {
        const j = { kty: "EC", crv: C.name, x: b64u(toBytes(k15.x, C.size)), y: b64u(toBytes(k15.y, C.size)) };
        if (key.type === "private") j.d = b64u(toBytes(k15.d, C.nsize));
        j.key_ops = Array.from(key.usages);
        j.ext = key.extractable;
        return j;
      }
      throw error("NotSupportedError", name + ": format " + format + " is not supported");
    }
  };
}
function curveOfAlgorithmIdentifier(b, n, C) {
  const a = children(b, n);
  if (n.tag !== 48 || a.length !== 2 || oidOf(b, a[0]) !== EC_OID) throw error("DataError", "not an EC key");
  if (a[1].tag !== 6 || oidOf(b, a[1]) !== C.oid) throw error("DataError", "named curve mismatch");
}
function okpKeys(name, oid2, use, jwkAlgs, exportAlg, pub, priv, derive, size3) {
  size3 = size3 || 32;
  const algorithm2 = () => ({ name });
  function exact(b, what) {
    if (b.length !== size3) throw error("DataError", name + ": " + what + " must be " + size3 + " bytes");
    return Uint8Array.from(b);
  }
  function checkAlgorithmIdentifier(b, n) {
    const a = children(b, n);
    if (n.tag !== 48 || a.length !== 1 || oidOf(b, a[0]) !== oid2) throw error("DataError", "not an " + name + " key");
  }
  return {
    generateKey(alg, extractable, usages2) {
      allow(usages2, pub.concat(priv));
      const d = getRandomValues(new Uint8Array(size3)), x2 = derive(d);
      return {
        publicKey: createKey("public", true, algorithm2(), usages2.filter((u) => pub.indexOf(u) >= 0), { x: x2 }),
        privateKey: createKey("private", extractable, algorithm2(), usages2.filter((u) => priv.indexOf(u) >= 0), { x: x2, d })
      };
    },
    getPublicKey(key, usages2) {
      return publicKey(key, usages2, pub, { x: key[KEY2].x });
    },
    importKey(format, data, alg, extractable, usages2) {
      let k15, type = "public";
      if (format === "raw") {
        allow(usages2, pub);
        k15 = { x: exact(data, "raw key") };
      } else if (format === "spki") {
        allow(usages2, pub);
        const top = children(data, root(data, 48));
        if (top.length !== 2) throw error("DataError", name + ": bad SubjectPublicKeyInfo");
        checkAlgorithmIdentifier(data, top[0]);
        k15 = { x: exact(bitstring(data, top[1]), "public key") };
      } else if (format === "pkcs8") {
        allow(usages2, priv);
        type = "private";
        const top = children(data, root(data, 48));
        if (top.length < 3) throw error("DataError", name + ": bad PrivateKeyInfo");
        checkAlgorithmIdentifier(data, top[1]);
        const o = octetstring(data, top[2]);
        const d = exact(octetstring(o, root(o, 4)), "private key");
        k15 = { x: derive(d), d };
      } else if (format === "jwk") {
        type = data.d !== void 0 ? "private" : "public";
        allow(usages2, type === "private" ? priv : pub);
        check2(data, "OKP", use, usages2, extractable);
        if (data.crv !== name) throw error("DataError", "JWK member crv must be " + name);
        if (jwkAlgs && data.alg !== void 0 && jwkAlgs.indexOf(data.alg) < 0) throw error("DataError", "JWK member alg does not match the algorithm");
        if (data.x === void 0) throw error("DataError", "JWK member x is required");
        const x2 = exact(unb64u(data.x, "x"), "x");
        if (type === "private") {
          const d = exact(unb64u(data.d, "d"), "d"), q = derive(d);
          for (let i = 0; i < size3; i++) if (q[i] !== x2[i]) throw error("DataError", name + ": the public key does not match the private key");
          k15 = { x: x2, d };
        } else k15 = { x: x2 };
      } else throw error("NotSupportedError", name + ": format " + format + " is not supported");
      return createKey(type, extractable, algorithm2(), usages2, k15);
    },
    exportKey(format, key) {
      const k15 = key[KEY2];
      const only = (t) => {
        if (key.type !== t) throw error("InvalidAccessError", name + ": only a " + t + " key exports as " + format);
      };
      const algId = () => seq(oid(oid2));
      if (format === "raw") {
        only("public");
        return Uint8Array.from(k15.x);
      }
      if (format === "spki") {
        only("public");
        return seq(algId(), bits(k15.x));
      }
      if (format === "pkcs8") {
        only("private");
        return seq(int(Uint8Array.of(0)), algId(), octets(octets(k15.d)));
      }
      if (format === "jwk") {
        const j = { kty: "OKP", crv: name, x: b64u(k15.x) };
        if (key.type === "private") j.d = b64u(k15.d);
        if (exportAlg) j.alg = exportAlg;
        j.key_ops = Array.from(key.usages);
        j.ext = key.extractable;
        return j;
      }
      throw error("NotSupportedError", name + ": format " + format + " is not supported");
    }
  };
}

// crypto/subtle/ecdsa.js
var JWK4 = { "P-256": "ES256", "P-384": "ES384", "P-521": "ES512" };
var k8 = keys3("ECDSA", "sig", (c) => JWK4[c], ["verify"], ["sign"]);
var generateKey10 = k8.generateKey;
var importKey10 = k8.importKey;
var exportKey10 = k8.exportKey;
var getPublicKey5 = k8.getPublicKey;
var validate9 = k8.validate;
function bits2int(C, b) {
  const v = fromBytes(b), extra = b.length * 8 - C.nbits;
  return extra > 0 ? shr(v, extra) : v;
}
function concat() {
  let n = 0;
  for (let i = 0; i < arguments.length; i++) n += arguments[i].length;
  const r = new Uint8Array(n);
  for (let i = 0, p = 0; i < arguments.length; i++) {
    r.set(arguments[i], p);
    p += arguments[i].length;
  }
  return r;
}
function sign5(alg, key, data) {
  const kk = needs2(key, "private"), C = CURVES[key.algorithm.namedCurve], name = alg.hash.name;
  const h1 = hash(name).f(data), z = bits2int(C, h1), len = C.nsize;
  const x2 = toBytes(kk.d, len), h = toBytes(mod(z, C.n), len), hl = hash(name).size;
  let V2 = new Uint8Array(hl).fill(1), K3 = new Uint8Array(hl);
  K3 = hmac(name, K3, concat(V2, [0], x2, h));
  V2 = hmac(name, K3, V2);
  K3 = hmac(name, K3, concat(V2, [1], x2, h));
  V2 = hmac(name, K3, V2);
  for (; ; ) {
    let T = new Uint8Array(0);
    while (T.length < len) {
      V2 = hmac(name, K3, V2);
      T = concat(T, V2);
    }
    const kn = bits2int(C, T.subarray(0, len));
    if (kn.length && cmp(kn, C.n) < 0) {
      const R2 = affine(C, multiply(C, kn, C.G));
      const r = mod(R2.x, C.n);
      if (r.length) {
        const ki = powmod(kn, sub(C.n, fromInt(2)), C.n);
        const s = mulmod(ki, mod(add(z, mulmod(r, kk.d, C.n)), C.n), C.n);
        if (s.length) return concat(toBytes(r, len), toBytes(s, len));
      }
    }
    K3 = hmac(name, K3, concat(V2, [0]));
    V2 = hmac(name, K3, V2);
  }
}
function verify5(alg, key, signature, data) {
  const kk = needs2(key, "public"), C = CURVES[key.algorithm.namedCurve], len = C.nsize;
  if (signature.length !== 2 * len) return false;
  const r = fromBytes(signature.subarray(0, len)), s = fromBytes(signature.subarray(len));
  if (!r.length || !s.length || cmp(r, C.n) >= 0 || cmp(s, C.n) >= 0) return false;
  const z = bits2int(C, hash(alg.hash.name).f(data));
  const w = powmod(s, sub(C.n, fromInt(2)), C.n);
  const u1 = mulmod(mod(z, C.n), w, C.n), u2 = mulmod(r, w, C.n);
  const X = affine(C, add2(C, multiply(C, u1, C.G), multiply(C, u2, jacobian(C, kk))));
  return !!X && !cmp(mod(X.x, C.n), r);
}

// crypto/subtle/ecdh.js
var ecdh_exports = {};
__export(ecdh_exports, {
  deriveBits: () => deriveBits2,
  exportKey: () => exportKey11,
  generateKey: () => generateKey11,
  getPublicKey: () => getPublicKey6,
  importKey: () => importKey11,
  validate: () => validate10
});
var k9 = keys3("ECDH", "enc", null, [], ["deriveKey", "deriveBits"]);
var generateKey11 = k9.generateKey;
var importKey11 = k9.importKey;
var exportKey11 = k9.exportKey;
var getPublicKey6 = k9.getPublicKey;
var validate10 = k9.validate;
function deriveBits2(alg, key, length) {
  const kk = needs2(key, "private"), Q3 = peer(alg, key), C = CURVES[key.algorithm.namedCurve];
  const S3 = affine(C, multiply(C, kk.d, jacobian(C, Q3)));
  if (!S3) throw error("OperationError", "ECDH: the shared point is at infinity");
  return truncate(toBytes(S3.x, C.size), length);
}

// crypto/subtle/ed25519.js
var ed25519_exports = {};
__export(ed25519_exports, {
  exportKey: () => exportKey12,
  generateKey: () => generateKey12,
  getPublicKey: () => getPublicKey7,
  importKey: () => importKey12,
  publicKeyOf: () => publicKeyOf,
  sign: () => sign6,
  verify: () => verify6
});

// crypto/subtle/sha-512.js
var sha_512_exports = {};
__export(sha_512_exports, {
  digest: () => digest2,
  midstate512: () => midstate512,
  sha384: () => sha384,
  sha512: () => sha512
});
var K = new Uint32Array([
  1116352408,
  3609767458,
  1899447441,
  602891725,
  3049323471,
  3964484399,
  3921009573,
  2173295548,
  961987163,
  4081628472,
  1508970993,
  3053834265,
  2453635748,
  2937671579,
  2870763221,
  3664609560,
  3624381080,
  2734883394,
  310598401,
  1164996542,
  607225278,
  1323610764,
  1426881987,
  3590304994,
  1925078388,
  4068182383,
  2162078206,
  991336113,
  2614888103,
  633803317,
  3248222580,
  3479774868,
  3835390401,
  2666613458,
  4022224774,
  944711139,
  264347078,
  2341262773,
  604807628,
  2007800933,
  770255983,
  1495990901,
  1249150122,
  1856431235,
  1555081692,
  3175218132,
  1996064986,
  2198950837,
  2554220882,
  3999719339,
  2821834349,
  766784016,
  2952996808,
  2566594879,
  3210313671,
  3203337956,
  3336571891,
  1034457026,
  3584528711,
  2466948901,
  113926993,
  3758326383,
  338241895,
  168717936,
  666307205,
  1188179964,
  773529912,
  1546045734,
  1294757372,
  1522805485,
  1396182291,
  2643833823,
  1695183700,
  2343527390,
  1986661051,
  1014477480,
  2177026350,
  1206759142,
  2456956037,
  344077627,
  2730485921,
  1290863460,
  2820302411,
  3158454273,
  3259730800,
  3505952657,
  3345764771,
  106217008,
  3516065817,
  3606008344,
  3600352804,
  1432725776,
  4094571909,
  1467031594,
  275423344,
  851169720,
  430227734,
  3100823752,
  506948616,
  1363258195,
  659060556,
  3750685593,
  883997877,
  3785050280,
  958139571,
  3318307427,
  1322822218,
  3812723403,
  1537002063,
  2003034995,
  1747873779,
  3602036899,
  1955562222,
  1575990012,
  2024104815,
  1125592928,
  2227730452,
  2716904306,
  2361852424,
  442776044,
  2428436474,
  593698344,
  2756734187,
  3733110249,
  3204031479,
  2999351573,
  3329325298,
  3815920427,
  3391569614,
  3928383900,
  3515267271,
  566280711,
  3940187606,
  3454069534,
  4118630271,
  4000239992,
  116418474,
  1914138554,
  174292421,
  2731055270,
  289380356,
  3203993006,
  460393269,
  320620315,
  685471733,
  587496836,
  852142971,
  1086792851,
  1017036298,
  365543100,
  1126000580,
  2618297676,
  1288033470,
  3409855158,
  1501505948,
  4234509866,
  1607167915,
  987167468,
  1816402316,
  1246189591
]);
var IV512 = [
  1779033703,
  4089235720,
  3144134277,
  2227873595,
  1013904242,
  4271175723,
  2773480762,
  1595750129,
  1359893119,
  2917565137,
  2600822924,
  725511199,
  528734635,
  4215389547,
  1541459225,
  327033209
];
var IV384 = [
  3418070365,
  3238371032,
  1654270250,
  914150663,
  2438529370,
  812702999,
  355462360,
  4144912697,
  1731405415,
  4290775857,
  2394180231,
  1750603025,
  3675008525,
  1694076839,
  1203062813,
  3204075428
];
var B3 = 4294967296;
var W = new Uint32Array(160);
function hash2(data, iv2, out, from) {
  const n = data.length, total = from ? n + 128 : n;
  const len = n + 144 & ~127;
  const m = new Uint8Array(len);
  m.set(data);
  m[n] = 128;
  const hiBits = Math.floor(total / 536870912), loBits = total << 3 >>> 0;
  m[len - 8] = hiBits >>> 24;
  m[len - 7] = hiBits >>> 16;
  m[len - 6] = hiBits >>> 8;
  m[len - 5] = hiBits;
  m[len - 4] = loBits >>> 24;
  m[len - 3] = loBits >>> 16;
  m[len - 2] = loBits >>> 8;
  m[len - 1] = loBits;
  const H4 = new Uint32Array(from || iv2);
  compress(H4, m, len);
  const r = new Uint8Array(out);
  for (let i = 0; i < out; i++) r[i] = H4[i >>> 2] >>> (3 - (i & 3) << 3);
  return r;
}
function midstate512(block2) {
  const H4 = new Uint32Array(IV512);
  compress(H4, block2, 128);
  return H4;
}
function compress(H4, m, len) {
  for (let p = 0; p < len; p += 128) {
    for (let i = 0; i < 32; i++) {
      const j = p + i * 4;
      W[i] = m[j] << 24 | m[j + 1] << 16 | m[j + 2] << 8 | m[j + 3];
    }
    for (let i = 32; i < 160; i += 2) {
      const xh = W[i - 30], xl = W[i - 29], yh = W[i - 4], yl = W[i - 3];
      const s0h = (xh >>> 1 | xl << 31) ^ (xh >>> 8 | xl << 24) ^ xh >>> 7;
      const s0l = (xl >>> 1 | xh << 31) ^ (xl >>> 8 | xh << 24) ^ (xl >>> 7 | xh << 25);
      const s1h = (yh >>> 19 | yl << 13) ^ (yl >>> 29 | yh << 3) ^ yh >>> 6;
      const s1l = (yl >>> 19 | yh << 13) ^ (yh >>> 29 | yl << 3) ^ (yl >>> 6 | yh << 26);
      const lo = (s0l >>> 0) + (s1l >>> 0) + W[i - 13] + W[i - 31];
      const l = lo >>> 0;
      W[i + 1] = l;
      W[i] = s0h + s1h + W[i - 14] + W[i - 32] + (lo - l) / B3;
    }
    let ah = H4[0], al = H4[1], bh = H4[2], bl = H4[3], ch = H4[4], cl = H4[5], dh = H4[6], dl = H4[7];
    let eh = H4[8], el = H4[9], fh = H4[10], fl = H4[11], gh = H4[12], gl = H4[13], hh = H4[14], hl = H4[15];
    for (let i = 0; i < 160; i += 2) {
      const S1h = (eh >>> 14 | el << 18) ^ (eh >>> 18 | el << 14) ^ (el >>> 9 | eh << 23);
      const S1l = (el >>> 14 | eh << 18) ^ (el >>> 18 | eh << 14) ^ (eh >>> 9 | el << 23);
      const chh = eh & fh ^ ~eh & gh, chl = el & fl ^ ~el & gl;
      let lo = hl + (S1l >>> 0) + (chl >>> 0) + K[i + 1] + W[i + 1];
      const t1l = lo >>> 0;
      const t1h = hh + S1h + chh + K[i] + W[i] + (lo - t1l) / B3 | 0;
      const S0h = (ah >>> 28 | al << 4) ^ (al >>> 2 | ah << 30) ^ (al >>> 7 | ah << 25);
      const S0l = (al >>> 28 | ah << 4) ^ (ah >>> 2 | al << 30) ^ (ah >>> 7 | al << 25);
      const mjh = ah & bh ^ ah & ch ^ bh & ch, mjl = al & bl ^ al & cl ^ bl & cl;
      hh = gh;
      hl = gl;
      gh = fh;
      gl = fl;
      fh = eh;
      fl = el;
      lo = dl + t1l;
      el = lo >>> 0;
      eh = dh + t1h + (lo - el) / B3 | 0;
      dh = ch;
      dl = cl;
      ch = bh;
      cl = bl;
      bh = ah;
      bl = al;
      lo = t1l + (S0l >>> 0) + (mjl >>> 0);
      al = lo >>> 0;
      ah = t1h + S0h + mjh + (lo - al) / B3 | 0;
    }
    const v = [ah, al, bh, bl, ch, cl, dh, dl, eh, el, fh, fl, gh, gl, hh, hl];
    for (let i = 0; i < 16; i += 2) {
      const lo = H4[i + 1] + (v[i + 1] >>> 0);
      H4[i + 1] = lo;
      H4[i] = H4[i] + v[i] + (lo >= B3 ? 1 : 0);
    }
  }
}
function sha512(data, from) {
  return hash2(data, IV512, 64, from);
}
function sha384(data) {
  return hash2(data, IV384, 48);
}
function digest2(alg, data) {
  return alg.name === "SHA-384" ? sha384(data) : sha512(data);
}

// crypto/subtle/ed25519.js
var P = fromHex("7f" + "f".repeat(60) + "ed");
var ctx = mont(P);
var L = fromHex("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed");
var M = (a) => tomont(a, ctx);
var mul2 = (a, b) => montmul(a, b, ctx);
var add3 = (a, b) => addmod(a, b, P);
var sub2 = (a, b) => submod(a, b, P);
var ONE2 = M(ONE);
var inv = (a) => M(powmod(frommont(a, ctx), sub(P, fromInt(2)), P, ctx));
var D = M(mulmod(sub(P, fromInt(121665)), invmod(fromInt(121666), P), P));
var D22 = add3(D, D);
var SQRT_M1 = M(powmod(fromInt(2), shr(sub(P, ONE), 2), P));
var EXP = shr(sub(P, fromInt(5)), 3);
var ZERO_POINT = [ZERO, ONE2, ONE2, ZERO];
function padd(p, q) {
  const a = mul2(sub2(p[1], p[0]), sub2(q[1], q[0])), b = mul2(add3(p[1], p[0]), add3(q[1], q[0]));
  const c = mul2(mul2(p[3], D22), q[3]), zz = mul2(p[2], q[2]), d = add3(zz, zz);
  const e = sub2(b, a), f = sub2(d, c), g2 = add3(d, c), h = add3(b, a);
  return [mul2(e, f), mul2(g2, h), mul2(f, g2), mul2(e, h)];
}
function smul(k15, Q3) {
  const tbl = [ZERO_POINT, Q3];
  for (let i = 2; i < 16; i++) tbl[i] = padd(tbl[i - 1], Q3);
  let R2 = ZERO_POINT;
  for (let i = (bitLength(k15) + 3 >>> 2) - 1; i >= 0; i--) {
    R2 = padd(R2, R2);
    R2 = padd(R2, R2);
    R2 = padd(R2, R2);
    R2 = padd(R2, R2);
    const w = k15[i >>> 3] >>> ((i & 7) << 2) & 15;
    if (w) R2 = padd(R2, tbl[w]);
  }
  return R2;
}
function encode2(p) {
  const zi = inv(p[2]), x2 = frommont(mul2(p[0], zi), ctx), y = frommont(mul2(p[1], zi), ctx);
  const r = toBytes(y, 32, true);
  r[31] |= (x2.length ? x2[0] & 1 : 0) << 7;
  return r;
}
function decode(b) {
  const yb = Uint8Array.from(b), sign11 = yb[31] >>> 7;
  yb[31] &= 127;
  const yn = fromBytes(yb, true);
  if (cmp(yn, P) >= 0) return null;
  const y = M(yn), y2 = mul2(y, y), u = sub2(y2, ONE2), v = add3(mul2(D, y2), ONE2);
  const v3 = mul2(mul2(v, v), v), v7 = mul2(mul2(v3, v3), v);
  let x2 = mul2(mul2(u, v3), M(powmod(frommont(mul2(u, v7), ctx), EXP, P, ctx)));
  const vx2 = mul2(v, mul2(x2, x2));
  if (cmp(vx2, u)) {
    if (cmp(vx2, sub2(ZERO, u))) return null;
    x2 = mul2(x2, SQRT_M1);
  }
  let xn = frommont(x2, ctx);
  if (!xn.length && sign11) return null;
  if ((xn.length ? xn[0] & 1 : 0) !== sign11) xn = sub(P, xn);
  x2 = M(xn);
  return [x2, y, ONE2, mul2(x2, y)];
}
var B4 = decode(toBytes(fromHex("6666666666666666666666666666666666666666666666666666666666666658"), 32, true));
function expand2(seed) {
  const h = sha512(seed), a = h.slice(0, 32);
  a[0] &= 248;
  a[31] &= 127;
  a[31] |= 64;
  return { s: fromBytes(a, true), prefix: h.subarray(32) };
}
function concat2(a, b, c) {
  const r = new Uint8Array(a.length + b.length + c.length);
  r.set(a);
  r.set(b, a.length);
  r.set(c, a.length + b.length);
  return r;
}
function scalarOf(h) {
  return mod(fromBytes(h, true), L);
}
function publicKeyOf(seed) {
  return encode2(smul(expand2(seed).s, B4));
}
var k10 = okpKeys("Ed25519", "1.3.101.112", "sig", ["Ed25519", "EdDSA"], "Ed25519", ["verify"], ["sign"], publicKeyOf);
var generateKey12 = k10.generateKey;
var importKey12 = k10.importKey;
var exportKey12 = k10.exportKey;
var getPublicKey7 = k10.getPublicKey;
function sign6(alg, key, data) {
  const kk = needs2(key, "private"), e = expand2(kk.d), A = kk.x;
  const r = scalarOf(sha512(concat2(e.prefix, data, new Uint8Array(0))));
  const R2 = encode2(smul(r, B4));
  const h = scalarOf(sha512(concat2(R2, A, data)));
  const S3 = mod(add(r, mul(h, e.s)), L);
  const sig = new Uint8Array(64);
  sig.set(R2);
  sig.set(toBytes(S3, 32, true), 32);
  return sig;
}
function verify6(alg, key, signature, data) {
  const kk = needs2(key, "public");
  if (signature.length !== 64) return false;
  const A = decode(kk.x), Rb = signature.subarray(0, 32), R2 = decode(Rb);
  if (!A || !R2) return false;
  const S3 = fromBytes(signature.subarray(32), true);
  if (cmp(S3, L) >= 0) return false;
  const h = scalarOf(sha512(concat2(Rb, kk.x, data)));
  const left = encode2(smul(S3, B4)), right = encode2(padd(R2, smul(h, A)));
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= left[i] ^ right[i];
  return diff === 0;
}

// crypto/subtle/x25519.js
var x25519_exports = {};
__export(x25519_exports, {
  deriveBits: () => deriveBits3,
  exportKey: () => exportKey13,
  generateKey: () => generateKey13,
  getPublicKey: () => getPublicKey8,
  importKey: () => importKey13,
  publicKeyOf: () => publicKeyOf2,
  x25519: () => x25519
});
var P2 = fromHex("7f" + "f".repeat(60) + "ed");
var ctx2 = mont(P2);
var M2 = (a) => tomont(a, ctx2);
var mul3 = (a, b) => montmul(a, b, ctx2);
var add4 = (a, b) => addmod(a, b, P2);
var sub3 = (a, b) => submod(a, b, P2);
var ONE3 = M2(ONE);
var A24 = M2(fromInt(121665));
var PM2 = sub(P2, fromInt(2));
var NINE = new Uint8Array(32);
NINE[0] = 9;
function x25519(k15, u) {
  const kc = Uint8Array.from(k15);
  kc[0] &= 248;
  kc[31] &= 127;
  kc[31] |= 64;
  const kn = fromBytes(kc, true), ub = Uint8Array.from(u);
  ub[31] &= 127;
  const x1 = M2(mod(fromBytes(ub, true), P2));
  let x2 = ONE3, z2 = ZERO, x3 = x1, z3 = ONE3, swap = 0;
  for (let t = 254; t >= 0; t--) {
    const kt2 = bit(kn, t);
    if (swap ^ kt2) {
      let s = x2;
      x2 = x3;
      x3 = s;
      s = z2;
      z2 = z3;
      z3 = s;
    }
    swap = kt2;
    const a = add4(x2, z2), aa = mul3(a, a), b = sub3(x2, z2), bb = mul3(b, b), e = sub3(aa, bb);
    const c = add4(x3, z3), d = sub3(x3, z3), da = mul3(d, a), cb = mul3(c, b);
    const s1 = add4(da, cb), s2 = sub3(da, cb);
    x3 = mul3(s1, s1);
    z3 = mul3(x1, mul3(s2, s2));
    x2 = mul3(aa, bb);
    z2 = mul3(e, add4(aa, mul3(A24, e)));
  }
  if (swap) {
    x2 = x3;
    z2 = z3;
  }
  const zi = powmod(frommont(z2, ctx2), PM2, P2, ctx2);
  return toBytes(mulmod(frommont(x2, ctx2), zi, P2), 32, true);
}
function publicKeyOf2(d) {
  return x25519(d, NINE);
}
var k11 = okpKeys("X25519", "1.3.101.110", "enc", null, void 0, [], ["deriveKey", "deriveBits"], publicKeyOf2);
var generateKey13 = k11.generateKey;
var importKey13 = k11.importKey;
var exportKey13 = k11.exportKey;
var getPublicKey8 = k11.getPublicKey;
function deriveBits3(alg, key, length) {
  const kk = needs2(key, "private"), pub = peer(alg, key);
  const s = x25519(kk.d, pub.x);
  let any = 0;
  for (let i = 0; i < 32; i++) any |= s[i];
  if (!any) throw error("OperationError", "X25519: the shared secret is all zero");
  return truncate(s, length);
}

// crypto/subtle/ed448.js
var ed448_exports = {};
__export(ed448_exports, {
  exportKey: () => exportKey14,
  generateKey: () => generateKey14,
  getPublicKey: () => getPublicKey9,
  importKey: () => importKey14,
  publicKeyOf: () => publicKeyOf3,
  sign: () => sign7,
  validate: () => validate12,
  verify: () => verify7
});

// crypto/subtle/keccak.js
var keccak_exports = {};
__export(keccak_exports, {
  cshake: () => cshake,
  digest: () => digest3,
  kmac: () => kmac,
  kt: () => kt,
  permute: () => permute,
  sha3: () => sha3,
  shake: () => shake,
  sponge: () => sponge,
  turboshake: () => turboshake,
  validate: () => validate11
});
var RC = new Int32Array(48);
{
  let r = 1;
  for (let i = 0; i < 24; i++) {
    let lo = 0, hi = 0;
    for (let j = 0; j < 7; j++) {
      if (r & 1) {
        const b = (1 << j) - 1;
        if (b < 32) lo |= 1 << b;
        else hi |= 1 << b - 32;
      }
      r = r & 128 ? r << 1 ^ 369 : r << 1;
    }
    RC[2 * i] = lo;
    RC[2 * i + 1] = hi;
  }
}
function permute(s, rounds2) {
  let a00l = s[0], a00h = s[1], a10l = s[2], a10h = s[3], a20l = s[4], a20h = s[5], a30l = s[6], a30h = s[7], a40l = s[8], a40h = s[9], a01l = s[10], a01h = s[11], a11l = s[12], a11h = s[13], a21l = s[14], a21h = s[15], a31l = s[16], a31h = s[17], a41l = s[18], a41h = s[19], a02l = s[20], a02h = s[21], a12l = s[22], a12h = s[23], a22l = s[24], a22h = s[25], a32l = s[26], a32h = s[27], a42l = s[28], a42h = s[29], a03l = s[30], a03h = s[31], a13l = s[32], a13h = s[33], a23l = s[34], a23h = s[35], a33l = s[36], a33h = s[37], a43l = s[38], a43h = s[39], a04l = s[40], a04h = s[41], a14l = s[42], a14h = s[43], a24l = s[44], a24h = s[45], a34l = s[46], a34h = s[47], a44l = s[48], a44h = s[49];
  for (let round = 24 - rounds2; round < 24; round++) {
    const c0l = a00l ^ a01l ^ a02l ^ a03l ^ a04l, c0h = a00h ^ a01h ^ a02h ^ a03h ^ a04h;
    const c1l = a10l ^ a11l ^ a12l ^ a13l ^ a14l, c1h = a10h ^ a11h ^ a12h ^ a13h ^ a14h;
    const c2l = a20l ^ a21l ^ a22l ^ a23l ^ a24l, c2h = a20h ^ a21h ^ a22h ^ a23h ^ a24h;
    const c3l = a30l ^ a31l ^ a32l ^ a33l ^ a34l, c3h = a30h ^ a31h ^ a32h ^ a33h ^ a34h;
    const c4l = a40l ^ a41l ^ a42l ^ a43l ^ a44l, c4h = a40h ^ a41h ^ a42h ^ a43h ^ a44h;
    const d0l = c4l ^ (c1l << 1 | c1h >>> 31), d0h = c4h ^ (c1h << 1 | c1l >>> 31);
    const d1l = c0l ^ (c2l << 1 | c2h >>> 31), d1h = c0h ^ (c2h << 1 | c2l >>> 31);
    const d2l = c1l ^ (c3l << 1 | c3h >>> 31), d2h = c1h ^ (c3h << 1 | c3l >>> 31);
    const d3l = c2l ^ (c4l << 1 | c4h >>> 31), d3h = c2h ^ (c4h << 1 | c4l >>> 31);
    const d4l = c3l ^ (c0l << 1 | c0h >>> 31), d4h = c3h ^ (c0h << 1 | c0l >>> 31);
    a00l ^= d0l;
    a00h ^= d0h;
    a10l ^= d1l;
    a10h ^= d1h;
    a20l ^= d2l;
    a20h ^= d2h;
    a30l ^= d3l;
    a30h ^= d3h;
    a40l ^= d4l;
    a40h ^= d4h;
    a01l ^= d0l;
    a01h ^= d0h;
    a11l ^= d1l;
    a11h ^= d1h;
    a21l ^= d2l;
    a21h ^= d2h;
    a31l ^= d3l;
    a31h ^= d3h;
    a41l ^= d4l;
    a41h ^= d4h;
    a02l ^= d0l;
    a02h ^= d0h;
    a12l ^= d1l;
    a12h ^= d1h;
    a22l ^= d2l;
    a22h ^= d2h;
    a32l ^= d3l;
    a32h ^= d3h;
    a42l ^= d4l;
    a42h ^= d4h;
    a03l ^= d0l;
    a03h ^= d0h;
    a13l ^= d1l;
    a13h ^= d1h;
    a23l ^= d2l;
    a23h ^= d2h;
    a33l ^= d3l;
    a33h ^= d3h;
    a43l ^= d4l;
    a43h ^= d4h;
    a04l ^= d0l;
    a04h ^= d0h;
    a14l ^= d1l;
    a14h ^= d1h;
    a24l ^= d2l;
    a24h ^= d2h;
    a34l ^= d3l;
    a34h ^= d3h;
    a44l ^= d4l;
    a44h ^= d4h;
    const b00l = a00l, b00h = a00h;
    const b02l = a10l << 1 | a10h >>> 31, b02h = a10h << 1 | a10l >>> 31;
    const b04l = a20h << 30 | a20l >>> 2, b04h = a20l << 30 | a20h >>> 2;
    const b01l = a30l << 28 | a30h >>> 4, b01h = a30h << 28 | a30l >>> 4;
    const b03l = a40l << 27 | a40h >>> 5, b03h = a40h << 27 | a40l >>> 5;
    const b13l = a01h << 4 | a01l >>> 28, b13h = a01l << 4 | a01h >>> 28;
    const b10l = a11h << 12 | a11l >>> 20, b10h = a11l << 12 | a11h >>> 20;
    const b12l = a21l << 6 | a21h >>> 26, b12h = a21h << 6 | a21l >>> 26;
    const b14l = a31h << 23 | a31l >>> 9, b14h = a31l << 23 | a31h >>> 9;
    const b11l = a41l << 20 | a41h >>> 12, b11h = a41h << 20 | a41l >>> 12;
    const b21l = a02l << 3 | a02h >>> 29, b21h = a02h << 3 | a02l >>> 29;
    const b23l = a12l << 10 | a12h >>> 22, b23h = a12h << 10 | a12l >>> 22;
    const b20l = a22h << 11 | a22l >>> 21, b20h = a22l << 11 | a22h >>> 21;
    const b22l = a32l << 25 | a32h >>> 7, b22h = a32h << 25 | a32l >>> 7;
    const b24l = a42h << 7 | a42l >>> 25, b24h = a42l << 7 | a42h >>> 25;
    const b34l = a03h << 9 | a03l >>> 23, b34h = a03l << 9 | a03h >>> 23;
    const b31l = a13h << 13 | a13l >>> 19, b31h = a13l << 13 | a13h >>> 19;
    const b33l = a23l << 15 | a23h >>> 17, b33h = a23h << 15 | a23l >>> 17;
    const b30l = a33l << 21 | a33h >>> 11, b30h = a33h << 21 | a33l >>> 11;
    const b32l = a43l << 8 | a43h >>> 24, b32h = a43h << 8 | a43l >>> 24;
    const b42l = a04l << 18 | a04h >>> 14, b42h = a04h << 18 | a04l >>> 14;
    const b44l = a14l << 2 | a14h >>> 30, b44h = a14h << 2 | a14l >>> 30;
    const b41l = a24h << 29 | a24l >>> 3, b41h = a24l << 29 | a24h >>> 3;
    const b43l = a34h << 24 | a34l >>> 8, b43h = a34l << 24 | a34h >>> 8;
    const b40l = a44l << 14 | a44h >>> 18, b40h = a44h << 14 | a44l >>> 18;
    a00l = b00l ^ ~b10l & b20l;
    a00h = b00h ^ ~b10h & b20h;
    a10l = b10l ^ ~b20l & b30l;
    a10h = b10h ^ ~b20h & b30h;
    a20l = b20l ^ ~b30l & b40l;
    a20h = b20h ^ ~b30h & b40h;
    a30l = b30l ^ ~b40l & b00l;
    a30h = b30h ^ ~b40h & b00h;
    a40l = b40l ^ ~b00l & b10l;
    a40h = b40h ^ ~b00h & b10h;
    a01l = b01l ^ ~b11l & b21l;
    a01h = b01h ^ ~b11h & b21h;
    a11l = b11l ^ ~b21l & b31l;
    a11h = b11h ^ ~b21h & b31h;
    a21l = b21l ^ ~b31l & b41l;
    a21h = b21h ^ ~b31h & b41h;
    a31l = b31l ^ ~b41l & b01l;
    a31h = b31h ^ ~b41h & b01h;
    a41l = b41l ^ ~b01l & b11l;
    a41h = b41h ^ ~b01h & b11h;
    a02l = b02l ^ ~b12l & b22l;
    a02h = b02h ^ ~b12h & b22h;
    a12l = b12l ^ ~b22l & b32l;
    a12h = b12h ^ ~b22h & b32h;
    a22l = b22l ^ ~b32l & b42l;
    a22h = b22h ^ ~b32h & b42h;
    a32l = b32l ^ ~b42l & b02l;
    a32h = b32h ^ ~b42h & b02h;
    a42l = b42l ^ ~b02l & b12l;
    a42h = b42h ^ ~b02h & b12h;
    a03l = b03l ^ ~b13l & b23l;
    a03h = b03h ^ ~b13h & b23h;
    a13l = b13l ^ ~b23l & b33l;
    a13h = b13h ^ ~b23h & b33h;
    a23l = b23l ^ ~b33l & b43l;
    a23h = b23h ^ ~b33h & b43h;
    a33l = b33l ^ ~b43l & b03l;
    a33h = b33h ^ ~b43h & b03h;
    a43l = b43l ^ ~b03l & b13l;
    a43h = b43h ^ ~b03h & b13h;
    a04l = b04l ^ ~b14l & b24l;
    a04h = b04h ^ ~b14h & b24h;
    a14l = b14l ^ ~b24l & b34l;
    a14h = b14h ^ ~b24h & b34h;
    a24l = b24l ^ ~b34l & b44l;
    a24h = b24h ^ ~b34h & b44h;
    a34l = b34l ^ ~b44l & b04l;
    a34h = b34h ^ ~b44h & b04h;
    a44l = b44l ^ ~b04l & b14l;
    a44h = b44h ^ ~b04h & b14h;
    a00l ^= RC[2 * round];
    a00h ^= RC[2 * round + 1];
  }
  s[0] = a00l;
  s[1] = a00h;
  s[2] = a10l;
  s[3] = a10h;
  s[4] = a20l;
  s[5] = a20h;
  s[6] = a30l;
  s[7] = a30h;
  s[8] = a40l;
  s[9] = a40h;
  s[10] = a01l;
  s[11] = a01h;
  s[12] = a11l;
  s[13] = a11h;
  s[14] = a21l;
  s[15] = a21h;
  s[16] = a31l;
  s[17] = a31h;
  s[18] = a41l;
  s[19] = a41h;
  s[20] = a02l;
  s[21] = a02h;
  s[22] = a12l;
  s[23] = a12h;
  s[24] = a22l;
  s[25] = a22h;
  s[26] = a32l;
  s[27] = a32h;
  s[28] = a42l;
  s[29] = a42h;
  s[30] = a03l;
  s[31] = a03h;
  s[32] = a13l;
  s[33] = a13h;
  s[34] = a23l;
  s[35] = a23h;
  s[36] = a33l;
  s[37] = a33h;
  s[38] = a43l;
  s[39] = a43h;
  s[40] = a04l;
  s[41] = a04h;
  s[42] = a14l;
  s[43] = a14h;
  s[44] = a24l;
  s[45] = a24h;
  s[46] = a34l;
  s[47] = a34h;
  s[48] = a44l;
  s[49] = a44h;
}
function xorByte(s, i, b) {
  s[i >> 2] ^= b << ((i & 3) << 3);
}
function getByte(s, i) {
  return s[i >> 2] >>> ((i & 3) << 3) & 255;
}
function sponge(rate, ds, rounds2) {
  const s = new Int32Array(50);
  let pos = 0, out = -1;
  const o = {
    absorb(data) {
      for (let i = 0; i < data.length; i++) {
        xorByte(s, pos, data[i]);
        if (++pos === rate) {
          permute(s, rounds2);
          pos = 0;
        }
      }
      return o;
    },
    // n bytes
    squeeze(n) {
      if (out < 0) {
        xorByte(s, pos, ds);
        xorByte(s, rate - 1, 128);
        permute(s, rounds2);
        out = 0;
      }
      const r = new Uint8Array(n);
      for (let i = 0; i < n; i++) {
        if (out === rate) {
          permute(s, rounds2);
          out = 0;
        }
        r[i] = getByte(s, out++);
      }
      return r;
    }
  };
  return o;
}
var RATE = { 128: 168, 256: 136, 384: 104, 512: 72 };
function sha3(bits2, data) {
  return sponge(RATE[bits2], 6, 24).absorb(data).squeeze(bits2 / 8);
}
function shake(bits2, data, n) {
  return sponge(RATE[bits2], 31, 24).absorb(data).squeeze(n);
}
function leftEncode(x2) {
  const b = [];
  do {
    b.unshift(x2 % 256);
    x2 = Math.floor(x2 / 256);
  } while (x2 > 0);
  b.unshift(b.length);
  return Uint8Array.from(b);
}
function rightEncode(x2) {
  const b = [];
  do {
    b.unshift(x2 % 256);
    x2 = Math.floor(x2 / 256);
  } while (x2 > 0);
  b.push(b.length);
  return Uint8Array.from(b);
}
function concat3(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const r = new Uint8Array(n);
  n = 0;
  for (const p of parts) {
    r.set(p, n);
    n += p.length;
  }
  return r;
}
function encodeString(s) {
  return concat3([leftEncode(s.length * 8), s]);
}
function bytepad(x2, w) {
  const z = concat3([leftEncode(w), x2]);
  const r = new Uint8Array(Math.ceil(z.length / w) * w);
  r.set(z);
  return r;
}
var EMPTY = new Uint8Array(0);
function cshake(bits2, data, n, N3, S3) {
  N3 = N3 || EMPTY;
  S3 = S3 || EMPTY;
  if (!N3.length && !S3.length) return shake(bits2, data, n);
  const rate = RATE[bits2];
  return sponge(rate, 4, 24).absorb(bytepad(concat3([encodeString(N3), encodeString(S3)]), rate)).absorb(data).squeeze(n);
}
var KMAC_N = Uint8Array.from([75, 77, 65, 67]);
function kmac(bits2, key, data, n, S3) {
  const rate = RATE[bits2];
  return sponge(rate, 4, 24).absorb(bytepad(concat3([encodeString(KMAC_N), encodeString(S3 || EMPTY)]), rate)).absorb(bytepad(encodeString(key), rate)).absorb(data).absorb(rightEncode(n * 8)).squeeze(n);
}
function turboshake(bits2, data, d, n) {
  return sponge(RATE[bits2], d, 12).absorb(data).squeeze(n);
}
function lengthEncode(x2) {
  const b = [];
  while (x2 > 0) {
    b.unshift(x2 % 256);
    x2 = Math.floor(x2 / 256);
  }
  b.push(b.length);
  return Uint8Array.from(b);
}
var CHUNK = 8192;
function kt(bits2, data, custom, n) {
  const S3 = concat3([data, custom, lengthEncode(custom.length)]);
  if (S3.length <= CHUNK) return turboshake(bits2, S3, 7, n);
  const cv = bits2 === 128 ? 32 : 64;
  const final = sponge(RATE[bits2], 6, 12).absorb(S3.subarray(0, CHUNK)).absorb(Uint8Array.from([3, 0, 0, 0, 0, 0, 0, 0]));
  let chunks = 0;
  for (let i = CHUNK; i < S3.length; i += CHUNK, chunks++) final.absorb(turboshake(bits2, S3.subarray(i, i + CHUNK), 11, cv));
  return final.absorb(lengthEncode(chunks)).absorb(Uint8Array.from([255, 255])).squeeze(n);
}
function outBytes(alg, strict) {
  const L3 = alg.outputLength;
  if (L3 === 0 || L3 % 8) {
    if (strict) throw error("OperationError", alg.name + ": outputLength must be a non-zero multiple of 8");
    if (L3 % 8) throw error("NotSupportedError", alg.name + ": outputLength must be a multiple of 8");
  }
  return L3 / 8;
}
function size2(alg) {
  const name = alg.name;
  if (name.slice(0, 4) === "SHA3") return +name.slice(-3) / 8;
  if (name[0] === "c") return outBytes(alg);
  const n = outBytes(alg, true);
  if (name[0] === "T") {
    const d = alg.domainSeparation === void 0 ? 31 : alg.domainSeparation;
    if (d < 1 || d > 127) throw error("OperationError", name + ": domainSeparation must be from 0x01 to 0x7F");
  }
  return n;
}
function validate11(op, alg) {
  if (op === "digest") size2(alg);
}
function digest3(alg, data) {
  const name = alg.name, bits2 = +name.slice(-3), n = size2(alg);
  switch (name[0]) {
    case "S":
      return sha3(bits2, data);
    case "c":
      return cshake(bits2, data, n, alg.functionName, alg.customization);
    case "T":
      return turboshake(bits2, data, alg.domainSeparation === void 0 ? 31 : alg.domainSeparation, n);
    case "K":
      return kt(bits2, data, alg.customization || EMPTY, n);
  }
}

// crypto/subtle/ed448.js
var P3 = fromHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
var L2 = fromHex("3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3");
var ctx3 = mont(P3);
var M3 = (a) => tomont(a, ctx3);
var mul4 = (a, b) => montmul(a, b, ctx3);
var add5 = (a, b) => addmod(a, b, P3);
var sub4 = (a, b) => submod(a, b, P3);
var ONE4 = M3(ONE);
var D4 = M3(sub(P3, fromInt(39081)));
var inv2 = (a) => M3(powmod(frommont(a, ctx3), sub(P3, fromInt(2)), P3, ctx3));
var EXP2 = shr(sub(P3, fromInt(3)), 2);
var ZERO_POINT2 = [ZERO, ONE4, ONE4, ZERO];
function padd2(p, q) {
  const a = mul4(p[0], q[0]), b = mul4(p[1], q[1]), c = mul4(mul4(p[3], D4), q[3]), d = mul4(p[2], q[2]);
  const e = sub4(sub4(mul4(add5(p[0], p[1]), add5(q[0], q[1])), a), b);
  const f = sub4(d, c), g2 = add5(d, c), h = sub4(b, a);
  return [mul4(e, f), mul4(g2, h), mul4(f, g2), mul4(e, h)];
}
function smul2(k15, Q3) {
  const tbl = [ZERO_POINT2, Q3];
  for (let i = 2; i < 16; i++) tbl[i] = padd2(tbl[i - 1], Q3);
  let R2 = ZERO_POINT2;
  for (let i = (bitLength(k15) + 3 >>> 2) - 1; i >= 0; i--) {
    R2 = padd2(R2, R2);
    R2 = padd2(R2, R2);
    R2 = padd2(R2, R2);
    R2 = padd2(R2, R2);
    const w = k15[i >>> 3] >>> ((i & 7) << 2) & 15;
    if (w) R2 = padd2(R2, tbl[w]);
  }
  return R2;
}
function encode3(p) {
  const zi = inv2(p[2]), x2 = frommont(mul4(p[0], zi), ctx3), y = frommont(mul4(p[1], zi), ctx3);
  const r = toBytes(y, 57, true);
  r[56] |= (x2.length ? x2[0] & 1 : 0) << 7;
  return r;
}
function decode2(b) {
  if (b.length !== 57) return null;
  const yb = Uint8Array.from(b), sign11 = yb[56] >>> 7;
  yb[56] &= 127;
  const yn = fromBytes(yb, true);
  if (cmp(yn, P3) >= 0) return null;
  const y = M3(yn), y2 = mul4(y, y), u = sub4(y2, ONE4), v = sub4(mul4(D4, y2), ONE4);
  const u2 = mul4(u, u), u3 = mul4(u2, u), v3 = mul4(mul4(v, v), v);
  let x2 = mul4(mul4(u3, v), M3(powmod(frommont(mul4(mul4(u3, u2), v3), ctx3), EXP2, P3, ctx3)));
  if (cmp(mul4(v, mul4(x2, x2)), u)) return null;
  let xn = frommont(x2, ctx3);
  if (!xn.length && sign11) return null;
  if ((xn.length ? xn[0] & 1 : 0) !== sign11) xn = sub(P3, xn);
  x2 = M3(xn);
  return [x2, y, ONE4, mul4(x2, y)];
}
var B5 = decode2(toBytes(fromHex("693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14"), 57, true));
function expand3(seed) {
  const h = shake(256, seed, 114), a = h.slice(0, 57);
  a[0] &= 252;
  a[55] |= 128;
  a[56] = 0;
  return { s: fromBytes(a, true), prefix: h.subarray(57) };
}
function concat4() {
  let n = 0;
  for (const a of arguments) n += a.length;
  const r = new Uint8Array(n);
  n = 0;
  for (const a of arguments) {
    r.set(a, n);
    n += a.length;
  }
  return r;
}
var SIG_ED448 = Uint8Array.of(83, 105, 103, 69, 100, 52, 52, 56);
function dom4(context5) {
  return concat4(SIG_ED448, Uint8Array.of(0, context5.length), context5);
}
var H = function() {
  return mod(fromBytes(shake(256, concat4.apply(null, arguments), 114), true), L2);
};
function publicKeyOf3(seed) {
  return encode3(smul2(expand3(seed).s, B5));
}
var k12 = okpKeys("Ed448", "1.3.101.113", "sig", ["Ed448", "EdDSA"], "Ed448", ["verify"], ["sign"], publicKeyOf3, 57);
var generateKey14 = k12.generateKey;
var importKey14 = k12.importKey;
var exportKey14 = k12.exportKey;
var getPublicKey9 = k12.getPublicKey;
function context(alg) {
  const c = alg.context || new Uint8Array(0);
  if (c.length > 255) throw error("OperationError", "Ed448: context must be at most 255 bytes");
  return c;
}
function validate12(op, alg) {
  if (op === "sign" || op === "verify") context(alg);
}
function sign7(alg, key, data) {
  const c = context(alg), kk = needs2(key, "private"), e = expand3(kk.d), dom = dom4(c);
  const r = H(dom, e.prefix, data), R2 = encode3(smul2(r, B5));
  const S3 = mod(add(r, mul(H(dom, R2, kk.x, data), e.s)), L2);
  return concat4(R2, toBytes(S3, 57, true));
}
function verify7(alg, key, signature, data) {
  const c = context(alg), kk = needs2(key, "public");
  if (signature.length !== 114) return false;
  const A = decode2(kk.x), Rb = signature.subarray(0, 57), R2 = decode2(Rb);
  if (!A || !R2) return false;
  const S3 = fromBytes(signature.subarray(57), true);
  if (cmp(S3, L2) >= 0) return false;
  const h = H(dom4(c), Rb, kk.x, data);
  const left = encode3(smul2(S3, B5)), right = encode3(padd2(R2, smul2(h, A)));
  let diff = 0;
  for (let i = 0; i < 57; i++) diff |= left[i] ^ right[i];
  return diff === 0;
}

// crypto/subtle/x448.js
var x448_exports = {};
__export(x448_exports, {
  deriveBits: () => deriveBits4,
  exportKey: () => exportKey15,
  generateKey: () => generateKey15,
  getPublicKey: () => getPublicKey10,
  importKey: () => importKey15,
  publicKeyOf: () => publicKeyOf4,
  x448: () => x448
});
var P4 = fromHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
var ctx4 = mont(P4);
var M4 = (a) => tomont(a, ctx4);
var mul5 = (a, b) => montmul(a, b, ctx4);
var add6 = (a, b) => addmod(a, b, P4);
var sub5 = (a, b) => submod(a, b, P4);
var ONE5 = M4(ONE);
var A242 = M4(fromInt(39081));
var PM22 = sub(P4, fromInt(2));
var FIVE = new Uint8Array(56);
FIVE[0] = 5;
function x448(k15, u) {
  const kc = Uint8Array.from(k15);
  kc[0] &= 252;
  kc[55] |= 128;
  const kn = fromBytes(kc, true);
  const x1 = M4(mod(fromBytes(u, true), P4));
  let x2 = ONE5, z2 = ZERO, x3 = x1, z3 = ONE5, swap = 0;
  for (let t = 447; t >= 0; t--) {
    const kt2 = bit(kn, t);
    if (swap ^ kt2) {
      let s = x2;
      x2 = x3;
      x3 = s;
      s = z2;
      z2 = z3;
      z3 = s;
    }
    swap = kt2;
    const a = add6(x2, z2), aa = mul5(a, a), b = sub5(x2, z2), bb = mul5(b, b), e = sub5(aa, bb);
    const c = add6(x3, z3), d = sub5(x3, z3), da = mul5(d, a), cb = mul5(c, b);
    const s1 = add6(da, cb), s2 = sub5(da, cb);
    x3 = mul5(s1, s1);
    z3 = mul5(x1, mul5(s2, s2));
    x2 = mul5(aa, bb);
    z2 = mul5(e, add6(aa, mul5(A242, e)));
  }
  if (swap) {
    x2 = x3;
    z2 = z3;
  }
  const zi = powmod(frommont(z2, ctx4), PM22, P4, ctx4);
  return toBytes(mulmod(frommont(x2, ctx4), zi, P4), 56, true);
}
function publicKeyOf4(d) {
  return x448(d, FIVE);
}
var k13 = okpKeys("X448", "1.3.101.111", "enc", null, void 0, [], ["deriveKey", "deriveBits"], publicKeyOf4, 56);
var generateKey15 = k13.generateKey;
var importKey15 = k13.importKey;
var exportKey15 = k13.exportKey;
var getPublicKey10 = k13.getPublicKey;
function deriveBits4(alg, key, length) {
  const kk = needs2(key, "private"), pub = peer(alg, key);
  const s = x448(kk.d, pub.x);
  let any = 0;
  for (let i = 0; i < 56; i++) any |= s[i];
  if (!any) throw error("OperationError", "X448: the shared secret is all zero");
  return truncate(s, length);
}

// crypto/subtle/sha-1.js
var sha_1_exports = {};
__export(sha_1_exports, {
  digest: () => digest4,
  sha1: () => sha1
});
var W2 = new Int32Array(80);
function sha1(data) {
  const n = data.length;
  const len = n + 72 & ~63;
  const m = new Uint8Array(len);
  m.set(data);
  m[n] = 128;
  const hiBits = Math.floor(n / 536870912), loBits = n << 3 >>> 0;
  m[len - 8] = hiBits >>> 24;
  m[len - 7] = hiBits >>> 16;
  m[len - 6] = hiBits >>> 8;
  m[len - 5] = hiBits;
  m[len - 4] = loBits >>> 24;
  m[len - 3] = loBits >>> 16;
  m[len - 2] = loBits >>> 8;
  m[len - 1] = loBits;
  let h0 = 1732584193, h1 = 4023233417 | 0, h2 = 2562383102 | 0, h3 = 271733878, h4 = 3285377520 | 0;
  for (let p = 0; p < len; p += 64) {
    for (let i = 0; i < 16; i++) {
      const j = p + i * 4;
      W2[i] = m[j] << 24 | m[j + 1] << 16 | m[j + 2] << 8 | m[j + 3];
    }
    for (let i = 16; i < 80; i++) {
      const x2 = W2[i - 3] ^ W2[i - 8] ^ W2[i - 14] ^ W2[i - 16];
      W2[i] = x2 << 1 | x2 >>> 31;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k15;
      if (i < 20) {
        f = b & c | ~b & d;
        k15 = 1518500249;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k15 = 1859775393;
      } else if (i < 60) {
        f = b & c | b & d | c & d;
        k15 = 2400959708 | 0;
      } else {
        f = b ^ c ^ d;
        k15 = 3395469782 | 0;
      }
      const t = (a << 5 | a >>> 27) + f + e + k15 + W2[i] | 0;
      e = d;
      d = c;
      c = b << 30 | b >>> 2;
      b = a;
      a = t;
    }
    h0 = h0 + a | 0;
    h1 = h1 + b | 0;
    h2 = h2 + c | 0;
    h3 = h3 + d | 0;
    h4 = h4 + e | 0;
  }
  const r = new Uint8Array(20), hs = [h0, h1, h2, h3, h4];
  for (let i = 0; i < 5; i++) {
    r[i * 4] = hs[i] >>> 24;
    r[i * 4 + 1] = hs[i] >>> 16;
    r[i * 4 + 2] = hs[i] >>> 8;
    r[i * 4 + 3] = hs[i];
  }
  return r;
}
function digest4(alg, data) {
  return sha1(data);
}

// crypto/subtle/sha-256.js
var sha_256_exports = {};
__export(sha_256_exports, {
  digest: () => digest5,
  midstate: () => midstate,
  sha256: () => sha256
});
var K2 = new Int32Array([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
var W3 = new Int32Array(64);
var IV = [1779033703, 3144134277 | 0, 1013904242, 2773480762 | 0, 1359893119, 2600822924 | 0, 528734635, 1541459225];
function midstate(block2) {
  const H4 = Int32Array.from(IV);
  compress2(H4, block2, 64);
  return H4;
}
function sha256(data, from) {
  const n = data.length, total = from ? n + 64 : n;
  const len = n + 72 & ~63;
  const m = new Uint8Array(len);
  m.set(data);
  m[n] = 128;
  const hiBits = Math.floor(total / 536870912), loBits = total << 3 >>> 0;
  m[len - 8] = hiBits >>> 24;
  m[len - 7] = hiBits >>> 16;
  m[len - 6] = hiBits >>> 8;
  m[len - 5] = hiBits;
  m[len - 4] = loBits >>> 24;
  m[len - 3] = loBits >>> 16;
  m[len - 2] = loBits >>> 8;
  m[len - 1] = loBits;
  const H4 = from ? Int32Array.from(from) : Int32Array.from(IV);
  compress2(H4, m, len);
  const r = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    r[i * 4] = H4[i] >>> 24;
    r[i * 4 + 1] = H4[i] >>> 16;
    r[i * 4 + 2] = H4[i] >>> 8;
    r[i * 4 + 3] = H4[i];
  }
  return r;
}
function compress2(H4, m, len) {
  let h0 = H4[0], h1 = H4[1], h2 = H4[2], h3 = H4[3], h4 = H4[4], h5 = H4[5], h6 = H4[6], h7 = H4[7];
  for (let p = 0; p < len; p += 64) {
    for (let i = 0; i < 16; i++) {
      const j = p + i * 4;
      W3[i] = m[j] << 24 | m[j + 1] << 16 | m[j + 2] << 8 | m[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const x2 = W3[i - 15], y = W3[i - 2];
      const s0 = (x2 >>> 7 | x2 << 25) ^ (x2 >>> 18 | x2 << 14) ^ x2 >>> 3;
      const s1 = (y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ y >>> 10;
      W3[i] = W3[i - 16] + s0 + W3[i - 7] + s1 | 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g2 = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
      const t1 = h + S1 + (e & f ^ ~e & g2) + K2[i] + W3[i] | 0;
      const S0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
      const t2 = S0 + (a & b ^ a & c ^ b & c) | 0;
      h = g2;
      g2 = f;
      f = e;
      e = d + t1 | 0;
      d = c;
      c = b;
      b = a;
      a = t1 + t2 | 0;
    }
    h0 = h0 + a | 0;
    h1 = h1 + b | 0;
    h2 = h2 + c | 0;
    h3 = h3 + d | 0;
    h4 = h4 + e | 0;
    h5 = h5 + f | 0;
    h6 = h6 + g2 | 0;
    h7 = h7 + h | 0;
  }
  H4[0] = h0;
  H4[1] = h1;
  H4[2] = h2;
  H4[3] = h3;
  H4[4] = h4;
  H4[5] = h5;
  H4[6] = h6;
  H4[7] = h7;
}
function digest5(alg, data) {
  return sha256(data);
}

// crypto/subtle/hkdf.js
var hkdf_exports = {};
__export(hkdf_exports, {
  deriveBits: () => deriveBits5,
  getKeyLength: () => getKeyLength6,
  importKey: () => importKey16,
  validate: () => validate13
});
function importKey16(format, data, alg, extractable, usages2) {
  if (format !== "raw") throw error("NotSupportedError", "HKDF: format " + format + " is not supported");
  allow(usages2, ["deriveKey", "deriveBits"]);
  if (extractable) throw error("SyntaxError", "HKDF keys are not extractable");
  return createKey("secret", false, { name: "HKDF" }, usages2, data);
}
function validate13(op, alg, length) {
  if (op !== "deriveBits") return;
  if (length === null) throw error("OperationError", "HKDF: length cannot be null");
  if (length % 8) throw error("OperationError", "HKDF: length must be a multiple of 8");
  if (length / 8 > 255 * hash(alg.hash.name).size) throw error("OperationError", "HKDF: length is too large for the hash");
}
function deriveBits5(alg, key, length) {
  validate13("deriveBits", alg, length);
  const name = alg.hash.name, size3 = hash(name).size, n = length / 8;
  const prk = hmac(name, alg.salt, key[KEY2]);
  const out = new Uint8Array(n), info = alg.info;
  const m = new Uint8Array(size3 + info.length + 1);
  let t = m.subarray(size3);
  for (let i = 1, p = 0; p < n; i++, p += size3) {
    m.set(info, size3);
    m[size3 + info.length] = i;
    const block2 = hmac(name, prk, t);
    out.set(n - p < size3 ? block2.subarray(0, n - p) : block2, p);
    m.set(block2);
    t = m;
  }
  return out;
}
function getKeyLength6() {
  return null;
}

// crypto/subtle/pbkdf2.js
var pbkdf2_exports = {};
__export(pbkdf2_exports, {
  deriveBits: () => deriveBits6,
  getKeyLength: () => getKeyLength7,
  importKey: () => importKey17,
  validate: () => validate14
});
function importKey17(format, data, alg, extractable, usages2) {
  if (format !== "raw") throw error("NotSupportedError", "PBKDF2: format " + format + " is not supported");
  allow(usages2, ["deriveKey", "deriveBits"]);
  if (extractable) throw error("SyntaxError", "PBKDF2 keys are not extractable");
  return createKey("secret", false, { name: "PBKDF2" }, usages2, data);
}
function validate14(op, alg, length) {
  if (op !== "deriveBits") return;
  if (length === null) throw error("OperationError", "PBKDF2: length cannot be null");
  if (length % 8) throw error("OperationError", "PBKDF2: length must be a multiple of 8");
  if (alg.iterations === 0) throw error("OperationError", "PBKDF2: iterations cannot be zero");
}
function deriveBits6(alg, key, length) {
  validate14("deriveBits", alg, length);
  const h = hash(alg.hash.name), f = h.f, B6 = h.block, S3 = h.size, n = length / 8;
  const c = alg.iterations, salt = alg.salt;
  let k15 = key[KEY2];
  if (k15.length > B6) k15 = f(k15);
  const first = new Uint8Array(B6 + salt.length + 4), inner = new Uint8Array(B6 + S3), outer = new Uint8Array(B6 + S3);
  for (let i = 0; i < B6; i++) {
    const b = i < k15.length ? k15[i] : 0;
    first[i] = inner[i] = b ^ 54;
    outer[i] = b ^ 92;
  }
  first.set(salt, B6);
  const out = new Uint8Array(n);
  for (let i = 1, p = 0; p < n; i++, p += S3) {
    const q = B6 + salt.length;
    first[q] = i >>> 24;
    first[q + 1] = i >>> 16;
    first[q + 2] = i >>> 8;
    first[q + 3] = i;
    outer.set(f(first), B6);
    let u = f(outer);
    const t = u.slice();
    for (let j = 1; j < c; j++) {
      inner.set(u, B6);
      outer.set(f(inner), B6);
      u = f(outer);
      for (let x2 = 0; x2 < S3; x2++) t[x2] ^= u[x2];
    }
    out.set(n - p < S3 ? t.subarray(0, n - p) : t, p);
  }
  return out;
}
function getKeyLength7() {
  return null;
}

// crypto/subtle/kmac.js
var kmac_exports = {};
__export(kmac_exports, {
  exportKey: () => exportKey16,
  generateKey: () => generateKey16,
  getKeyLength: () => getKeyLength8,
  importKey: () => importKey18,
  sign: () => sign8,
  validate: () => validate15,
  verify: () => verify8
});
var USAGES2 = ["sign", "verify"];
var bitsOf = (name) => name === "KMAC128" ? 128 : 256;
function whole(bits2, what) {
  if (bits2 % 8) throw error("NotSupportedError", what + " must be a multiple of 8");
  return bits2;
}
function validate15(op, alg) {
  if (op === "sign" || op === "verify") whole(alg.outputLength, alg.name + ": outputLength");
  if ((op === "generateKey" || op === "importKey") && alg.length !== void 0) whole(alg.length, alg.name + ": length");
}
function mac(alg, key, data) {
  validate15("sign", alg);
  return kmac(bitsOf(alg.name), key[KEY2], data, alg.outputLength / 8, alg.customization);
}
function sign8(alg, key, data) {
  return mac(alg, key, data);
}
function verify8(alg, key, signature, data) {
  const m = mac(alg, key, data);
  if (m.length !== signature.length) return false;
  let d = 0;
  for (let i = 0; i < m.length; i++) d |= m[i] ^ signature[i];
  return d === 0;
}
function getKeyLength8(alg) {
  return alg.length !== void 0 ? alg.length : bitsOf(alg.name);
}
function generateKey16(alg, extractable, usages2) {
  allow(usages2, USAGES2);
  const length = whole(getKeyLength8(alg), alg.name + ": length");
  if (!length) throw error("OperationError", alg.name + ": length cannot be 0");
  return createKey("secret", extractable, { name: alg.name, length }, usages2, getRandomValues(new Uint8Array(length / 8)));
}
function importKey18(format, data, alg, extractable, usages2) {
  allow(usages2, USAGES2);
  if (format === "jwk") {
    check2(data, "oct", "sig", usages2, extractable);
    if (data.k === void 0) throw error("DataError", "JWK member k is required");
    const k15 = unb64u(data.k, "k");
    if (data.alg !== void 0 && data.alg !== (alg.name === "KMAC128" ? "K128" : "K256")) throw error("DataError", "JWK member alg does not match the algorithm");
    data = k15;
  } else if (format !== "raw-secret") throw error("NotSupportedError", alg.name + ": format " + format + " is not supported");
  let length = data.length * 8;
  if (alg.length !== void 0) {
    if (alg.length > length || alg.length <= length - 8) throw error("DataError", alg.name + ": length does not match the key data");
    length = whole(alg.length, alg.name + ": length");
  }
  return createKey("secret", extractable, { name: alg.name, length }, usages2, data);
}
function exportKey16(format, key) {
  const k15 = key[KEY2];
  if (format === "raw-secret") return Uint8Array.from(k15);
  if (format === "jwk") {
    return { kty: "oct", k: b64u(k15), alg: key.algorithm.name === "KMAC128" ? "K128" : "K256", key_ops: Array.from(key.usages), ext: key.extractable };
  }
  throw error("NotSupportedError", key.algorithm.name + ": format " + format + " is not supported");
}

// crypto/subtle/aes-ocb.js
var aes_ocb_exports = {};
__export(aes_ocb_exports, {
  decrypt: () => decrypt6,
  encrypt: () => encrypt6,
  exportKey: () => exportKey17,
  generateKey: () => generateKey17,
  getKeyLength: () => getKeyLength9,
  importKey: () => importKey19,
  validate: () => validate16
});
var k14 = keys("AES-OCB", "OCB", ["encrypt", "decrypt", "wrapKey", "unwrapKey"], "raw-secret");
var generateKey17 = k14.generateKey;
var importKey19 = k14.importKey;
var exportKey17 = k14.exportKey;
var getKeyLength9 = k14.getKeyLength;
function params3(alg) {
  if (alg.iv.length > 15) throw error("OperationError", "AES-OCB: iv must be no more than 15 bytes");
  const tag2 = alg.tagLength === void 0 ? 128 : alg.tagLength;
  if (tag2 !== 64 && tag2 !== 96 && tag2 !== 128) throw error("OperationError", "AES-OCB: " + tag2 + " is not a valid tag length");
  return tag2 / 8;
}
function validate16(op, alg) {
  if (op === "encrypt" || op === "decrypt") params3(alg);
  else k14.validate(op, alg);
}
function double2(s) {
  const r = new Uint8Array(16);
  for (let i = 0; i < 15; i++) r[i] = s[i] << 1 | s[i + 1] >>> 7;
  r[15] = s[15] << 1 ^ (s[0] & 128 ? 135 : 0);
  return r;
}
function xor(a, b) {
  for (let i = 0; i < 16; i++) a[i] ^= b[i];
  return a;
}
function ntz(i) {
  let n = 0;
  while (!(i & 1)) {
    i >>>= 1;
    n++;
  }
  return n;
}
function context2(key) {
  const ks = expand(key), star = new Uint8Array(16);
  encryptBlock(ks, star, 0, star, 0);
  const L3 = [double2(double2(star))];
  return {
    ks,
    star,
    dollar: double2(star),
    l(i) {
      while (L3.length <= i) L3.push(double2(L3[L3.length - 1]));
      return L3[i];
    },
    enc(b) {
      const r = new Uint8Array(16);
      encryptBlock(ks, b, 0, r, 0);
      return r;
    }
  };
}
function hashAad(c, a) {
  const sum = new Uint8Array(16), offset = new Uint8Array(16), m = a.length >>> 4;
  for (let i = 1; i <= m; i++) {
    xor(offset, c.l(ntz(i)));
    xor(sum, c.enc(xor(a.slice((i - 1) * 16, i * 16), offset)));
  }
  if (a.length & 15) {
    xor(offset, c.star);
    const t = new Uint8Array(16);
    t.set(a.subarray(m * 16));
    t[a.length & 15] = 128;
    xor(sum, c.enc(xor(t, offset)));
  }
  return sum;
}
function initialOffset(c, nonce, tagBytes) {
  const n = new Uint8Array(16);
  n[0] = tagBytes * 8 % 128 << 1;
  n[15 - nonce.length] |= 1;
  n.set(nonce, 16 - nonce.length);
  const bottom = n[15] & 63;
  n[15] &= 192;
  const top = c.enc(n), stretch = new Uint8Array(24);
  stretch.set(top);
  for (let i = 0; i < 8; i++) stretch[16 + i] = top[i] ^ top[i + 1];
  const off = new Uint8Array(16), byte = bottom >>> 3, bit2 = bottom & 7;
  for (let i = 0; i < 16; i++) off[i] = (stretch[i + byte] << bit2 | (bit2 ? stretch[i + byte + 1] >>> 8 - bit2 : 0)) & 255;
  return off;
}
function run2(alg, key, src, encrypting, tagBytes) {
  const c = context2(key[KEY2]), offset = initialOffset(c, alg.iv, tagBytes);
  const checksum = new Uint8Array(16), out = new Uint8Array(src.length), m = src.length >>> 4, b = new Uint8Array(16);
  for (let i = 1; i <= m; i++) {
    const p = (i - 1) * 16;
    xor(offset, c.l(ntz(i)));
    for (let j = 0; j < 16; j++) b[j] = src[p + j] ^ offset[j];
    if (encrypting) encryptBlock(c.ks, b, 0, b, 0);
    else decryptBlock(c.ks, b, 0, b, 0);
    for (let j = 0; j < 16; j++) out[p + j] = b[j] ^ offset[j];
    xor(checksum, (encrypting ? src : out).subarray(p, p + 16));
  }
  const rest = src.length & 15;
  if (rest) {
    xor(offset, c.star);
    const pad = c.enc(offset), p = m * 16, t = new Uint8Array(16);
    for (let j = 0; j < rest; j++) out[p + j] = src[p + j] ^ pad[j];
    t.set((encrypting ? src : out).subarray(p));
    t[rest] = 128;
    xor(checksum, t);
  }
  const tag2 = xor(c.enc(xor(xor(checksum, offset), c.dollar)), hashAad(c, alg.additionalData || new Uint8Array(0)));
  return { out, tag: tag2.subarray(0, tagBytes) };
}
function encrypt6(alg, key, data) {
  const tagBytes = params3(alg), r = run2(alg, key, data, true, tagBytes), res = new Uint8Array(data.length + tagBytes);
  res.set(r.out);
  res.set(r.tag, data.length);
  return res;
}
function decrypt6(alg, key, data) {
  const tagBytes = params3(alg);
  if (data.length < tagBytes) throw error("OperationError", "AES-OCB: data is shorter than the tag");
  const n = data.length - tagBytes, r = run2(alg, key, data.subarray(0, n), false, tagBytes);
  let diff = 0;
  for (let i = 0; i < tagBytes; i++) diff |= r.tag[i] ^ data[n + i];
  if (diff) throw error("OperationError", "AES-OCB: the tag does not match");
  return r.out;
}

// crypto/subtle/chacha20-poly1305.js
var chacha20_poly1305_exports = {};
__export(chacha20_poly1305_exports, {
  decrypt: () => decrypt7,
  encrypt: () => encrypt7,
  exportKey: () => exportKey18,
  generateKey: () => generateKey18,
  getKeyLength: () => getKeyLength10,
  importKey: () => importKey20,
  poly1305: () => poly1305,
  validate: () => validate17
});
var USAGES3 = ["encrypt", "decrypt", "wrapKey", "unwrapKey"];
var NAME = "ChaCha20-Poly1305";
function le32(b, i) {
  return b[i] | b[i + 1] << 8 | b[i + 2] << 16 | b[i + 3] << 24;
}
function state(key, nonce) {
  const s = new Int32Array(16);
  s[0] = 1634760805;
  s[1] = 857760878;
  s[2] = 2036477234;
  s[3] = 1797285236;
  for (let i = 0; i < 8; i++) s[4 + i] = le32(key, 4 * i);
  for (let i = 0; i < 3; i++) s[13 + i] = le32(nonce, 4 * i);
  return s;
}
var x = new Int32Array(16);
function quarter(a, b, c, d) {
  let t;
  x[a] += x[b];
  t = x[d] ^ x[a];
  x[d] = t << 16 | t >>> 16;
  x[c] += x[d];
  t = x[b] ^ x[c];
  x[b] = t << 12 | t >>> 20;
  x[a] += x[b];
  t = x[d] ^ x[a];
  x[d] = t << 8 | t >>> 24;
  x[c] += x[d];
  t = x[b] ^ x[c];
  x[b] = t << 7 | t >>> 25;
}
function block(s, counter, out) {
  s[12] = counter;
  x.set(s);
  for (let i = 0; i < 10; i++) {
    quarter(0, 4, 8, 12);
    quarter(1, 5, 9, 13);
    quarter(2, 6, 10, 14);
    quarter(3, 7, 11, 15);
    quarter(0, 5, 10, 15);
    quarter(1, 6, 11, 12);
    quarter(2, 7, 8, 13);
    quarter(3, 4, 9, 14);
  }
  for (let i = 0; i < 16; i++) {
    const v = x[i] + s[i];
    out[4 * i] = v;
    out[4 * i + 1] = v >>> 8;
    out[4 * i + 2] = v >>> 16;
    out[4 * i + 3] = v >>> 24;
  }
}
function chacha20(s, data) {
  const out = new Uint8Array(data.length), ks = new Uint8Array(64);
  for (let p = 0, c = 1; p < data.length; p += 64, c++) {
    block(s, c, ks);
    for (let i = 0, end = Math.min(64, data.length - p); i < end; i++) out[p + i] = data[p + i] ^ ks[i];
  }
  return out;
}
function limbs(b, i, n, hibit) {
  const t = new Uint8Array(17);
  for (let j = 0; j < n; j++) t[j] = b[i + j];
  if (hibit) t[n] = 1;
  const r = new Float64Array(10);
  for (let j = 0; j < 10; j++) {
    const bit2 = 13 * j, byte = bit2 >>> 3, sh = bit2 & 7;
    r[j] = (t[byte] | t[byte + 1] << 8 | (byte + 2 < 17 ? t[byte + 2] << 16 : 0)) >>> sh & 8191;
  }
  return r;
}
function carry(h) {
  let c = 0;
  for (let i = 0; i < 10; i++) {
    h[i] += c;
    c = Math.floor(h[i] / 8192);
    h[i] -= c * 8192;
  }
  return c;
}
function poly1305(key, m) {
  const kr = Uint8Array.from(key.subarray(0, 16));
  kr[3] &= 15;
  kr[7] &= 15;
  kr[11] &= 15;
  kr[15] &= 15;
  kr[4] &= 252;
  kr[8] &= 252;
  kr[12] &= 252;
  const r = limbs(kr, 0, 16, false), r5 = r.map((v) => v * 5), h = new Float64Array(10), d = new Float64Array(10);
  for (let p = 0; p < m.length; p += 16) {
    const n = Math.min(16, m.length - p), blk = limbs(m, p, n, true);
    for (let i = 0; i < 10; i++) h[i] += blk[i];
    for (let i = 0; i < 10; i++) {
      let s = 0;
      for (let j = 0; j <= i; j++) s += h[j] * r[i - j];
      for (let j = i + 1; j < 10; j++) s += h[j] * r5[i + 10 - j];
      d[i] = s;
    }
    h.set(d);
    for (let k15 = 0; k15 < 2; k15++) {
      const c2 = carry(h);
      h[0] += c2 * 5;
    }
  }
  for (let c2; c2 = carry(h); ) h[0] += c2 * 5;
  const g2 = Float64Array.from(h);
  g2[0] += 5;
  if (carry(g2)) h.set(g2);
  const out = new Uint8Array(16);
  let acc = 0, bits2 = 0, o = 0;
  for (let i = 0; i < 10 && o < 16; i++) {
    acc += h[i] * Math.pow(2, bits2);
    bits2 += 13;
    while (bits2 >= 8 && o < 16) {
      out[o++] = acc % 256;
      acc = Math.floor(acc / 256);
      bits2 -= 8;
    }
  }
  let c = 0;
  for (let i = 0; i < 16; i++) {
    c += out[i] + key[16 + i];
    out[i] = c & 255;
    c >>>= 8;
  }
  return out;
}
function pad16(n) {
  return 16 - (n & 15) & 15;
}
function tag(s, aad, ct) {
  const otk = new Uint8Array(64);
  block(s, 0, otk);
  const m = new Uint8Array(aad.length + pad16(aad.length) + ct.length + pad16(ct.length) + 16);
  m.set(aad);
  let p = aad.length + pad16(aad.length);
  m.set(ct, p);
  p += ct.length + pad16(ct.length);
  for (const [n, o] of [[aad.length, p], [ct.length, p + 8]]) {
    m[o] = n;
    m[o + 1] = n >>> 8;
    m[o + 2] = n >>> 16;
    m[o + 3] = n >>> 24;
    const hi = Math.floor(n / 4294967296);
    m[o + 4] = hi;
    m[o + 5] = hi >>> 8;
    m[o + 6] = hi >>> 16;
    m[o + 7] = hi >>> 24;
  }
  return poly1305(otk.subarray(0, 32), m);
}
function params4(alg) {
  if (alg.iv.length !== 12) throw error("OperationError", NAME + ": iv must be 12 bytes");
  if (alg.tagLength !== void 0 && alg.tagLength !== 128) throw error("OperationError", NAME + ": tagLength must be 128");
}
function validate17(op, alg) {
  if (op === "encrypt" || op === "decrypt") params4(alg);
}
function encrypt7(alg, key, data) {
  params4(alg);
  const s = state(key[KEY2], alg.iv), ct = chacha20(s, data), out = new Uint8Array(ct.length + 16);
  out.set(ct);
  out.set(tag(s, alg.additionalData || new Uint8Array(0), ct), ct.length);
  return out;
}
function decrypt7(alg, key, data) {
  params4(alg);
  if (data.length < 16) throw error("OperationError", NAME + ": data is shorter than the tag");
  const s = state(key[KEY2], alg.iv), ct = data.subarray(0, data.length - 16);
  const t = tag(s, alg.additionalData || new Uint8Array(0), ct);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= t[i] ^ data[ct.length + i];
  if (diff) throw error("OperationError", NAME + ": the tag does not match");
  return chacha20(s, ct);
}
function generateKey18(alg, extractable, usages2) {
  allow(usages2, USAGES3);
  return createKey("secret", extractable, { name: NAME }, usages2, getRandomValues(new Uint8Array(32)));
}
function importKey20(format, data, alg, extractable, usages2) {
  allow(usages2, USAGES3);
  if (format === "jwk") {
    check2(data, "oct", "enc", usages2, extractable);
    if (data.k === void 0) throw error("DataError", "JWK member k is required");
    const k15 = unb64u(data.k, "k");
    if (k15.length !== 32) throw error("DataError", NAME + ": the key must be 256 bits");
    if (data.alg !== void 0 && data.alg !== "C20P") throw error("DataError", "JWK member alg does not match the algorithm");
    data = k15;
  } else if (format !== "raw-secret") throw error("NotSupportedError", NAME + ": format " + format + " is not supported");
  if (data.length !== 32) throw error("DataError", NAME + ": the key must be 256 bits");
  return createKey("secret", extractable, { name: NAME }, usages2, data);
}
function exportKey18(format, key) {
  const k15 = key[KEY2];
  if (format === "raw-secret") return Uint8Array.from(k15);
  if (format === "jwk") return { kty: "oct", k: b64u(k15), alg: "C20P", key_ops: Array.from(key.usages), ext: key.extractable };
  throw error("NotSupportedError", NAME + ": format " + format + " is not supported");
}
function getKeyLength10() {
  return 256;
}

// crypto/subtle/argon2.js
var argon2_exports = {};
__export(argon2_exports, {
  argon2: () => argon2,
  blake2b: () => blake2b,
  deriveBits: () => deriveBits7,
  getKeyLength: () => getKeyLength11,
  importKey: () => importKey21,
  validate: () => validate18
});
var IV2 = new Uint32Array([
  4089235720,
  1779033703,
  2227873595,
  3144134277,
  4271175723,
  1013904242,
  1595750129,
  2773480762,
  2917565137,
  1359893119,
  725511199,
  2600822924,
  4215389547,
  528734635,
  327033209,
  1541459225
]);
var SIGMA = [
  0,
  1,
  2,
  3,
  4,
  5,
  6,
  7,
  8,
  9,
  10,
  11,
  12,
  13,
  14,
  15,
  14,
  10,
  4,
  8,
  9,
  15,
  13,
  6,
  1,
  12,
  0,
  2,
  11,
  7,
  5,
  3,
  11,
  8,
  12,
  0,
  5,
  2,
  15,
  13,
  10,
  14,
  3,
  6,
  7,
  1,
  9,
  4,
  7,
  9,
  3,
  1,
  13,
  12,
  11,
  14,
  2,
  6,
  5,
  10,
  4,
  0,
  15,
  8,
  9,
  0,
  5,
  7,
  2,
  4,
  10,
  15,
  14,
  1,
  11,
  12,
  6,
  8,
  3,
  13,
  2,
  12,
  6,
  10,
  0,
  11,
  8,
  3,
  4,
  13,
  7,
  5,
  15,
  14,
  1,
  9,
  12,
  5,
  1,
  15,
  14,
  13,
  4,
  10,
  0,
  7,
  6,
  3,
  9,
  2,
  8,
  11,
  13,
  11,
  7,
  14,
  12,
  1,
  3,
  9,
  5,
  0,
  15,
  4,
  8,
  6,
  2,
  10,
  6,
  15,
  14,
  9,
  11,
  3,
  0,
  8,
  12,
  2,
  13,
  7,
  1,
  4,
  10,
  5,
  10,
  2,
  8,
  4,
  7,
  6,
  1,
  5,
  15,
  11,
  9,
  14,
  3,
  12,
  13,
  0
];
var V = new Uint32Array(32);
var M5 = new Uint32Array(32);
function add32(a, b, ml, mh) {
  const lo = V[a] + V[b] + ml;
  V[a + 1] = V[a + 1] + V[b + 1] + mh + (lo / 4294967296 | 0);
  V[a] = lo;
}
function rot(d, a, n) {
  const x2 = V[d] ^ V[a], y = V[d + 1] ^ V[a + 1];
  if (n === 32) {
    V[d] = y;
    V[d + 1] = x2;
  } else if (n < 32) {
    V[d] = x2 >>> n | y << 32 - n;
    V[d + 1] = y >>> n | x2 << 32 - n;
  } else {
    V[d] = y >>> n - 32 | x2 << 64 - n;
    V[d + 1] = x2 >>> n - 32 | y << 64 - n;
  }
}
function mix(a, b, c, d, x2, y) {
  a *= 2;
  b *= 2;
  c *= 2;
  d *= 2;
  x2 *= 2;
  y *= 2;
  add32(a, b, M5[x2], M5[x2 + 1]);
  rot(d, a, 32);
  add32(c, d, 0, 0);
  rot(b, c, 24);
  add32(a, b, M5[y], M5[y + 1]);
  rot(d, a, 16);
  add32(c, d, 0, 0);
  rot(b, c, 63);
}
function compress3(h, b, i, t, last) {
  for (let j = 0; j < 32; j++) M5[j] = b[i + 4 * j] | b[i + 4 * j + 1] << 8 | b[i + 4 * j + 2] << 16 | b[i + 4 * j + 3] << 24;
  V.set(h);
  V.set(IV2, 16);
  V[24] ^= t;
  V[25] ^= t / 4294967296;
  if (last) {
    V[28] = ~V[28];
    V[29] = ~V[29];
  }
  for (let r = 0; r < 12; r++) {
    const s = r % 10 * 16;
    mix(0, 4, 8, 12, SIGMA[s], SIGMA[s + 1]);
    mix(1, 5, 9, 13, SIGMA[s + 2], SIGMA[s + 3]);
    mix(2, 6, 10, 14, SIGMA[s + 4], SIGMA[s + 5]);
    mix(3, 7, 11, 15, SIGMA[s + 6], SIGMA[s + 7]);
    mix(0, 5, 10, 15, SIGMA[s + 8], SIGMA[s + 9]);
    mix(1, 6, 11, 12, SIGMA[s + 10], SIGMA[s + 11]);
    mix(2, 7, 8, 13, SIGMA[s + 12], SIGMA[s + 13]);
    mix(3, 4, 9, 14, SIGMA[s + 14], SIGMA[s + 15]);
  }
  for (let j = 0; j < 16; j++) h[j] ^= V[j] ^ V[j + 16];
}
function blake2b(n, parts) {
  const h = Uint32Array.from(IV2);
  h[0] ^= 16842752 ^ n;
  const buf = new Uint8Array(128);
  let fill = 0, t = 0;
  for (const p of parts) {
    for (let i = 0; i < p.length; i++) {
      if (fill === 128) {
        t += 128;
        compress3(h, buf, 0, t, false);
        fill = 0;
      }
      buf[fill++] = p[i];
    }
  }
  buf.fill(0, fill);
  compress3(h, buf, 0, t + fill, true);
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = h[i >> 2] >>> 8 * (i & 3);
  return out;
}
function le322(x2) {
  return Uint8Array.of(x2, x2 >>> 8, x2 >>> 16, x2 >>> 24);
}
function hashLong(T, parts) {
  parts = [le322(T)].concat(parts);
  if (T <= 64) return blake2b(T, parts);
  const out = new Uint8Array(T), r = Math.ceil(T / 32) - 2;
  let v = blake2b(64, parts);
  out.set(v.subarray(0, 32));
  for (let i = 1; i < r; i++) {
    v = blake2b(64, [v]);
    out.set(v.subarray(0, 32), 32 * i);
  }
  out.set(blake2b(T - 32 * r, [v]), 32 * r);
  return out;
}
var R = new Uint32Array(256);
var Z = new Uint32Array(256);
function blamka(w, a, b) {
  const x2 = w[a], y = w[b];
  const xl = x2 & 65535, xh = x2 >>> 16, yl = y & 65535, yh = y >>> 16;
  const ll = xl * yl, lh = xl * yh, hl = xh * yl;
  const mid = (ll >>> 16) + (lh & 65535) + (hl & 65535);
  let plo = ((mid & 65535) << 16 | ll & 65535) >>> 0;
  let phi = xh * yh + (lh >>> 16) + (hl >>> 16) + (mid >>> 16);
  phi = (phi << 1 | plo >>> 31) >>> 0;
  plo = plo << 1 >>> 0;
  const lo = x2 + y + plo;
  w[a + 1] = w[a + 1] + w[b + 1] + phi + (lo / 4294967296 | 0);
  w[a] = lo;
}
function rotw(w, d, a, n) {
  const x2 = w[d] ^ w[a], y = w[d + 1] ^ w[a + 1];
  if (n === 32) {
    w[d] = y;
    w[d + 1] = x2;
  } else if (n < 32) {
    w[d] = x2 >>> n | y << 32 - n;
    w[d + 1] = y >>> n | x2 << 32 - n;
  } else {
    w[d] = y >>> n - 32 | x2 << 64 - n;
    w[d + 1] = x2 >>> n - 32 | y << 64 - n;
  }
}
function gb(w, a, b, c, d) {
  a *= 2;
  b *= 2;
  c *= 2;
  d *= 2;
  blamka(w, a, b);
  rotw(w, d, a, 32);
  blamka(w, c, d);
  rotw(w, b, c, 24);
  blamka(w, a, b);
  rotw(w, d, a, 16);
  blamka(w, c, d);
  rotw(w, b, c, 63);
}
function perm(w, q0, q1, q2, q3, q4, q5, q6, q7, q8, q9, q10, q11, q12, q13, q14, q15) {
  gb(w, q0, q4, q8, q12);
  gb(w, q1, q5, q9, q13);
  gb(w, q2, q6, q10, q14);
  gb(w, q3, q7, q11, q15);
  gb(w, q0, q5, q10, q15);
  gb(w, q1, q6, q11, q12);
  gb(w, q2, q7, q8, q13);
  gb(w, q3, q4, q9, q14);
}
function g(X, x2, Y, y, out, o, xor2) {
  for (let i = 0; i < 256; i++) R[i] = X[x2 + i] ^ Y[y + i];
  Z.set(R);
  for (let i = 0; i < 8; i++) {
    const b = 16 * i;
    perm(Z, b, b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7, b + 8, b + 9, b + 10, b + 11, b + 12, b + 13, b + 14, b + 15);
  }
  for (let i = 0; i < 8; i++) {
    const b = 2 * i;
    perm(Z, b, b + 1, b + 16, b + 17, b + 32, b + 33, b + 48, b + 49, b + 64, b + 65, b + 80, b + 81, b + 96, b + 97, b + 112, b + 113);
  }
  if (xor2) for (let i = 0; i < 256; i++) out[o + i] ^= Z[i] ^ R[i];
  else for (let i = 0; i < 256; i++) out[o + i] = Z[i] ^ R[i];
}
function toWords(b, w, o) {
  for (let i = 0; i < 256; i++) w[o + i] = b[4 * i] | b[4 * i + 1] << 8 | b[4 * i + 2] << 16 | b[4 * i + 3] << 24;
}
var ZERO2 = new Uint32Array(256);
function argon2(type, P6, S3, p, m, t, K3, X, T) {
  const h0 = blake2b(64, [
    le322(p),
    le322(T),
    le322(m),
    le322(t),
    le322(19),
    le322(type),
    le322(P6.length),
    P6,
    le322(S3.length),
    S3,
    le322(K3.length),
    K3,
    le322(X.length),
    X
  ]);
  const seg = Math.floor(m / (4 * p)), q = 4 * seg, mem = new Uint32Array(p * q * 256);
  const at = (lane, j) => (lane * q + j) * 256;
  for (let l = 0; l < p; l++) {
    toWords(hashLong(1024, [h0, le322(0), le322(l)]), mem, at(l, 0));
    toWords(hashLong(1024, [h0, le322(1), le322(l)]), mem, at(l, 1));
  }
  const input = new Uint32Array(256), addr = new Uint32Array(256);
  for (let r = 0; r < t; r++) {
    for (let s = 0; s < 4; s++) {
      for (let l = 0; l < p; l++) {
        const independent = type === 1 || type === 2 && r === 0 && s < 2;
        if (independent) {
          input.fill(0);
          input[0] = r;
          input[2] = l;
          input[4] = s;
          input[6] = p * q;
          input[8] = t;
          input[10] = type;
        }
        let c = r === 0 && s === 0 ? 2 : 0;
        if (independent && c === 2) {
          input[12]++;
          g(ZERO2, 0, input, 0, addr, 0, false);
          g(ZERO2, 0, addr, 0, addr, 0, false);
        }
        for (; c < seg; c++) {
          const j = s * seg + c, prev = j === 0 ? at(l, q - 1) : at(l, j - 1);
          let j1, j2;
          if (independent) {
            if (c % 128 === 0) {
              input[12]++;
              g(ZERO2, 0, input, 0, addr, 0, false);
              g(ZERO2, 0, addr, 0, addr, 0, false);
            }
            j1 = addr[2 * (c % 128)];
            j2 = addr[2 * (c % 128) + 1];
          } else {
            j1 = mem[prev];
            j2 = mem[prev + 1];
          }
          const lane = r === 0 && s === 0 ? l : j2 % p;
          let area;
          if (lane === l) area = (r === 0 ? s * seg : 3 * seg) + c - 1;
          else area = (r === 0 ? s * seg : 3 * seg) - (c === 0 ? 1 : 0);
          const x2 = mulhi(j1, j1), y = mulhi(area, x2);
          const start = r === 0 || s === 3 ? 0 : (s + 1) * seg;
          const ref = (start + area - 1 - y) % q;
          g(mem, prev, mem, at(lane, ref), mem, at(l, j), r > 0);
        }
      }
    }
  }
  const C = mem.slice(at(0, q - 1), at(0, q - 1) + 256);
  for (let l = 1; l < p; l++) for (let i = 0; i < 256; i++) C[i] ^= mem[at(l, q - 1) + i];
  const cb = new Uint8Array(1024);
  for (let i = 0; i < 256; i++) {
    cb[4 * i] = C[i];
    cb[4 * i + 1] = C[i] >>> 8;
    cb[4 * i + 2] = C[i] >>> 16;
    cb[4 * i + 3] = C[i] >>> 24;
  }
  return hashLong(T, [cb]);
}
function mulhi(x2, y) {
  const xl = x2 & 65535, xh = x2 >>> 16, yl = y & 65535, yh = y >>> 16;
  const ll = xl * yl, lh = xl * yh, hl = xh * yl;
  const mid = (ll >>> 16) + (lh & 65535) + (hl & 65535);
  return xh * yh + (lh >>> 16) + (hl >>> 16) + (mid >>> 16);
}
var TYPES = { Argon2d: 0, Argon2i: 1, Argon2id: 2 };
function importKey21(format, data, alg, extractable, usages2) {
  if (format !== "raw-secret") throw error("NotSupportedError", alg.name + ": format " + format + " is not supported");
  allow(usages2, ["deriveKey", "deriveBits"]);
  if (extractable) throw error("SyntaxError", alg.name + " keys are not extractable");
  return createKey("secret", false, { name: alg.name }, usages2, data);
}
function validate18(op, alg, length) {
  if (op !== "deriveBits") return;
  if (length === null || length < 32 || length % 8) throw error("OperationError", alg.name + ": length must be a multiple of 8, at least 32");
  if (alg.version !== void 0 && alg.version !== 19) throw error("OperationError", alg.name + ": version must be 19");
  if (alg.parallelism === 0 || alg.parallelism > 16777215) throw error("OperationError", alg.name + ": parallelism must be from 1 to 2^24 - 1");
  if (alg.memory < 8 * alg.parallelism) throw error("OperationError", alg.name + ": memory must be at least 8 * parallelism");
  if (alg.passes === 0) throw error("OperationError", alg.name + ": passes cannot be zero");
}
function deriveBits7(alg, key, length) {
  validate18("deriveBits", alg, length);
  const empty = new Uint8Array(0);
  return argon2(
    TYPES[alg.name],
    key[KEY2],
    alg.nonce,
    alg.parallelism,
    alg.memory,
    alg.passes,
    alg.secretValue || empty,
    alg.associatedData || empty,
    length / 8
  );
}
function getKeyLength11() {
  return null;
}

// crypto/subtle/ml-kem.js
var ml_kem_exports = {};
__export(ml_kem_exports, {
  checkEk: () => checkEk,
  decaps: () => decaps,
  decapsulate: () => decapsulate,
  encaps: () => encaps,
  encapsulate: () => encapsulate,
  exportKey: () => exportKey19,
  generateKey: () => generateKey19,
  getPublicKey: () => getPublicKey11,
  importKey: () => importKey22,
  keyGen: () => keyGen,
  params: () => params5
});

// crypto/subtle/akp.js
function akpKeys(o) {
  const name = o.name, algorithm2 = () => ({ name });
  const privateFormat = o.seeded ? "raw-seed" : "raw-private";
  function privateFrom(priv) {
    if (priv.length !== o.privateLength) throw error("DataError", name + ": the private key must be " + o.privateLength + " bytes");
    const k15 = o.fromPrivate(priv);
    return { pub: k15.pub, priv: Uint8Array.from(priv), expanded: k15.expanded };
  }
  function publicFrom(pub) {
    if (pub.length !== o.publicLength) throw error("DataError", name + ": the public key must be " + o.publicLength + " bytes");
    return { pub: Uint8Array.from(pub) };
  }
  function algorithmIdentifier2(b, n) {
    const a = children(b, n);
    if (n.tag !== 48 || !a.length || oidOf(b, a[0]) !== o.oid) throw error("DataError", "not an " + name + " key");
    if (a.length !== 1) throw error("DataError", name + ": AlgorithmIdentifier parameters must be absent");
  }
  function same(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }
  function pkcs8Private(p) {
    if (!o.seeded) return privateFrom(p);
    const n = node(p, 0, p.length);
    if (n.end !== p.length) throw error("DataError", name + ": bad private key");
    if (n.tag === 128) return privateFrom(value(p, n));
    if (n.tag === 4) throw error("NotSupportedError", name + ": the expandedKey format is not supported");
    if (n.tag !== 48) throw error("DataError", name + ": bad private key");
    const both = children(p, n);
    if (both.length !== 2 || both[0].tag !== 4 || both[1].tag !== 4) throw error("DataError", name + ": bad private key");
    const k15 = privateFrom(value(p, both[0]));
    if (!same(k15.expanded, value(p, both[1]))) throw error("DataError", name + ": the seed does not match the expanded key");
    return k15;
  }
  return {
    generateKey(alg, extractable, usages2) {
      allow(usages2, o.pub.concat(o.priv));
      const k15 = privateFrom(o.generate ? o.generate() : getRandomValues(new Uint8Array(o.privateLength)));
      return {
        publicKey: createKey("public", true, algorithm2(), usages2.filter((u) => o.pub.indexOf(u) >= 0), { pub: k15.pub }),
        privateKey: createKey("private", extractable, algorithm2(), usages2.filter((u) => o.priv.indexOf(u) >= 0), k15)
      };
    },
    getPublicKey(key, usages2) {
      return publicKey(key, usages2, o.pub, { pub: key[KEY2].pub });
    },
    importKey(format, data, alg, extractable, usages2) {
      let k15, type = "public";
      if (o.noDer && (format === "spki" || format === "pkcs8")) throw error("NotSupportedError", name + ": format " + format + " is not supported");
      if (format === "spki") {
        allow(usages2, o.pub);
        const top = children(data, root(data, 48));
        if (top.length !== 2) throw error("DataError", name + ": bad SubjectPublicKeyInfo");
        algorithmIdentifier2(data, top[0]);
        k15 = publicFrom(bitstring(data, top[1]));
      } else if (format === "pkcs8") {
        allow(usages2, o.priv);
        type = "private";
        const top = children(data, root(data, 48));
        if (top.length < 3 || top[0].tag !== 2) throw error("DataError", name + ": bad PrivateKeyInfo");
        algorithmIdentifier2(data, top[1]);
        k15 = pkcs8Private(octetstring(data, top[2]));
      } else if (format === "raw-public") {
        allow(usages2, o.pub);
        k15 = publicFrom(data);
      } else if (format === privateFormat) {
        allow(usages2, o.priv);
        type = "private";
        k15 = privateFrom(data);
      } else if (format === "jwk") {
        type = data.priv !== void 0 ? "private" : "public";
        allow(usages2, type === "private" ? o.priv : o.pub);
        if (data.kty !== "AKP") throw error("DataError", "JWK member kty must be AKP");
        if (data.alg !== name) throw error("DataError", "JWK member alg must be " + name);
        check2(data, "AKP", o.use, usages2, extractable);
        if (data.pub === void 0) throw error("DataError", "JWK member pub is required");
        const pub = unb64u(data.pub, "pub");
        if (type === "private") {
          k15 = privateFrom(unb64u(data.priv, "priv"));
          if (!same(k15.pub, pub)) throw error("DataError", name + ": the public key does not match the private key");
        } else k15 = publicFrom(pub);
      } else throw error("NotSupportedError", name + ": format " + format + " is not supported");
      return createKey(type, extractable, algorithm2(), usages2, k15);
    },
    exportKey(format, key) {
      const k15 = key[KEY2];
      const only = (t) => {
        if (key.type !== t) throw error("InvalidAccessError", name + ": only a " + t + " key exports as " + format);
      };
      const algId = () => seq(oid(o.oid));
      if (o.noDer && (format === "spki" || format === "pkcs8")) throw error("NotSupportedError", name + ": format " + format + " is not supported");
      if (format === "spki") {
        only("public");
        return seq(algId(), bits(k15.pub));
      }
      if (format === "pkcs8") {
        only("private");
        const p = o.seeded ? tlv(128, k15.priv) : k15.priv;
        return seq(int(Uint8Array.of(0)), algId(), octets(p));
      }
      if (format === "raw-public") {
        only("public");
        return Uint8Array.from(k15.pub);
      }
      if (format === privateFormat) {
        only("private");
        return Uint8Array.from(k15.priv);
      }
      if (format === "jwk") {
        const j = { kty: "AKP", alg: name, pub: b64u(k15.pub) };
        if (key.type === "private") j.priv = b64u(k15.priv);
        j.key_ops = Array.from(key.usages);
        j.ext = key.extractable;
        return j;
      }
      throw error("NotSupportedError", name + ": format " + format + " is not supported");
    }
  };
}

// crypto/subtle/ml-kem.js
var Q = 3329;
var N = 256;
var SETS = {
  "ML-KEM-512": { k: 2, eta1: 3, du: 10, dv: 4, oid: "2.16.840.1.101.3.4.4.1" },
  "ML-KEM-768": { k: 3, eta1: 2, du: 10, dv: 4, oid: "2.16.840.1.101.3.4.4.2" },
  "ML-KEM-1024": { k: 4, eta1: 2, du: 11, dv: 5, oid: "2.16.840.1.101.3.4.4.3" }
};
var ZETAS = new Int32Array(128);
var GAMMAS = new Int32Array(128);
{
  const pow = (e) => {
    let r = 1;
    for (let i = 0; i < e; i++) r = r * 17 % Q;
    return r;
  };
  const rev = (i) => {
    let r = 0;
    for (let b = 0; b < 7; b++) r |= (i >> b & 1) << 6 - b;
    return r;
  };
  for (let i = 0; i < 128; i++) {
    ZETAS[i] = pow(rev(i));
    GAMMAS[i] = pow(2 * rev(i) + 1);
  }
}
var mod2 = (x2) => {
  x2 %= Q;
  return x2 < 0 ? x2 + Q : x2;
};
function ntt(f) {
  let i = 1;
  for (let len = 128; len >= 2; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = ZETAS[i++];
      for (let j = start; j < start + len; j++) {
        const t = z * f[j + len] % Q;
        f[j + len] = mod2(f[j] - t);
        f[j] = (f[j] + t) % Q;
      }
    }
  }
  return f;
}
function intt(f) {
  let i = 127;
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = ZETAS[i--];
      for (let j = start; j < start + len; j++) {
        const t = f[j];
        f[j] = (t + f[j + len]) % Q;
        f[j + len] = z * mod2(f[j + len] - t) % Q;
      }
    }
  }
  for (let j = 0; j < N; j++) f[j] = f[j] * 3303 % Q;
  return f;
}
function mulAdd(acc, f, g2) {
  for (let i = 0; i < 128; i++) {
    const a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g2[2 * i], b1 = g2[2 * i + 1];
    acc[2 * i] = (acc[2 * i] + a0 * b0 % Q + a1 * b1 % Q * GAMMAS[i]) % Q;
    acc[2 * i + 1] = (acc[2 * i + 1] + a0 * b1 + a1 * b0) % Q;
  }
  return acc;
}
function add7(f, g2) {
  for (let i = 0; i < N; i++) f[i] = (f[i] + g2[i]) % Q;
  return f;
}
function encode4(f, d, out, o) {
  let acc = 0, bits2 = 0;
  for (let i = 0; i < N; i++) {
    acc |= f[i] << bits2;
    bits2 += d;
    while (bits2 >= 8) {
      out[o++] = acc & 255;
      acc >>>= 8;
      bits2 -= 8;
    }
  }
}
function decode3(b, o, d) {
  const f = new Int32Array(N), m = (1 << d) - 1;
  let acc = 0, bits2 = 0, p = o;
  for (let i = 0; i < N; i++) {
    while (bits2 < d) {
      acc |= b[p++] << bits2;
      bits2 += 8;
    }
    f[i] = acc & m;
    acc >>>= d;
    bits2 -= d;
  }
  if (d === 12) for (let i = 0; i < N; i++) f[i] %= Q;
  return f;
}
function compress4(f, d) {
  const r = new Int32Array(N);
  for (let i = 0; i < N; i++) r[i] = Math.floor((f[i] * (1 << d) * 2 + Q) / (2 * Q)) & (1 << d) - 1;
  return r;
}
function decompress(f, d) {
  const r = new Int32Array(N);
  for (let i = 0; i < N; i++) r[i] = Math.floor((f[i] * Q * 2 + (1 << d)) / (2 << d));
  return r;
}
function sampleNTT(rho, j, i) {
  const x2 = sponge(168, 31, 24).absorb(rho).absorb(Uint8Array.of(j, i)), a = new Int32Array(N);
  let n = 0;
  while (n < N) {
    const c = x2.squeeze(168);
    for (let p = 0; p < 168 && n < N; p += 3) {
      const d1 = c[p] | (c[p + 1] & 15) << 8, d2 = c[p + 1] >> 4 | c[p + 2] << 4;
      if (d1 < Q) a[n++] = d1;
      if (d2 < Q && n < N) a[n++] = d2;
    }
  }
  return a;
}
function cbd(s, b, eta) {
  const B6 = shake(256, concat5(s, Uint8Array.of(b)), 64 * eta), f = new Int32Array(N);
  const bit2 = (i) => B6[i >> 3] >> (i & 7) & 1;
  for (let i = 0; i < N; i++) {
    let x2 = 0, y = 0;
    for (let j = 0; j < eta; j++) {
      x2 += bit2(2 * i * eta + j);
      y += bit2(2 * i * eta + eta + j);
    }
    f[i] = mod2(x2 - y);
  }
  return f;
}
function concat5() {
  let n = 0;
  for (const a of arguments) n += a.length;
  const r = new Uint8Array(n);
  n = 0;
  for (const a of arguments) {
    r.set(a, n);
    n += a.length;
  }
  return r;
}
var G2 = (b) => sha3(512, b);
var H2 = (b) => sha3(256, b);
function matrix(rho, k15, transposed) {
  const A = [];
  for (let i = 0; i < k15; i++) {
    A.push([]);
    for (let j = 0; j < k15; j++) A[i].push(transposed ? sampleNTT(rho, i, j) : sampleNTT(rho, j, i));
  }
  return A;
}
function pkeKeyGen(P6, d) {
  const k15 = P6.k, g2 = G2(concat5(d, Uint8Array.of(k15))), rho = g2.subarray(0, 32), sigma = g2.subarray(32);
  const A = matrix(rho, k15, false);
  let n = 0;
  const s = [], e = [];
  for (let i = 0; i < k15; i++) s.push(ntt(cbd(sigma, n++, P6.eta1)));
  for (let i = 0; i < k15; i++) e.push(ntt(cbd(sigma, n++, P6.eta1)));
  const ek = new Uint8Array(384 * k15 + 32), dk = new Uint8Array(384 * k15);
  for (let i = 0; i < k15; i++) {
    const t = new Int32Array(N);
    for (let j = 0; j < k15; j++) mulAdd(t, A[i][j], s[j]);
    add7(t, e[i]);
    encode4(t, 12, ek, 384 * i);
    encode4(s[i], 12, dk, 384 * i);
  }
  ek.set(rho, 384 * k15);
  return { ek, dk };
}
function pkeEncrypt(P6, ek, m, r) {
  const k15 = P6.k, rho = ek.subarray(384 * k15), t = [];
  for (let i = 0; i < k15; i++) t.push(decode3(ek, 384 * i, 12));
  const A = matrix(rho, k15, true);
  let n = 0;
  const y = [];
  for (let i = 0; i < k15; i++) y.push(ntt(cbd(r, n++, P6.eta1)));
  const c = new Uint8Array(32 * (P6.du * k15 + P6.dv));
  for (let i = 0; i < k15; i++) {
    const u = new Int32Array(N);
    for (let j = 0; j < k15; j++) mulAdd(u, A[i][j], y[j]);
    add7(intt(u), cbd(r, n++, 2));
    encode4(compress4(u, P6.du), P6.du, c, 32 * P6.du * i);
  }
  const v = new Int32Array(N);
  for (let i = 0; i < k15; i++) mulAdd(v, t[i], y[i]);
  add7(add7(intt(v), cbd(r, n++, 2)), decompress(decode3(m, 0, 1), 1));
  encode4(compress4(v, P6.dv), P6.dv, c, 32 * P6.du * k15);
  return c;
}
function pkeDecrypt(P6, dk, c) {
  const k15 = P6.k, w = new Int32Array(N);
  for (let i = 0; i < k15; i++) mulAdd(w, decode3(dk, 384 * i, 12), ntt(decompress(decode3(c, 32 * P6.du * i, P6.du), P6.du)));
  intt(w);
  const v = decompress(decode3(c, 32 * P6.du * k15, P6.dv), P6.dv);
  for (let i = 0; i < N; i++) w[i] = mod2(v[i] - w[i]);
  const m = new Uint8Array(32);
  encode4(compress4(w, 1), 1, m, 0);
  return m;
}
function keyGen(P6, d, z) {
  const p = pkeKeyGen(P6, d);
  return { ek: p.ek, dk: concat5(p.dk, p.ek, H2(p.ek), z) };
}
function encaps(P6, ek, m) {
  const kr = G2(concat5(m, H2(ek)));
  return { sharedKey: kr.slice(0, 32), ciphertext: pkeEncrypt(P6, ek, m, kr.subarray(32)) };
}
function decaps(P6, dk, c) {
  const k15 = P6.k, dkPke = dk.subarray(0, 384 * k15), ek = dk.subarray(384 * k15, 768 * k15 + 32);
  const h = dk.subarray(768 * k15 + 32, 768 * k15 + 64), z = dk.subarray(768 * k15 + 64);
  const m = pkeDecrypt(P6, dkPke, c), kr = G2(concat5(m, h));
  const bad2 = shake(256, concat5(z, c), 32), c2 = pkeEncrypt(P6, ek, m, kr.subarray(32));
  let diff = 0;
  for (let i = 0; i < c.length; i++) diff |= c[i] ^ c2[i];
  return diff ? bad2 : kr.slice(0, 32);
}
function checkEk(P6, ek) {
  if (ek.length !== 384 * P6.k + 32) return false;
  const t = new Uint8Array(384);
  for (let i = 0; i < P6.k; i++) {
    encode4(decode3(ek, 384 * i, 12), 12, t, 0);
    for (let j = 0; j < 384; j++) if (t[j] !== ek[384 * i + j]) return false;
  }
  return true;
}
function checkDecaps(P6, dk, c) {
  const k15 = P6.k;
  if (c.length !== 32 * (P6.du * k15 + P6.dv) || dk.length !== 768 * k15 + 96) return false;
  const h = H2(dk.subarray(384 * k15, 768 * k15 + 32));
  for (let i = 0; i < 32; i++) if (h[i] !== dk[768 * k15 + 32 + i]) return false;
  return true;
}
function params5(name) {
  return SETS[name];
}
var KEYS = {};
for (const name in SETS) {
  const P6 = SETS[name];
  KEYS[name] = akpKeys({
    name,
    oid: P6.oid,
    use: "enc",
    seeded: true,
    pub: ["encapsulateKey", "encapsulateBits"],
    priv: ["decapsulateKey", "decapsulateBits"],
    privateLength: 64,
    publicLength: 384 * P6.k + 32,
    fromPrivate(seed) {
      const r = keyGen(P6, seed.subarray(0, 32), seed.subarray(32, 64));
      return { pub: r.ek, expanded: r.dk };
    }
  });
}
var keys4 = (name) => KEYS[name];
function generateKey19(alg, extractable, usages2) {
  return keys4(alg.name).generateKey(alg, extractable, usages2);
}
function importKey22(format, data, alg, extractable, usages2) {
  return keys4(alg.name).importKey(format, data, alg, extractable, usages2);
}
function exportKey19(format, key) {
  return keys4(key.algorithm.name).exportKey(format, key);
}
function getPublicKey11(key, usages2) {
  return keys4(key.algorithm.name).getPublicKey(key, usages2);
}
function encapsulate(alg, key) {
  if (key.type !== "public") throw error("InvalidAccessError", alg.name + ": encapsulation needs a public key");
  const P6 = SETS[alg.name], ek = key[KEY2].pub;
  if (!checkEk(P6, ek)) throw error("OperationError", alg.name + ": the encapsulation key is not valid");
  return encaps(P6, ek, getRandomValues(new Uint8Array(32)));
}
function decapsulate(alg, key, ciphertext) {
  if (key.type !== "private") throw error("InvalidAccessError", alg.name + ": decapsulation needs a private key");
  const P6 = SETS[alg.name], dk = key[KEY2].expanded;
  if (!checkDecaps(P6, dk, ciphertext)) throw error("OperationError", alg.name + ": the ciphertext is not valid");
  return decaps(P6, dk, ciphertext);
}

// crypto/subtle/ml-dsa.js
var ml_dsa_exports = {};
__export(ml_dsa_exports, {
  exportKey: () => exportKey20,
  generateKey: () => generateKey20,
  getPublicKey: () => getPublicKey12,
  importKey: () => importKey23,
  keyGen: () => keyGen2,
  params: () => params6,
  sign: () => sign9,
  signInternal: () => signInternal,
  validate: () => validate19,
  verify: () => verify9,
  verifyInternal: () => verifyInternal
});
var Q2 = 8380417;
var N2 = 256;
var SETS2 = {
  "ML-DSA-44": { k: 4, l: 4, eta: 2, tau: 39, beta: 78, gamma1: 1 << 17, gamma2: (Q2 - 1) / 88, omega: 80, lambda: 128, oid: "2.16.840.1.101.3.4.3.17" },
  "ML-DSA-65": { k: 6, l: 5, eta: 4, tau: 49, beta: 196, gamma1: 1 << 19, gamma2: (Q2 - 1) / 32, omega: 55, lambda: 192, oid: "2.16.840.1.101.3.4.3.18" },
  "ML-DSA-87": { k: 8, l: 7, eta: 2, tau: 60, beta: 120, gamma1: 1 << 19, gamma2: (Q2 - 1) / 32, omega: 75, lambda: 256, oid: "2.16.840.1.101.3.4.3.19" }
};
for (const name in SETS2) {
  const P6 = SETS2[name];
  P6.etaBits = P6.eta === 2 ? 3 : 4;
  P6.zBits = P6.gamma1 === 1 << 17 ? 18 : 20;
  P6.w1Bits = P6.gamma2 === (Q2 - 1) / 88 ? 6 : 4;
  P6.pkLength = 32 + 320 * P6.k;
  P6.skLength = 128 + 32 * (P6.k + P6.l) * P6.etaBits + 416 * P6.k;
  P6.sigLength = P6.lambda / 4 + 32 * P6.l * P6.zBits + P6.omega + P6.k;
}
var ZETAS2 = new Float64Array(256);
{
  const rev = (i) => {
    let r = 0;
    for (let b = 0; b < 8; b++) r |= (i >> b & 1) << 7 - b;
    return r;
  };
  const pow = (e) => {
    let r = 1;
    for (let i = 0; i < e; i++) r = r * 1753 % Q2;
    return r;
  };
  for (let i = 0; i < 256; i++) ZETAS2[i] = pow(rev(i));
}
var mod3 = (x2) => {
  x2 %= Q2;
  return x2 < 0 ? x2 + Q2 : x2;
};
var centered = (x2) => {
  x2 = mod3(x2);
  return x2 > (Q2 - 1) / 2 ? x2 - Q2 : x2;
};
function ntt2(w) {
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < N2; start += 2 * len) {
      const z = ZETAS2[++m];
      for (let j = start; j < start + len; j++) {
        const t = z * w[j + len] % Q2;
        w[j + len] = mod3(w[j] - t);
        w[j] = (w[j] + t) % Q2;
      }
    }
  }
  return w;
}
function intt2(w) {
  let m = 256;
  for (let len = 1; len < N2; len <<= 1) {
    for (let start = 0; start < N2; start += 2 * len) {
      const z = Q2 - ZETAS2[--m];
      for (let j = start; j < start + len; j++) {
        const t = w[j];
        w[j] = (t + w[j + len]) % Q2;
        w[j + len] = z * mod3(t - w[j + len]) % Q2;
      }
    }
  }
  for (let j = 0; j < N2; j++) w[j] = w[j] * 8347681 % Q2;
  return w;
}
var poly = () => new Float64Array(N2);
function pointwise(a, b) {
  const r = poly();
  for (let i = 0; i < N2; i++) r[i] = a[i] * b[i] % Q2;
  return r;
}
function addTo(a, b) {
  for (let i = 0; i < N2; i++) a[i] = (a[i] + b[i]) % Q2;
  return a;
}
function subTo(a, b) {
  for (let i = 0; i < N2; i++) a[i] = mod3(a[i] - b[i]);
  return a;
}
function matVec(A, v) {
  return A.map((row) => {
    const r = poly();
    for (let j = 0; j < row.length; j++) addTo(r, pointwise(row[j], v[j]));
    return r;
  });
}
function concat6() {
  let n = 0;
  for (const a of arguments) n += a.length;
  const r = new Uint8Array(n);
  n = 0;
  for (const a of arguments) {
    r.set(a, n);
    n += a.length;
  }
  return r;
}
var H3 = (b, n) => shake(256, b, n);
function rejNTT(rho, s, r) {
  const x2 = sponge(168, 31, 24).absorb(rho).absorb(Uint8Array.of(s, r)), a = poly();
  let n = 0;
  while (n < N2) {
    const c = x2.squeeze(168);
    for (let p = 0; p < 168 && n < N2; p += 3) {
      const v = c[p] | c[p + 1] << 8 | (c[p + 2] & 127) << 16;
      if (v < Q2) a[n++] = v;
    }
  }
  return a;
}
function rejBounded(rho, r, eta) {
  const x2 = sponge(136, 31, 24).absorb(rho).absorb(Uint8Array.of(r & 255, r >> 8)), a = poly();
  let n = 0;
  const take = (z) => {
    if (eta === 2) {
      if (z < 15) a[n++] = mod3(2 - z % 5);
    } else if (z < 9) a[n++] = mod3(4 - z);
  };
  while (n < N2) {
    const c = x2.squeeze(136);
    for (let p = 0; p < 136 && n < N2; p++) {
      take(c[p] & 15);
      if (n < N2) take(c[p] >> 4);
    }
  }
  return a;
}
function expandA(P6, rho) {
  const A = [];
  for (let r = 0; r < P6.k; r++) {
    A.push([]);
    for (let s = 0; s < P6.l; s++) A[r].push(rejNTT(rho, s, r));
  }
  return A;
}
function pack(f, bits2, b, out, o) {
  let acc = 0, n = 0;
  for (let i = 0; i < N2; i++) {
    const v = b === null ? f[i] : b - centered(f[i]);
    acc += v * Math.pow(2, n);
    n += bits2;
    while (n >= 8) {
      out[o++] = acc % 256;
      acc = Math.floor(acc / 256);
      n -= 8;
    }
  }
}
function unpack(src, o, bits2, b) {
  const f = poly();
  let acc = 0, n = 0, p = o;
  const m = Math.pow(2, bits2);
  for (let i = 0; i < N2; i++) {
    while (n < bits2) {
      acc += src[p++] * Math.pow(2, n);
      n += 8;
    }
    const v = acc % m;
    acc = Math.floor(acc / m);
    n -= bits2;
    f[i] = b === null ? v : mod3(b - v);
  }
  return f;
}
function sampleInBall(P6, seed) {
  const x2 = sponge(136, 31, 24).absorb(seed), c = poly(), s = x2.squeeze(8);
  let buf = x2.squeeze(136), p = 0;
  const next = () => {
    if (p === 136) {
      buf = x2.squeeze(136);
      p = 0;
    }
    return buf[p++];
  };
  for (let i = 256 - P6.tau; i < 256; i++) {
    let j = next();
    while (j > i) j = next();
    c[i] = c[j];
    const bit2 = i + P6.tau - 256;
    c[j] = s[bit2 >> 3] >> (bit2 & 7) & 1 ? Q2 - 1 : 1;
  }
  return c;
}
function power2round(r) {
  const r0 = (r % 8192 + 8192 + 4095) % 8192 - 4095;
  return [(r - r0) / 8192, r0];
}
function decompose(P6, r) {
  const g2 = 2 * P6.gamma2;
  let r0 = r % g2;
  if (r0 > P6.gamma2) r0 -= g2;
  if (r - r0 === Q2 - 1) return [0, r0 - 1];
  return [(r - r0) / g2, r0];
}
function useHint(P6, h, r) {
  const m = (Q2 - 1) / (2 * P6.gamma2), d = decompose(P6, r);
  if (!h) return d[0];
  return d[1] > 0 ? (d[0] + 1) % m : (d[0] - 1 + m) % m;
}
function infNorm(f) {
  let m = 0;
  for (let i = 0; i < N2; i++) {
    const v = Math.abs(centered(f[i]));
    if (v > m) m = v;
  }
  return m;
}
function keyGen2(P6, xi) {
  const e = H3(concat6(xi, Uint8Array.of(P6.k, P6.l)), 128), rho = e.subarray(0, 32), rho2 = e.subarray(32, 96), K3 = e.subarray(96, 128);
  const A = expandA(P6, rho), s1 = [], s2 = [];
  for (let r = 0; r < P6.l; r++) s1.push(rejBounded(rho2, r, P6.eta));
  for (let r = 0; r < P6.k; r++) s2.push(rejBounded(rho2, r + P6.l, P6.eta));
  const t = matVec(A, s1.map((s) => ntt2(Float64Array.from(s)))).map((x2, i) => addTo(intt2(x2), s2[i]));
  const pk = new Uint8Array(P6.pkLength), t0 = [];
  pk.set(rho);
  for (let i = 0; i < P6.k; i++) {
    const t1 = poly(), t0i = poly();
    for (let j = 0; j < N2; j++) {
      const p = power2round(t[i][j]);
      t1[j] = p[0];
      t0i[j] = mod3(p[1]);
    }
    pack(t1, 10, null, pk, 32 + 320 * i);
    t0.push(t0i);
  }
  const tr = H3(pk, 64), sk = new Uint8Array(P6.skLength);
  sk.set(rho);
  sk.set(K3, 32);
  sk.set(tr, 64);
  let o = 128;
  for (const s of s1.concat(s2)) {
    pack(s, P6.etaBits, P6.eta, sk, o);
    o += 32 * P6.etaBits;
  }
  for (const t0i of t0) {
    pack(t0i, 13, 4096, sk, o);
    o += 416;
  }
  return { pk, sk };
}
function skDecode(P6, sk) {
  const s1 = [], s2 = [], t0 = [];
  let o = 128;
  for (let i = 0; i < P6.l; i++) {
    s1.push(unpack(sk, o, P6.etaBits, P6.eta));
    o += 32 * P6.etaBits;
  }
  for (let i = 0; i < P6.k; i++) {
    s2.push(unpack(sk, o, P6.etaBits, P6.eta));
    o += 32 * P6.etaBits;
  }
  for (let i = 0; i < P6.k; i++) {
    t0.push(unpack(sk, o, 13, 4096));
    o += 416;
  }
  return { rho: sk.subarray(0, 32), K: sk.subarray(32, 64), tr: sk.subarray(64, 128), s1, s2, t0 };
}
function w1Encode(P6, w1) {
  const out = new Uint8Array(32 * P6.k * P6.w1Bits);
  for (let i = 0; i < P6.k; i++) pack(w1[i], P6.w1Bits, null, out, 32 * P6.w1Bits * i);
  return out;
}
function signInternal(P6, sk, msg, rnd) {
  const s = skDecode(P6, sk), A = expandA(P6, s.rho);
  const s1 = s.s1.map((x2) => ntt2(Float64Array.from(x2))), s2 = s.s2.map((x2) => ntt2(Float64Array.from(x2))), t0 = s.t0.map((x2) => ntt2(Float64Array.from(x2)));
  const mu = H3(concat6(s.tr, msg), 64), rho2 = H3(concat6(s.K, rnd, mu), 64), ctLen = P6.lambda / 4;
  for (let kappa = 0; ; kappa += P6.l) {
    const y = [];
    for (let r = 0; r < P6.l; r++) {
      const n = kappa + r;
      y.push(unpack(H3(concat6(rho2, Uint8Array.of(n & 255, n >> 8)), 32 * P6.zBits), 0, P6.zBits, P6.gamma1));
    }
    const w = matVec(A, y.map((x2) => ntt2(Float64Array.from(x2)))).map(intt2);
    const w1 = w.map((wi) => wi.map((v) => decompose(P6, v)[0]));
    const ct = H3(concat6(mu, w1Encode(P6, w1)), ctLen), c = ntt2(sampleInBall(P6, ct));
    const z = y.map((yi, i) => addTo(Float64Array.from(yi), intt2(pointwise(c, s1[i]))));
    if (z.some((zi) => infNorm(zi) >= P6.gamma1 - P6.beta)) continue;
    const wcs2 = w.map((wi, i) => subTo(Float64Array.from(wi), intt2(pointwise(c, s2[i]))));
    if (wcs2.some((r) => {
      for (let j = 0; j < N2; j++) if (Math.abs(decompose(P6, r[j])[1]) >= P6.gamma2 - P6.beta) return true;
      return false;
    })) continue;
    const ct0 = t0.map((ti) => intt2(pointwise(c, ti)));
    if (ct0.some((x2) => infNorm(x2) >= P6.gamma2)) continue;
    const h = [];
    let ones = 0;
    for (let i = 0; i < P6.k; i++) {
      const hi = new Uint8Array(N2);
      for (let j = 0; j < N2; j++) {
        const r = (wcs2[i][j] + ct0[i][j]) % Q2, v = wcs2[i][j];
        if (decompose(P6, r)[0] !== decompose(P6, v)[0]) {
          hi[j] = 1;
          ones++;
        }
      }
      h.push(hi);
    }
    if (ones > P6.omega) continue;
    const sig = new Uint8Array(P6.sigLength);
    sig.set(ct);
    for (let i = 0; i < P6.l; i++) pack(z[i], P6.zBits, P6.gamma1, sig, ctLen + 32 * P6.zBits * i);
    let idx = 0;
    const hb = ctLen + 32 * P6.l * P6.zBits;
    for (let i = 0; i < P6.k; i++) {
      for (let j = 0; j < N2; j++) if (h[i][j]) sig[hb + idx++] = j;
      sig[hb + P6.omega + i] = idx;
    }
    return sig;
  }
}
function verifyInternal(P6, pk, msg, sig) {
  if (pk.length !== P6.pkLength || sig.length !== P6.sigLength) return false;
  const ctLen = P6.lambda / 4, hb = ctLen + 32 * P6.l * P6.zBits;
  const h = [];
  let idx = 0;
  for (let i = 0; i < P6.k; i++) {
    const hi = new Uint8Array(N2), end = sig[hb + P6.omega + i];
    if (end < idx || end > P6.omega) return false;
    const first = idx;
    for (; idx < end; idx++) {
      if (idx > first && sig[hb + idx - 1] >= sig[hb + idx]) return false;
      hi[sig[hb + idx]] = 1;
    }
    h.push(hi);
  }
  for (let i = idx; i < P6.omega; i++) if (sig[hb + i]) return false;
  const z = [];
  for (let i = 0; i < P6.l; i++) z.push(unpack(sig, ctLen + 32 * P6.zBits * i, P6.zBits, P6.gamma1));
  if (z.some((zi) => infNorm(zi) >= P6.gamma1 - P6.beta)) return false;
  const rho = pk.subarray(0, 32), A = expandA(P6, rho), tr = H3(pk, 64), mu = H3(concat6(tr, msg), 64);
  const ct = sig.subarray(0, ctLen), c = ntt2(sampleInBall(P6, ct));
  const az = matVec(A, z.map((x2) => ntt2(Float64Array.from(x2))));
  const w1 = [];
  for (let i = 0; i < P6.k; i++) {
    const t1 = unpack(pk, 32 + 320 * i, 10, null);
    for (let j = 0; j < N2; j++) t1[j] = t1[j] * 8192 % Q2;
    const w = intt2(subTo(az[i], pointwise(c, ntt2(t1))));
    w1.push(w.map((v, j) => useHint(P6, h[i][j], v)));
  }
  const ct2 = H3(concat6(mu, w1Encode(P6, w1)), ctLen);
  let diff = 0;
  for (let i = 0; i < ctLen; i++) diff |= ct[i] ^ ct2[i];
  return diff === 0;
}
function prefixed(ctx5, data) {
  return concat6(Uint8Array.of(0, ctx5.length), ctx5, data);
}
function params6(name) {
  return SETS2[name];
}
var KEYS2 = {};
for (const name in SETS2) {
  const P6 = SETS2[name];
  KEYS2[name] = akpKeys({
    name,
    oid: P6.oid,
    use: "sig",
    seeded: true,
    pub: ["verify"],
    priv: ["sign"],
    privateLength: 32,
    publicLength: P6.pkLength,
    fromPrivate(xi) {
      const r = keyGen2(P6, xi);
      return { pub: r.pk, expanded: r.sk };
    }
  });
}
var keys5 = (name) => KEYS2[name];
function generateKey20(alg, extractable, usages2) {
  return keys5(alg.name).generateKey(alg, extractable, usages2);
}
function importKey23(format, data, alg, extractable, usages2) {
  return keys5(alg.name).importKey(format, data, alg, extractable, usages2);
}
function exportKey20(format, key) {
  return keys5(key.algorithm.name).exportKey(format, key);
}
function getPublicKey12(key, usages2) {
  return keys5(key.algorithm.name).getPublicKey(key, usages2);
}
function context3(alg) {
  const ctx5 = alg.context || new Uint8Array(0);
  if (ctx5.length > 255) throw error("OperationError", alg.name + ": context must be at most 255 bytes");
  return ctx5;
}
function validate19(op, alg) {
  if (op === "sign" || op === "verify") context3(alg);
}
function sign9(alg, key, data) {
  const ctx5 = context3(alg);
  if (key.type !== "private") throw error("InvalidAccessError", alg.name + ": signing needs a private key");
  return signInternal(SETS2[alg.name], key[KEY2].expanded, prefixed(ctx5, data), getRandomValues(new Uint8Array(32)));
}
function verify9(alg, key, signature, data) {
  const ctx5 = context3(alg);
  if (key.type !== "public") throw error("InvalidAccessError", alg.name + ": verifying needs a public key");
  return verifyInternal(SETS2[alg.name], key[KEY2].pub, prefixed(ctx5, data), signature);
}

// crypto/subtle/slh-dsa.js
var slh_dsa_exports = {};
__export(slh_dsa_exports, {
  exportKey: () => exportKey21,
  generateKey: () => generateKey21,
  getPublicKey: () => getPublicKey13,
  importKey: () => importKey24,
  keyGen: () => keyGen3,
  params: () => params7,
  sign: () => sign10,
  signInternal: () => signInternal2,
  suite: () => suite,
  validate: () => validate20,
  verify: () => verify10,
  verifyInternal: () => verifyInternal2
});
var SIZES = {
  "128s": [16, 63, 7, 9, 12, 14, 30],
  "128f": [16, 66, 22, 3, 6, 33, 34],
  "192s": [24, 63, 7, 9, 14, 17, 39],
  "192f": [24, 66, 22, 3, 8, 33, 42],
  "256s": [32, 64, 8, 8, 14, 22, 47],
  "256f": [32, 68, 17, 4, 9, 35, 49]
};
var SETS3 = {};
[
  "SHA2-128s",
  "SHA2-128f",
  "SHA2-192s",
  "SHA2-192f",
  "SHA2-256s",
  "SHA2-256f",
  "SHAKE-128s",
  "SHAKE-128f",
  "SHAKE-192s",
  "SHAKE-192f",
  "SHAKE-256s",
  "SHAKE-256f"
].forEach((s, i) => {
  const z = SIZES[s.slice(-4)], n = z[0];
  SETS3["SLH-DSA-" + s] = {
    shake: s.slice(0, 5) === "SHAKE",
    n,
    h: z[1],
    d: z[2],
    hp: z[3],
    a: z[4],
    k: z[5],
    m: z[6],
    len: 2 * n + 3,
    oid: "2.16.840.1.101.3.4.3." + (20 + i),
    sigLength: n * (1 + z[5] * (1 + z[4]) + z[1] + z[2] * (2 * n + 3))
  };
});
var WOTS_HASH = 0;
var WOTS_PK = 1;
var TREE = 2;
var FORS_TREE = 3;
var FORS_ROOTS = 4;
var WOTS_PRF = 5;
var FORS_PRF = 6;
function concat7() {
  let n = 0;
  for (const a of arguments) n += a.length;
  const r = new Uint8Array(n);
  n = 0;
  for (const a of arguments) {
    r.set(a, n);
    n += a.length;
  }
  return r;
}
var put32 = (A, o, v) => {
  A[o] = v >>> 24;
  A[o + 1] = v >>> 16;
  A[o + 2] = v >>> 8;
  A[o + 3] = v;
};
var get32 = (A, o) => (A[o] << 24 | A[o + 1] << 16 | A[o + 2] << 8 | A[o + 3]) >>> 0;
var setLayer = (A, l) => put32(A, 0, l);
var setTree = (A, t) => {
  put32(A, 4, 0);
  put32(A, 8, t[0]);
  put32(A, 12, t[1]);
};
var setType = (A, y) => {
  put32(A, 16, y);
  A.fill(0, 20);
};
var setKeyPair = (A, i) => put32(A, 20, i);
var getKeyPair = (A) => get32(A, 20);
var setChain = (A, i) => put32(A, 24, i);
var setTreeHeight = setChain;
var setHash = (A, i) => put32(A, 28, i);
var setTreeIndex = setHash;
var getTreeIndex = (A) => get32(A, 28);
function suite(P6, pkSeed, pkRoot, skSeed, skPrf) {
  const n = P6.n;
  if (P6.shake) {
    const f2 = (A, m) => shake(256, concat7(pkSeed, A, m), n);
    return {
      F: f2,
      H: f2,
      T: f2,
      PRF: (A) => shake(256, concat7(pkSeed, A, skSeed), n),
      Hmsg: (R2, M6) => shake(256, concat7(R2, pkSeed, pkRoot, M6), P6.m),
      PRFmsg: (rand, M6) => shake(256, concat7(skPrf, rand, M6), n)
    };
  }
  const block2 = new Uint8Array(64);
  block2.set(pkSeed);
  const mid = midstate(block2), c = (A) => concat7(A.subarray(3, 4), A.subarray(8, 16), A.subarray(19, 20), A.subarray(20, 32));
  const f = (A, m) => sha256(concat7(c(A), m), mid).subarray(0, n);
  const s = {
    F: f,
    H: f,
    T: f,
    PRF: (A) => sha256(concat7(c(A), skSeed), mid).subarray(0, n),
    Hmsg: (R2, M6) => mgf1("SHA-256", concat7(R2, pkSeed, sha256(concat7(R2, pkSeed, pkRoot, M6))), P6.m),
    PRFmsg: (rand, M6) => hmac("SHA-256", skPrf, concat7(rand, M6)).subarray(0, n)
  };
  if (n > 16) {
    const block22 = new Uint8Array(128);
    block22.set(pkSeed);
    const mid2 = midstate512(block22), g2 = (A, m) => sha512(concat7(c(A), m), mid2).subarray(0, n);
    s.H = g2;
    s.T = g2;
    s.Hmsg = (R2, M6) => mgf1("SHA-512", concat7(R2, pkSeed, sha512(concat7(R2, pkSeed, pkRoot, M6))), P6.m);
    s.PRFmsg = (rand, M6) => hmac("SHA-512", skPrf, concat7(rand, M6)).subarray(0, n);
  }
  return s;
}
function base2b(X, b, outLen) {
  const r = new Array(outLen);
  let i = 0, bits2 = 0, total = 0;
  for (let o = 0; o < outLen; o++) {
    while (bits2 < b) {
      total = (total << 8 | X[i++]) & 16777215;
      bits2 += 8;
    }
    bits2 -= b;
    r[o] = total >>> bits2 & (1 << b) - 1;
  }
  return r;
}
function chain(S3, X, i, s, A) {
  let t = X;
  for (let j = i; j < i + s; j++) {
    setHash(A, j);
    t = S3.F(A, t);
  }
  return t;
}
function wotsDigits(P6, M6) {
  const msg = base2b(M6, 4, 2 * P6.n);
  let csum = 0;
  for (const v of msg) csum += 15 - v;
  csum <<= 4;
  return msg.concat(base2b(Uint8Array.of(csum >>> 8, csum), 4, 3));
}
function wotsSecret(S3, A, i) {
  const sk = Uint8Array.from(A);
  setType(sk, WOTS_PRF);
  setKeyPair(sk, getKeyPair(A));
  setChain(sk, i);
  return S3.PRF(sk);
}
function wotsPublic(S3, P6, A, tmp) {
  const pk = Uint8Array.from(A);
  setType(pk, WOTS_PK);
  setKeyPair(pk, getKeyPair(A));
  return S3.T(pk, concat7.apply(null, tmp));
}
function wotsPkGen(S3, P6, A) {
  const tmp = [];
  for (let i = 0; i < P6.len; i++) {
    const sk = wotsSecret(S3, A, i);
    setChain(A, i);
    tmp.push(chain(S3, sk, 0, 15, A));
  }
  return wotsPublic(S3, P6, A, tmp);
}
function wotsSign(S3, P6, M6, A) {
  const msg = wotsDigits(P6, M6), sig = [];
  for (let i = 0; i < P6.len; i++) {
    const sk = wotsSecret(S3, A, i);
    setChain(A, i);
    sig.push(chain(S3, sk, 0, msg[i], A));
  }
  return concat7.apply(null, sig);
}
function wotsPkFromSig(S3, P6, sig, M6, A) {
  const msg = wotsDigits(P6, M6), tmp = [], n = P6.n;
  for (let i = 0; i < P6.len; i++) {
    setChain(A, i);
    tmp.push(chain(S3, sig.subarray(i * n, (i + 1) * n), msg[i], 15 - msg[i], A));
  }
  return wotsPublic(S3, P6, A, tmp);
}
function xmssNode(S3, P6, i, z, A) {
  if (z === 0) {
    setType(A, WOTS_HASH);
    setKeyPair(A, i);
    return wotsPkGen(S3, P6, A);
  }
  const l = xmssNode(S3, P6, 2 * i, z - 1, A), r = xmssNode(S3, P6, 2 * i + 1, z - 1, A);
  setType(A, TREE);
  setTreeHeight(A, z);
  setTreeIndex(A, i);
  return S3.H(A, concat7(l, r));
}
function xmssSign(S3, P6, M6, idx, A) {
  const auth = [];
  for (let j = 0; j < P6.hp; j++) auth.push(xmssNode(S3, P6, idx >>> j ^ 1, j, A));
  setType(A, WOTS_HASH);
  setKeyPair(A, idx);
  return concat7(wotsSign(S3, P6, M6, A), concat7.apply(null, auth));
}
function xmssPkFromSig(S3, P6, idx, sig, M6, A) {
  const n = P6.n;
  setType(A, WOTS_HASH);
  setKeyPair(A, idx);
  let node2 = wotsPkFromSig(S3, P6, sig.subarray(0, P6.len * n), M6, A);
  setType(A, TREE);
  setTreeIndex(A, idx);
  for (let k15 = 0; k15 < P6.hp; k15++) {
    const auth = sig.subarray((P6.len + k15) * n, (P6.len + k15 + 1) * n);
    setTreeHeight(A, k15 + 1);
    if ((idx >>> k15 & 1) === 0) {
      setTreeIndex(A, getTreeIndex(A) / 2);
      node2 = S3.H(A, concat7(node2, auth));
    } else {
      setTreeIndex(A, (getTreeIndex(A) - 1) / 2);
      node2 = S3.H(A, concat7(auth, node2));
    }
  }
  return node2;
}
function shiftTree(t, b) {
  return [t[0] >>> b, (t[1] >>> b | t[0] << 32 - b) >>> 0];
}
function htSign(S3, P6, M6, tree, leaf) {
  const A = new Uint8Array(32), xs = P6.n * (P6.len + P6.hp), parts = [];
  setTree(A, tree);
  let sig = xmssSign(S3, P6, M6, leaf, A);
  parts.push(sig);
  let root2 = xmssPkFromSig(S3, P6, leaf, sig, M6, A);
  for (let j = 1; j < P6.d; j++) {
    leaf = tree[1] & (1 << P6.hp) - 1;
    tree = shiftTree(tree, P6.hp);
    setLayer(A, j);
    setTree(A, tree);
    sig = xmssSign(S3, P6, root2, leaf, A);
    parts.push(sig);
    if (j < P6.d - 1) root2 = xmssPkFromSig(S3, P6, leaf, sig, root2, A);
  }
  return concat7.apply(null, parts);
}
function htVerify(S3, P6, M6, sig, tree, leaf, pkRoot) {
  const A = new Uint8Array(32), xs = P6.n * (P6.len + P6.hp);
  setTree(A, tree);
  let node2 = xmssPkFromSig(S3, P6, leaf, sig.subarray(0, xs), M6, A);
  for (let j = 1; j < P6.d; j++) {
    leaf = tree[1] & (1 << P6.hp) - 1;
    tree = shiftTree(tree, P6.hp);
    setLayer(A, j);
    setTree(A, tree);
    node2 = xmssPkFromSig(S3, P6, leaf, sig.subarray(j * xs, (j + 1) * xs), node2, A);
  }
  let d = 0;
  for (let i = 0; i < P6.n; i++) d |= node2[i] ^ pkRoot[i];
  return d === 0;
}
function forsSecret(S3, A, idx) {
  const sk = Uint8Array.from(A);
  setType(sk, FORS_PRF);
  setKeyPair(sk, getKeyPair(A));
  setTreeIndex(sk, idx);
  return S3.PRF(sk);
}
function forsNode(S3, P6, i, z, A) {
  if (z === 0) {
    const sk = forsSecret(S3, A, i);
    setTreeHeight(A, 0);
    setTreeIndex(A, i);
    return S3.F(A, sk);
  }
  const l = forsNode(S3, P6, 2 * i, z - 1, A), r = forsNode(S3, P6, 2 * i + 1, z - 1, A);
  setTreeHeight(A, z);
  setTreeIndex(A, i);
  return S3.H(A, concat7(l, r));
}
function forsSign(S3, P6, md, A) {
  const idx = base2b(md, P6.a, P6.k), parts = [];
  for (let i = 0; i < P6.k; i++) {
    parts.push(forsSecret(S3, A, i * (1 << P6.a) + idx[i]));
    for (let j = 0; j < P6.a; j++) parts.push(forsNode(S3, P6, i * (1 << P6.a - j) + (idx[i] >>> j ^ 1), j, A));
  }
  return concat7.apply(null, parts);
}
function forsPkFromSig(S3, P6, sig, md, A) {
  const idx = base2b(md, P6.a, P6.k), n = P6.n, roots = [];
  for (let i = 0; i < P6.k; i++) {
    const o = i * (P6.a + 1) * n;
    setTreeHeight(A, 0);
    setTreeIndex(A, i * (1 << P6.a) + idx[i]);
    let node2 = S3.F(A, sig.subarray(o, o + n));
    for (let j = 0; j < P6.a; j++) {
      const auth = sig.subarray(o + (j + 1) * n, o + (j + 2) * n);
      setTreeHeight(A, j + 1);
      if ((idx[i] >>> j & 1) === 0) {
        setTreeIndex(A, getTreeIndex(A) / 2);
        node2 = S3.H(A, concat7(node2, auth));
      } else {
        setTreeIndex(A, (getTreeIndex(A) - 1) / 2);
        node2 = S3.H(A, concat7(auth, node2));
      }
    }
    roots.push(node2);
  }
  const pk = Uint8Array.from(A);
  setType(pk, FORS_ROOTS);
  setKeyPair(pk, getKeyPair(A));
  return S3.T(pk, concat7.apply(null, roots));
}
function split(P6, digest6) {
  const mdLen = Math.ceil(P6.k * P6.a / 8), treeBits = P6.h - P6.h / P6.d, treeLen = Math.ceil(treeBits / 8), leafBits = P6.h / P6.d;
  const md = digest6.subarray(0, mdLen), tb = digest6.subarray(mdLen, mdLen + treeLen), lb = digest6.subarray(mdLen + treeLen, mdLen + treeLen + Math.ceil(leafBits / 8));
  let hi = 0, lo = 0;
  for (let i = 0; i < tb.length; i++) {
    hi = (hi << 8 | lo >>> 24) >>> 0;
    lo = (lo << 8 | tb[i]) >>> 0;
  }
  if (treeBits < 64) hi = treeBits <= 32 ? 0 : hi & Math.pow(2, treeBits - 32) - 1;
  if (treeBits < 32) lo &= (1 << treeBits) - 1;
  let leaf = 0;
  for (let i = 0; i < lb.length; i++) leaf = leaf * 256 + lb[i];
  return { md, tree: [hi >>> 0, lo >>> 0], leaf: leaf % Math.pow(2, leafBits) };
}
function keyGen3(P6, skSeed, skPrf, pkSeed) {
  const S3 = suite(P6, pkSeed, null, skSeed, skPrf), A = new Uint8Array(32);
  setLayer(A, P6.d - 1);
  const root2 = xmssNode(S3, P6, 0, P6.hp, A);
  return concat7(skSeed, skPrf, pkSeed, root2);
}
function signInternal2(P6, sk, M6, addrnd) {
  const n = P6.n, skSeed = sk.subarray(0, n), skPrf = sk.subarray(n, 2 * n), pkSeed = sk.subarray(2 * n, 3 * n), pkRoot = sk.subarray(3 * n, 4 * n);
  const S3 = suite(P6, pkSeed, pkRoot, skSeed, skPrf);
  const R2 = S3.PRFmsg(addrnd, M6), x2 = split(P6, S3.Hmsg(R2, M6)), A = new Uint8Array(32);
  setTree(A, x2.tree);
  setType(A, FORS_TREE);
  setKeyPair(A, x2.leaf);
  const fors = forsSign(S3, P6, x2.md, A), pkFors = forsPkFromSig(S3, P6, fors, x2.md, A);
  return concat7(R2, fors, htSign(S3, P6, pkFors, x2.tree, x2.leaf));
}
function verifyInternal2(P6, pk, M6, sig) {
  const n = P6.n;
  if (sig.length !== P6.sigLength || pk.length !== 2 * n) return false;
  const pkSeed = pk.subarray(0, n), pkRoot = pk.subarray(n), S3 = suite(P6, pkSeed, pkRoot, null, null);
  const R2 = sig.subarray(0, n), forsLen = P6.k * (1 + P6.a) * n, fors = sig.subarray(n, n + forsLen);
  const x2 = split(P6, S3.Hmsg(R2, M6)), A = new Uint8Array(32);
  setTree(A, x2.tree);
  setType(A, FORS_TREE);
  setKeyPair(A, x2.leaf);
  return htVerify(S3, P6, forsPkFromSig(S3, P6, fors, x2.md, A), sig.subarray(n + forsLen), x2.tree, x2.leaf, pkRoot);
}
function params7(name) {
  return SETS3[name];
}
var KEYS3 = {};
for (const name in SETS3) {
  const P6 = SETS3[name], n = P6.n;
  KEYS3[name] = akpKeys({
    name,
    oid: P6.oid,
    use: "sig",
    seeded: false,
    pub: ["verify"],
    priv: ["sign"],
    privateLength: 4 * n,
    publicLength: 2 * n,
    fromPrivate(sk) {
      return { pub: sk.slice(2 * n), expanded: sk };
    },
    generate() {
      const r = getRandomValues(new Uint8Array(3 * n));
      return keyGen3(P6, r.subarray(0, n), r.subarray(n, 2 * n), r.subarray(2 * n));
    }
  });
}
var keys6 = (name) => KEYS3[name];
function generateKey21(alg, extractable, usages2) {
  return keys6(alg.name).generateKey(alg, extractable, usages2);
}
function importKey24(format, data, alg, extractable, usages2) {
  return keys6(alg.name).importKey(format, data, alg, extractable, usages2);
}
function exportKey21(format, key) {
  return keys6(key.algorithm.name).exportKey(format, key);
}
function getPublicKey13(key, usages2) {
  return keys6(key.algorithm.name).getPublicKey(key, usages2);
}
function context4(alg) {
  const ctx5 = alg.context || new Uint8Array(0);
  if (ctx5.length > 255) throw error("OperationError", alg.name + ": context must be at most 255 bytes");
  return ctx5;
}
function validate20(op, alg) {
  if (op === "sign" || op === "verify") context4(alg);
}
function sign10(alg, key, data) {
  const ctx5 = context4(alg);
  if (key.type !== "private") throw error("InvalidAccessError", alg.name + ": signing needs a private key");
  const P6 = SETS3[alg.name];
  return signInternal2(P6, key[KEY2].expanded, concat7(Uint8Array.of(0, ctx5.length), ctx5, data), getRandomValues(new Uint8Array(P6.n)));
}
function verify10(alg, key, signature, data) {
  const ctx5 = context4(alg);
  if (key.type !== "public") throw error("InvalidAccessError", alg.name + ": verifying needs a public key");
  return verifyInternal2(SETS3[alg.name], key[KEY2].pub, concat7(Uint8Array.of(0, ctx5.length), ctx5, data), signature);
}

// crypto/subtle/hybrid-kem.js
var hybrid_kem_exports = {};
__export(hybrid_kem_exports, {
  decaps: () => decaps2,
  decapsulate: () => decapsulate2,
  encaps: () => encaps2,
  encapsulate: () => encapsulate2,
  exportKey: () => exportKey22,
  generateKey: () => generateKey22,
  getPublicKey: () => getPublicKey14,
  importKey: () => importKey25,
  params: () => params8,
  publicKeyOf: () => publicKeyOf5
});
var ascii = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));
function nist(name) {
  const C = CURVES[name], s = C.size;
  return {
    nseed: name === "P-256" ? 128 : 48,
    nelem: 2 * s + 1,
    // rejection sampling over Nscalar-byte big-endian chunks
    scalar(seed) {
      for (let i = 0; i + s <= seed.length; i += s) {
        const d = fromBytes(seed.subarray(i, i + s));
        if (d.length && cmp(d, C.n) < 0) return d;
      }
      throw error("OperationError", name + ": no scalar in the seed");
    },
    base: (d) => encodePoint(C, publicOf(C, d)),
    shared(el, d) {
      let A;
      try {
        A = decodePoint(C, el);
      } catch (e) {
        throw error("OperationError", name + ": not a point of the curve");
      }
      const S3 = affine(C, multiply(C, d, jacobian(C, A)));
      if (!S3) throw error("OperationError", name + ": the shared point is at infinity");
      return toBytes(S3.x, s);
    }
  };
}
var NINE2 = new Uint8Array(32);
NINE2[0] = 9;
var X25519 = {
  nseed: 32,
  nelem: 32,
  scalar: (seed) => Uint8Array.from(seed),
  base: (d) => x25519(d, NINE2),
  shared: (el, d) => x25519(d, el)
};
var SETS4 = {
  "MLKEM768-P256": { kem: params5("ML-KEM-768"), group: nist("P-256"), label: ascii("MLKEM768-P256") },
  "MLKEM768-X25519": { kem: params5("ML-KEM-768"), group: X25519, label: Uint8Array.of(92, 46, 47, 47, 94, 92) },
  "MLKEM1024-P384": { kem: params5("ML-KEM-1024"), group: nist("P-384"), label: ascii("MLKEM1024-P384") }
};
for (const name in SETS4) {
  const H4 = SETS4[name];
  H4.ekPQ = 384 * H4.kem.k + 32;
  H4.ctPQ = 32 * (H4.kem.du * H4.kem.k + H4.kem.dv);
}
function concat8() {
  let n = 0;
  for (const a of arguments) n += a.length;
  const r = new Uint8Array(n);
  n = 0;
  for (const a of arguments) {
    r.set(a, n);
    n += a.length;
  }
  return r;
}
function expand4(H4, seed) {
  const full = shake(256, seed, 64 + H4.group.nseed);
  const pq = keyGen(H4.kem, full.subarray(0, 32), full.subarray(32, 64));
  const dkT = H4.group.scalar(full.subarray(64));
  return { ekPQ: pq.ek, dkPQ: pq.dk, dkT, ekT: H4.group.base(dkT) };
}
var combine = (H4, ssPQ, ssT, ctT, ekT) => sha3(256, concat8(ssPQ, ssT, ctT, ekT, H4.label));
function publicKeyOf5(H4, seed) {
  const k15 = expand4(H4, seed);
  return concat8(k15.ekPQ, k15.ekT);
}
function encaps2(H4, ek, rnd) {
  if (ek.length !== H4.ekPQ + H4.group.nelem) throw error("OperationError", "the encapsulation key has a wrong length");
  const ekPQ = ek.subarray(0, H4.ekPQ), ekT = ek.subarray(H4.ekPQ);
  if (!checkEk(H4.kem, ekPQ)) throw error("OperationError", "the encapsulation key is not valid");
  rnd = rnd || getRandomValues(new Uint8Array(32 + H4.group.nseed));
  const pq = encaps(H4.kem, ekPQ, rnd.subarray(0, 32));
  const skE = H4.group.scalar(rnd.subarray(32)), ctT = H4.group.base(skE), ssT = H4.group.shared(ekT, skE);
  return { sharedKey: combine(H4, pq.sharedKey, ssT, ctT, ekT), ciphertext: concat8(pq.ciphertext, ctT) };
}
function decaps2(H4, seed, ct) {
  if (ct.length !== H4.ctPQ + H4.group.nelem) throw error("OperationError", "the ciphertext has a wrong length");
  const k15 = expand4(H4, seed), ctT = ct.subarray(H4.ctPQ);
  const ssPQ = decaps(H4.kem, k15.dkPQ, ct.subarray(0, H4.ctPQ));
  return combine(H4, ssPQ, H4.group.shared(ctT, k15.dkT), ctT, k15.ekT);
}
function params8(name) {
  return SETS4[name];
}
var KEYS4 = {};
for (const name in SETS4) {
  const H4 = SETS4[name];
  KEYS4[name] = akpKeys({
    name,
    use: "enc",
    seeded: true,
    noDer: true,
    pub: ["encapsulateKey", "encapsulateBits"],
    priv: ["decapsulateKey", "decapsulateBits"],
    privateLength: 32,
    publicLength: H4.ekPQ + H4.group.nelem,
    fromPrivate(seed) {
      return { pub: publicKeyOf5(H4, seed), expanded: seed };
    }
  });
}
var keys7 = (name) => KEYS4[name];
function generateKey22(alg, extractable, usages2) {
  return keys7(alg.name).generateKey(alg, extractable, usages2);
}
function importKey25(format, data, alg, extractable, usages2) {
  return keys7(alg.name).importKey(format, data, alg, extractable, usages2);
}
function exportKey22(format, key) {
  return keys7(key.algorithm.name).exportKey(format, key);
}
function getPublicKey14(key, usages2) {
  return keys7(key.algorithm.name).getPublicKey(key, usages2);
}
function encapsulate2(alg, key) {
  if (key.type !== "public") throw error("InvalidAccessError", alg.name + ": encapsulation needs a public key");
  return encaps2(SETS4[alg.name], key[KEY2].pub);
}
function decapsulate2(alg, key, ciphertext) {
  if (key.type !== "private") throw error("InvalidAccessError", alg.name + ": decapsulation needs a private key");
  return decaps2(SETS4[alg.name], key[KEY2].priv, ciphertext);
}

// index.js
var TOKEN = {};
var SubtleCrypto = class {
  constructor(t) {
    if (t !== TOKEN) throw new TypeError("Illegal constructor");
  }
  encrypt(...args) {
    return encrypt(...args);
  }
  decrypt(...args) {
    return decrypt(...args);
  }
  sign(...args) {
    return sign(...args);
  }
  verify(...args) {
    return verify(...args);
  }
  digest(...args) {
    return digest(...args);
  }
  generateKey(...args) {
    return generateKey(...args);
  }
  deriveKey(...args) {
    return deriveKey(...args);
  }
  deriveBits(...args) {
    return deriveBits(...args);
  }
  importKey(...args) {
    return importKey(...args);
  }
  exportKey(...args) {
    return exportKey(...args);
  }
  wrapKey(...args) {
    return wrapKey(...args);
  }
  unwrapKey(...args) {
    return unwrapKey(...args);
  }
  encapsulateKey(...args) {
    return encapsulateKey(...args);
  }
  encapsulateBits(...args) {
    return encapsulateBits(...args);
  }
  decapsulateKey(...args) {
    return decapsulateKey(...args);
  }
  decapsulateBits(...args) {
    return decapsulateBits(...args);
  }
  getPublicKey(...args) {
    return getPublicKey(...args);
  }
  static supports(...args) {
    return supports(...args);
  }
};
var subtle = new SubtleCrypto(TOKEN);
var crypto = class {
  static get subtle() {
    return subtle;
  }
  static randomUUID(...args) {
    return randomUUID(...args);
  }
  static getRandomValues(...args) {
    return getRandomValues(...args);
  }
};
var KEY2 = /* @__PURE__ */ Symbol.for("@slnknrr/webcryptoapi-impl.js/key");
var CryptoKey = class {
  constructor(t) {
    if (t !== TOKEN) throw new TypeError("Illegal constructor");
  }
};
function createKey(type, extractable, algorithm2, usages2, material) {
  const k15 = new CryptoKey(TOKEN);
  k15.type = type;
  k15.extractable = !!extractable;
  k15.algorithm = algorithm2;
  k15.usages = usages2;
  k15[KEY2] = material;
  return k15;
}
function error(name, message) {
  if (typeof DOMException === "function") return new DOMException(message, name);
  const e = new Error(message);
  e.name = name;
  return e;
}
var RSA = { generateKey: "RsaHashedKeyGenParams", importKey: "RsaHashedImportParams", exportKey: null };
var AES = { generateKey: "AesKeyGenParams", importKey: null, exportKey: null, getKeyLength: "AesDerivedKeyParams" };
var EC = { generateKey: "EcKeyGenParams", importKey: "EcKeyImportParams", exportKey: null };
var OKP = { generateKey: null, importKey: null, exportKey: null };
var KDF = { importKey: null, getKeyLength: null };
var ARGON2 = { deriveBits: "Argon2Params", importKey: null, getKeyLength: null };
var KEM = { encapsulate: null, decapsulate: null, generateKey: null, importKey: null, exportKey: null };
var PQSIG = { sign: "ContextParams", verify: "ContextParams", generateKey: null, importKey: null, exportKey: null };
var KMAC = { sign: "KmacParams", verify: "KmacParams", generateKey: "KmacKeyGenParams", importKey: "KmacImportParams", exportKey: null, getKeyLength: "KmacImportParams" };
function ops(base, own) {
  return Object.assign({}, base, own);
}
var S2 = "raw-secret";
var P5 = "raw-public";
var ALGORITHMS = [
  ["RSASSA-PKCS1-v1_5", ops(RSA, { sign: null, verify: null }), rsassa_pkcs1_v1_5_exports, P5],
  ["RSA-PSS", ops(RSA, { sign: "RsaPssParams", verify: "RsaPssParams" }), rsa_pss_exports, P5],
  ["RSA-OAEP", ops(RSA, { encrypt: "RsaOaepParams", decrypt: "RsaOaepParams" }), rsa_oaep_exports, P5],
  ["ECDSA", ops(EC, { sign: "EcdsaParams", verify: "EcdsaParams" }), ecdsa_exports, P5],
  ["ECDH", ops(EC, { deriveBits: "EcdhKeyDeriveParams" }), ecdh_exports, P5],
  ["Ed25519", ops(OKP, { sign: null, verify: null }), ed25519_exports, P5],
  ["X25519", ops(OKP, { deriveBits: "EcdhKeyDeriveParams" }), x25519_exports, P5],
  ["Ed448", ops(OKP, { sign: "Ed448Params", verify: "Ed448Params" }), ed448_exports, P5],
  ["X448", ops(OKP, { deriveBits: "EcdhKeyDeriveParams" }), x448_exports, P5],
  ["AES-CTR", ops(AES, { encrypt: "AesCtrParams", decrypt: "AesCtrParams" }), aes_ctr_exports, S2],
  ["AES-CBC", ops(AES, { encrypt: "AesCbcParams", decrypt: "AesCbcParams" }), aes_cbc_exports, S2],
  ["AES-GCM", ops(AES, { encrypt: "AesGcmParams", decrypt: "AesGcmParams" }), aes_gcm_exports, S2],
  ["AES-KW", ops(AES, { wrapKey: null, unwrapKey: null }), aes_kw_exports, S2],
  ["HMAC", { sign: null, verify: null, generateKey: "HmacKeyGenParams", importKey: "HmacImportParams", exportKey: null, getKeyLength: "HmacImportParams" }, hmac_exports, S2],
  ["SHA-1", { digest: null }, sha_1_exports],
  ["SHA-256", { digest: null }, sha_256_exports],
  ["SHA-384", { digest: null }, sha_512_exports],
  ["SHA-512", { digest: null }, sha_512_exports],
  ["HKDF", ops(KDF, { deriveBits: "HkdfParams" }), hkdf_exports, S2],
  ["PBKDF2", ops(KDF, { deriveBits: "Pbkdf2Params" }), pbkdf2_exports, S2],
  // Modern Algorithms in the Web Cryptography API (WICG draft)
  ["SHA3-256", { digest: null }, keccak_exports],
  ["SHA3-384", { digest: null }, keccak_exports],
  ["SHA3-512", { digest: null }, keccak_exports],
  ["cSHAKE128", { digest: "CShakeParams" }, keccak_exports],
  ["cSHAKE256", { digest: "CShakeParams" }, keccak_exports],
  ["TurboSHAKE128", { digest: "TurboShakeParams" }, keccak_exports],
  ["TurboSHAKE256", { digest: "TurboShakeParams" }, keccak_exports],
  ["KT128", { digest: "KangarooTwelveParams" }, keccak_exports],
  ["KT256", { digest: "KangarooTwelveParams" }, keccak_exports],
  ["KMAC128", KMAC, kmac_exports],
  ["KMAC256", KMAC, kmac_exports],
  ["AES-OCB", ops(AES, { encrypt: "AeadParams", decrypt: "AeadParams" }), aes_ocb_exports],
  ["ChaCha20-Poly1305", { encrypt: "AeadParams", decrypt: "AeadParams", generateKey: null, importKey: null, exportKey: null, getKeyLength: null }, chacha20_poly1305_exports],
  ["Argon2d", ARGON2, argon2_exports],
  ["Argon2i", ARGON2, argon2_exports],
  ["Argon2id", ARGON2, argon2_exports],
  ["ML-KEM-512", KEM, ml_kem_exports],
  ["ML-KEM-768", KEM, ml_kem_exports],
  ["ML-KEM-1024", KEM, ml_kem_exports],
  ["MLKEM768-P256", KEM, hybrid_kem_exports],
  ["MLKEM768-X25519", KEM, hybrid_kem_exports],
  ["MLKEM1024-P384", KEM, hybrid_kem_exports],
  ["ML-DSA-44", PQSIG, ml_dsa_exports],
  ["ML-DSA-65", PQSIG, ml_dsa_exports],
  ["ML-DSA-87", PQSIG, ml_dsa_exports],
  ["SLH-DSA-SHA2-128s", PQSIG, slh_dsa_exports],
  ["SLH-DSA-SHAKE-128s", PQSIG, slh_dsa_exports],
  ["SLH-DSA-SHA2-128f", PQSIG, slh_dsa_exports],
  ["SLH-DSA-SHAKE-128f", PQSIG, slh_dsa_exports],
  ["SLH-DSA-SHA2-192s", PQSIG, slh_dsa_exports],
  ["SLH-DSA-SHAKE-192s", PQSIG, slh_dsa_exports],
  ["SLH-DSA-SHA2-192f", PQSIG, slh_dsa_exports],
  ["SLH-DSA-SHAKE-192f", PQSIG, slh_dsa_exports],
  ["SLH-DSA-SHA2-256s", PQSIG, slh_dsa_exports],
  ["SLH-DSA-SHAKE-256s", PQSIG, slh_dsa_exports],
  ["SLH-DSA-SHA2-256f", PQSIG, slh_dsa_exports],
  ["SLH-DSA-SHAKE-256f", PQSIG, slh_dsa_exports]
];
var HASHES = {
  "SHA-1": { f: sha1, block: 64, size: 20 },
  "SHA-256": { f: sha256, block: 64, size: 32 },
  "SHA-384": { f: sha384, block: 128, size: 48 },
  "SHA-512": { f: sha512, block: 128, size: 64 },
  // SHA-3 (draft): the block is the sponge rate
  "SHA3-256": { f: (d) => sha3(256, d), block: 136, size: 32 },
  "SHA3-384": { f: (d) => sha3(384, d), block: 104, size: 48 },
  "SHA3-512": { f: (d) => sha3(512, d), block: 72, size: 64 }
};
function hash(name) {
  return HASHES[name];
}
var DICTIONARIES = {
  RsaHashedKeyGenParams: [["hash", "hash", 1], ["modulusLength", "ulong", 1], ["publicExponent", "bytes", 1]],
  RsaHashedImportParams: [["hash", "hash", 1]],
  RsaPssParams: [["saltLength", "ulong", 1]],
  RsaOaepParams: [["label", "bytes", 0]],
  EcdsaParams: [["hash", "hash", 1]],
  EcKeyGenParams: [["namedCurve", "string", 1]],
  EcKeyImportParams: [["namedCurve", "string", 1]],
  EcdhKeyDeriveParams: [["public", "key", 1]],
  Ed448Params: [["context", "bytes", 0]],
  AesCtrParams: [["counter", "bytes", 1], ["length", "octet", 1]],
  AesCbcParams: [["iv", "bytes", 1]],
  AesGcmParams: [["additionalData", "bytes", 0], ["iv", "bytes", 1], ["tagLength", "octet", 0]],
  AesKeyGenParams: [["length", "ushort", 1]],
  AesDerivedKeyParams: [["length", "ushort", 1]],
  HmacKeyGenParams: [["hash", "hash", 1], ["length", "ulong", 0]],
  HmacImportParams: [["hash", "hash", 1], ["length", "ulong", 0]],
  HkdfParams: [["hash", "hash", 1], ["info", "bytes", 1], ["salt", "bytes", 1]],
  Pbkdf2Params: [["hash", "hash", 1], ["iterations", "ulong", 1], ["salt", "bytes", 1]],
  // [EnforceRange] members: 'ulong!', 'octet!'
  ContextParams: [["context", "bytes", 0]],
  AeadParams: [["additionalData", "bytes", 0], ["iv", "bytes", 1], ["tagLength", "octet!", 0]],
  CShakeParams: [["customization", "bytes", 0], ["functionName", "bytes", 0], ["outputLength", "ulong!", 1]],
  TurboShakeParams: [["domainSeparation", "octet!", 0], ["outputLength", "ulong!", 1]],
  KangarooTwelveParams: [["customization", "bytes", 0], ["outputLength", "ulong!", 1]],
  KmacKeyGenParams: [["length", "ulong!", 0]],
  KmacImportParams: [["length", "ulong!", 0]],
  KmacParams: [["customization", "bytes", 0], ["outputLength", "ulong!", 1]],
  Argon2Params: [
    ["associatedData", "bytes", 0],
    ["memory", "ulong!", 1],
    ["nonce", "bytes", 1],
    ["parallelism", "ulong!", 1],
    ["passes", "ulong!", 1],
    ["secretValue", "bytes", 0],
    ["version", "octet!", 0]
  ]
};
var BY_NAME = {};
for (const a of ALGORITHMS) BY_NAME[upper(a[0])] = { name: a[0], ops: a[1], impl: a[2], raw: a[3] };
function module(name) {
  const a = BY_NAME[upper(String(name))];
  return a && a.impl;
}
function upper(s) {
  return s.replace(/[a-z]+/g, (m) => m.toUpperCase());
}
function normalize(alg, op) {
  if (alg === null || typeof alg !== "object" && typeof alg !== "function") alg = { name: "" + alg };
  if (alg.name === void 0) throw new TypeError("Algorithm: required member name is undefined");
  const a = BY_NAME[upper(String(alg.name))];
  if (!a || a.ops[op] === void 0) throw error("NotSupportedError", "Algorithm: unrecognized name");
  const r = { name: a.name };
  const dict = a.ops[op];
  if (dict) for (const m of DICTIONARIES[dict]) {
    const v = alg[m[0]];
    if (v === void 0) {
      if (m[2]) throw new TypeError(dict + ": required member " + m[0] + " is undefined");
      continue;
    }
    r[m[0]] = convert(v, m[1], dict + "." + m[0]);
  }
  return r;
}
function convert(v, type, where) {
  switch (type) {
    case "ulong":
      return integer(v, 4294967296);
    case "ushort":
      return integer(v, 65536);
    case "octet":
      return integer(v, 256);
    case "ulong!":
      return enforce(v, 4294967295, where);
    case "octet!":
      return enforce(v, 255, where);
    case "string":
      return String(v);
    case "bytes":
      return bytes(v, where);
    case "hash":
      return normalize(v, "digest");
    case "key":
      return asKey(v, where);
  }
}
function integer(v, mod4) {
  let x2 = Number(v);
  if (!isFinite(x2)) return 0;
  x2 = Math.trunc(x2) % mod4;
  return x2 < 0 ? x2 + mod4 : x2;
}
function enforce(v, max, where) {
  const x2 = Number(v);
  if (!isFinite(x2)) throw new TypeError((where || "value") + ": not a finite number");
  const t = Math.trunc(x2);
  if (t < 0 || t > max) throw new TypeError((where || "value") + ": out of range");
  return t + 0;
}
var toString = Object.prototype.toString;
function bytes(v, where) {
  if (v !== null && typeof v === "object") {
    if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength).slice();
    if (toString.call(v) === "[object ArrayBuffer]") return new Uint8Array(v.slice(0));
    if (typeof v.length === "number") return Uint8Array.from(v);
  }
  throw new TypeError((where || "data") + ": not a BufferSource or an array-like");
}
function buffer(r) {
  if (!ArrayBuffer.isView(r)) return r;
  return r.byteOffset === 0 && r.byteLength === r.buffer.byteLength ? r.buffer : r.buffer.slice(r.byteOffset, r.byteOffset + r.byteLength);
}
function utf8(s) {
  const b = unescape(encodeURIComponent(s)), r = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) r[i] = b.charCodeAt(i);
  return r;
}
function unutf8(b) {
  let s = "";
  for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, i + 8192));
  return decodeURIComponent(escape(s));
}
function asKey(k15, where) {
  if (k15 === null || typeof k15 !== "object" || !(KEY2 in k15) || !k15.algorithm || typeof k15.algorithm.name !== "string" || !k15.usages) {
    throw new TypeError((where || "key") + ": not of type 'CryptoKey'");
  }
  return k15;
}
function usable(k15, alg, usage, where) {
  asKey(k15, where);
  if (k15.algorithm.name !== alg.name) throw error("InvalidAccessError", "The requested operation is not valid for the provided key");
  if (Array.prototype.indexOf.call(k15.usages, usage) < 0) throw error("InvalidAccessError", "key.usages does not permit this operation");
  return k15;
}
var USAGES4 = [
  "encrypt",
  "decrypt",
  "sign",
  "verify",
  "deriveKey",
  "deriveBits",
  "wrapKey",
  "unwrapKey",
  "encapsulateKey",
  "encapsulateBits",
  "decapsulateKey",
  "decapsulateBits"
];
var FORMATS = ["raw-public", "raw-private", "raw-seed", "raw-secret", "raw", "spki", "pkcs8", "jwk"];
function keyFormat(format, name) {
  format = String(format);
  if (FORMATS.indexOf(format) < 0) throw new TypeError("format: '" + format + "' is not a valid KeyFormat");
  const a = BY_NAME[upper(String(name))];
  return a && format === a.raw ? "raw" : format;
}
function copy(v) {
  if (ArrayBuffer.isView(v)) return v.slice();
  if (v === null || typeof v !== "object") return v;
  const r = {};
  for (const k15 of Object.keys(v)) r[k15] = copy(v[k15]);
  return r;
}
function publicKey(key, list, pub, material) {
  allow(list, pub);
  return createKey("public", true, copy(key.algorithm), list, material);
}
function usages(list) {
  if (list === null || typeof list !== "object" || typeof list.length !== "number") {
    throw new TypeError("keyUsages: not a sequence");
  }
  const seen = {};
  for (let i = 0; i < list.length; i++) {
    const u = String(list[i]);
    if (USAGES4.indexOf(u) < 0) throw new TypeError("keyUsages: '" + u + "' is not a valid KeyUsage");
    seen[u] = 1;
  }
  return USAGES4.filter((u) => seen[u]);
}
function allow(list, allowed) {
  for (const u of list) if (allowed.indexOf(u) < 0) throw error("SyntaxError", "Cannot create a key using the specified key usages");
}
function nonempty(result) {
  const k15 = result && result.privateKey ? result.privateKey : result;
  if ((k15.type === "secret" || k15.type === "private") && !k15.usages.length) {
    throw error("SyntaxError", "Usages cannot be empty when creating a key");
  }
  return result;
}
function implementation(name, op) {
  const a = BY_NAME[upper(String(name))];
  const f = a && a.ops[op] !== void 0 && a.impl[op];
  if (typeof f !== "function") throw error("NotSupportedError", (a ? a.name : name) + ": " + op + " is not supported");
  return f;
}
export {
  CryptoKey,
  KEY2 as KEY,
  SubtleCrypto,
  allow,
  asKey,
  buffer,
  bytes,
  createKey,
  crypto,
  enforce,
  error,
  hash,
  implementation,
  keyFormat,
  module,
  nonempty,
  normalize,
  publicKey,
  unutf8,
  usable,
  usages,
  utf8
};
