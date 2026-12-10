// @slnknrr/crypto-lib.js 0.1.0, MIT. Built from index.js by build.mjs: do not edit.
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
var KEY = /* @__PURE__ */ Symbol.for("@slnknrr/crypto-lib.js/lcg");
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
    const key = implementation(imp.name, "importKey")("raw", new Uint8Array(secret), imp, !!extractable, list);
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
var FORMATS = ["raw", "spki", "pkcs8", "jwk"];
function importKey(format, keyData, algorithm2, extractable, keyUsages) {
  return new Promise((resolve) => {
    format = String(format);
    if (FORMATS.indexOf(format) < 0) throw new TypeError("format: '" + format + "' is not a valid KeyFormat");
    const alg = normalize(algorithm2, "importKey");
    if (format === "jwk") {
      if (keyData === null || typeof keyData !== "object") throw new TypeError("keyData: not a JsonWebKey");
    } else keyData = bytes(keyData, "keyData");
    const list = usages(keyUsages);
    const key = implementation(alg.name, "importKey")(format, keyData, alg, !!extractable, list);
    key.extractable = !!extractable;
    key.usages = list;
    resolve(nonempty(key));
  });
}

// crypto/subtle/.exportkey.js
var FORMATS2 = ["raw", "spki", "pkcs8", "jwk"];
function exportKey(format, key) {
  return new Promise((resolve) => {
    format = String(format);
    if (FORMATS2.indexOf(format) < 0) throw new TypeError("format: '" + format + "' is not a valid KeyFormat");
    asKey(key);
    const f = implementation(key.algorithm.name, "exportKey");
    if (!key.extractable) throw error("InvalidAccessError", "key is not extractable");
    const r = f(format, key);
    resolve(format === "jwk" ? r : buffer(r));
  });
}

// crypto/subtle/.wrapkey.js
var FORMATS3 = ["raw", "spki", "pkcs8", "jwk"];
function wrapKey(format, key, wrappingKey, wrapAlgorithm) {
  return new Promise((resolve) => {
    format = String(format);
    if (FORMATS3.indexOf(format) < 0) throw new TypeError("format: '" + format + "' is not a valid KeyFormat");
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
    const r = exp(format, key);
    const data = format === "jwk" ? utf8(JSON.stringify(r)) : new Uint8Array(r);
    resolve(buffer(implementation(alg.name, op)(alg, wrappingKey, data)));
  });
}

// crypto/subtle/.unwrapkey.js
var FORMATS4 = ["raw", "spki", "pkcs8", "jwk"];
function unwrapKey(format, wrappedKey, unwrappingKey, unwrapAlgorithm, unwrappedKeyAlgorithm, extractable, keyUsages) {
  return new Promise((resolve) => {
    format = String(format);
    if (FORMATS4.indexOf(format) < 0) throw new TypeError("format: '" + format + "' is not a valid KeyFormat");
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
    const key = implementation(imp.name, "importKey")(format, data, imp, !!extractable, list);
    key.extractable = !!extractable;
    key.usages = list;
    resolve(nonempty(key));
  });
}

// crypto/subtle/aes-cbc.js
var aes_cbc_exports = {};
__export(aes_cbc_exports, {
  decrypt: () => decrypt2,
  encrypt: () => encrypt2,
  exportKey: () => exportKey2,
  generateKey: () => generateKey2,
  getKeyLength: () => getKeyLength,
  importKey: () => importKey2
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
function check(jwk, kty, use, usages2, extractable) {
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
  for (let x = 0, xi = 0, x2; !SBOX[x]; x ^= x2 || 1, xi = thr[xi] || 1) {
    let s = xi ^ xi << 1 ^ xi << 2 ^ xi << 3 ^ xi << 4;
    s = s >> 8 ^ s & 255 ^ 99;
    SBOX[x] = s;
    INV[s] = x;
    x2 = dbl[x];
    const x4 = dbl[x2], x8 = dbl[x4];
    let td = x8 * 16843009 ^ x4 * 65537 ^ x2 * 257 ^ x * 16843008;
    let te = dbl[s] * 257 ^ s * 16843008;
    te = te << 24 ^ te >>> 8;
    E0[x] = te;
    td = td << 24 ^ td >>> 8;
    D0[s] = td;
    te = te << 24 ^ te >>> 8;
    E1[x] = te;
    td = td << 24 ^ td >>> 8;
    D1[s] = td;
    te = te << 24 ^ te >>> 8;
    E2[x] = te;
    td = td << 24 ^ td >>> 8;
    D2[s] = td;
    te = te << 24 ^ te >>> 8;
    E3[x] = te;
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
  const k12 = ks.enc, inner = k12.length / 4 - 2;
  let a = word(src, si) ^ k12[0], b = word(src, si + 4) ^ k12[1], c = word(src, si + 8) ^ k12[2], d = word(src, si + 12) ^ k12[3];
  let p = 4;
  for (let r = 0; r < inner; r++, p += 4) {
    const a2 = E0[a >>> 24] ^ E1[b >> 16 & 255] ^ E2[c >> 8 & 255] ^ E3[d & 255] ^ k12[p];
    const b2 = E0[b >>> 24] ^ E1[c >> 16 & 255] ^ E2[d >> 8 & 255] ^ E3[a & 255] ^ k12[p + 1];
    const c2 = E0[c >>> 24] ^ E1[d >> 16 & 255] ^ E2[a >> 8 & 255] ^ E3[b & 255] ^ k12[p + 2];
    d = E0[d >>> 24] ^ E1[a >> 16 & 255] ^ E2[b >> 8 & 255] ^ E3[c & 255] ^ k12[p + 3];
    a = a2;
    b = b2;
    c = c2;
  }
  put(dst, di, SBOX[a >>> 24] << 24 ^ SBOX[b >> 16 & 255] << 16 ^ SBOX[c >> 8 & 255] << 8 ^ SBOX[d & 255] ^ k12[p]);
  put(dst, di + 4, SBOX[b >>> 24] << 24 ^ SBOX[c >> 16 & 255] << 16 ^ SBOX[d >> 8 & 255] << 8 ^ SBOX[a & 255] ^ k12[p + 1]);
  put(dst, di + 8, SBOX[c >>> 24] << 24 ^ SBOX[d >> 16 & 255] << 16 ^ SBOX[a >> 8 & 255] << 8 ^ SBOX[b & 255] ^ k12[p + 2]);
  put(dst, di + 12, SBOX[d >>> 24] << 24 ^ SBOX[a >> 16 & 255] << 16 ^ SBOX[b >> 8 & 255] << 8 ^ SBOX[c & 255] ^ k12[p + 3]);
}
function decryptBlock(ks, src, si, dst, di) {
  const k12 = ks.dec, inner = k12.length / 4 - 2;
  let a = word(src, si) ^ k12[0], b = word(src, si + 12) ^ k12[1], c = word(src, si + 8) ^ k12[2], d = word(src, si + 4) ^ k12[3];
  let p = 4;
  for (let r = 0; r < inner; r++, p += 4) {
    const a2 = D0[a >>> 24] ^ D1[b >> 16 & 255] ^ D2[c >> 8 & 255] ^ D3[d & 255] ^ k12[p];
    const b2 = D0[b >>> 24] ^ D1[c >> 16 & 255] ^ D2[d >> 8 & 255] ^ D3[a & 255] ^ k12[p + 1];
    const c2 = D0[c >>> 24] ^ D1[d >> 16 & 255] ^ D2[a >> 8 & 255] ^ D3[b & 255] ^ k12[p + 2];
    d = D0[d >>> 24] ^ D1[a >> 16 & 255] ^ D2[b >> 8 & 255] ^ D3[c & 255] ^ k12[p + 3];
    a = a2;
    b = b2;
    c = c2;
  }
  put(dst, di, INV[a >>> 24] << 24 ^ INV[b >> 16 & 255] << 16 ^ INV[c >> 8 & 255] << 8 ^ INV[d & 255] ^ k12[p]);
  put(dst, di + 12, INV[b >>> 24] << 24 ^ INV[c >> 16 & 255] << 16 ^ INV[d >> 8 & 255] << 8 ^ INV[a & 255] ^ k12[p + 1]);
  put(dst, di + 8, INV[c >>> 24] << 24 ^ INV[d >> 16 & 255] << 16 ^ INV[a >> 8 & 255] << 8 ^ INV[b & 255] ^ k12[p + 2]);
  put(dst, di + 4, INV[d >>> 24] << 24 ^ INV[a >> 16 & 255] << 16 ^ INV[b >> 8 & 255] << 8 ^ INV[c & 255] ^ k12[p + 3]);
}
function keys(name, mode, usages2) {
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
        check(data, "oct", "enc", list, extractable);
        if (data.k === void 0) throw error("DataError", "JWK member k is required");
        const k12 = unb64u(data.k, "k");
        length(k12.length * 8, "DataError");
        if (data.alg !== void 0 && data.alg !== "A" + k12.length * 8 + mode) throw error("DataError", "JWK member alg does not match the algorithm");
        data = k12;
      } else if (format !== "raw") throw error("NotSupportedError", name + ": format " + format + " is not supported");
      const bits2 = length(data.length * 8, "DataError");
      return createKey("secret", extractable, { name, length: bits2 }, list, data);
    },
    exportKey(format, key) {
      const k12 = key[KEY2];
      if (format === "raw") return Uint8Array.from(k12);
      if (format === "jwk") {
        return { kty: "oct", k: b64u(k12), alg: "A" + k12.length * 8 + mode, key_ops: Array.from(key.usages), ext: key.extractable };
      }
      throw error("NotSupportedError", name + ": format " + format + " is not supported");
    },
    getKeyLength(alg) {
      return length(alg.length, "OperationError");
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
  importKey: () => importKey3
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
function encrypt3(alg, key, data) {
  if (alg.counter.length !== 16) throw error("OperationError", "AES-CTR: counter must be 16 bytes");
  const bits2 = alg.length;
  if (bits2 < 1 || bits2 > 128) throw error("OperationError", "AES-CTR: length must be between 1 and 128");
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
  importKey: () => importKey4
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
function ghash(Y, H, b, i, len) {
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
  let z0 = 0, z1 = 0, z2 = 0, z3 = 0, v0 = H[0], v1 = H[1], v2 = H[2], v3 = H[3];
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
function ghashAll(Y, H, b) {
  for (let p = 0; p < b.length; p += 16) ghash(Y, H, b, p, b.length - p);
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
function run(alg, key, src, encrypting) {
  const tagBits = alg.tagLength === void 0 ? 128 : alg.tagLength;
  if (TAGS.indexOf(tagBits) < 0) throw error("OperationError", "AES-GCM: " + tagBits + " is not a valid tag length");
  const iv2 = alg.iv, aad = alg.additionalData || new Uint8Array(0);
  if (!iv2.length) throw error("OperationError", "AES-GCM: iv cannot be empty");
  const ks = expand(key[KEY2]);
  const h = new Uint8Array(16);
  encryptBlock(ks, h, 0, h, 0);
  const H = Int32Array.of(word2(h, 0), word2(h, 4), word2(h, 8), word2(h, 12));
  let j0 = new Uint8Array(16);
  if (iv2.length === 12) {
    j0.set(iv2);
    j0[15] = 1;
  } else {
    const Y2 = new Int32Array(4);
    ghashAll(Y2, H, iv2);
    ghash(Y2, H, lengths(0, iv2.length), 0, 16);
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
  ghashAll(Y, H, aad);
  ghashAll(Y, H, c);
  ghash(Y, H, lengths(aad.length, c.length), 0, 16);
  encryptBlock(ks, j0, 0, j0, 0);
  const tag = new Uint8Array(tagBits / 8);
  for (let i = 0; i < tag.length; i++) tag[i] = j0[i] ^ Y[i >>> 2] >>> (3 - (i & 3) << 3);
  return { out, tag };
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
  wrapKey: () => wrapKey2
});
var k4 = keys("AES-KW", "KW", ["wrapKey", "unwrapKey"]);
var generateKey5 = k4.generateKey;
var importKey5 = k4.importKey;
var exportKey5 = k4.exportKey;
var getKeyLength4 = k4.getKeyLength;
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
  importKey: () => importKey6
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
    const x = a[i];
    if (!x) continue;
    const xl = x & 65535, xh = x >>> 16;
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
  const k12 = bitLength(a) - bitLength(b), n = a.length;
  const r = Uint32Array.from(a);
  const d = new Uint32Array(n);
  d.set(shl(b, k12));
  const q = new Uint32Array((k12 >>> 5) + 1);
  for (let i = k12; i >= 0; i--) {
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
  let x = m[0];
  for (let i = 0; i < 4; i++) x = Math.imul(x, 2 - Math.imul(m[0], x));
  const ml = new Uint32Array(n), mh = new Uint32Array(n);
  for (let j = 0; j < n; j++) {
    ml[j] = m[j] & 65535;
    mh[j] = m[j] >>> 16;
  }
  return { m, n, minv: 0 - x >>> 0, r2: mod(shl(ONE, 64 * n), m), ml, mh };
}
function montmul(a, b, ctx3) {
  const m = ctx3.m, n = ctx3.n, minv = ctx3.minv, ml16 = ctx3.ml, mh16 = ctx3.mh;
  const bl = new Uint32Array(n), bh = new Uint32Array(n);
  for (let j = 0; j < b.length; j++) {
    bl[j] = b[j] & 65535;
    bh[j] = b[j] >>> 16;
  }
  const t = new Uint32Array(n + 2);
  for (let i = 0; i < n; i++) {
    const x = i < a.length ? a[i] : 0, xl = x & 65535, xh = x >>> 16;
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
function tomont(a, ctx3) {
  return montmul(mod(a, ctx3.m), ctx3.r2, ctx3);
}
function frommont(a, ctx3) {
  return montmul(a, ONE, ctx3);
}
function powmod(a, e, m, ctx3) {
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
  ctx3 = ctx3 || mont(m);
  const tbl = [tomont(ONE, ctx3), tomont(a, ctx3)];
  for (let i = 2; i < 16; i++) tbl[i] = montmul(tbl[i - 1], tbl[1], ctx3);
  let r = tbl[0];
  for (let i = (bitLength(e) + 3 >>> 2) - 1; i >= 0; i--) {
    r = montmul(r, r, ctx3);
    r = montmul(r, r, ctx3);
    r = montmul(r, r, ctx3);
    r = montmul(r, r, ctx3);
    const w = e[i >>> 3] >>> ((i & 7) << 2) & 15;
    if (w) r = montmul(r, tbl[w], ctx3);
  }
  return frommont(r, ctx3);
}

// crypto/subtle/der.js
function bad(what) {
  return error("DataError", "DER: " + what);
}
function node(b, i, limit) {
  if (limit === void 0) limit = b.length;
  if (i + 2 > limit) throw bad("truncated");
  const tag = b[i];
  if ((tag & 31) === 31) throw bad("high tag numbers are not supported");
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
  return { tag, start: p, end: p + len };
}
function root(b, tag) {
  const n = node(b, 0);
  if (n.tag !== tag || n.end !== b.length) throw bad("unexpected structure");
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
function tlv(tag, content) {
  const n = content.length;
  const head = n < 128 ? [tag, n] : n < 256 ? [tag, 129, n] : n < 65536 ? [tag, 130, n >>> 8, n & 255] : [tag, 131, n >>> 16, n >>> 8 & 255, n & 255];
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
    for (let x = Math.floor(v / 128); x; x = Math.floor(x / 128)) bytes2.unshift(x & 127 | 128);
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
  const c1 = sub(c, ONE), ctx3 = mont(c), len = bitLength(c) + 7 >>> 3;
  let s = 0;
  while (!bit(c1, s)) s++;
  const d = shr(c1, s), c3 = sub(c, fromInt(3));
  for (let r = rounds(bitLength(c)); r > 0; r--) {
    const a = add(mod(fromBytes(random(len)), c3), fromInt(2));
    let x = powmod(a, d, c, ctx3);
    if (x.length === 1 && x[0] === 1 || !cmp(x, c1)) continue;
    let composite = true;
    for (let i = 1; i < s && composite; i++) {
      x = mulmod(x, x, c);
      if (!cmp(x, c1)) composite = false;
    }
    if (composite) return false;
  }
  return true;
}
function prime(bits2, e) {
  for (; ; ) {
    const c = candidate(bits2);
    if (probablePrime(c)) {
      const g = gcd(e, sub(c, ONE));
      if (g.length === 1 && g[0] === 1) return c;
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
function publicOp(k12, x) {
  return powmod(x, k12.e, k12.n);
}
function privateOp(k12, x) {
  const m1 = powmod(mod(x, k12.p), k12.dp, k12.p);
  const m2 = powmod(mod(x, k12.q), k12.dq, k12.q);
  const h = mulmod(k12.qi, submod(m1, mod(m2, k12.p), k12.p), k12.p);
  const m = add(m2, mul(h, k12.q));
  if (cmp(publicOp(k12, m), x)) throw error("OperationError", "RSA: private key operation failed");
  return m;
}
function size(k12) {
  return bitLength(k12.n) + 7 >>> 3;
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
  const k12 = {};
  PRIVATE.forEach((name, i) => {
    k12[name] = fromBytes(uint(sk, ints[i + 1]));
  });
  return k12;
}
function checkAlgorithm(b, n) {
  const a = children(b, n);
  if (n.tag !== 48 || !a.length || a.length > 2 || oidOf(b, a[0]) !== RSA_OID) throw error("DataError", "RSA: not an rsaEncryption key");
  if (a.length === 2 && (a[1].tag !== 5 || a[1].end !== a[1].start)) throw error("DataError", "RSA: algorithm parameters must be NULL");
}
function algorithmIdentifier() {
  return seq(oid(RSA_OID), nul());
}
function valid(k12) {
  if (!k12.n.length || !k12.e.length) throw error("DataError", "RSA: modulus and exponent cannot be zero");
  return k12;
}
function keys2(name, use, jwkAlg, pub, priv) {
  function algorithm2(k12, hashName) {
    return { name, modulusLength: bitLength(k12.n), publicExponent: toBytes(k12.e), hash: { name: hashName } };
  }
  return {
    generateKey(alg, extractable, usages2) {
      allow(usages2, pub.concat(priv));
      const bits2 = alg.modulusLength, e = fromBytes(alg.publicExponent);
      if (bits2 < 512 || bits2 > 16384) throw error("OperationError", name + ": modulusLength must be between 512 and 16384");
      if (bitLength(e) < 2 || !(e[0] & 1)) throw error("OperationError", name + ": publicExponent must be odd and at least 3");
      const k12 = generate(bits2, e);
      return {
        publicKey: createKey("public", true, algorithm2(k12, alg.hash.name), usages2.filter((u) => pub.indexOf(u) >= 0), { n: k12.n, e: k12.e }),
        privateKey: createKey("private", extractable, algorithm2(k12, alg.hash.name), usages2.filter((u) => priv.indexOf(u) >= 0), k12)
      };
    },
    importKey(format, data, alg, extractable, usages2) {
      let k12, type;
      if (format === "spki") {
        allow(usages2, pub);
        k12 = parseSpki(data);
        type = "public";
      } else if (format === "pkcs8") {
        allow(usages2, priv);
        k12 = parsePkcs8(data);
        type = "private";
      } else if (format === "jwk") {
        type = data.d !== void 0 ? "private" : "public";
        allow(usages2, type === "private" ? priv : pub);
        check(data, "RSA", use, usages2, extractable);
        if (data.alg !== void 0 && data.alg !== jwkAlg(alg.hash.name)) throw error("DataError", "JWK member alg does not match the algorithm");
        if (data.oth !== void 0) throw error("DataError", "RSA: multi-prime keys are not supported");
        k12 = {};
        for (const m of type === "private" ? PRIVATE : ["n", "e"]) {
          if (data[m] === void 0) throw error("DataError", "JWK member " + m + " is required");
          k12[m] = fromBytes(unb64u(data[m], m));
        }
      } else throw error("NotSupportedError", name + ": format " + format + " is not supported");
      return createKey(type, extractable, algorithm2(valid(k12), alg.hash.name), usages2, k12);
    },
    exportKey(format, key) {
      const k12 = key[KEY2], t = (x) => toBytes(x);
      if (format === "spki") {
        if (key.type !== "public") throw error("InvalidAccessError", name + ": only a public key exports as spki");
        return seq(algorithmIdentifier(), bits(seq(int(t(k12.n)), int(t(k12.e)))));
      }
      if (format === "pkcs8") {
        if (key.type !== "private") throw error("InvalidAccessError", name + ": only a private key exports as pkcs8");
        const ints = [int(Uint8Array.of(0))].concat(PRIVATE.map((m) => int(t(k12[m]))));
        return seq(int(Uint8Array.of(0)), algorithmIdentifier(), octets(seq.apply(null, ints)));
      }
      if (format === "jwk") {
        const j = { kty: "RSA" };
        for (const m of key.type === "private" ? PRIVATE : ["n", "e"]) j[m] = b64u(t(k12[m]));
        j.alg = jwkAlg(key.algorithm.hash.name);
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
  importKey: () => importKey7,
  sign: () => sign2,
  verify: () => verify2
});
var JWK2 = { "SHA-1": "PS1", "SHA-256": "PS256", "SHA-384": "PS384", "SHA-512": "PS512" };
var k6 = keys2("RSA-PSS", "sig", (h) => JWK2[h], ["verify"], ["sign"]);
var generateKey7 = k6.generateKey;
var importKey7 = k6.importKey;
var exportKey7 = k6.exportKey;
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
  const salt = getRandomValues(new Uint8Array(sLen)), H = digestOf(h, h.f(data), salt);
  const db = new Uint8Array(emLen - hl - 1);
  db[db.length - sLen - 1] = 1;
  db.set(salt, db.length - sLen);
  const mask = mgf1(name, H, db.length);
  for (let i = 0; i < db.length; i++) db[i] ^= mask[i];
  db[0] &= 255 >>> 8 * emLen - emBits;
  const em = new Uint8Array(emLen);
  em.set(db);
  em.set(H, db.length);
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
  const db = em.slice(0, emLen - hl - 1), H = em.subarray(emLen - hl - 1, emLen - 1);
  if (db[0] & ~(255 >>> 8 * emLen - emBits)) return false;
  const mask = mgf1(name, H, db.length);
  for (let i = 0; i < db.length; i++) db[i] ^= mask[i];
  db[0] &= 255 >>> 8 * emLen - emBits;
  const ps = db.length - sLen - 1;
  for (let i = 0; i < ps; i++) if (db[i]) return false;
  if (db[ps] !== 1) return false;
  const H2 = digestOf(h, h.f(data), db.subarray(ps + 1));
  let diff = 0;
  for (let i = 0; i < hl; i++) diff |= H[i] ^ H2[i];
  return diff === 0;
}

// crypto/subtle/rsassa-pkcs1-v1_5.js
var rsassa_pkcs1_v1_5_exports = {};
__export(rsassa_pkcs1_v1_5_exports, {
  exportKey: () => exportKey8,
  generateKey: () => generateKey8,
  importKey: () => importKey8,
  sign: () => sign3,
  verify: () => verify3
});
var JWK3 = { "SHA-1": "RS1", "SHA-256": "RS256", "SHA-384": "RS384", "SHA-512": "RS512" };
var k7 = keys2("RSASSA-PKCS1-v1_5", "sig", (h) => JWK3[h], ["verify"], ["sign"]);
var generateKey8 = k7.generateKey;
var importKey8 = k7.importKey;
var exportKey8 = k7.exportKey;
var PREFIX = {
  "SHA-1": [48, 33, 48, 9, 6, 5, 43, 14, 3, 2, 26, 5, 0, 4, 20],
  "SHA-256": [48, 49, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1, 5, 0, 4, 32],
  "SHA-384": [48, 65, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 2, 5, 0, 4, 48],
  "SHA-512": [48, 81, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 3, 5, 0, 4, 64]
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
  importKey: () => importKey10,
  sign: () => sign5,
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
  verify: () => verify4
});
var USAGES = ["sign", "verify"];
var JWK_ALG = { "SHA-1": "HS1", "SHA-256": "HS256", "SHA-384": "HS384", "SHA-512": "HS512" };
function hmac(hashName, key, data) {
  const h = hash(hashName), B5 = h.block;
  const k12 = key.length > B5 ? h.f(key) : key;
  const ip = new Uint8Array(B5 + data.length), op = new Uint8Array(B5 + h.size);
  for (let i = 0; i < B5; i++) {
    const b = i < k12.length ? k12[i] : 0;
    ip[i] = b ^ 54;
    op[i] = b ^ 92;
  }
  ip.set(data, B5);
  op.set(h.f(ip), B5);
  return h.f(op);
}
function keyLength(alg, zero) {
  let length = alg.length;
  if (length === void 0) length = hash(alg.hash.name).block * 8;
  else if (!length) throw zero;
  if (length % 8) throw error("NotSupportedError", "HMAC key length must be a multiple of 8");
  return length;
}
function algorithm(hashName, length) {
  return { name: "HMAC", length, hash: { name: hashName } };
}
function generateKey9(alg, extractable, usages2) {
  allow(usages2, USAGES);
  const length = keyLength(alg, error("OperationError", "HMAC key length cannot be 0"));
  const k12 = getRandomValues(new Uint8Array(length / 8));
  return createKey("secret", extractable, algorithm(alg.hash.name, length), usages2, k12);
}
function importKey9(format, data, alg, extractable, usages2) {
  allow(usages2, USAGES);
  if (format === "jwk") {
    check(data, "oct", "sig", usages2, extractable);
    if (data.k === void 0) throw error("DataError", "JWK member k is required");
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
  const k12 = key[KEY2];
  if (format === "raw") return Uint8Array.from(k12);
  if (format === "jwk") {
    return { kty: "oct", k: b64u(k12), alg: JWK_ALG[key.algorithm.hash.name], key_ops: Array.from(key.usages), ext: key.extractable };
  }
  throw error("NotSupportedError", "HMAC: format " + format + " is not supported");
}
function sign4(alg, key, data) {
  return hmac(key.algorithm.hash.name, key[KEY2], data);
}
function verify4(alg, key, signature, data) {
  const mac = hmac(key.algorithm.hash.name, key[KEY2], data);
  if (mac.length !== signature.length) return false;
  let diff = 0;
  for (let i = 0; i < mac.length; i++) diff |= mac[i] ^ signature[i];
  return diff === 0;
}
function getKeyLength5(alg) {
  return keyLength(alg, new TypeError("HmacImportParams.length cannot be 0"));
}

// crypto/subtle/ec.js
var EC_OID = "1.2.840.10045.2.1";
function curve(name, oid2, p, b, n, gx, gy) {
  const P3 = fromHex(p), ctx3 = mont(P3), N = fromHex(n);
  const C = {
    name,
    oid: oid2,
    p: P3,
    ctx: ctx3,
    n: N,
    size: bitLength(P3) + 7 >>> 3,
    nbits: bitLength(N),
    nsize: bitLength(N) + 7 >>> 3,
    one: tomont(ONE, ctx3),
    b: tomont(fromHex(b), ctx3),
    sqrtExp: shr(add(P3, ONE), 2)
    // (p + 1) / 4: p = 3 mod 4 for all three curves
  };
  C.G = [tomont(fromHex(gx), ctx3), tomont(fromHex(gy), ctx3), C.one];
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
function double(C, P3) {
  const x = P3[0], y = P3[1], z = P3[2], p = C.p, c = C.ctx;
  if (!z.length || !y.length) return [C.one, C.one, ZERO];
  const mul4 = (a, b) => montmul(a, b, c), add5 = (a, b) => addmod(a, b, p), sub4 = (a, b) => submod(a, b, p);
  const delta = mul4(z, z), gamma = mul4(y, y), beta = mul4(x, gamma);
  const t = mul4(sub4(x, delta), add5(x, delta)), alpha = add5(add5(t, t), t);
  const beta4 = add5(add5(beta, beta), add5(beta, beta)), beta8 = add5(beta4, beta4);
  const x3 = sub4(mul4(alpha, alpha), beta8);
  const yz = add5(y, z), z3 = sub4(sub4(mul4(yz, yz), gamma), delta);
  let g2 = mul4(gamma, gamma);
  g2 = add5(g2, g2);
  g2 = add5(g2, g2);
  g2 = add5(g2, g2);
  const y3 = sub4(mul4(alpha, sub4(beta4, x3)), g2);
  return [x3, y3, z3];
}
function add2(C, P3, Q) {
  if (!P3[2].length) return Q;
  if (!Q[2].length) return P3;
  const p = C.p, c = C.ctx;
  const mul4 = (a, b) => montmul(a, b, c), plus = (a, b) => addmod(a, b, p), sub4 = (a, b) => submod(a, b, p);
  const z1z1 = mul4(P3[2], P3[2]), z2z2 = mul4(Q[2], Q[2]);
  const u1 = mul4(P3[0], z2z2), u2 = mul4(Q[0], z1z1);
  const s1 = mul4(mul4(P3[1], Q[2]), z2z2), s2 = mul4(mul4(Q[1], P3[2]), z1z1);
  const h = sub4(u2, u1), r = sub4(s2, s1);
  if (!h.length) return r.length ? [C.one, C.one, ZERO] : double(C, P3);
  const h2 = plus(h, h), i = mul4(h2, h2), j = mul4(h, i), r2 = plus(r, r), v = mul4(u1, i);
  const x3 = sub4(sub4(mul4(r2, r2), j), plus(v, v));
  const s1j = mul4(s1, j);
  const y3 = sub4(mul4(r2, sub4(v, x3)), plus(s1j, s1j));
  const zz = plus(P3[2], Q[2]);
  const z3 = mul4(sub4(sub4(mul4(zz, zz), z1z1), z2z2), h);
  return [x3, y3, z3];
}
function multiply(C, k12, P3) {
  const tbl = [[C.one, C.one, ZERO], P3];
  for (let i = 2; i < 16; i++) tbl[i] = add2(C, tbl[i - 1], P3);
  let R = tbl[0];
  for (let i = (bitLength(k12) + 3 >>> 2) - 1; i >= 0; i--) {
    R = double(C, double(C, double(C, double(C, R))));
    const w = k12[i >>> 3] >>> ((i & 7) << 2) & 15;
    if (w) R = add2(C, R, tbl[w]);
  }
  return R;
}
function affine(C, P3) {
  if (!P3[2].length) return null;
  const c = C.ctx, z = frommont(P3[2], c);
  const zi = tomont(powmod(z, sub(C.p, fromInt(2)), C.p, c), c);
  const zi2 = montmul(zi, zi, c);
  return { x: frommont(montmul(P3[0], zi2, c), c), y: frommont(montmul(P3[1], montmul(zi2, zi, c), c), c) };
}
function jacobian(C, A) {
  return [tomont(A.x, C.ctx), tomont(A.y, C.ctx), C.one];
}
function onCurve(C, A) {
  if (cmp(A.x, C.p) >= 0 || cmp(A.y, C.p) >= 0) return false;
  const c = C.ctx, x = tomont(A.x, c), y = tomont(A.y, c);
  const x3 = montmul(montmul(x, x, c), x, c);
  const rhs = addmod(submod(x3, addmod(addmod(x, x, C.p), x, C.p), C.p), C.b, C.p);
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
    const x = fromBytes(b.subarray(1));
    if (cmp(x, C.p) >= 0) throw error("DataError", C.name + ": bad point");
    const c = C.ctx, xm = tomont(x, c);
    const rhs = addmod(submod(montmul(montmul(xm, xm, c), xm, c), addmod(addmod(xm, xm, C.p), xm, C.p), C.p), C.b, C.p);
    let y = powmod(frommont(rhs, c), C.sqrtExp, C.p, c);
    if ((y.length ? y[0] & 1 : 0) !== (b[0] & 1)) y = sub(C.p, y);
    const A = { x, y: mod(y, C.p) };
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
    const Q = publicOf(C, d);
    if (A && (cmp(A.x, Q.x) || cmp(A.y, Q.y))) throw error("DataError", name + ": the public key does not match the private key");
    return { x: Q.x, y: Q.y, d };
  }
  return {
    generateKey(alg, extractable, usages2) {
      allow(usages2, pub.concat(priv));
      const C = curveOf(alg), d = randomScalar(C), Q = publicOf(C, d);
      return {
        publicKey: createKey("public", true, algorithm2(C), usages2.filter((u) => pub.indexOf(u) >= 0), { x: Q.x, y: Q.y }),
        privateKey: createKey("private", extractable, algorithm2(C), usages2.filter((u) => priv.indexOf(u) >= 0), { x: Q.x, y: Q.y, d })
      };
    },
    importKey(format, data, alg, extractable, usages2) {
      const C = curveOf(alg);
      let k12, type = "public";
      if (format === "raw") {
        allow(usages2, pub);
        k12 = decodePoint(C, data);
      } else if (format === "spki") {
        allow(usages2, pub);
        const top = children(data, root(data, 48));
        if (top.length !== 2) throw error("DataError", name + ": bad SubjectPublicKeyInfo");
        curveOfAlgorithmIdentifier(data, top[0], C);
        k12 = decodePoint(C, bitstring(data, top[1]));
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
        k12 = privateFrom(C, fromBytes(octetstring(sk, f[1])), A);
      } else if (format === "jwk") {
        type = data.d !== void 0 ? "private" : "public";
        allow(usages2, type === "private" ? priv : pub);
        check(data, "EC", use, usages2, extractable);
        if (data.crv !== C.name) throw error("DataError", "JWK member crv does not match namedCurve");
        if (jwkAlg && data.alg !== void 0 && data.alg !== jwkAlg(C.name)) throw error("DataError", "JWK member alg does not match the algorithm");
        if (data.x === void 0 || data.y === void 0) throw error("DataError", "JWK members x and y are required");
        const x = unb64u(data.x, "x"), y = unb64u(data.y, "y");
        if (x.length !== C.size || y.length !== C.size) throw error("DataError", "JWK members x and y have a wrong length");
        const A = { x: fromBytes(x), y: fromBytes(y) };
        if (!onCurve(C, A)) throw error("DataError", name + ": the point is not on the curve");
        if (type === "private") {
          const d = unb64u(data.d, "d");
          if (d.length !== C.nsize) throw error("DataError", "JWK member d has a wrong length");
          k12 = privateFrom(C, fromBytes(d), A);
        } else k12 = A;
      } else throw error("NotSupportedError", name + ": format " + format + " is not supported");
      return createKey(type, extractable, algorithm2(C), usages2, k12);
    },
    exportKey(format, key) {
      const C = CURVES[key.algorithm.namedCurve], k12 = key[KEY2];
      const only = (t) => {
        if (key.type !== t) throw error("InvalidAccessError", name + ": only a " + t + " key exports as " + format);
      };
      const algId = () => seq(oid(EC_OID), oid(C.oid));
      if (format === "raw") {
        only("public");
        return encodePoint(C, k12);
      }
      if (format === "spki") {
        only("public");
        return seq(algId(), bits(encodePoint(C, k12)));
      }
      if (format === "pkcs8") {
        only("private");
        const ecpk = seq(int(Uint8Array.of(1)), octets(toBytes(k12.d, C.nsize)), tlv(161, bits(encodePoint(C, k12))));
        return seq(int(Uint8Array.of(0)), algId(), octets(ecpk));
      }
      if (format === "jwk") {
        const j = { kty: "EC", crv: C.name, x: b64u(toBytes(k12.x, C.size)), y: b64u(toBytes(k12.y, C.size)) };
        if (key.type === "private") j.d = b64u(toBytes(k12.d, C.nsize));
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
function okpKeys(name, oid2, use, jwkAlgs, exportAlg, pub, priv, derive) {
  const algorithm2 = () => ({ name });
  function exact(b, what) {
    if (b.length !== 32) throw error("DataError", name + ": " + what + " must be 32 bytes");
    return Uint8Array.from(b);
  }
  function checkAlgorithmIdentifier(b, n) {
    const a = children(b, n);
    if (n.tag !== 48 || a.length !== 1 || oidOf(b, a[0]) !== oid2) throw error("DataError", "not an " + name + " key");
  }
  return {
    generateKey(alg, extractable, usages2) {
      allow(usages2, pub.concat(priv));
      const d = getRandomValues(new Uint8Array(32)), x = derive(d);
      return {
        publicKey: createKey("public", true, algorithm2(), usages2.filter((u) => pub.indexOf(u) >= 0), { x }),
        privateKey: createKey("private", extractable, algorithm2(), usages2.filter((u) => priv.indexOf(u) >= 0), { x, d })
      };
    },
    importKey(format, data, alg, extractable, usages2) {
      let k12, type = "public";
      if (format === "raw") {
        allow(usages2, pub);
        k12 = { x: exact(data, "raw key") };
      } else if (format === "spki") {
        allow(usages2, pub);
        const top = children(data, root(data, 48));
        if (top.length !== 2) throw error("DataError", name + ": bad SubjectPublicKeyInfo");
        checkAlgorithmIdentifier(data, top[0]);
        k12 = { x: exact(bitstring(data, top[1]), "public key") };
      } else if (format === "pkcs8") {
        allow(usages2, priv);
        type = "private";
        const top = children(data, root(data, 48));
        if (top.length < 3) throw error("DataError", name + ": bad PrivateKeyInfo");
        checkAlgorithmIdentifier(data, top[1]);
        const o = octetstring(data, top[2]);
        const d = exact(octetstring(o, root(o, 4)), "private key");
        k12 = { x: derive(d), d };
      } else if (format === "jwk") {
        type = data.d !== void 0 ? "private" : "public";
        allow(usages2, type === "private" ? priv : pub);
        check(data, "OKP", use, usages2, extractable);
        if (data.crv !== name) throw error("DataError", "JWK member crv must be " + name);
        if (jwkAlgs && data.alg !== void 0 && jwkAlgs.indexOf(data.alg) < 0) throw error("DataError", "JWK member alg does not match the algorithm");
        if (data.x === void 0) throw error("DataError", "JWK member x is required");
        const x = exact(unb64u(data.x, "x"), "x");
        if (type === "private") {
          const d = exact(unb64u(data.d, "d"), "d"), q = derive(d);
          for (let i = 0; i < 32; i++) if (q[i] !== x[i]) throw error("DataError", name + ": the public key does not match the private key");
          k12 = { x, d };
        } else k12 = { x };
      } else throw error("NotSupportedError", name + ": format " + format + " is not supported");
      return createKey(type, extractable, algorithm2(), usages2, k12);
    },
    exportKey(format, key) {
      const k12 = key[KEY2];
      const only = (t) => {
        if (key.type !== t) throw error("InvalidAccessError", name + ": only a " + t + " key exports as " + format);
      };
      const algId = () => seq(oid(oid2));
      if (format === "raw") {
        only("public");
        return Uint8Array.from(k12.x);
      }
      if (format === "spki") {
        only("public");
        return seq(algId(), bits(k12.x));
      }
      if (format === "pkcs8") {
        only("private");
        return seq(int(Uint8Array.of(0)), algId(), octets(octets(k12.d)));
      }
      if (format === "jwk") {
        const j = { kty: "OKP", crv: name, x: b64u(k12.x) };
        if (key.type === "private") j.d = b64u(k12.d);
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
  const x = toBytes(kk.d, len), h = toBytes(mod(z, C.n), len), hl = hash(name).size;
  let V = new Uint8Array(hl).fill(1), K3 = new Uint8Array(hl);
  K3 = hmac(name, K3, concat(V, [0], x, h));
  V = hmac(name, K3, V);
  K3 = hmac(name, K3, concat(V, [1], x, h));
  V = hmac(name, K3, V);
  for (; ; ) {
    let T = new Uint8Array(0);
    while (T.length < len) {
      V = hmac(name, K3, V);
      T = concat(T, V);
    }
    const kn = bits2int(C, T.subarray(0, len));
    if (kn.length && cmp(kn, C.n) < 0) {
      const R = affine(C, multiply(C, kn, C.G));
      const r = mod(R.x, C.n);
      if (r.length) {
        const ki = powmod(kn, sub(C.n, fromInt(2)), C.n);
        const s = mulmod(ki, mod(add(z, mulmod(r, kk.d, C.n)), C.n), C.n);
        if (s.length) return concat(toBytes(r, len), toBytes(s, len));
      }
    }
    K3 = hmac(name, K3, concat(V, [0]));
    V = hmac(name, K3, V);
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
  importKey: () => importKey11
});
var k9 = keys3("ECDH", "enc", null, [], ["deriveKey", "deriveBits"]);
var generateKey11 = k9.generateKey;
var importKey11 = k9.importKey;
var exportKey11 = k9.exportKey;
function deriveBits2(alg, key, length) {
  const kk = needs2(key, "private"), Q = peer(alg, key), C = CURVES[key.algorithm.namedCurve];
  const S2 = affine(C, multiply(C, kk.d, jacobian(C, Q)));
  if (!S2) throw error("OperationError", "ECDH: the shared point is at infinity");
  return truncate(toBytes(S2.x, C.size), length);
}

// crypto/subtle/ed25519.js
var ed25519_exports = {};
__export(ed25519_exports, {
  exportKey: () => exportKey12,
  generateKey: () => generateKey12,
  importKey: () => importKey12,
  publicKeyOf: () => publicKeyOf,
  sign: () => sign6,
  verify: () => verify6
});

// crypto/subtle/sha-512.js
var sha_512_exports = {};
__export(sha_512_exports, {
  digest: () => digest2,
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
function hash2(data, iv2, out) {
  const n = data.length;
  const len = n + 144 & ~127;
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
  const H = new Uint32Array(iv2);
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
    let ah = H[0], al = H[1], bh = H[2], bl = H[3], ch = H[4], cl = H[5], dh = H[6], dl = H[7];
    let eh = H[8], el = H[9], fh = H[10], fl = H[11], gh = H[12], gl = H[13], hh = H[14], hl = H[15];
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
      const lo = H[i + 1] + (v[i + 1] >>> 0);
      H[i + 1] = lo;
      H[i] = H[i] + v[i] + (lo >= B3 ? 1 : 0);
    }
  }
  const r = new Uint8Array(out);
  for (let i = 0; i < out; i++) r[i] = H[i >>> 2] >>> (3 - (i & 3) << 3);
  return r;
}
function sha512(data) {
  return hash2(data, IV512, 64);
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
  const e = sub2(b, a), f = sub2(d, c), g = add3(d, c), h = add3(b, a);
  return [mul2(e, f), mul2(g, h), mul2(f, g), mul2(e, h)];
}
function smul(k12, Q) {
  const tbl = [ZERO_POINT, Q];
  for (let i = 2; i < 16; i++) tbl[i] = padd(tbl[i - 1], Q);
  let R = ZERO_POINT;
  for (let i = (bitLength(k12) + 3 >>> 2) - 1; i >= 0; i--) {
    R = padd(R, R);
    R = padd(R, R);
    R = padd(R, R);
    R = padd(R, R);
    const w = k12[i >>> 3] >>> ((i & 7) << 2) & 15;
    if (w) R = padd(R, tbl[w]);
  }
  return R;
}
function encode2(p) {
  const zi = inv(p[2]), x = frommont(mul2(p[0], zi), ctx), y = frommont(mul2(p[1], zi), ctx);
  const r = toBytes(y, 32, true);
  r[31] |= (x.length ? x[0] & 1 : 0) << 7;
  return r;
}
function decode(b) {
  const yb = Uint8Array.from(b), sign7 = yb[31] >>> 7;
  yb[31] &= 127;
  const yn = fromBytes(yb, true);
  if (cmp(yn, P) >= 0) return null;
  const y = M(yn), y2 = mul2(y, y), u = sub2(y2, ONE2), v = add3(mul2(D, y2), ONE2);
  const v3 = mul2(mul2(v, v), v), v7 = mul2(mul2(v3, v3), v);
  let x = mul2(mul2(u, v3), M(powmod(frommont(mul2(u, v7), ctx), EXP, P, ctx)));
  const vx2 = mul2(v, mul2(x, x));
  if (cmp(vx2, u)) {
    if (cmp(vx2, sub2(ZERO, u))) return null;
    x = mul2(x, SQRT_M1);
  }
  let xn = frommont(x, ctx);
  if (!xn.length && sign7) return null;
  if ((xn.length ? xn[0] & 1 : 0) !== sign7) xn = sub(P, xn);
  x = M(xn);
  return [x, y, ONE2, mul2(x, y)];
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
function sign6(alg, key, data) {
  const kk = needs2(key, "private"), e = expand2(kk.d), A = kk.x;
  const r = scalarOf(sha512(concat2(e.prefix, data, new Uint8Array(0))));
  const R = encode2(smul(r, B4));
  const h = scalarOf(sha512(concat2(R, A, data)));
  const S2 = mod(add(r, mul(h, e.s)), L);
  const sig = new Uint8Array(64);
  sig.set(R);
  sig.set(toBytes(S2, 32, true), 32);
  return sig;
}
function verify6(alg, key, signature, data) {
  const kk = needs2(key, "public");
  if (signature.length !== 64) return false;
  const A = decode(kk.x), Rb = signature.subarray(0, 32), R = decode(Rb);
  if (!A || !R) return false;
  const S2 = fromBytes(signature.subarray(32), true);
  if (cmp(S2, L) >= 0) return false;
  const h = scalarOf(sha512(concat2(Rb, kk.x, data)));
  const left = encode2(smul(S2, B4)), right = encode2(padd(R, smul(h, A)));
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
function x25519(k12, u) {
  const kc = Uint8Array.from(k12);
  kc[0] &= 248;
  kc[31] &= 127;
  kc[31] |= 64;
  const kn = fromBytes(kc, true), ub = Uint8Array.from(u);
  ub[31] &= 127;
  const x1 = M2(mod(fromBytes(ub, true), P2));
  let x2 = ONE3, z2 = ZERO, x3 = x1, z3 = ONE3, swap = 0;
  for (let t = 254; t >= 0; t--) {
    const kt = bit(kn, t);
    if (swap ^ kt) {
      let s = x2;
      x2 = x3;
      x3 = s;
      s = z2;
      z2 = z3;
      z3 = s;
    }
    swap = kt;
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
function deriveBits3(alg, key, length) {
  const kk = needs2(key, "private"), pub = peer(alg, key);
  const s = x25519(kk.d, pub.x);
  let any = 0;
  for (let i = 0; i < 32; i++) any |= s[i];
  if (!any) throw error("OperationError", "X25519: the shared secret is all zero");
  return truncate(s, length);
}

// crypto/subtle/sha-1.js
var sha_1_exports = {};
__export(sha_1_exports, {
  digest: () => digest3,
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
      const x = W2[i - 3] ^ W2[i - 8] ^ W2[i - 14] ^ W2[i - 16];
      W2[i] = x << 1 | x >>> 31;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k12;
      if (i < 20) {
        f = b & c | ~b & d;
        k12 = 1518500249;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k12 = 1859775393;
      } else if (i < 60) {
        f = b & c | b & d | c & d;
        k12 = 2400959708 | 0;
      } else {
        f = b ^ c ^ d;
        k12 = 3395469782 | 0;
      }
      const t = (a << 5 | a >>> 27) + f + e + k12 + W2[i] | 0;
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
function digest3(alg, data) {
  return sha1(data);
}

// crypto/subtle/sha-256.js
var sha_256_exports = {};
__export(sha_256_exports, {
  digest: () => digest4,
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
function sha256(data) {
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
  let h0 = 1779033703, h1 = 3144134277 | 0, h2 = 1013904242, h3 = 2773480762 | 0;
  let h4 = 1359893119, h5 = 2600822924 | 0, h6 = 528734635, h7 = 1541459225;
  for (let p = 0; p < len; p += 64) {
    for (let i = 0; i < 16; i++) {
      const j = p + i * 4;
      W3[i] = m[j] << 24 | m[j + 1] << 16 | m[j + 2] << 8 | m[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const x = W3[i - 15], y = W3[i - 2];
      const s0 = (x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ x >>> 3;
      const s1 = (y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ y >>> 10;
      W3[i] = W3[i - 16] + s0 + W3[i - 7] + s1 | 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
      const t1 = h + S1 + (e & f ^ ~e & g) + K2[i] + W3[i] | 0;
      const S0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
      const t2 = S0 + (a & b ^ a & c ^ b & c) | 0;
      h = g;
      g = f;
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
    h6 = h6 + g | 0;
    h7 = h7 + h | 0;
  }
  const r = new Uint8Array(32), hs = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) {
    r[i * 4] = hs[i] >>> 24;
    r[i * 4 + 1] = hs[i] >>> 16;
    r[i * 4 + 2] = hs[i] >>> 8;
    r[i * 4 + 3] = hs[i];
  }
  return r;
}
function digest4(alg, data) {
  return sha256(data);
}

// crypto/subtle/hkdf.js
var hkdf_exports = {};
__export(hkdf_exports, {
  deriveBits: () => deriveBits4,
  getKeyLength: () => getKeyLength6,
  importKey: () => importKey14
});
function importKey14(format, data, alg, extractable, usages2) {
  if (format !== "raw") throw error("NotSupportedError", "HKDF: format " + format + " is not supported");
  allow(usages2, ["deriveKey", "deriveBits"]);
  if (extractable) throw error("SyntaxError", "HKDF keys are not extractable");
  return createKey("secret", false, { name: "HKDF" }, usages2, data);
}
function deriveBits4(alg, key, length) {
  if (length === null) throw error("OperationError", "HKDF: length cannot be null");
  if (length % 8) throw error("OperationError", "HKDF: length must be a multiple of 8");
  const name = alg.hash.name, size2 = hash(name).size, n = length / 8;
  if (n > 255 * size2) throw error("OperationError", "HKDF: length is too large for the hash");
  const prk = hmac(name, alg.salt, key[KEY2]);
  const out = new Uint8Array(n), info = alg.info;
  const m = new Uint8Array(size2 + info.length + 1);
  let t = m.subarray(size2);
  for (let i = 1, p = 0; p < n; i++, p += size2) {
    m.set(info, size2);
    m[size2 + info.length] = i;
    const block = hmac(name, prk, t);
    out.set(n - p < size2 ? block.subarray(0, n - p) : block, p);
    m.set(block);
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
  deriveBits: () => deriveBits5,
  getKeyLength: () => getKeyLength7,
  importKey: () => importKey15
});
function importKey15(format, data, alg, extractable, usages2) {
  if (format !== "raw") throw error("NotSupportedError", "PBKDF2: format " + format + " is not supported");
  allow(usages2, ["deriveKey", "deriveBits"]);
  if (extractable) throw error("SyntaxError", "PBKDF2 keys are not extractable");
  return createKey("secret", false, { name: "PBKDF2" }, usages2, data);
}
function deriveBits5(alg, key, length) {
  if (length === null) throw error("OperationError", "PBKDF2: length cannot be null");
  if (length % 8) throw error("OperationError", "PBKDF2: length must be a multiple of 8");
  if (alg.iterations === 0) throw error("OperationError", "PBKDF2: iterations cannot be zero");
  const h = hash(alg.hash.name), f = h.f, B5 = h.block, S2 = h.size, n = length / 8;
  const c = alg.iterations, salt = alg.salt;
  let k12 = key[KEY2];
  if (k12.length > B5) k12 = f(k12);
  const first = new Uint8Array(B5 + salt.length + 4), inner = new Uint8Array(B5 + S2), outer = new Uint8Array(B5 + S2);
  for (let i = 0; i < B5; i++) {
    const b = i < k12.length ? k12[i] : 0;
    first[i] = inner[i] = b ^ 54;
    outer[i] = b ^ 92;
  }
  first.set(salt, B5);
  const out = new Uint8Array(n);
  for (let i = 1, p = 0; p < n; i++, p += S2) {
    const q = B5 + salt.length;
    first[q] = i >>> 24;
    first[q + 1] = i >>> 16;
    first[q + 2] = i >>> 8;
    first[q + 3] = i;
    outer.set(f(first), B5);
    let u = f(outer);
    const t = u.slice();
    for (let j = 1; j < c; j++) {
      inner.set(u, B5);
      outer.set(f(inner), B5);
      u = f(outer);
      for (let x = 0; x < S2; x++) t[x] ^= u[x];
    }
    out.set(n - p < S2 ? t.subarray(0, n - p) : t, p);
  }
  return out;
}
function getKeyLength7() {
  return null;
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
var KEY2 = /* @__PURE__ */ Symbol.for("@slnknrr/crypto-lib.js/key");
var CryptoKey = class {
  constructor(t) {
    if (t !== TOKEN) throw new TypeError("Illegal constructor");
  }
};
function createKey(type, extractable, algorithm2, usages2, material) {
  const k12 = new CryptoKey(TOKEN);
  k12.type = type;
  k12.extractable = !!extractable;
  k12.algorithm = algorithm2;
  k12.usages = usages2;
  k12[KEY2] = material;
  return k12;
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
function ops(base, own) {
  return Object.assign({}, base, own);
}
var ALGORITHMS = [
  ["RSASSA-PKCS1-v1_5", ops(RSA, { sign: null, verify: null }), rsassa_pkcs1_v1_5_exports],
  ["RSA-PSS", ops(RSA, { sign: "RsaPssParams", verify: "RsaPssParams" }), rsa_pss_exports],
  ["RSA-OAEP", ops(RSA, { encrypt: "RsaOaepParams", decrypt: "RsaOaepParams" }), rsa_oaep_exports],
  ["ECDSA", ops(EC, { sign: "EcdsaParams", verify: "EcdsaParams" }), ecdsa_exports],
  ["ECDH", ops(EC, { deriveBits: "EcdhKeyDeriveParams" }), ecdh_exports],
  ["Ed25519", ops(OKP, { sign: null, verify: null }), ed25519_exports],
  ["X25519", ops(OKP, { deriveBits: "EcdhKeyDeriveParams" }), x25519_exports],
  ["AES-CTR", ops(AES, { encrypt: "AesCtrParams", decrypt: "AesCtrParams" }), aes_ctr_exports],
  ["AES-CBC", ops(AES, { encrypt: "AesCbcParams", decrypt: "AesCbcParams" }), aes_cbc_exports],
  ["AES-GCM", ops(AES, { encrypt: "AesGcmParams", decrypt: "AesGcmParams" }), aes_gcm_exports],
  ["AES-KW", ops(AES, { wrapKey: null, unwrapKey: null }), aes_kw_exports],
  ["HMAC", { sign: null, verify: null, generateKey: "HmacKeyGenParams", importKey: "HmacImportParams", exportKey: null, getKeyLength: "HmacImportParams" }, hmac_exports],
  ["SHA-1", { digest: null }, sha_1_exports],
  ["SHA-256", { digest: null }, sha_256_exports],
  ["SHA-384", { digest: null }, sha_512_exports],
  ["SHA-512", { digest: null }, sha_512_exports],
  ["HKDF", ops(KDF, { deriveBits: "HkdfParams" }), hkdf_exports],
  ["PBKDF2", ops(KDF, { deriveBits: "Pbkdf2Params" }), pbkdf2_exports]
];
var HASHES = {
  "SHA-1": { f: sha1, block: 64, size: 20 },
  "SHA-256": { f: sha256, block: 64, size: 32 },
  "SHA-384": { f: sha384, block: 128, size: 48 },
  "SHA-512": { f: sha512, block: 128, size: 64 }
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
  AesCtrParams: [["counter", "bytes", 1], ["length", "octet", 1]],
  AesCbcParams: [["iv", "bytes", 1]],
  AesGcmParams: [["additionalData", "bytes", 0], ["iv", "bytes", 1], ["tagLength", "octet", 0]],
  AesKeyGenParams: [["length", "ushort", 1]],
  AesDerivedKeyParams: [["length", "ushort", 1]],
  HmacKeyGenParams: [["hash", "hash", 1], ["length", "ulong", 0]],
  HmacImportParams: [["hash", "hash", 1], ["length", "ulong", 0]],
  HkdfParams: [["hash", "hash", 1], ["info", "bytes", 1], ["salt", "bytes", 1]],
  Pbkdf2Params: [["hash", "hash", 1], ["iterations", "ulong", 1], ["salt", "bytes", 1]]
};
var BY_NAME = {};
for (const a of ALGORITHMS) BY_NAME[upper(a[0])] = { name: a[0], ops: a[1], impl: a[2] };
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
function integer(v, mod2) {
  let x = Number(v);
  if (!isFinite(x)) return 0;
  x = Math.trunc(x) % mod2;
  return x < 0 ? x + mod2 : x;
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
function asKey(k12, where) {
  if (k12 === null || typeof k12 !== "object" || !(KEY2 in k12) || !k12.algorithm || typeof k12.algorithm.name !== "string" || !k12.usages) {
    throw new TypeError((where || "key") + ": not of type 'CryptoKey'");
  }
  return k12;
}
function usable(k12, alg, usage, where) {
  asKey(k12, where);
  if (k12.algorithm.name !== alg.name) throw error("InvalidAccessError", "The requested operation is not valid for the provided key");
  if (Array.prototype.indexOf.call(k12.usages, usage) < 0) throw error("InvalidAccessError", "key.usages does not permit this operation");
  return k12;
}
var USAGES2 = ["encrypt", "decrypt", "sign", "verify", "deriveKey", "deriveBits", "wrapKey", "unwrapKey"];
function usages(list) {
  if (list === null || typeof list !== "object" || typeof list.length !== "number") {
    throw new TypeError("keyUsages: not a sequence");
  }
  const seen = {};
  for (let i = 0; i < list.length; i++) {
    const u = String(list[i]);
    if (USAGES2.indexOf(u) < 0) throw new TypeError("keyUsages: '" + u + "' is not a valid KeyUsage");
    seen[u] = 1;
  }
  return USAGES2.filter((u) => seen[u]);
}
function allow(list, allowed) {
  for (const u of list) if (allowed.indexOf(u) < 0) throw error("SyntaxError", "Cannot create a key using the specified key usages");
}
function nonempty(result) {
  const k12 = result && result.privateKey ? result.privateKey : result;
  if ((k12.type === "secret" || k12.type === "private") && !k12.usages.length) {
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
  error,
  hash,
  implementation,
  nonempty,
  normalize,
  unutf8,
  usable,
  usages,
  utf8
};
