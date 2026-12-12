# Lesson 15. DER, SPKI and PKCS#8

[All lessons](README.md#lessons) · previous: [14. ChaCha20-Poly1305](WEBCRYPTO_14_AEAD_CHACHA20_JAVASCRIPT_LESSON.md) · next: [16. Big numbers without BigInt](WEBCRYPTO_16_BIGNUM_MONTGOMERY_JAVASCRIPT_LESSON.md)

Asymmetric keys travel as `spki` (SubjectPublicKeyInfo, the body of a PEM `PUBLIC KEY`) and `pkcs8` (PrivateKeyInfo, the body of a PEM `PRIVATE KEY`). Both are ASN.1 structures in DER encoding. Every asymmetric algorithm of the next lessons (RSA, EC, Ed25519, Ed448, ML-KEM, ML-DSA, SLH-DSA) reads and writes them, so this lesson builds the DER reader and writer they share, before any of them.

## Goal

- `crypto/subtle/der.js`: a strict reader (`node`, `root`, `children`, `uint`, `bitstring`, `octetstring`, `oidOf`) and a writer (`tlv`, `seq`, `int`, `oid`, `nul`, `bits`, `octets`);
- the shape of SPKI and PKCS#8 that each algorithm fills with its own OID and key bytes.

## API design

### A minimal reader, or a general ASN.1 parser?

| Option | For | Against |
|---|---|---|
| A general ASN.1/BER parser (all tags, indefinite lengths, every type) | reusable for certificates, CMS, anything | 10× the code; BER's flexibility (several encodings of one value) is exactly what key parsing must reject |
| **A minimal DER reader** (chosen): definite lengths, low tag numbers, the five universal types keys use | 150 lines; strict by construction | not a certificate parser; adding a type means adding a function |

Keys are not documents. A key parser has two jobs: get the bytes out, and refuse everything that is not the one canonical encoding. DER (X.690's Distinguished Encoding Rules) guarantees one encoding per value, and the reader enforces it.

### Strictness, and where it differs from Node

The reader rejects with `DataError`:

- lengths in long form when the short form fits (`len < 128`), or with leading zero bytes;
- indefinite lengths, high tag numbers;
- INTEGERs that are negative or have a redundant leading zero;
- BIT STRINGs with unused bits;
- **any bytes after the outer structure** (`root()` requires the TLV to end exactly at the end of the input).

The last one is a listed difference: the specification says the whole input must be the structure; Node (OpenSSL) accepts trailing bytes. Accepting them would mean two byte strings import as the same key, and anything that hashes or compares encoded keys (key pinning, fingerprints) can be fooled.

## The minimum of the format

DER is TLV: a **tag** byte (`0x30` SEQUENCE, `0x02` INTEGER, `0x03` BIT STRING, `0x04` OCTET STRING, `0x05` NULL, `0x06` OBJECT IDENTIFIER, `0xA0`, `0xA1` context-specific), a **length** (one byte below 128, else `0x80 | n` followed by n bytes), and the **value**.

```
SubjectPublicKeyInfo ::= SEQUENCE {
    algorithm  SEQUENCE { OBJECT IDENTIFIER, parameters ANY OPTIONAL },
    subjectPublicKey  BIT STRING }

PrivateKeyInfo (PKCS#8) ::= SEQUENCE {
    version  INTEGER (0),
    privateKeyAlgorithm  SEQUENCE { OBJECT IDENTIFIER, parameters ANY OPTIONAL },
    privateKey  OCTET STRING,          -- the algorithm's own private key structure inside
    attributes  [0] … OPTIONAL }
```

What goes inside, per algorithm:

| Algorithm | OID | Parameters | Inside the BIT STRING / OCTET STRING |
|---|---|---|---|
| RSA (all three) | `1.2.840.113549.1.1.1` | NULL | `RSAPublicKey` / `RSAPrivateKey` (lesson 17) |
| EC (P-256/384/521) | `1.2.840.10045.2.1` | the curve's OID | the point / `ECPrivateKey` (lesson 18) |
| Ed25519, X25519, Ed448, X448 | `1.3.101.112`, `.110`, `.113`, `.111` | absent | raw 32/56/57 bytes / an OCTET STRING of them (lesson 19) |
| ML-KEM, ML-DSA, SLH-DSA | `2.16.840.1.101.3.4.4.*` and `.3.*` | absent | raw public key / seed or key in a CHOICE (lessons 20, 21) |

## Build it

### Reading one TLV

```js
export function node(b, i, limit) {
	if (limit === undefined) limit = b.length;
	if (i + 2 > limit) throw bad('truncated');
	const tag = b[i];
	if ((tag & 0x1f) === 0x1f) throw bad('high tag numbers are not supported');
	let len = b[i + 1], p = i + 2;
	if (len & 0x80) {
		const n = len & 0x7f;
		if (!n || n > 4) throw bad('bad length');
		if (p + n > limit) throw bad('truncated');
		len = 0;
		for (let j = 0; j < n; j++) len = len * 256 + b[p + j];
		if (len < 128 || b[p] === 0) throw bad('length is not minimal');
		p += n;
	}
	if (p + len > limit) throw bad('truncated');
	return { tag: tag, start: p, end: p + len };
}
```

A node is three numbers into the original buffer, not a copy. `limit` keeps a child inside its parent: a child whose length runs past the parent's end is `truncated`, even if the buffer continues. `children(b, parent)` walks the content; `value(b, n)` is a `subarray`.

### Typed reads with their own checks

```js
export function uint(b, n) {                      // INTEGER → unsigned big-endian bytes
	if (n.tag !== 0x02 || n.end === n.start) throw bad('expected INTEGER');
	let s = n.start;
	if (b[s] & 0x80) throw bad('negative INTEGER');
	if (b[s] === 0 && n.end - s > 1) {
		if (!(b[s + 1] & 0x80)) throw bad('INTEGER is not minimal');
		s++;                                      // the sign byte, not part of the value
	}
	return b.subarray(s, n.end);
}
```

`oidOf` decodes base-128 arcs to the dotted string; the first byte holds the first two arcs as 40·a + b. The algorithm modules compare OIDs as strings, which keeps the OID tables readable.

### Writing

The writer is the mirror: `tlv(tag, content)` picks the shortest length form; `int(bytes)` strips leading zeros and adds the sign byte when the high bit is set; `oid('1.3.101.112')` encodes arcs. Composite structures read like the ASN.1:

```js
// an Ed25519 SubjectPublicKeyInfo
seq(seq(oid('1.3.101.112')), bits(publicKey))
```

Because the writer produces only minimal encodings, **an export of an imported key reproduces the input byte for byte**, and that is the strongest test of both halves.

## Test it

DER has no test file of its own: it is tested through every key format of every asymmetric algorithm, which is more thorough than any unit test could be.

- **Round trip with native keys** (`test/rsa.test.mjs`, `test/ec.test.mjs`, `test/modern.test.mjs`): a key generated by native `subtle`, exported as `spki` and `pkcs8`, imported here, exported again, must equal the native bytes exactly. This checks the reader, the writer, the minimality of every INTEGER and the field order.
- **Malformed input**, compared with native: random garbage, a public key given as `pkcs8` and the reverse, an RSA SPKI imported as EC, a changed OID byte.
- **The deliberate difference**: a valid SPKI with a byte appended is a `DataError` here.

```
node test/run.mjs rsa ec
```

(once lessons 17–19 exist; DER alone has nothing to import yet).

## Saves time

- **Make the writer canonical and test by round trip.** One assertion, "export(import(x)) equals x", covers the reader, the writer and the key model at once, for every key the native side can generate.
- **Represent nodes as offsets, not copies.** Key parsing then allocates almost nothing, and error messages can point at a position.

## Pitfalls

- **An INTEGER with the high bit set needs a leading zero**, or it is negative. RSA moduli and EC private scalars hit this half of the time, so a test with one key passes by luck.
- **The BIT STRING's first content byte is the count of unused bits**, not data. For keys it is always 0.
- **OIDs of the post-quantum algorithms have no parameters**, not a NULL. RSA has a NULL. Ed25519 has neither. Each must match exactly, or the import is a `DataError`.

## Done when

- `der.js` reads and writes the structures above, and every malformed case in this lesson throws `DataError`;
- in lessons 17–21, every `spki`/`pkcs8` export of an imported native key equals the native bytes.
