// L070-base64-hex: base64.encode, .decode, .is_valid, base64url.encode,
// .encode_no_pad, .decode, hex.encode, .decode (UTF-8 bytes in strings).
// Semantics follow OPA v1.23.0 (Go encoding/base64 and encoding/hex):
// standard/url alphabets, padding rules, CR/LF ignored by base64 decoding,
// and Go's error messages for corrupt input.
import { CODES, regoError } from '../core/errors.js';
import { operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

// utf8Bytes(text): the UTF-8 encoding of `text`; lone surrogates become U+FFFD.
function utf8Bytes(text) {
  const bytes = [];
  for (const ch of text) {
    let cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
    if (cp < 0x80) {
      bytes.push(cp);
    } else if (cp < 0x800) {
      bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 63));
    } else if (cp < 0x10000) {
      bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
    } else {
      bytes.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 63),
        0x80 | ((cp >> 6) & 63),
        0x80 | (cp & 63),
      );
    }
  }
  return bytes;
}

// stringFromUtf8(bytes): decode UTF-8, one U+FFFD per invalid byte (Go style).
function stringFromUtf8(bytes) {
  let out = '';
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i];
    if (b0 < 0x80) {
      out += String.fromCodePoint(b0);
      i++;
      continue;
    }
    const len = b0 >= 0xc2 && b0 <= 0xdf ? 2 : b0 >= 0xe0 && b0 <= 0xef ? 3 : b0 >= 0xf0 && b0 <= 0xf4 ? 4 : 0;
    let cp = len === 2 ? b0 & 31 : len === 3 ? b0 & 15 : b0 & 7;
    let valid = len > 0 && i + len <= bytes.length;
    for (let j = 1; valid && j < len; j++) {
      const b = bytes[i + j];
      if (b < 0x80 || b > 0xbf) valid = false;
      else cp = (cp << 6) | (b & 63);
    }
    const min = len === 2 ? 0x80 : len === 3 ? 0x800 : 0x10000;
    if (!valid || cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
      out += '\uFFFD';
      i++;
    } else {
      out += String.fromCodePoint(cp);
      i += len;
    }
  }
  return out;
}

function encodeBytes(bytes, alphabet, pad) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];
    out += alphabet[b0 >> 2];
    out += alphabet[((b0 & 3) << 4) | (b1 === undefined ? 0 : b1 >> 4)];
    if (b1 === undefined) {
      out += pad ? '==' : '';
    } else if (b2 === undefined) {
      out += alphabet[(b1 & 15) << 2];
      out += pad ? '=' : '';
    } else {
      out += alphabet[((b1 & 15) << 2) | (b2 >> 6)];
      out += alphabet[b2 & 63];
    }
  }
  return out;
}

// decodeBase64(text, alphabet, padded): { bytes } or { corrupt: index },
// mirroring Go's DecodeString: CR/LF are skipped, padding is required for
// the padded encodings and forbidden for the raw one.
function decodeBase64(text, alphabet, padded) {
  const values = [];
  const indexes = [];
  let padCount = 0;
  let firstPad = -1;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\r' || ch === '\n') continue;
    if (ch === '=') {
      if (!padded) return { corrupt: i };
      if (firstPad === -1) firstPad = i;
      padCount++;
      continue;
    }
    const value = alphabet.indexOf(ch);
    if (value === -1) return { corrupt: i };
    if (padCount > 0) return { corrupt: i - padCount };
    values.push(value);
    indexes.push(i);
  }
  const total = values.length + padCount;
  if (padded) {
    if (total % 4 !== 0) {
      return { corrupt: firstPad === -1 ? (indexes[total - (total % 4)] ?? 0) : firstPad };
    }
    if (padCount > 2) return { corrupt: firstPad };
    if (padCount === 1 && values.length % 4 !== 3) return { corrupt: firstPad };
    if (padCount === 2 && values.length % 4 !== 2) return { corrupt: firstPad };
  } else if (values.length % 4 === 1) {
    return { corrupt: indexes[values.length - 1] };
  }
  const bytes = [];
  for (let i = 0; i < values.length; i += 4) {
    const chunk = values.slice(i, i + 4);
    const n = (chunk[0] << 18) | ((chunk[1] ?? 0) << 12) | ((chunk[2] ?? 0) << 6) | (chunk[3] ?? 0);
    bytes.push((n >> 16) & 255);
    if (chunk.length > 2) bytes.push((n >> 8) & 255);
    if (chunk.length > 3) bytes.push(n & 255);
  }
  return { bytes: Uint8Array.from(bytes) };
}

function corruptError(index) {
  return regoError(CODES.evalBuiltin, `illegal base64 data at input byte ${index}`);
}

function decodeOrThrow(text, alphabet, padded) {
  const result = decodeBase64(text, alphabet, padded);
  if (result.corrupt !== undefined) throw corruptError(result.corrupt);
  return result.bytes;
}

function hexValue(code) {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 97 && code <= 102) return code - 87;
  if (code >= 65 && code <= 70) return code - 55;
  return -1;
}

function decodeHex(text) {
  const bytes = [];
  for (let i = 0; i < text.length; i += 2) {
    const hi = hexValue(text.charCodeAt(i));
    if (hi === -1) throw invalidHexByte(text.charCodeAt(i));
    if (i + 1 >= text.length) {
      throw regoError(CODES.evalBuiltin, 'encoding/hex: odd length hex string');
    }
    const lo = hexValue(text.charCodeAt(i + 1));
    if (lo === -1) throw invalidHexByte(text.charCodeAt(i + 1));
    bytes.push((hi << 4) | lo);
  }
  return bytes;
}

function invalidHexByte(code) {
  const hex = code.toString(16).toUpperCase().padStart(4, '0');
  const printable = code > 32 && code !== 127;
  const suffix = printable ? ` '${String.fromCodePoint(code)}'` : '';
  return regoError(CODES.evalBuiltin, `encoding/hex: invalid byte: U+${hex}${suffix}`);
}

const one = (name, fn) => (args, ctx) => fn(operandOf(name, 1, args[0], 'string'), ctx);

defineBuiltin('base64.encode', {
  fn: one('base64.encode', (s) => encodeBytes(utf8Bytes(s), STD, true)),
});
defineBuiltin('base64.decode', {
  fn: one('base64.decode', (s) => stringFromUtf8(decodeOrThrow(s, STD, true))),
});
defineBuiltin('base64.is_valid', {
  fn: one('base64.is_valid', (s) => decodeBase64(s, STD, true).corrupt === undefined),
});
defineBuiltin('base64url.encode', {
  fn: one('base64url.encode', (s) => encodeBytes(utf8Bytes(s), URL, true)),
});
defineBuiltin('base64url.encode_no_pad', {
  fn: one('base64url.encode_no_pad', (s) => encodeBytes(utf8Bytes(s), URL, false)),
});
defineBuiltin('base64url.decode', {
  fn: one('base64url.decode', (s) => {
    const bytes = base64UrlDecode(s);
    if (bytes === null) {
      throw corruptError(decodeBase64(s, URL, false).corrupt ?? 0);
    }
    return stringFromUtf8(bytes);
  }),
});
defineBuiltin('hex.encode', {
  fn: one('hex.encode', (s) =>
    utf8Bytes(s).map((b) => b.toString(16).padStart(2, '0')).join('')),
});
defineBuiltin('hex.decode', {
  fn: one('hex.decode', (s) => stringFromUtf8(decodeHex(s))),
});

// base64UrlDecode(text): the bytes of the base64url `text`, padded or not, or null.
export function base64UrlDecode(text) {
  if (typeof text !== 'string') return null;
  const padded = decodeBase64(text, URL, true);
  if (padded.corrupt === undefined) return padded.bytes;
  const raw = decodeBase64(text, URL, false);
  return raw.corrupt === undefined ? raw.bytes : null;
}
