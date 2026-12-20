// L070-base64-hex: the base64 / base64url / hex builtins, exercised through
// the public eval surface.
import assert from 'node:assert/strict';
import test from 'node:test';

import { rego } from '../src/index.js';

const bound = (query) => JSON.parse(rego({ query }))[0].bindings.x;

test('base64 round-trips, with padding and UTF-8', () => {
  assert.equal(bound('x := base64.encode("hello")'), 'aGVsbG8=');
  assert.equal(bound('x := base64.decode("aGVsbG8=")'), 'hello');
  assert.equal(bound('x := base64.encode("")'), '');
  assert.equal(bound('x := base64.decode(base64.encode("héllo ✓"))'), 'héllo ✓');
  assert.equal(bound('x := base64.decode("aGVs\\nbG8=")'), 'hello');
});

test('base64.is_valid follows Go StdEncoding', () => {
  assert.equal(bound('x := base64.is_valid("aGVsbG8=")'), true);
  assert.equal(bound('x := base64.is_valid("")'), true);
  assert.equal(bound('x := base64.is_valid("aGVsbG8")'), false);
  assert.equal(bound('x := base64.is_valid("aGVsbG8!")'), false);
  assert.equal(bound('x := base64.is_valid("-_8=")'), false);
});

test('base64url padded and unpadded', () => {
  assert.equal(bound('x := base64url.encode("hello?")'), 'aGVsbG8_');
  assert.equal(bound('x := base64url.encode("hello")'), 'aGVsbG8=');
  assert.equal(bound('x := base64url.encode_no_pad("hello")'), 'aGVsbG8');
  assert.equal(bound('x := base64url.decode("aGVsbG8=")'), 'hello');
  assert.equal(bound('x := base64url.decode("aGVsbG8")'), 'hello');
});

test('hex round-trips', () => {
  assert.equal(bound('x := hex.encode("hello")'), '68656c6c6f');
  assert.equal(bound('x := hex.decode("68656C6C6F")'), 'hello');
  assert.equal(bound('x := hex.decode(hex.encode("héllo"))'), 'héllo');
});

test('corrupt input is a builtin error', () => {
  assert.throws(() => bound('x := base64.decode("!")'), /illegal base64 data/);
  assert.throws(() => bound('x := base64url.decode("!")'), /illegal base64 data/);
  assert.throws(() => bound('x := hex.decode("zz")'), /encoding\/hex: invalid byte/);
  assert.throws(() => bound('x := hex.decode("abc")'), /odd length hex string/);
});
