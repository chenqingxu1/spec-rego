# L070-base64-hex

Implements `base64.encode`, `base64.decode`, `base64.is_valid`,
`base64url.encode`, `base64url.encode_no_pad`, `base64url.decode`,
`hex.encode` and `hex.decode` in `src/builtins/base64-hex.js`, plus the
`base64UrlDecode` helper (padded or unpadded input, `null` on corrupt input)
for later leaves.

Semantics follow OPA v1.23.0, i.e. Go's `encoding/base64` and
`encoding/hex`: standard and URL-safe alphabets, padding required for the
padded encodings and forbidden for `encode_no_pad` output, CR/LF ignored by
base64 decoding, strings treated as their UTF-8 bytes, and Go's
corrupt-input error messages (`illegal base64 data at input byte N`,
`encoding/hex: invalid byte: ...`, `encoding/hex: odd length hex string`).
`base64url.decode` accepts both padded and unpadded input.
