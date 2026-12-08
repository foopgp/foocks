# Multi-search: several certificates in one HKP `op=get`

An extension to HKP ([draft-ietf-openpgp-hkp-01]). The draft has no way to
ask for several certificates at once, so a client refreshing fifty of them
makes fifty requests. With this extension it makes one.

This document is enough to implement the extension, as a server or as a
client. It is part of foocks' specification ([SPEC § 6.3](../SPEC.md#63-multi-search)),
and is proposed for the draft. Key words: [RFC 2119].

## 1. Request

```
GET /pks/lookup?op=get&search=0x<id>&search=0x<id>&...[&options=mr]
```

- Each `search` is a long key ID (16 hex digits) or a fingerprint (40 or
  64), written with its `0x`. A short key ID (8) is refused, alone or among
  several: 32 bits collide by design, and the draft forbids it.
- A text search (email address, user ID, eid...) MUST NOT be among several:
  it is the one search that can match thousands of certificates.
- At most 100 searches: the largest round number whose request line fits
  in the 8 KiB that Apache and nginx accept by default, at about 74 bytes
  per v6 fingerprint.
- A single search is unchanged, text included.

## 2. Response

- Every answer to `op=get`, of one search or several, found or not,
  carries the header field

  ```
  X-HKP-Multi-Search: 100
  ```

  naming the limit: a client learns from its first `get`, of any kind,
  whether the server takes several searches, and how many. The proposal
  to the draft names it `HKP-Multi-Search`, without `X-`: the name will
  follow the draft.
- 200: **one** armoured block holding every certificate found, each once,
  however many searches named it. Searches that found nothing are simply
  absent.
- 404: none of the searches found anything.
- 400: several searches, one of which is not a `0x` long key ID or
  fingerprint; or a short key ID.
- 413: more searches than the limit.

## 3. Client

- A client MUST NOT send more than one `search` to a server from which it
  has not received the header field, nor more than the number it states.
- Without the header field, the server does not know the extension: it
  answered one of the searches only, the first or the last depending on
  the implementation. Ask for the others one at a time.
- Neither the number of certificates in an answer nor its status says
  whether the server supports the extension: a server that does may hold
  only one of the keys asked for, and one key ID may match two
  certificates.
- Mixing the certificates it needs among others lets a client refresh
  without telling the server which ones matter to it.

## 4. Implementations

- foocks (C), the server of this specification.
- onak-foopgp (C), the onak of keys.foopgp.org until foocks replaces it.
- foodjis for Android (Kotlin), a client: it refreshes the certificates it
  holds in batches of ten to a hundred, within the limit the server states,
  those that are due mixed with others.

[draft-ietf-openpgp-hkp-01]: https://datatracker.ietf.org/doc/html/draft-ietf-openpgp-hkp-01
[RFC 2119]: https://www.rfc-editor.org/rfc/rfc2119
