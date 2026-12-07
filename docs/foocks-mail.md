# foocks-mail — specification

**foocks-mail** tells people what a foocks key server's journal says
concerns them: the holders of certificates, and the server's admins. It is
a program of its own, beside foocksd, not a part of it.

Status: **draft 0.1, 2026-12-07.** Nothing implemented. References to
"SPEC" are to foocks' SPEC.md.

## 1. Why a program of its own

- foocksd keeps no address, no secret key and no MTA: the server is
  simpler to run, and a server without foocks-mail loses only the notices.
- Mail changes most, with what we meet in practice (SPEC § 8 before
  2026-12-07); it changes here without touching the rules of the server.
- It reads only what any program may read: the journal (`/pks/log`, SPEC
  § 10), the configuration (`/pks/conf`), the statistics (`/pks/stats`)
  and the certificates (HKP). It may run on the server's machine or
  elsewhere.

## 2. Following the journal

- foocks-mail asks `/pks/log?after=N&minlvl=notice` (SPEC § 6.1) and keeps,
  in its state file, the journal's `journal` value and the last sequence
  number it handled.
- First run, or another `journal` value (another journal): it starts from
  `last_seq` and sends nothing for what came before, so that a new state
  file never floods anyone.
- Entries come in order; one is handled once. The state file is written
  after each mail sent, so that a crash sends a mail twice at worst, never
  skips one.
- It **MUST ignore** the events and members it does not know (SPEC § 10.1).

## 3. What is sent, and to whom

| Event (journal) | To | When |
|---|---|---|
| `collision` of two Linked certificates (level `warning`) | admins; holders of both certificates | at once |
| `unlinked`, of a certificate that was Linked | its holder | at once, then `remind_before` its deletion |
| summary | admins | every `report_period` |

- A **holder** is reached at the email addresses of the certificate's live
  user IDs, read from the certificate at the time of sending (HKP
  `op=get`), encrypted to that certificate. Nothing else is looked up.
- The deletion of an Unlinked certificate is due `unlinked_retention`
  (read from `/pks/conf`) after its `unlinked` entry; the reminder is sent
  `remind_before` that date, unless a `linked` entry came in between.
- A certificate that was never Linked gets nothing: nothing shows that the
  addresses it carries belong to whoever sent it (SPEC § 5.2).
- The **summary**: the statistics (`/pks/stats`), and the entries of the
  period at `warning` or above.
- New cases come as new rows here.

## 4. The mails

- Every mail is **signed**, with a signing-only subkey (usage `S`, not
  `C`) whose secret part is in a file named by the configuration, and
  **encrypted** to its recipients: PGP/MIME (RFC 3156).
- A recipient without a usable encryption key gets nothing. Nothing is
  sent where the holder is in doubt.
- Admins are certificates, by fingerprint (encryption needs certificates,
  not addresses).
- At most `rate_recipient` mails a day to one recipient; the others wait
  for the next day, merged into one.
- Handed to the local MTA; SPF, DKIM and DMARC are set up for the sending
  domain.
- The text names certificates by fingerprint and says what happened and
  what the holder can do (revoke an old key, have the certificate
  certified again), with a link to the server's FAQ.

## 5. Configuration

`/etc/foocks-mail/conf.d/`, the syntax of foocks' (SPEC § 11.1):

| Directive | Default | |
|---|---|---|
| `server` | `http://127.0.0.1:11371` | the foocks server followed |
| `admin` | (none) | fingerprints; `+=` adds one |
| `mail_from` | (none: nothing sent) | the From: |
| `mail_sign_key` | (none) | the file of the secret signing subkey |
| `mta` | `/usr/sbin/sendmail -t -oi` | the command mails are handed to |
| `report_period` | `7 days` | between two summaries |
| `remind_before` | `7 days` | the reminder before a deletion |
| `rate_recipient` | `3` | mails a day to one recipient |
| `state` | `/var/lib/foocks-mail/state` | sequence number, pending reminders |

## 6. What it keeps

- Its state file: the journal's identifier, the last sequence number, the
  pending reminders (fingerprint and date). No address: addresses are read
  from the certificate at each sending.
- What it sends goes to syslog (kind, recipient fingerprint), as
  foocks-sync does: no user ID, no address.

## 7. Deployment

A package of its own, `foocks-mail`, that does not need `foocks`: a
systemd service that asks the journal every minute, or a timer.

## 8. Open questions

1. Languages of the mails: English only, or the holder's, guessed from
   what?
2. Collisions with a certificate that is not Linked: journaled at
   `notice`; mail the Linked holder too?
3. Written in C beside foocks (its JSON and HKP code), or as a script
   with the foopgp bash libraries.
4. Its own repository, once there is code.
