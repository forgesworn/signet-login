# Changelog

## 0.25.1 (2026-12-18)

### Bug Fixes

- guide browser signer access and detect late extensions (modal)



## 0.25.0 (2026-12-17)

### Features

- scan bunker codes with the ForgeSworn camera worker



## 0.24.1 (2026-12-16)

### Bug Fixes

- keep NIP-07 errors on screen; move to vitest 5 (#100) (modal)



## 0.24.0 (2026-11-28)

### Features

- same-device Amber, Cambium hand-off and Android launch feedback (#93)



## 0.23.2 (2026-11-18)

### Bug Fixes

- fence NIP-46 signing and encryption requests (#88)



## 0.23.1 (2026-11-15)

### Bug Fixes

- use QR 0.2.0 for pairing codes (#85)



## 0.23.0 (2026-11-14)

### Features

- own QR encoder from @forgesworn/qr



## 0.22.0 (2026-10-31)

### Features

- end the login on Cancel and add a password reveal to the paste-a-key screen (#76)



## 0.21.2 (2026-10-30)

### Bug Fixes

- send NIP-55 web sign-in requests in the standard form (#75)



## 0.21.1 (2026-10-21)

### Bug Fixes

- take the new default relay from signet-verify 0.7.4 (#73)



## 0.21.0 (2026-10-20)

### Features

- guard explicit NIP-46 decrypt request publication (#72)
- fence explicit NIP46 decrypt request publication



## 0.20.4 (2026-10-18)

### Bug Fixes

- send connect metadata as the fourth NIP-46 parameter (#68)



## 0.20.3 (2026-10-16)

### Bug Fixes

- support NIP-46 auth_url challenges through onauth (#67)



## 0.20.2 (2026-10-16)

### Bug Fixes

- correct the published docs against the source (#66) (docs)



## 0.20.1 (2026-10-15)

### Bug Fixes

- persist relays a signer moves the session to (#65) (bunker)



## 0.20.0 (2026-10-15)

### Features

- capture NIP-07 provider callables for guarded effects



## Unreleased

### Documentation

- README: `SignetStorage` now lists `required`, `compareAndSetItem`, `getItems` and `setItems`; new `handleRedirectCallback` section with its options, result union and `t-required` shape; typed `createBunkerSigner` and `createBunkerSignerFromNostrConnect` options; a table mapping picker methods to `session.method` and `canSignEvents`; and what `mode: 'redirect'` does to the picker.
- README, `llms.txt` and `AGENTS.md`: the picker reports `session.method: 'bunker'` only after a Signet handoff connects and matches, whereas `handleRedirectCallback` reports it immediately and connects in the background, so consumers should branch on `canSignEvents`.
- README and `llms.txt`: examples now guard `signEvent` on `capabilities.canSignEvents`, the ESM example no longer uses a top-level `return`, and the signet-verify coexistence snippet uses `<script type="module">`.
- `llms.txt` and README link `docs/` and the changelog by absolute URL, because the package ships neither.

### Release verification

- The release gate no longer runs `decented/axenstax`. The release App cannot reach that account, which blocked the App dispatch path from 0.17.4 onwards; the gate now covers the five consumers on forgesworn and TheCryptoDonkey.

## 0.19.1 (2026-10-15)

First npm publication of the 0.19 line; 0.19.0 was tagged but not published.

### Bug Fixes

- the Signet QR/redirect link (`remote-signet`, `local-signet`) now names up to three relays (`relay=` repeated, primary first, deduplicated) and the flow listens on all of them, so one relay the phone cannot reach no longer fails sign-in. Pending records gain an optional `relayUrls`; records without it resume as `[relayUrl]`. (#60)

## 0.18.2 (2026-10-15)

### Signer custody

- Fence provider effects with the caller's native custody boundary and retain
  ownership until pending provider work settles, including cancellation.
- Add `createNip07SignerWithDiscoveryBoundary` so provider metadata is checked
  before entering native authority and captured discovery starts inside it.
- Require `nostr-tools` 2.25.2 or later.

### Release verification

- Allow explicitly identified completed public compatibility runs to satisfy the
  six-consumer release gate, with reviewed workflows, successful started jobs and
  steps, exact candidate metadata and unchanged consumer heads.
- Check the publisher's rebuilt package against the tested candidate's file names
  and bytes, and refuse a release checkout that moved after compatibility.

## 0.18.1 (2026-10-13)

### Bug Fixes

- detect late NIP-07 providers in the open picker (#56)



## 0.18.0 (2026-10-12)

### Features

- add required atomic storage custody

### Bug Fixes

- dispose cancelled and discarded signer operations
- retain custody and cancellation through sign-in handoff



## 0.17.4 (2026-09-28)

### Bug Fixes

- allow bunker metadata and configurable request deadlines



## 0.17.3 (2026-09-25)

### Bug Fixes

- default cross-device relay to nos.lol via signet-verify 0.7.1 (#49)



## 0.17.2 (2026-09-24)

### Documentation

- ship `llms.txt` in the package, an API summary for coding agents
- import `randomBytes` and `verifyLogin` in the README server example


## 0.17.1 (2026-09-21)

### Bug Fixes

- restore bunker sessions with their paired client key (#47)



## 0.17.0 (2026-09-15)

### Features

- add scoped rendezvous provision operation



## 0.16.1 (2026-09-11)

### Bug Fixes

- default to the Signet app's relay, and name a relay refusal (#44) (auth)



## 0.16.0 (2026-09-11)

### Features

- persist, resume and display the cross-device sign-in deadline (#43) (auth)



## 0.15.0 (2026-09-09)

### Features

- accept a NIP-49 ncryptsec on the paste-a-key route



## Unreleased

### Features

- paste a NIP-49 password-protected `ncryptsec` on the private-key route; the password field appears only for an encrypted key, decryption happens in the browser, and neither key nor password is persisted. `createLocalSignerFromNsec(input, password?)` and `isEncryptedNsec()` are exported for headless use.


## 0.14.5 (2026-09-08)

### Bug Fixes

- verify relay auth events locally and stop broadcasting callback params (#24)



## 0.14.4 (2026-09-08)

### Bug Fixes

- receive approval before the Android signer handoff (#40)



## 0.14.3 (2026-07-23)

### Bug Fixes

- set pubkey on bunker sign_event instead of stripping it (signers)



## 0.14.2 (2026-07-10)

### Bug Fixes

- support strict NIP-07 extension login



## 0.14.1 (2026-07-02)

### Bug Fixes

- harden redirect auth and close signer resource leaks



## 0.14.0 (2026-07-02)

### ⚠ BREAKING CHANGES

- **redirect: reject timestamp-less redirect callbacks by default.** Previously, `handleRedirectCallback`/`consumeCallback` accepted signet-app redirect callbacks that omitted the signed event's `t` (created_at) param, silently skipping signature verification and treating the returned `pubkey` as authenticated. That default let an attacker who could reach the callback URL inject an arbitrary `pubkey` as an authenticated session. The secure behaviour is now the default: a callback missing `t` is rejected with `reason: 't-required'`. To restore the old (unverified) behaviour, pass `allowLegacyRedirectWithoutTimestamp: true` to `handleRedirectCallback` (or `allowLegacyMissingTimestamp: true` to `consumeCallback`) explicitly — only do this if you control the signet-app deployment and accept that the pubkey cannot be cryptographically verified.

### Bug Fixes

- **signers:** close the `RobustBunkerClient` (relay pool + subscription) when `getPublicKey()` fails after a NostrConnect pairing, instead of leaking it.
- **modal:** ignore a late `waitForAuthResponse` result after the user cancels or retries, so it can't overwrite a fresh attempt's status. (The underlying relay-subscription leak needs an abort hook added upstream in `signet-verify`.)
- **callback:** derive a safe `postMessage` target origin from the opener instead of defaulting to `'*'`.
- **redirect:** add a missing `catch` on a background `persistSession` call.

## 0.13.3 (2026-07-01)

### Bug Fixes

- cancel abandoned Signet handoffs



## 0.13.2 (2026-06-27)

### Bug Fixes

- harden login auth proof validation



## 0.13.1 (2026-06-21)

### Bug Fixes

- keep device picker order stable, highlight the likely option



## 0.13.0 (2026-06-21)

### Features

- make the device picker platform-aware



## 0.12.1 (2026-06-20)

### Bug Fixes

- unblock release compatibility gate



## 0.12.0 (2026-06-20)

### Features

- expand NIP-46 signer capabilities



## 0.11.1 (2026-06-19)

### Bug Fixes

- add nostrconnect status reference docs



## 0.11.0 (2026-06-19)

### Features

- expose nostrconnect status events



## 0.10.8 (2026-06-17)

### Bug Fixes

- restore bunker sessions with robust nip46 client



## 0.10.7 (2026-06-17)

### Bug Fixes

- make nostrconnect pairing relay-compatible



## 0.10.5 (2026-06-17)

### Bug Fixes

- keep nostrconnect relays separate



## 0.10.4 (2026-06-17)

### Bug Fixes

- make nostrconnect qr easier to scan



## 0.10.3 (2026-06-16)

### Bug Fixes

- persist nostrconnect sessions as bunker reconnects



## 0.10.2 (2026-06-16)

### Changed

- restore Local Signet and Remote Signet as first-class picker method names, while keeping `redirect` and `qr` as backwards-compatible aliases

## 0.10.1 (2026-06-16)

### Features

- add async `SignetStorage` adapter support for login, restore, redirect callbacks, logout, pending redirects, and the persistent NIP-46 client key

### Changed

- remove private research notes from public package docs

## 0.10.0 (2026-06-16)

### Features

- rebrand public docs/metadata around Signet Access
- add configurable picker methods, Advanced grouping, and picker-level `qr` / `nostrconnect` method selection
- emit multi-relay `nostrconnect://` URIs and configurable NIP-46 permissions
- expose headless signer/auth helpers for custom UIs
- add camera QR scanning for `bunker://` pairing codes when browser APIs are available
- add a headless custom-UI example


## 0.9.15 (2026-06-12)

### Bug Fixes

- enlarge sign-in QR to 360px + EC level H for booth scanning



## 0.9.14 (2026-06-10)

### Bug Fixes

- fall back to auth-only session on bunker-connect-timeout



## 0.9.13 (2026-06-07)

### Bug Fixes

- keep same-device signet signer alive



## 0.9.12 (2026-06-07)

### Bug Fixes

- keep same-device Signet login on relay handoff so desktop bunker tabs stay alive


## 0.9.11 (2026-06-07)

### Bug Fixes

- retry transient nip07 sign failures



## 0.9.10 (2026-06-07)

### Bug Fixes

- allow redirect callbacks to wait for bunker



## 0.9.9 (2026-06-07)

### Bug Fixes

- wait for qr bunker signer



## 0.9.8 (2026-06-07)

### Bug Fixes

- preserve qr bunker handoff



## 0.9.6 (2026-06-07)

### Bug Fixes

- keep verify dependency on published release



## 0.9.5 (2026-06-07)

### Bug Fixes

- defer bunker handoff signing readiness



## 0.9.4 (2026-06-07)

### Bug Fixes

- preserve QR bunker handoff



## 0.9.3 (2026-06-07)

### Bug Fixes

- harden modal arrow navigation



## 0.9.2 (2026-06-06)

### Bug Fixes

- track selection index for gamepad Enter (don't rely on activeElement)



## 0.9.1 (2026-06-06)

### Bug Fixes

- gamepad arrow-nav — capture-phase keydown + stopImmediatePropagation



## 0.9.0 (2026-06-06)

### Features

- gamepad-navigable login modal — arrow-key focus + synthetic Enter/Escape bridge



## 0.8.4 (2026-06-06)

### Bug Fixes

- connect the redirect bunker in the background (redirect)



## 0.8.3 (2026-06-06)

### Bug Fixes

- persist the NIP-46 client key so a bound bunker keeps auto-approving (bunker)



## 0.8.2 (2026-06-06)

### Bug Fixes

- time-box the NIP-46 connect so a dead bunker falls back to auth-only (bunker)



## 0.8.1 (2026-06-06)

### Bug Fixes

- surface bunker-upgrade fallbacks + keep the bond on a transient restore failure (login)



## 0.8.0 (2026-06-05)

### Features

- upgrade QR/relay session to a live BunkerSigner via response bunkerUri



## 0.7.2 (2026-06-05)

### Bug Fixes

- reconstruct event with only the tags signet-app actually signs (redirect)



## 0.7.1 (2026-05-15)

### Bug Fixes

- clean exit on Escape / OS back (modal)



## 0.7.0 (2026-05-10)

### Features

- NIP-55 Android sign-in via nostrsigner: redirect (amber)



## 0.6.0 (2026-05-10)

### Features

- add NostrConnect URI (app-initiated NIP-46) sign-in (modal)



## 0.5.0 (2026-05-10)

### Features

- add nsec paste sign-in (in-memory only, never persisted) (modal)



## 0.4.0 (2026-05-10)

### Features

- render real QR for cross-device Signet flow (modal)



## 0.3.0 (2026-05-10)

### Features

- consume bunker= callback param to upgrade ephemeral session (redirect)
- split Sign in with Signet into same-tab redirect + cross-device QR (modal)



## 0.2.0 (2026-05-10)

### Features

- same-tab redirect mode + handleRedirectCallback (login)
