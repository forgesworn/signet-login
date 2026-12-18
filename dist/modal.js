/**
 * The login modal — picker → method-specific UI → resolved session.
 *
 * Mirrors signet-verify's <dialog>-based pattern: native focus trap,
 * top-layer placement, theme-aware colours, no third-party UI deps.
 */
import { DEFAULTS } from './types.js';
import { hasNip07, createNip07Signer, createBunkerSigner, createBunkerSignerFromNostrConnect, buildNostrConnectUri, EphemeralSigner, createLocalSignerFromNsec, isEncryptedNsec } from './signers.js';
import { isAndroid, startAmberSignIn } from './amber.js';
import { isMobile } from './platform.js';
import { loadOrCreatePersistentClientSkFromStorage, savePendingRelayAuth, loadPendingRelayAuth, clearPendingRelayAuth } from './storage.js';
import { assertValidLoginAuthEvent } from './verify.js';
import { remainingSeconds, formatRemaining } from './countdown.js';
import { buildAuthRelayList, waitForAuthResponseOnRelays } from './relay-wait.js';
import { schnorr } from '@noble/curves/secp256k1.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { drawCanvas, encode } from '@forgesworn/qr';
import { start } from '@forgesworn/qr/camera';
const QR_BUNKER_CONNECT_TIMEOUT_MS = 8000;
// "Another device" (remote-signet) sits above "this device" (local-signet) on
// every platform — a stable order avoids the disorienting switch. The platform
// only changes which option is highlighted (see renderPicker).
const DEFAULT_PICKER_METHODS = ['nip07', 'amber', 'remote-signet', 'local-signet', 'bunker', 'nostrconnect', 'nsec'];
const ALL_PICKER_METHODS = [...DEFAULT_PICKER_METHODS, 'redirect', 'qr', 'cambium'];
const DEFAULT_ADVANCED_METHODS = ['bunker', 'nostrconnect', 'nsec'];
const DEFAULT_NOSTR_CONNECT_PERMS = ['sign_event', 'nip44_encrypt', 'nip44_decrypt'];
const LOGIN_EVENT_KIND = 21236;
const LARGE_QR_SIZE_PX = 360;
function escapeHtml(str) {
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
function generateChallenge() {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}
/** Draws `text` as a QR code on `canvas`; returns false when it cannot (too long, no 2D context). */
function renderQr(canvas, text, options) {
    try {
        drawCanvas(canvas, encode(text, { ecc: options.ecc }), options);
        return true;
    }
    catch {
        return false;
    }
}
function keepQrCanvasResponsive(canvas, sizePx = LARGE_QR_SIZE_PX) {
    // Pin the CSS width and reset height so max-width scaling on narrow phones
    // preserves the square QR aspect ratio.
    canvas.style.width = `${sizePx}px`;
    canvas.style.height = 'auto';
    canvas.style.maxWidth = '100%';
}
function isDarkMode(theme) {
    if (theme === 'dark')
        return true;
    if (theme === 'light')
        return false;
    return typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: dark)').matches;
}
function androidLaunchFeedback(status, label, waiting) {
    let timer;
    const clear = () => {
        if (timer !== undefined)
            window.clearTimeout(timer);
        timer = undefined;
    };
    const leftPage = () => {
        if (timer === undefined || document.visibilityState !== 'hidden')
            return;
        clear();
        status.textContent = waiting;
    };
    document.addEventListener('visibilitychange', leftPage);
    return {
        opening() {
            clear();
            status.textContent = `Opening ${label}…`;
            timer = window.setTimeout(() => {
                if (document.visibilityState === 'hidden') {
                    leftPage();
                    return;
                }
                status.textContent = `If ${label} didn’t open, check that it’s installed in this Android profile and try again.`;
            }, 1800);
        },
        stop() {
            clear();
            document.removeEventListener('visibilitychange', leftPage);
        },
    };
}
function buildModalShell(theme) {
    const style = document.createElement('style');
    style.textContent = `
    #signet-login-dialog::backdrop { background: rgba(0,0,0,0.7); }
    #signet-login-dialog[open] { display: flex; flex-direction: column; }
    #signet-login-dialog .signet-login-screen { min-height: 0; overflow: auto; overscroll-behavior: contain; }
    #signet-login-dialog [data-action="close"] { order: -1; align-self: flex-end; flex: none; }
  `;
    document.head.appendChild(style);
    const dark = isDarkMode(theme);
    const bg = dark ? '#1a1a2e' : '#ffffff';
    const fg = dark ? '#e0e0e0' : '#1a1a2e';
    const dialog = document.createElement('dialog');
    dialog.id = 'signet-login-dialog';
    dialog.setAttribute('aria-label', 'Sign in');
    dialog.style.cssText = `border:none;border-radius:16px;padding:32px;max-width:460px;max-height:calc(100dvh - 32px);overflow:hidden;width:90%;text-align:center;box-shadow:0 20px 60px rgba(0,0,0,0.3);background:${bg};color:${fg};font-family:system-ui,-apple-system,sans-serif;box-sizing:border-box;`;
    const screen = document.createElement('div');
    screen.className = 'signet-login-screen';
    dialog.appendChild(screen);
    document.body.appendChild(dialog);
    dialog.showModal();
    const closeButton = document.createElement('button');
    closeButton.type = 'button';
    closeButton.dataset.action = 'close';
    closeButton.setAttribute('aria-label', 'Close sign-in');
    closeButton.textContent = '×';
    closeButton.style.cssText = `${buttonStyle(dark)}width:auto;padding:8px 16px;`;
    dialog.appendChild(closeButton);
    // Gamepad navigation. A booth/kiosk drives this modal with a gamepad, whose
    // host game dispatches *synthetic* Arrow / Enter / Escape KeyboardEvents on
    // `window` (isTrusted=false). Native <dialog> only moves focus with Tab, and
    // synthetic Enter/Escape don't trigger native button activation or the
    // dialog's cancel — so bridge them here. Real keyboard events (isTrusted)
    // keep their native behaviour; we only fully drive the synthetic ones. Works
    // across every screen because it queries the live buttons each keypress.
    const visibleButtons = () => Array.from(dialog.querySelectorAll('button'))
        .filter((b) => {
        if (b.disabled || !b.isConnected)
            return false;
        // A button inside a hidden row (the encrypted-key password reveal
        // before a ncryptsec is pasted) is not on screen either; its own
        // computed display does not say so.
        if (b.closest('[hidden],details:not([open])'))
            return false;
        const css = window.getComputedStyle(b);
        return css.display !== 'none' && css.visibility !== 'hidden';
    });
    const focusedButton = () => document.activeElement instanceof HTMLButtonElement && dialog.contains(document.activeElement)
        ? document.activeElement
        : null;
    // Tracked cursor. We click THIS index on Enter rather than
    // document.activeElement, because a host page's own menu-nav (still mounted
    // behind the dialog) can clear/move DOM focus between keypresses — which made
    // "A = select the highlighted item" click the wrong (first) button. Tracking
    // the index ourselves makes selection reliable regardless of the host.
    let selIndex = 0;
    const showSel = () => {
        const btns = visibleButtons();
        if (btns.length === 0)
            return;
        selIndex = Math.min(Math.max(selIndex, 0), btns.length - 1);
        btns[selIndex].focus({ preventScroll: true });
    };
    const keyNav = (e) => {
        if (!dialog.isConnected || !dialog.open)
            return;
        const tgt = e.target;
        if (tgt && (tgt.tagName === 'INPUT' || tgt.tagName === 'TEXTAREA') && e.isTrusted)
            return; // real typing owns its keys
        const btns = visibleButtons();
        if (btns.length === 0)
            return;
        const key = e.key || e.code;
        const code = e.code || e.key;
        const dir = key === 'ArrowDown' || code === 'ArrowDown' || key === 'ArrowRight' || code === 'ArrowRight' ? 1
            : key === 'ArrowUp' || code === 'ArrowUp' || key === 'ArrowLeft' || code === 'ArrowLeft' ? -1 : 0;
        if (dir) {
            // The modal owns nav while open — stop the host page's listeners from
            // also grabbing the key and stealing focus.
            e.preventDefault();
            e.stopImmediatePropagation();
            // Re-sync to live DOM focus if the host moved it, else step our index.
            const fb = focusedButton();
            const fi = fb ? btns.indexOf(fb) : -1;
            selIndex = ((fi >= 0 ? fi : selIndex) + dir + btns.length) % btns.length;
            btns[selIndex].focus();
            return;
        }
        // Real keyboard (isTrusted): let native Enter/Escape stand AND keep
        // propagating so the focused button's native activation fires. We only
        // fully drive the SYNTHETIC events a gamepad host dispatches on window.
        if (e.isTrusted)
            return;
        if (e.key === 'Enter' || e.key === ' ' || e.code === 'Space' || e.code === 'Enter') {
            e.preventDefault();
            e.stopImmediatePropagation();
            btns[Math.min(Math.max(selIndex, 0), btns.length - 1)].click(); // tracked cursor, not activeElement
        }
        else if (e.key === 'Escape' || e.code === 'Escape') {
            e.preventDefault();
            e.stopImmediatePropagation();
            // Prefer Back (sub-screen → picker); fall back to Cancel.
            (dialog.querySelector('[data-action="back"]')
                ?? dialog.querySelector('[data-action="cancel"],[data-choice="cancel"]')
                ?? closeButton).click();
        }
    };
    // Capture phase: run BEFORE the host page's bubble-phase window keydown
    // handlers, so stopImmediatePropagation above actually pre-empts them.
    window.addEventListener('keydown', keyNav, true);
    // A new screen starts at the first button. A picker availability update can
    // restore its focused choice before this callback; keep that selection even
    // when a newly available method changes its index. Ignore status-text updates.
    const mo = new MutationObserver(() => {
        const focused = focusedButton();
        selIndex = focused ? visibleButtons().indexOf(focused) : 0;
        showSel();
    });
    mo.observe(screen, { childList: true });
    return {
        dialog,
        screen,
        style,
        cleanupNav: () => { window.removeEventListener('keydown', keyNav, true); mo.disconnect(); },
    };
}
function tearDown(refs) {
    refs.cleanupNav?.();
    try {
        refs.dialog.close();
    }
    catch { /* ignore */ }
    refs.dialog.remove();
    refs.style.remove();
}
function createFlowCancellation(refs, aborted) {
    const controller = new AbortController();
    let resolve;
    const promise = new Promise(yes => { resolve = yes; });
    const cancel = () => { controller.abort(); resolve(null); };
    const click = (event) => {
        const target = event.target;
        if (target instanceof Element && target.closest('[data-action="back"],[data-action="cancel"]'))
            cancel();
    };
    refs.dialog.addEventListener('click', click);
    refs.dialog.addEventListener('cancel', cancel);
    void aborted.then(cancel);
    return { promise, signal: controller.signal, get cancelled() { return controller.signal.aborted; }, cleanup() {
            refs.dialog.removeEventListener('click', click);
            refs.dialog.removeEventListener('cancel', cancel);
        } };
}
async function closeCancelledSigner(signer) {
    try {
        await signer.close();
    }
    catch { /* Revocation cannot be waived. */ }
    const key = signer.clientSecretKey;
    key?.fill(0);
}
async function requestBunkerLoginProof(signer, opts, cancellation) {
    try {
        if (!cancellation.cancelled) {
            const proof = await Promise.race([signer.signEvent({
                    kind: LOGIN_EVENT_KIND,
                    content: '',
                    tags: [['challenge', opts.challenge], ['origin', opts.origin], ['app', opts.appName], ['alt', `Sign in to ${opts.appName}`]],
                }), cancellation.promise]);
            if (proof && !cancellation.cancelled)
                return assertValidLoginAuthEvent(proof, {
                    expectedChallenge: opts.challenge,
                    expectedOrigin: opts.origin,
                    expectedAppName: opts.appName,
                    expectedPubkey: signer.pubkey,
                });
        }
    }
    catch (error) {
        await closeCancelledSigner(signer);
        if (cancellation.cancelled)
            return null;
        throw error;
    }
    await closeCancelledSigner(signer);
    return null;
}
function createBackNavigationCancel() {
    let settled = false;
    let resolveCancel;
    const promise = new Promise(resolve => { resolveCancel = resolve; });
    const cleanup = () => {
        window.removeEventListener('pageshow', onPageShow);
    };
    const cancel = () => {
        if (settled)
            return;
        settled = true;
        cleanup();
        resolveCancel(null);
    };
    const onPageShow = (event) => {
        if (event.persisted)
            cancel();
    };
    window.addEventListener('pageshow', onPageShow);
    return { promise, cleanup };
}
function buttonStyle(dark, primary = false) {
    if (primary) {
        return 'background:#2c3e8f;color:white;border:0;padding:12px 16px;border-radius:8px;cursor:pointer;font-size:0.95rem;width:100%;margin-bottom:8px;text-align:left;display:flex;align-items:center;gap:12px;';
    }
    const border = dark ? '#3a3a4e' : '#d0d0d0';
    const fg = dark ? '#e0e0e0' : '#1a1a2e';
    return `background:transparent;color:${fg};border:1px solid ${border};padding:12px 16px;border-radius:8px;cursor:pointer;font-size:0.95rem;width:100%;margin-bottom:8px;text-align:left;display:flex;align-items:center;gap:12px;`;
}
/**
 * NIP-46 auth challenge from a pasted bunker: try a new tab, and always leave a
 * link in the status line, since a tab opened after an async step is usually
 * blocked. Built with DOM nodes; the URL has already been checked as http(s).
 */
function showAuthChallenge(status, url) {
    try {
        window.open(url, '_blank', 'noopener,noreferrer');
    }
    catch { /* blocked */ }
    if (!status)
        return;
    const link = document.createElement('a');
    link.href = url;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.textContent = 'open the approval page';
    status.replaceChildren('Your signer needs approval: ', link, '. Waiting…');
    status.style.color = '';
}
function canUseCameraQrScanner() {
    return typeof navigator !== 'undefined'
        && !!navigator.mediaDevices
        && typeof navigator.mediaDevices.getUserMedia === 'function'
        && typeof document !== 'undefined';
}
function isAcceptedPairingQr(value, acceptedPrefixes) {
    const lower = value.trim().toLowerCase();
    return acceptedPrefixes.some(prefix => lower.startsWith(prefix));
}
async function startCameraQrScanner(input) {
    const { container, status, acceptedPrefixes, onValue } = input;
    if (!canUseCameraQrScanner())
        throw new Error('camera-unavailable');
    let stopped = false;
    let camera;
    const video = document.createElement('video');
    const stopBtn = document.createElement('button');
    video.muted = true;
    video.playsInline = true;
    video.style.cssText = 'display:block;width:100%;max-height:240px;object-fit:cover;border-radius:8px;background:#000;margin:0 0 8px;';
    stopBtn.type = 'button';
    stopBtn.dataset.action = 'stop-scan';
    stopBtn.textContent = 'Stop scan';
    stopBtn.style.cssText = 'display:block;margin:0 auto 8px;background:transparent;border:1px solid currentColor;border-radius:8px;padding:8px 12px;cursor:pointer;color:inherit;';
    const stop = () => {
        if (stopped)
            return;
        stopped = true;
        camera?.stop();
        container.hidden = true;
        container.replaceChildren();
    };
    stopBtn.addEventListener('click', () => {
        stop();
        if (status) {
            status.textContent = 'QR scan stopped.';
            status.style.color = '';
        }
    });
    container.hidden = false;
    container.replaceChildren(video, stopBtn);
    if (status) {
        status.textContent = 'Point your camera at a QR code...';
        status.style.color = '';
    }
    camera = start(video, text => {
        const scanned = text.trim();
        if (!scanned)
            return;
        if (!isAcceptedPairingQr(scanned, acceptedPrefixes)) {
            if (status) {
                status.textContent = 'That QR is not a supported pairing URI.';
                status.style.color = '#d04848';
            }
            return;
        }
        stop();
        onValue(scanned);
        if (status) {
            status.textContent = 'QR code scanned.';
            status.style.color = '';
        }
    }, {
        wasm: typeof __SIGNET_QR_WASM__ === 'string'
            ? Uint8Array.from(atob(__SIGNET_QR_WASM__), c => c.charCodeAt(0))
            : undefined,
        onError: () => {
            stop();
            if (status) {
                status.textContent = 'Camera unavailable. Paste the pairing URI instead.';
                status.style.color = '#d04848';
            }
        },
    });
    return { stop };
}
// ── Picker ────────────────────────────────────────────────────────────────────
// Titles below are the desktop/unknown presentation. On a phone, the remote
// option is reworded to "Use another device" (see resolveMethodMeta).
const METHOD_META = {
    nip07: { icon: '🌐', title: 'Browser extension', hint: 'Bark, Alby, nos2x' },
    amber: { icon: '🤖', title: 'Android signer app', hint: 'Cambium, Amber or any NIP-55 signer' },
    cambium: { icon: '🔑', title: 'Cambium', hint: 'Open Cambium on this device' },
    'local-signet': { icon: '🪪', title: 'Use this device', hint: 'Open Signet here' },
    'remote-signet': { icon: '📱', title: 'Use your phone', hint: 'Scan with Signet' },
    redirect: { icon: '🪪', title: 'Use this device', hint: 'Open Signet here' },
    qr: { icon: '📱', title: 'Use your phone', hint: 'Scan with Signet' },
    bunker: { icon: '🔑', title: 'Paste bunker URI', hint: 'For NIP-46 power users' },
    nostrconnect: { icon: '📡', title: 'Connect a Nostr signer', hint: 'Scan with nsec.app, Amber, Keychat...' },
    nsec: { icon: '⚠️', title: 'Paste private key', hint: 'nsec or password-protected ncryptsec. In-memory only - risky, last resort' },
};
/**
 * Resolve a method's display metadata for the current platform. On a phone the
 * remote-Signet option points at "another device" rather than "your phone",
 * since the phone is the device the user is already holding.
 */
function resolveMethodMeta(method, opts) {
    const base = METHOD_META[method];
    if (opts.amberNostrConnect && method === 'nostrconnect') {
        return { ...base, title: 'Amber', hint: 'Open Amber on this device' };
    }
    if (opts.amberNostrConnect && method === 'amber') {
        return { ...base, hint: 'Use any compatible signer on this device' };
    }
    if (opts.mobile && pickerMethodKey(method) === 'remote-signet') {
        return { ...base, title: 'Use another device' };
    }
    return base;
}
/**
 * The Signet option the user most likely wants, given their platform: on a phone
 * the signer is on "this device" (local), on a desktop it is "your phone"
 * (remote). The picker highlights this option without reordering anything.
 */
function likelySignetKey(mobile) {
    return mobile ? 'local-signet' : 'remote-signet';
}
function pickerMethodKey(method) {
    if (method === 'local-signet' || method === 'redirect')
        return 'local-signet';
    if (method === 'remote-signet' || method === 'qr')
        return 'remote-signet';
    return method;
}
function routePickerChoice(choice) {
    if (choice === 'local-signet')
        return 'redirect';
    if (choice === 'remote-signet')
        return 'qr';
    return choice;
}
const siteRuleHelp = 'In Bark, open Signing Policies → Site rules and choose Ask for this site.';
function isMethodAvailable(method) {
    if (method === 'nip07')
        return hasNip07() && typeof window.nostr?.getPublicKey === 'function';
    if (method === 'amber' || method === 'cambium')
        return isAndroid();
    return true;
}
function methodButtonHtml(method, dark, muted, primary, opts) {
    const meta = resolveMethodMeta(method, opts);
    const primaryAttr = primary ? ' data-primary="true"' : '';
    return `<button data-choice="${method}"${primaryAttr} style="${buttonStyle(dark, primary)}"><span style="font-size:1.2rem;">${meta.icon}</span><span><strong>${meta.title}</strong><br><span style="font-size:0.8rem;color:${primary ? 'rgba(255,255,255,0.8)' : muted};">${meta.hint}</span></span></button>`;
}
function renderPicker(refs, opts, aborted) {
    const dark = isDarkMode(opts.theme);
    const muted = dark ? '#888' : '#666';
    const mobile = opts.mobile;
    return new Promise(resolve => {
        let cleanup = () => { };
        const finish = (choice) => { cleanup(); resolve(choice); };
        let advancedOpen = false;
        let availableMethods = opts.methods.filter(isMethodAvailable);
        const advancedSet = new Set(opts.advancedMethods.map(pickerMethodKey));
        if (opts.amberNostrConnect)
            advancedSet.delete('nostrconnect');
        // Highlight the platform-likely Signet option wherever it is shown; fall back
        // to the first method when neither Signet option is available in that group.
        const highlightKey = likelySignetKey(mobile);
        const attachChoiceHandlers = () => {
            refs.dialog.querySelectorAll('button[data-choice]').forEach(btn => {
                btn.addEventListener('click', () => {
                    const choice = btn.dataset.choice;
                    finish(choice);
                });
            });
            refs.dialog.querySelector('[data-action="advanced"]')?.addEventListener('click', () => {
                advancedOpen = true;
                paint();
            });
        };
        const paint = () => {
            const focused = document.activeElement instanceof HTMLButtonElement && refs.dialog.contains(document.activeElement)
                ? document.activeElement : null;
            const primaryMethods = availableMethods.filter(method => !advancedSet.has(pickerMethodKey(method)));
            const advancedMethods = availableMethods.filter(method => advancedSet.has(pickerMethodKey(method)));
            const primaryHasHighlight = primaryMethods.some(method => pickerMethodKey(method) === highlightKey);
            const advancedHasHighlight = advancedMethods.some(method => pickerMethodKey(method) === highlightKey);
            advancedOpen || (advancedOpen = primaryMethods.length === 0);
            const showAdvanced = advancedOpen;
            const primaryHtml = primaryMethods
                .map((method, index) => methodButtonHtml(method, dark, muted, primaryHasHighlight ? pickerMethodKey(method) === highlightKey : index === 0, opts))
                .join('');
            const advancedHtml = showAdvanced
                ? advancedMethods
                    .map((method, index) => methodButtonHtml(method, dark, muted, primaryMethods.length === 0 && (advancedHasHighlight ? pickerMethodKey(method) === highlightKey : index === 0), opts))
                    .join('')
                : '';
            const advancedToggle = advancedMethods.length > 0 && !showAdvanced
                ? `<button data-action="advanced" style="${buttonStyle(dark)}justify-content:center;text-align:center;">Advanced</button>`
                : '';
            const missingExtension = opts.methods.includes('nip07') && !availableMethods.includes('nip07');
            const empty = availableMethods.length === 0 && !missingExtension
                ? `<p style="margin:0 0 12px;color:${muted};font-size:0.85rem;">No configured sign-in methods are available on this device.</p>`
                : '';
            const extensionHelp = missingExtension ? `
        <details${availableMethods.length === 0 ? ' open' : ''} style="margin:8px 0;font-size:0.9rem;line-height:1.5;text-align:left;">
          <summary style="cursor:pointer;">Browser extension missing?</summary>
          <p style="margin:8px 0;">Open your signer from the browser toolbar and allow access to this site. In Bark, choose <strong>Enable</strong> if shown.</p>
          <p style="margin:8px 0;">Using Privacy mode? ${siteRuleHelp}</p>
          <p style="margin:8px 0 0;">Keep this window open. Choose <strong>Browser extension</strong> when it appears.</p>
        </details>` : '';
            refs.screen.innerHTML = `
        <h2 style="margin:0 0 8px;font-size:1.3rem;">Sign in to ${escapeHtml(opts.appName)}</h2>
        <p style="margin:0 0 24px;color:${muted};font-size:0.9rem;">Choose how you want to sign in. Your keys never leave your control.</p>
        <div style="display:flex;flex-direction:column;">
          ${empty}
          ${primaryHtml}
          ${advancedToggle}
          ${advancedHtml}
          ${extensionHelp}
        </div>
        <button data-choice="cancel" style="background:transparent;color:${dark ? '#e0e0e0' : '#1a1a2e'};border:1px solid ${dark ? '#3a3a4e' : '#d0d0d0'};border-radius:8px;padding:12px;cursor:pointer;font-size:0.95rem;width:100%;margin-top:12px;text-align:center;">Cancel</button>
      `;
            attachChoiceHandlers();
            if (focused) {
                const replacement = Array.from(refs.dialog.querySelectorAll('button')).find(button => focused.dataset.choice ? button.dataset.choice === focused.dataset.choice
                    : button.dataset.action === focused.dataset.action);
                replacement?.focus();
            }
        };
        paint();
        let interval;
        const refresh = () => {
            const next = opts.methods.filter(isMethodAvailable);
            if (next.length === availableMethods.length && next.every((method, index) => method === availableMethods[index]))
                return;
            if (next.includes('nip07') && advancedSet.has('nip07') && refs.screen.querySelector('details[open]')) {
                advancedOpen = true;
            }
            availableMethods = next;
            paint();
        };
        const cancel = () => finish('cancel');
        cleanup = () => {
            if (interval !== undefined)
                window.clearInterval(interval);
            window.removeEventListener('focus', refresh);
            document.removeEventListener('visibilitychange', refresh);
            refs.dialog.removeEventListener('cancel', cancel);
        };
        refs.dialog.addEventListener('cancel', cancel);
        void aborted.then(cancel);
        if (opts.methods.includes('nip07')) {
            // NIP-07 has no standard provider-ready event. Check only while choosing;
            // detecting availability must never request a key or signature.
            interval = window.setInterval(refresh, 250);
            window.addEventListener('focus', refresh);
            document.addEventListener('visibilitychange', refresh);
        }
    });
}
async function waitForNip07Operation(operation, cancelled, timeoutMs, phase) {
    let timeoutId;
    const timedOut = new Promise((_, reject) => {
        timeoutId = window.setTimeout(() => {
            const seconds = Math.round(timeoutMs / 1000);
            const detail = phase === 'get-public-key'
                ? 'browser extension did not return a public key'
                : 'browser extension did not return a signed login event';
            reject(new Error(`nip07-${phase}-timeout: ${detail} within ${seconds}s`));
        }, timeoutMs);
    });
    try {
        return await Promise.race([operation, cancelled, timedOut]);
    }
    finally {
        if (timeoutId !== undefined)
            window.clearTimeout(timeoutId);
    }
}
/**
 * Render a "waiting for browser extension" UI with a working cancel button
 * and an elapsed-time ticker. NIP-07 calls (`getPublicKey`, `signEvent`) have
 * no native cancellation — bark / Alby / nsec.app etc. can take 4-30s to
 * respond on cold start (service worker spawn + relay handshake). Without
 * this UI the user sees the picker frozen and the picker's Cancel button is
 * already-resolved, so they appear stuck. Replacing the picker DOM with a
 * dedicated wait screen restores a real Cancel.
 */
async function runNip07Flow(refs, opts, aborted) {
    const dark = isDarkMode(opts.theme);
    const fg = dark ? '#e0e0e0' : '#1a1a2e';
    refs.screen.innerHTML = `
    <h2 style="margin:0 0 8px;font-size:1.2rem;">Waiting for your extension</h2>
    <p style="margin:0 0 20px;font-size:0.9rem;line-height:1.5;">Check the site address in your extension. You may be asked to share your public key and then sign in. In Bark, <strong>Allow Once</strong> approves one request. <strong>Trust Site</strong> also allows future requests, including signing and decryption.</p>
    <div style="display:flex;align-items:center;justify-content:center;gap:14px;margin:0 0 24px;color:${fg};">
      <div id="signet-login-nip07-spinner" style="width:28px;height:28px;border:3px solid ${dark ? '#3a3a4e' : '#d0d0d0'};border-top-color:#5b6dff;border-radius:50%;animation:signet-login-spin 0.9s linear infinite;"></div>
      <span id="signet-login-nip07-elapsed" style="font-variant-numeric:tabular-nums;font-size:0.95rem;">Connecting…</span>
    </div>
    <div style="display:flex;gap:8px;justify-content:space-between;">
      <button data-action="back" style="${buttonStyle(dark)}width:auto;flex:0 0 auto;padding:8px 16px;">← Back</button>
      <button data-action="cancel" style="${buttonStyle(dark)}width:auto;flex:0 0 auto;padding:8px 16px;">Cancel</button>
    </div>
    <style>@keyframes signet-login-spin{to{transform:rotate(360deg)}}</style>
  `;
    const elapsedEl = refs.dialog.querySelector('#signet-login-nip07-elapsed');
    let elapsed = 0;
    let waitStage = 'your extension';
    const ticker = window.setInterval(() => {
        elapsed += 1;
        if (elapsedEl)
            elapsedEl.textContent = `Waiting for ${waitStage} (${elapsed}s)…`;
    }, 1000);
    // The cancel signal — resolves when the user clicks Cancel/Back. Used to
    // race the NIP-07 calls so the modal can dismiss promptly instead of
    // hanging on the unresolvable extension promise. (We can't truly abort
    // the NIP-07 promise since it has no abort signal, but we stop waiting
    // for it and let it resolve into the void.)
    const buttonCancelled = new Promise(resolve => {
        refs.dialog.querySelector('[data-action="back"]')?.addEventListener('click', () => resolve(null));
        refs.dialog.querySelector('[data-action="cancel"]')?.addEventListener('click', () => resolve(null));
    });
    const cancelled = Promise.race([buttonCancelled, aborted]);
    let revoked = false, ended = false, handedOff = false;
    let acquired;
    let closing;
    const close = (signer) => closing ?? (closing = signer.close().catch(() => { }));
    void cancelled.then(() => { revoked = true; });
    try {
        // Race each NIP-07 phase against cancellation and the caller-configured
        // timeout. NIP-07 has no abort signal, but this keeps a provider that
        // never settles from trapping the modal forever.
        const acquisition = createNip07Signer();
        void acquisition.then(signer => { if (revoked || ended)
            return close(signer); }).catch(() => { });
        const signer = await waitForNip07Operation(acquisition, cancelled, opts.timeout, 'get-public-key');
        if (!signer)
            return null;
        acquired = signer;
        if (revoked)
            return null;
        elapsed = 0;
        waitStage = 'signature approval';
        if (elapsedEl)
            elapsedEl.textContent = 'Waiting for signature approval…';
        const authEvent = await waitForNip07Operation(signer.signEvent({
            kind: 21236,
            content: '',
            tags: [
                ['challenge', opts.challenge],
                ['origin', opts.origin],
                ['app', opts.appName],
            ],
        }), cancelled, opts.timeout, 'sign-event');
        if (!authEvent || revoked)
            return null;
        assertValidLoginAuthEvent(authEvent, {
            expectedChallenge: opts.challenge,
            expectedOrigin: opts.origin,
            expectedAppName: opts.appName,
            expectedPubkey: signer.pubkey,
        });
        handedOff = true;
        return { pubkey: signer.pubkey, signer, authEvent };
    }
    catch (err) {
        // Stop the elapsed-time ticker first, or its next tick overwrites the error.
        window.clearInterval(ticker);
        const message = err instanceof Error ? err.message : String(err);
        refs.screen.querySelector('#signet-login-nip07-spinner')?.remove();
        refs.screen.querySelector('h2').textContent = 'Sign-in did not complete';
        const hint = refs.screen.querySelector('p');
        hint.textContent = 'Check your extension and site permissions before trying again.';
        if (message === 'Request denied by policy.') {
            // Leave time to review the rule. Never retry signing on a settings change.
            hint.textContent = siteRuleHelp;
            if (elapsedEl)
                elapsedEl.textContent = 'Your extension blocked this request. Go back to try again.';
            await cancelled;
            return null;
        }
        if (message === 'Request denied by user.')
            hint.textContent = 'You can try again when you’re ready.';
        if (elapsedEl) {
            elapsedEl.textContent = `✗ ${message}`;
            elapsedEl.style.color = '#d04848';
        }
        // Keep the modal up so user sees the error; resolve null after a beat
        // so the cancel button can take them back.
        await Promise.race([new Promise(r => setTimeout(r, 2500)), cancelled]);
        return null;
    }
    finally {
        ended = true;
        window.clearInterval(ticker);
        if (!handedOff && acquired)
            await close(acquired);
    }
}
async function runRedirectFlow(refs, opts, flowOpts = {}) {
    const dark = isDarkMode(opts.theme);
    const muted = dark ? '#888' : '#666';
    const sameDevice = flowOpts.sameDevice === true;
    let cancelled = false;
    void flowOpts.cancelled?.then(() => { cancelled = true; });
    // Resume an in-flight sign-in rather than starting a second one: the response
    // may already be on the relay, addressed to the key that sign-in minted.
    // A consumer-supplied challenge must match — their server is bound to it. An
    // SDK-generated one is fresh on every login() call, so any live record for
    // this origin is ours to pick up, adopting its challenge.
    const resumed = await loadPendingRelayAuth(opts.storage);
    if (cancelled) {
        await clearPendingRelayAuth(opts.storage, resumed);
        return null;
    }
    if (opts.storage?.required && resumed && (resumed.origin !== opts.origin ||
        resumed.appName !== opts.appName || resumed.relayUrl !== opts.relayUrl ||
        (opts.challengeFromConsumer && resumed.challenge !== opts.challenge))) {
        throw new Error('required-storage-pending-relay-binding-mismatch');
    }
    const reusable = resumed && resumed.origin === opts.origin &&
        (!opts.challengeFromConsumer || resumed.challenge === opts.challenge)
        ? resumed
        : null;
    const challenge = reusable ? reusable.challenge : opts.challenge;
    const sessionPrivKey = reusable ? hexToBytes(reusable.sessionSkHex) : schnorr.utils.randomSecretKey();
    const sessionPubkey = bytesToHex(schnorr.getPublicKey(sessionPrivKey));
    // THE anchor. It is also the `t=` the signer enforces its five-minute window
    // against, so the consumer's wait and the signer's check measure one clock —
    // and on resume the link and QR rebuild the identical request.
    const issuedAt = reusable ? reusable.issuedAt : Math.floor(Date.now() / 1000);
    // The relays the link names and the wait listens on, primary first. A resumed
    // request rebuilds the identical set from its record (a record written before
    // multi-relay links has only `relayUrl`); a fresh one takes the configured set.
    const authRelays = reusable
        ? (reusable.relayUrls?.length ? reusable.relayUrls : [reusable.relayUrl])
        : buildAuthRelayList(opts.relayUrl, opts.relayUrls);
    const pendingRecord = reusable ?? {
        challenge,
        origin: opts.origin,
        appName: opts.appName,
        relayUrl: opts.relayUrl,
        relayUrls: authRelays,
        sessionSkHex: bytesToHex(sessionPrivKey),
        issuedAt,
    };
    if (!reusable) {
        try {
            await savePendingRelayAuth(pendingRecord, opts.storage);
        }
        catch (error) {
            sessionPrivKey.fill(0);
            throw error;
        }
    }
    if (cancelled) {
        try {
            await clearPendingRelayAuth(opts.storage, pendingRecord);
            return null;
        }
        finally {
            sessionPrivKey.fill(0);
        }
    }
    // `relay` repeats once per relay, primary first (an object literal cannot
    // repeat a key). Builds that read only the first `relay` keep working.
    const params = new URLSearchParams({
        auth: '1',
        challenge,
        origin: opts.origin,
        name: opts.appName,
        callback: opts.redirectCallback ?? `${opts.origin}/`,
        t: String(issuedAt),
    });
    for (const relay of authRelays)
        params.append('relay', relay);
    params.append('sessionPubkey', sessionPubkey);
    const authUrl = `${opts.signetAppOrigin}/?${params.toString()}`;
    refs.screen.innerHTML = `
    <h2 style="margin:0 0 8px;font-size:1.2rem;">${sameDevice ? 'Open My Signet' : 'Sign in with Signet'}</h2>
    <p style="margin:0 0 16px;color:${muted};font-size:0.85rem;">${sameDevice ? 'Approve in My Signet and keep that tab open so it can sign for this app.' : 'Open the link on your phone, or scan the QR if rendered.'}</p>
    <div style="background:${dark ? '#0f0f1f' : '#f5f5f8'};border-radius:8px;padding:16px;margin-bottom:16px;">
      <canvas id="signet-login-qr" width="${LARGE_QR_SIZE_PX}" height="${LARGE_QR_SIZE_PX}" style="display:block;width:${LARGE_QR_SIZE_PX}px;height:auto;max-width:100%;margin:0 auto 12px;background:#ffffff;border-radius:6px;box-sizing:border-box;"></canvas>
      <a id="signet-login-open-signet" href="${escapeHtml(authUrl)}" target="_blank" rel="noopener" style="${sameDevice ? buttonStyle(dark, true) + 'justify-content:center;text-align:center;text-decoration:none;' : 'display:block;color:#5b6dff;font-size:0.75rem;word-break:break-all;text-decoration:none;'}">${sameDevice ? 'Open My Signet' : `${escapeHtml(authUrl.slice(0, 80))}…`}</a>
    </div>
    <p id="signet-login-status" style="margin:0 0 12px;color:${muted};font-size:0.85rem;">${sameDevice ? 'Waiting for My Signet approval…' : 'Waiting for approval…'}</p>
    <div style="display:flex;gap:8px;justify-content:space-between;">
      <button data-action="back" style="${buttonStyle(dark)}width:auto;flex:0 0 auto;padding:8px 16px;">← Back</button>
      <button data-action="cancel" style="${buttonStyle(dark)}width:auto;flex:0 0 auto;padding:8px 16px;">Cancel</button>
    </div>
  `;
    // Render the auth URL into the QR canvas. Async, but the dialog has already
    // surfaced the visible link as a fallback so a slow encode doesn't block UX.
    // 360px + H error correction (~30% damage tolerance) so a phone can lock on
    // from across a booth, at an angle, through screen glare. The auth URL is
    // short (origin + relay + session pubkey), so H's denser modules stay large
    // enough to scan at this size.
    const qrCanvas = refs.dialog.querySelector('#signet-login-qr');
    if (qrCanvas) {
        // Encoding failure (URL too long for QR L-Q levels, canvas inaccessible)
        // leaves the canvas blank; the visible link below still gets the user across.
        if (renderQr(qrCanvas, authUrl, {
            width: LARGE_QR_SIZE_PX,
            margin: 1,
            ecc: 'H',
            dark: '#0a0418',
            light: '#ffffff',
        }))
            keepQrCanvasResponsive(qrCanvas);
    }
    return new Promise((resolve, reject) => {
        let settled = false;
        const backNavigation = createBackNavigationCancel();
        // Cancellation is wired now that signet-verify accepts an AbortSignal
        // (0.6.0) — clicking Back/Cancel (or the browser/OS Back handled by
        // backNavigation) closes the relay subscription instead of leaving it
        // open until the internal timeout. Aborting from inside `settle` covers
        // every exit path uniformly, success included (a no-op there, since the
        // wait has already resolved).
        const waitAbort = new AbortController();
        // The deadline the user is actually racing, stated plainly. Anchored to
        // issuedAt, so it keeps correct time across a backgrounded page instead of
        // restarting on focus — an unannounced deadline was the original defect.
        const countdownEl = document.createElement('div');
        countdownEl.id = 'signet-login-countdown';
        countdownEl.style.cssText = 'margin-top:6px;font-variant-numeric:tabular-nums;opacity:0.75;font-size:13px;';
        refs.dialog.querySelector('#signet-login-status')?.after(countdownEl);
        const renderCountdown = () => {
            if (settled)
                return;
            const left = remainingSeconds(issuedAt);
            if (left <= 0) {
                countdownEl.textContent = 'This sign-in request has expired.';
                clearInterval(countdownTimer);
                return;
            }
            countdownEl.textContent = `Approve on your phone · ${formatRemaining(left)} remaining`;
        };
        const countdownTimer = setInterval(renderCountdown, 1000);
        renderCountdown();
        let clearing;
        const clear = () => clearing ?? (clearing = clearPendingRelayAuth(opts.storage, pendingRecord));
        let completion = null;
        const settle = (v) => {
            // Cancellation may arrive after approval while its deletion receipt is
            // still unknown. Revoke that approval before the receipt resolves.
            if (settled) {
                if (v === null)
                    completion = null;
                return;
            }
            settled = true;
            completion = v;
            backNavigation.cleanup();
            waitAbort.abort();
            clearInterval(countdownTimer);
            // Resume exists to survive the OS discarding the page, never to override
            // the user. Every null settle is a deliberate exit (Back, Cancel, the
            // browser Back gesture — errors do not auto-settle), so the request goes
            // with it. Clearing here, not in the rejection handler: `settled` is
            // already true by the time the abort's rejection lands, so it never sees it.
            void clear().then(() => resolve(completion), reject);
        };
        backNavigation.promise.then(() => settle(null));
        void flowOpts.cancelled?.then(() => settle(null));
        refs.dialog.querySelector('[data-action="back"]')?.addEventListener('click', () => {
            settle(null);
        });
        refs.dialog.querySelector('[data-action="cancel"]')?.addEventListener('click', () => {
            settle(null);
        });
        const waiting = waitForAuthResponseOnRelays({
            requestId: challenge, // the effective challenge — a resumed one on resume
            sessionPrivKey,
            expectedOrigin: opts.origin,
            // NOT opts.timeout — that is always defaulted to 120s. See resolveOptions's
            // explicitTimeout, which is only set when the consumer actually passed one.
            timeout: opts.explicitTimeout,
            issuedAt,
            abortSignal: waitAbort.signal,
        }, authRelays);
        // The receiver owns this buffer until its abort/completion has joined.
        void waiting.finally(() => sessionPrivKey.fill(0)).catch(() => { });
        waiting.then(rawResult => {
            if (settled)
                return;
            const result = rawResult;
            const authEvent = {
                id: result.authEvent.id,
                pubkey: result.authEvent.pubkey,
                kind: 21236,
                created_at: result.authEvent.created_at,
                tags: result.authEvent.tags,
                content: result.authEvent.content,
                sig: result.authEvent.sig,
            };
            // Re-verify locally, as every other login path does. signet-verify
            // already checks the response, but this is the one flow whose proof
            // arrives from outside this package, and the session pubkey below is
            // taken from `result.pubkey` rather than from the event itself —
            // `expectedPubkey` is what ties the two together, so the identity the
            // consumer sees cannot drift from the one a server will verify.
            assertValidLoginAuthEvent(authEvent, {
                expectedChallenge: challenge,
                expectedOrigin: opts.origin,
                expectedPubkey: result.pubkey,
            });
            const out = { pubkey: result.pubkey, authEvent };
            if (result.displayName)
                out.displayName = result.displayName;
            if (result.bunkerUri)
                out.bunkerUri = result.bunkerUri;
            // Settled — the persisted key has no further use.
            settle(out);
        }).catch(async (err) => {
            if (settled)
                return;
            // The current wait is over either way — a leaked ticker would keep a
            // dead dialog counting down (or re-announcing "expired" every second).
            clearInterval(countdownTimer);
            const code = err.code ?? err.message;
            // `expired` and `denied` are terminal: the record can never be resumed.
            // `timeout` / `relay-error` are not — keep the anchor so a retry asks the
            // relay from the right point instead of re-anchoring past the response.
            if (code === 'expired' || code === 'denied' || code === 'aborted') {
                try {
                    await clear();
                }
                catch (error) {
                    settled = true;
                    backNavigation.cleanup();
                    waitAbort.abort();
                    reject(error);
                    return;
                }
            }
            const status = refs.dialog.querySelector('#signet-login-status');
            if (status) {
                // `reason` is the relay's own text, already sanitised by signet-verify;
                // textContent keeps it inert either way.
                const reason = err.reason;
                status.textContent = code === 'expired'
                    ? '✗ This sign-in request expired. Start again to get a fresh one.'
                    : code === 'relay-refused'
                        ? `✗ The relay refused to deliver your approval${typeof reason === 'string' ? ` (${reason})` : ''}.`
                        : `✗ ${err instanceof Error ? err.message : String(err)}`;
                status.style.color = '#d04848';
            }
            if (code === 'expired') {
                // Named expiry gets a named recovery action, not a generic Back.
                const back = refs.dialog.querySelector('[data-action="back"]');
                if (back)
                    back.textContent = 'Start again';
            }
            // Don't auto-settle on error — let the user choose to go back/cancel.
        });
        // Start receiving before opening Android's signer can suspend this page.
        if (sameDevice && typeof window !== 'undefined') {
            try {
                window.open(authUrl, '_blank', 'noopener,noreferrer');
            }
            catch {
                // Popup blocked or unavailable — the explicit link remains visible.
            }
        }
    });
}
async function buildSessionFromRedirectFlowResult(refs, result, opts, cancellation) {
    if (cancellation.cancelled)
        return null;
    // Default: auth-only ephemeral signer (identity proof, no live signing).
    let signer = new EphemeralSigner(result.pubkey, result.authEvent);
    let method = 'redirect';
    // Cross-device / same-device bunker passthrough: when the signer device hands
    // back a `bunker://` URI (its own NIP-46 server, or an upstream hardware
    // bunker), connect before resolving the flow. Consumers such as Pallasite
    // reject auth-only at their auth boundary; returning a cold
    // DeferredBunkerSigner makes them classify the session as non-signing before
    // the relay handshake can finish.
    if (result.bunkerUri) {
        const clientSecretKey = await loadOrCreatePersistentClientSkFromStorage(opts.storage);
        if (cancellation.cancelled) {
            clientSecretKey.fill(0);
            return null;
        }
        const expected = result.pubkey;
        const status = refs.dialog.querySelector('#signet-login-status');
        if (status)
            status.textContent = 'Connecting signer...';
        try {
            const bunkerSigner = await createBunkerSigner({
                uri: result.bunkerUri,
                clientSecretKey,
                abortSignal: cancellation.signal,
                timeoutMs: QR_BUNKER_CONNECT_TIMEOUT_MS,
            });
            if (cancellation.cancelled) {
                await closeCancelledSigner(bunkerSigner);
                return null;
            }
            if (bunkerSigner.pubkey.toLowerCase() !== expected.toLowerCase()) {
                // Bunker came back as a different key than the identity we proved.
                // Discard it and keep the auth-only identity (result.pubkey) rather than
                // signing as the wrong key — the consumer can prompt for a proper signer
                // if it needs one.
                console.warn('[signet-login] Signet relay upgrade: bunker pubkey mismatch — continuing identity-only', { connected: bunkerSigner.pubkey, expected });
                await closeCancelledSigner(bunkerSigner);
                clientSecretKey.fill(0);
            }
            else {
                signer = bunkerSigner;
                method = 'bunker';
            }
        }
        catch (err) {
            clientSecretKey.fill(0);
            if (cancellation.cancelled)
                return null;
            // Bunker connect failed or timed out — signer offline, or a stale handoff
            // URI (the common cross-device failure: the producer re-handed a dead
            // connect string). Do NOT fail the whole sign-in: fall back to the
            // auth-only identity we already hold (the kind-21236 authEvent proves
            // result.pubkey). The consumer decides whether identity-only is enough —
            // one that needs a live signer can prompt for an upgrade rather than being
            // handed null and stranding the user at "couldn't sign in".
            console.warn('[signet-login] Signet relay upgrade: createBunkerSigner failed — continuing identity-only (auth-only).', err);
        }
    }
    else {
        console.warn('[signet-login] Signet relay login carried no bunkerUri — auth-only ephemeral (cannot sign). The signer device must have its NIP-46 server enabled to hand back a bunker:// URI.');
    }
    const session = {
        pubkey: result.pubkey,
        method,
        signer,
        authEvent: result.authEvent,
    };
    if (result.displayName)
        session.displayName = result.displayName;
    return session;
}
// ── Paste bunker URI ──────────────────────────────────────────────────────────
async function runBunkerFlow(refs, opts, aborted) {
    const ac = new AbortController();
    let cancelled = false;
    void aborted.then(() => { cancelled = true; });
    const dark = isDarkMode(opts.theme);
    const muted = dark ? '#888' : '#666';
    const inputBg = dark ? '#0f0f1f' : '#f5f5f8';
    const inputFg = dark ? '#e0e0e0' : '#1a1a2e';
    const scanButton = canUseCameraQrScanner()
        ? `<button data-action="scan" style="${buttonStyle(dark)}width:auto;flex:0 0 auto;padding:8px 16px;">Scan QR</button>`
        : '';
    refs.screen.innerHTML = `
    <h2 style="margin:0 0 8px;font-size:1.2rem;">Paste bunker URI</h2>
    <p style="margin:0 0 16px;color:${muted};font-size:0.85rem;">Connect to your NIP-46 bunker (Heartwood, nsecBunker, Amber, or any compatible signer).</p>
    <textarea id="signet-login-bunker-input" placeholder="bunker://..." rows="3" style="width:100%;background:${inputBg};color:${inputFg};border:1px solid ${dark ? '#3a3a4e' : '#d0d0d0'};border-radius:8px;padding:10px;font-size:0.85rem;font-family:ui-monospace,monospace;box-sizing:border-box;resize:vertical;margin-bottom:12px;"></textarea>
    <div id="signet-login-bunker-scan" hidden style="margin:0 0 12px;"></div>
    <p id="signet-login-bunker-status" style="margin:0 0 12px;color:${muted};font-size:0.85rem;min-height:1.2em;"></p>
    <div style="display:flex;gap:8px;justify-content:space-between;">
      <button data-action="back" style="${buttonStyle(dark)}width:auto;flex:0 0 auto;padding:8px 16px;">← Back</button>
      ${scanButton}
      <button data-action="connect" style="${buttonStyle(dark, true)}width:auto;flex:1;padding:8px 16px;text-align:center;">Connect</button>
    </div>
  `;
    return new Promise((resolve, reject) => {
        let settled = false;
        let active = false;
        let scanGeneration = 0;
        const settle = (v) => {
            if (settled)
                return;
            settled = true;
            scanGeneration++;
            scanner?.stop();
            resolve(v);
        };
        const input = refs.dialog.querySelector('#signet-login-bunker-input');
        const status = refs.dialog.querySelector('#signet-login-bunker-status');
        const scanContainer = refs.dialog.querySelector('#signet-login-bunker-scan');
        const connectBtn = refs.dialog.querySelector('[data-action="connect"]');
        const scanBtn = refs.dialog.querySelector('[data-action="scan"]');
        let scanner = null;
        const cancel = () => {
            cancelled = true;
            ac.abort();
            scanner?.stop();
            if (!active || !opts.storage?.required)
                settle(null);
        };
        void aborted.then(cancel);
        refs.dialog.querySelector('[data-action="back"]')?.addEventListener('click', cancel);
        scanBtn?.addEventListener('click', () => {
            if (!input || !scanContainer)
                return;
            scanner?.stop();
            scanner = null;
            const generation = ++scanGeneration;
            void startCameraQrScanner({
                container: scanContainer,
                status,
                acceptedPrefixes: ['bunker://'],
                onValue: value => {
                    input.value = value;
                    input.focus();
                },
            }).then(handle => {
                if (settled || generation !== scanGeneration) {
                    handle.stop();
                    return;
                }
                scanner = handle;
            }).catch(err => {
                if (settled || generation !== scanGeneration)
                    return;
                if (status) {
                    status.textContent = `✗ ${err instanceof Error ? err.message : String(err)}`;
                    status.style.color = '#d04848';
                }
            });
        });
        connectBtn?.addEventListener('click', async () => {
            if (active || settled || cancelled)
                return;
            const uri = input?.value.trim() ?? '';
            if (!uri) {
                if (status)
                    status.textContent = 'Please paste a bunker URI.';
                return;
            }
            active = true;
            connectBtn.disabled = true;
            if (status) {
                status.textContent = 'Connecting…';
                status.style.color = '';
            }
            let sk;
            try {
                sk = await loadOrCreatePersistentClientSkFromStorage(opts.storage);
            }
            catch (error) {
                active = false;
                if (opts.storage?.required) {
                    settled = true;
                    scanGeneration++;
                    scanner?.stop();
                    reject(error);
                    return;
                }
                if (cancelled) {
                    settle(null);
                    return;
                }
                if (status)
                    status.textContent = `✗ ${error instanceof Error ? error.message : String(error)}`;
                connectBtn.disabled = false;
                return;
            }
            if (cancelled) {
                sk.fill(0);
                active = false;
                settle(null);
                return;
            }
            try {
                const signer = await createBunkerSigner({ uri, clientSecretKey: sk, abortSignal: ac.signal,
                    ...(opts.storage?.required ? { timeoutMs: opts.timeout } : {}),
                    onauth: url => showAuthChallenge(status, url),
                });
                active = false;
                if (cancelled) {
                    await signer.close().catch(() => { });
                    sk.fill(0);
                    settle(null);
                }
                else
                    settle(signer);
            }
            catch (err) {
                active = false;
                sk.fill(0);
                if (cancelled) {
                    settle(null);
                    return;
                }
                if (status) {
                    status.textContent = `✗ ${err instanceof Error ? err.message : String(err)}`;
                    status.style.color = '#d04848';
                }
                connectBtn.disabled = false;
            }
        });
    });
}
// ── Connect a Nostr signer (NostrConnect URI, app-initiated NIP-46) ──────────
function nostrConnectStatusText(status) {
    switch (status.type) {
        case 'uri-created':
            return 'NostrConnect URI ready. Scan or copy it into your signer.';
        case 'relay-connecting':
            return 'Connecting to NostrConnect relay...';
        case 'relay-connected':
            return `Connected to relay${status.relay ? ` ${status.relay}` : ''}. Waiting for signer approval...`;
        case 'signer-seen':
            return 'Signer seen. Verifying approval...';
        case 'request-sent':
            return status.method === 'connect'
                ? 'Signer approved. Confirming connection...'
                : `Sent ${status.method ?? 'NIP-46'} request to signer...`;
        case 'response-received':
            return status.phase === 'pairing'
                ? 'Approval received. Preparing signer...'
                : `Signer responded${status.method ? ` to ${status.method}` : ''}.`;
        case 'auth-url':
            return 'Your signer needs approval in another window. Waiting...';
        case 'timeout':
            return status.message ? `Timed out: ${status.message}` : 'Timed out waiting for signer.';
        case 'error':
            return status.message ? `Error: ${status.message}` : 'NostrConnect failed.';
    }
}
/**
 * App-initiated NIP-46. Mirror image of bunker URI: instead of the user
 * pasting a bunker URI from their signer, we generate a `nostrconnect://`
 * URI and the user scans it with their signer (nsec.app, Amber, Keychat…).
 * The signer connects to our chosen relay and signs ad-hoc from there.
 */
async function runNostrConnectFlow(refs, opts, aborted) {
    let cancelled = false;
    void aborted.then(() => { cancelled = true; });
    const openAmberFromChoice = opts.amberNostrConnect && !opts.preferredMethod
        && navigator.userActivation?.isActive === true;
    const dark = isDarkMode(opts.theme);
    const muted = dark ? '#888' : '#666';
    // Persistent client key so the advertised client pubkey is stable across
    // logins (bunkers auto-approve a bound client pubkey). The connect `secret`
    // stays fresh per handshake — it's a one-time challenge, not an identity.
    const sk = await loadOrCreatePersistentClientSkFromStorage(opts.storage);
    if (cancelled) {
        sk.fill(0);
        return null;
    }
    const clientPubkey = bytesToHex(schnorr.getPublicKey(sk));
    const secret = bytesToHex(schnorr.utils.randomSecretKey()).slice(0, 32);
    const uri = buildNostrConnectUri({
        clientPubkeyHex: clientPubkey,
        relayUrls: opts.relayUrls,
        secret,
        // Amber ignores unqualified sign_event requests. Request only the login
        // permission so Amber can ask for approval on other operations as needed.
        perms: opts.amberNostrConnect ? [`sign_event:${LOGIN_EVENT_KIND}`] : opts.nostrConnectPerms,
        appName: opts.appName,
        appUrl: opts.origin,
    });
    const relayLabel = opts.relayUrls.length > 1 ? 'relays' : 'relay';
    const amberIntent = opts.amberNostrConnect
        ? `${uri.replace(/^nostrconnect:/, 'intent:')}#Intent;scheme=nostrconnect;package=com.greenart7c3.nostrsigner;B.closeApplication=false;end`
        : null;
    const instructions = amberIntent
        ? `<p id="signet-login-amber-instructions" style="margin:0 0 12px;color:${muted};font-size:0.85rem;">To approve sign-in when you connect, choose <strong>Manually approve each permission</strong> in Amber and allow event kind ${LOGIN_EVENT_KIND}.</p>`
        : `<p style="margin:0 0 16px;color:${muted};font-size:0.85rem;">Scan this with your signer (nsec.app, Amber, Keychat...), or copy/paste the URI below. The connection happens over your configured ${relayLabel}.</p>`;
    const pairing = `
    <div style="background:${dark ? '#0f0f1f' : '#f5f5f8'};border-radius:8px;padding:16px;margin-bottom:16px;">
      <canvas id="signet-login-nc-qr" width="${LARGE_QR_SIZE_PX}" height="${LARGE_QR_SIZE_PX}" style="display:block;width:${LARGE_QR_SIZE_PX}px;height:auto;max-width:100%;margin:0 auto 12px;background:#ffffff;border-radius:6px;box-sizing:border-box;"></canvas>
      <textarea id="signet-login-nc-uri" readonly rows="4" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" aria-label="NostrConnect URI" style="width:100%;background:${dark ? '#050510' : '#ffffff'};color:${dark ? '#e7e7f0' : '#141427'};border:1px solid ${dark ? '#34344d' : '#d8dae3'};border-radius:6px;padding:8px;font-size:0.7rem;line-height:1.35;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;box-sizing:border-box;resize:vertical;margin:0 0 10px;overflow-wrap:anywhere;">${escapeHtml(uri)}</textarea>
      <button data-action="copy" style="${buttonStyle(dark)}width:auto;font-size:0.75rem;padding:6px 10px;margin:0 auto;display:block;">Copy URI</button>
    </div>
  `;
    const waiting = `<p id="signet-login-nc-status" role="status" style="margin:0 0 12px;color:${muted};font-size:0.85rem;">${amberIntent ? 'Preparing the connection to Amber…' : 'Waiting for signer to connect…'}</p>`;
    refs.screen.innerHTML = `
    <h2 style="margin:0 0 8px;font-size:1.2rem;">${amberIntent ? 'Connect Amber' : 'Connect a Nostr signer'}</h2>
    ${instructions}
    ${amberIntent
        ? `<div id="signet-login-amber-pairing">
          <a data-action="open-amber" aria-disabled="true" href="${escapeHtml(amberIntent)}" style="${buttonStyle(dark, true)}box-sizing:border-box;justify-content:center;text-align:center;">Open Amber</a>
          <details style="margin:0 0 12px;"><summary style="cursor:pointer;">Pair with a QR code or URI</summary>${pairing}</details>
        </div>${waiting}`
        : `${pairing}${waiting}`}
    <div style="display:flex;gap:8px;justify-content:space-between;">
      <button data-action="back" style="${buttonStyle(dark)}width:auto;flex:0 0 auto;padding:8px 16px;">← Back</button>
      <button data-action="cancel" style="${buttonStyle(dark)}width:auto;flex:0 0 auto;padding:8px 16px;">Cancel</button>
    </div>
  `;
    const qrCanvas = refs.dialog.querySelector('#signet-login-nc-qr');
    if (qrCanvas) {
        // On failure the link/copy fallback below still works.
        if (renderQr(qrCanvas, uri, {
            width: LARGE_QR_SIZE_PX, margin: 2, ecc: 'L',
            dark: '#0a0418', light: '#ffffff',
        }))
            keepQrCanvasResponsive(qrCanvas);
    }
    const status = refs.dialog.querySelector('#signet-login-nc-status');
    const heading = refs.screen.querySelector('h2');
    const amberInstructions = refs.screen.querySelector('#signet-login-amber-instructions');
    const amberPairing = refs.screen.querySelector('#signet-login-amber-pairing');
    const openAmber = amberPairing?.querySelector('[data-action="open-amber"]');
    const launch = openAmber && status ? androidLaunchFeedback(status, 'Amber', 'Waiting for you to connect in Amber…') : null;
    let amberReady = false;
    openAmber?.addEventListener('click', event => {
        if (!amberReady) {
            event.preventDefault();
            return;
        }
        launch?.opening();
    });
    const uriText = refs.dialog.querySelector('#signet-login-nc-uri');
    const selectUriText = () => {
        if (!uriText)
            return;
        uriText.focus();
        uriText.select();
        uriText.setSelectionRange(0, uriText.value.length);
    };
    uriText?.addEventListener('focus', selectUriText);
    uriText?.addEventListener('click', selectUriText);
    const copyBtn = refs.dialog.querySelector('[data-action="copy"]');
    copyBtn?.addEventListener('click', () => {
        void (async () => {
            try {
                if (navigator.clipboard?.writeText) {
                    await navigator.clipboard.writeText(uri);
                }
                else {
                    selectUriText();
                    if (typeof document.execCommand !== 'function' || !document.execCommand('copy')) {
                        throw new Error('clipboard-unavailable');
                    }
                }
                copyBtn.textContent = 'Copied ✓';
                window.setTimeout(() => { copyBtn.textContent = 'Copy URI'; }, 1500);
            }
            catch {
                selectUriText();
                copyBtn.textContent = 'URI selected';
                if (status) {
                    status.textContent = 'URI selected. Copy it manually if needed.';
                    status.style.color = '';
                }
                window.setTimeout(() => { copyBtn.textContent = 'Copy URI'; }, 2000);
            }
        })();
    });
    const ac = new AbortController();
    return new Promise(resolve => {
        let settled = false;
        let active = true;
        const settle = (v) => {
            if (settled)
                return;
            settled = true;
            resolve(v);
        };
        const cancel = () => {
            launch?.stop();
            cancelled = true;
            ac.abort();
            if (!active && !settled) {
                sk.fill(0);
                settle(null);
            }
            else if (!opts.storage?.required)
                settle(null);
        };
        void aborted.then(cancel);
        refs.dialog.querySelector('[data-action="back"]')?.addEventListener('click', cancel);
        refs.dialog.querySelector('[data-action="cancel"]')?.addEventListener('click', cancel);
        const handleStatus = (event) => {
            if (cancelled)
                return;
            let text = nostrConnectStatusText(event);
            if (amberInstructions && heading) {
                if (event.type === 'relay-connected')
                    text = null;
                if (event.type === 'request-sent' && event.method === 'get_public_key') {
                    launch?.stop();
                    amberPairing?.remove();
                    amberInstructions.textContent = 'Amber accepted the connection.';
                    text = 'Preparing the sign-in request…';
                }
                if (event.type === 'request-sent' && event.method === 'sign_event') {
                    heading.textContent = 'Approve sign-in in Amber';
                    amberInstructions.textContent = 'Open Amber from your home screen and approve the sign-in under Incoming requests, or tap Amber’s notification.';
                    text = 'Waiting for Amber to sign…';
                }
                // Relay migration is optional. Keep the login step visible while it runs.
                if (event.method === 'switch_relays')
                    text = null;
            }
            if (status && text) {
                status.textContent = text;
                status.style.color = event.type === 'error' || event.type === 'timeout' ? '#d04848' : muted;
            }
            opts.onNostrConnectStatus?.(event);
        };
        createBunkerSignerFromNostrConnect({
            uri,
            clientSecretKey: sk,
            abortSignal: ac.signal,
            timeoutMs: opts.timeout,
            ...(amberIntent ? { requestTimeoutMs: opts.timeout } : {}),
            onStatus: handleStatus,
            onPairingReady: () => {
                if (!openAmber || amberReady || cancelled)
                    return;
                amberReady = true;
                openAmber.removeAttribute('aria-disabled');
                // The picker click may still authorise an Android intent after the
                // relay subscribes. Keep the link available if that gesture expires.
                if (openAmberFromChoice && navigator.userActivation?.isActive && document.visibilityState === 'visible')
                    openAmber.click();
                else if (status)
                    status.textContent = 'Tap Open Amber to continue.';
            },
            onauth: url => showAuthChallenge(status, url),
        })
            .then(async (signer) => {
            active = false;
            if (cancelled) {
                await signer.close().catch(() => { });
                sk.fill(0);
                settle(null);
            }
            else
                settle(signer);
        })
            .catch(err => {
            launch?.stop();
            active = false;
            sk.fill(0);
            if (cancelled) {
                settle(null);
                return;
            }
            if (settled)
                return; // already cancelled
            if (status) {
                status.textContent = `✗ ${err instanceof Error ? err.message : String(err)}`;
                status.style.color = '#d04848';
            }
            // Don't auto-settle on error — user clicks Back/Cancel.
        });
    });
}
// ── Paste nsec (in-memory only) ───────────────────────────────────────────────
async function runNsecFlow(refs, opts) {
    const dark = isDarkMode(opts.theme);
    const muted = dark ? '#888' : '#666';
    const inputBg = dark ? '#0f0f1f' : '#f5f5f8';
    const inputFg = dark ? '#e0e0e0' : '#1a1a2e';
    const fieldStyle = `width:100%;background:${inputBg};color:${inputFg};border:1px solid ${dark ? '#3a3a4e' : '#d0d0d0'};border-radius:8px;padding:10px;font-size:0.85rem;font-family:ui-monospace,monospace;box-sizing:border-box;margin-bottom:12px;`;
    refs.screen.innerHTML = `
    <h2 style="margin:0 0 8px;font-size:1.2rem;">Paste private key</h2>
    <p style="margin:0 0 12px;color:#d04848;font-size:0.85rem;font-weight:600;">⚠️ Last-resort method — only paste keys you can afford to lose.</p>
    <p style="margin:0 0 16px;color:${muted};font-size:0.8rem;line-height:1.4;">Held in memory for this session only. Cleared on page reload. Prefer a browser extension or bunker URI for any key with real value. A password-protected key (<code>ncryptsec1…</code>) is decrypted here in your browser and the password is not kept.</p>
    <label for="signet-login-nsec-input" style="display:block;margin:0 0 6px;color:${muted};font-size:0.8rem;">nsec, ncryptsec or hex key</label>
    <textarea id="signet-login-nsec-input" placeholder="nsec1… or ncryptsec1…" rows="2" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" style="${fieldStyle}resize:vertical;-webkit-text-security:disc;text-security:disc;"></textarea>
    <div id="signet-login-nsec-password-row" hidden>
      <label for="signet-login-nsec-password" style="display:block;margin:0 0 6px;color:${muted};font-size:0.8rem;">Password for this encrypted key</label>
      <div class="signet-login-password-control">
        <input id="signet-login-nsec-password" type="password" autocomplete="current-password" placeholder="Password" style="${fieldStyle}" />
        <button type="button" data-action="toggle-password" aria-controls="signet-login-nsec-password" aria-label="Show password" aria-pressed="false" title="Show password">
          <svg aria-hidden="true" focusable="false" viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/><path class="signet-login-password-slash" d="m3 3 18 18"/></svg>
        </button>
      </div>
      <style>
        .signet-login-password-control{display:flex;align-items:flex-start;gap:8px}
        .signet-login-password-control input{flex:1;min-width:0}
        .signet-login-password-control button{flex:0 0 auto;display:inline-flex;align-items:center;justify-content:center;box-sizing:border-box;padding:6px;margin-bottom:12px;background:transparent;color:${inputFg};border:1px solid ${dark ? '#3a3a4e' : '#d0d0d0'};border-radius:8px;cursor:pointer}
        .signet-login-password-slash{display:none}
        [data-action="toggle-password"][aria-pressed="true"] .signet-login-password-slash{display:block}
      </style>
    </div>
    <p id="signet-login-nsec-status" style="margin:0 0 12px;color:${muted};font-size:0.85rem;min-height:1.2em;"></p>
    <div style="display:flex;gap:8px;justify-content:space-between;">
      <button data-action="back" style="${buttonStyle(dark)}width:auto;flex:0 0 auto;padding:8px 16px;">← Back</button>
      <button data-action="connect" style="${buttonStyle(dark, true)}width:auto;flex:1;padding:8px 16px;text-align:center;">Sign in</button>
    </div>
  `;
    return new Promise(resolve => {
        let settled = false;
        const settle = (v) => {
            if (settled)
                return;
            settled = true;
            resolve(v);
        };
        const input = refs.dialog.querySelector('#signet-login-nsec-input');
        const passwordRow = refs.dialog.querySelector('#signet-login-nsec-password-row');
        const password = refs.dialog.querySelector('#signet-login-nsec-password');
        const status = refs.dialog.querySelector('#signet-login-nsec-status');
        const connectBtn = refs.dialog.querySelector('[data-action="connect"]');
        const passwordToggle = refs.dialog.querySelector('[data-action="toggle-password"]');
        // Revealing only changes the existing input's type, so the typed value
        // stays put; the field returns to hidden whenever it leaves view or is wiped.
        const setPasswordVisible = (visible) => {
            if (password)
                password.type = visible ? 'text' : 'password';
            const label = visible ? 'Hide password' : 'Show password';
            passwordToggle?.setAttribute('aria-label', label);
            passwordToggle?.setAttribute('aria-pressed', String(visible));
            passwordToggle?.setAttribute('title', label);
        };
        passwordToggle?.addEventListener('click', () => setPasswordVisible(password?.type === 'password'));
        const wipe = () => {
            if (input)
                input.value = '';
            if (password)
                password.value = '';
            setPasswordVisible(false);
        };
        // The password field only appears once the pasted key turns out to be
        // an ncryptsec, so the plain-nsec path stays exactly as short as before.
        const syncPasswordRow = () => {
            const encrypted = isEncryptedNsec(input?.value ?? '');
            if (passwordRow)
                passwordRow.hidden = !encrypted;
            if (!encrypted)
                setPasswordVisible(false);
            if (status)
                status.textContent = '';
        };
        input?.addEventListener('input', syncPasswordRow);
        refs.dialog.querySelector('[data-action="back"]')?.addEventListener('click', () => {
            wipe();
            settle(null);
        });
        const submit = () => {
            const value = input?.value ?? '';
            if (!value.trim()) {
                if (status)
                    status.textContent = 'Please paste an nsec or ncryptsec.';
                return;
            }
            const encrypted = isEncryptedNsec(value);
            if (encrypted && !password?.value) {
                if (passwordRow)
                    passwordRow.hidden = false;
                if (status)
                    status.textContent = 'This key is password-protected. Enter its password.';
                password?.focus();
                return;
            }
            try {
                const signer = createLocalSignerFromNsec(value, encrypted ? password?.value : undefined);
                // Wipe the fields ASAP — the key is now in the signer.
                wipe();
                settle(signer);
            }
            catch (err) {
                if (status) {
                    const message = err instanceof Error ? err.message : String(err);
                    status.textContent = message === 'wrong-password-or-invalid-ncryptsec'
                        ? '✗ Wrong password, or this is not a valid ncryptsec.'
                        : `✗ ${message}`;
                    status.style.color = '#d04848';
                }
            }
        };
        connectBtn?.addEventListener('click', submit);
        password?.addEventListener('keydown', e => {
            if (e.key === 'Enter') {
                e.preventDefault();
                submit();
            }
        });
    });
}
function uniquePickerMethods(input, fallback) {
    const source = input ?? fallback;
    const allowed = new Set(ALL_PICKER_METHODS);
    const seen = new Set();
    const out = [];
    for (const method of source) {
        if (!allowed.has(method))
            continue;
        const key = pickerMethodKey(method);
        if (seen.has(key))
            continue;
        seen.add(key);
        out.push(method);
    }
    return input === undefined && out.length === 0 ? [...fallback] : out;
}
function resolveMethodConfig(opts) {
    const methods = uniquePickerMethods(opts.methods, DEFAULT_PICKER_METHODS);
    const methodKeys = new Set(methods.map(pickerMethodKey));
    const advancedMethods = uniquePickerMethods(opts.advancedMethods, DEFAULT_ADVANCED_METHODS)
        .filter(method => methodKeys.has(pickerMethodKey(method)));
    return { methods, advancedMethods };
}
function resolveRelayUrls(opts) {
    const relayUrls = opts.relayUrls ?? (opts.relayUrl ? [opts.relayUrl] : [DEFAULTS.relayUrl]);
    const cleanRelayUrls = relayUrls.map(relay => relay.trim()).filter(Boolean);
    return cleanRelayUrls.length > 0 ? cleanRelayUrls : [DEFAULTS.relayUrl];
}
function resolvePrimaryRelayUrl(opts, relayUrls) {
    const relayUrl = opts.relayUrl?.trim();
    return relayUrl || relayUrls[0] || DEFAULTS.relayUrl;
}
function resolveOptions(opts) {
    const challenge = opts.challenge ?? generateChallenge();
    if (!/^[0-9a-f]{64}$/i.test(challenge))
        throw new Error('challenge-must-be-64-hex');
    const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost';
    const timeout = Math.max(5000, Math.min(opts.timeout ?? DEFAULTS.timeout, 600000));
    // Distinct from `timeout` above: that is always defaulted, so it cannot tell
    // a consumer's deliberate timeout from our own 120s fallback. The relay wait
    // needs the undefaulted value — see the comment at its call site.
    const explicitTimeout = opts.timeout === undefined ? undefined : timeout;
    const challengeFromConsumer = opts.challenge !== undefined;
    const relayUrls = resolveRelayUrls(opts);
    const relayUrl = resolvePrimaryRelayUrl(opts, relayUrls);
    const mobile = isMobile();
    const methodConfig = resolveMethodConfig(opts);
    const result = {
        appName: opts.appName,
        challenge: challenge.toLowerCase(),
        origin,
        mobile,
        challengeFromConsumer,
        methods: opts.storage?.required ? methodConfig.methods.filter(method => method !== 'nsec') : methodConfig.methods,
        advancedMethods: opts.storage?.required ? methodConfig.advancedMethods.filter(method => method !== 'nsec') : methodConfig.advancedMethods,
        relayUrl,
        relayUrls,
        nostrConnectPerms: opts.nostrConnectPerms ?? DEFAULT_NOSTR_CONNECT_PERMS,
        amberNostrConnect: opts.amberNostrConnect === true && methodConfig.methods.includes('nostrconnect') && isAndroid(),
        theme: opts.theme ?? DEFAULTS.theme,
        timeout,
        signetAppOrigin: opts.signetAppOrigin ?? DEFAULTS.signetAppOrigin,
    };
    if (opts.preferredMethod !== undefined)
        result.preferredMethod = opts.preferredMethod;
    if (opts.redirectCallback !== undefined)
        result.redirectCallback = opts.redirectCallback;
    if (opts.storage !== undefined)
        result.storage = opts.storage;
    if (opts.onNostrConnectStatus !== undefined)
        result.onNostrConnectStatus = opts.onNostrConnectStatus;
    if (explicitTimeout !== undefined)
        result.explicitTimeout = explicitTimeout;
    return result;
}
let modalQueue = Promise.resolve();
/**
 * Entry point — show the modal, route to the chosen method, return a session.
 *
 * Returns null when the user cancels or the flow times out.
 */
export async function showLoginModal(opts) {
    const previous = modalQueue;
    let release;
    modalQueue = new Promise(resolve => { release = resolve; });
    await previous;
    try {
        return await runLoginModal(opts);
    }
    finally {
        release();
    }
}
async function runLoginModal(opts) {
    if (!opts.appName || opts.appName.length === 0)
        throw new Error('appName-required');
    if (opts.appName.length > 64)
        throw new Error('appName-too-long');
    const resolved = resolveOptions(opts);
    const refs = buildModalShell(resolved.theme);
    // Escape and the Android / OS back button fire the dialog's native
    // `cancel` event. Unhandled, the dialog closes visually but the
    // in-flight flow promise never resolves — login() hangs forever and
    // the caller's UI is left stuck behind a dead modal. Racing every
    // flow await against this lets the modal exit cleanly.
    let userAborted = false;
    let resolveAbort;
    const aborted = new Promise((resolve) => {
        resolveAbort = resolve;
    });
    const abort = () => { userAborted = true; resolveAbort(null); };
    const nativeCancel = (event) => { event.preventDefault(); abort(); };
    refs.dialog.addEventListener('cancel', nativeCancel);
    refs.dialog.addEventListener('close', abort);
    // Cancel ends the whole login; Back alone returns to the picker. Captured
    // before the screen's own click handlers, which still run and clean up
    // their work, while every flow await settles through `aborted`.
    const cancelClick = (event) => {
        const target = event.target;
        if (target instanceof Element && target.closest('[data-action="close"],[data-action="cancel"],[data-choice="cancel"]'))
            abort();
    };
    refs.dialog.addEventListener('click', cancelClick, true);
    try {
        while (true) {
            let choice;
            if (!resolved.preferredMethod)
                choice = await renderPicker(refs, resolved, aborted);
            else if (resolved.preferredMethod === 'nip07' && !isMethodAvailable('nip07')) {
                // A direct extension login gets the same late discovery as the picker,
                // without offering another method or signing on detection.
                choice = await renderPicker(refs, { ...resolved, methods: ['nip07'] }, aborted);
            }
            else
                choice = resolved.preferredMethod;
            const routeChoice = choice === null ? null : routePickerChoice(choice);
            if (resolved.storage?.required && routeChoice === 'nsec')
                throw new Error('required-storage-nsec-is-memory-only');
            if (userAborted)
                return null;
            if (routeChoice === null || routeChoice === 'cancel')
                return null;
            const cancellation = createFlowCancellation(refs, aborted);
            try {
                if (routeChoice === 'nip07') {
                    const result = await runNip07Flow(refs, resolved, cancellation.promise);
                    if (cancellation.cancelled && result) {
                        await closeCancelledSigner(result.signer);
                        return null;
                    }
                    if (userAborted)
                        return null;
                    if (!result) {
                        if (resolved.preferredMethod)
                            return null;
                        continue; // back to picker
                    }
                    return {
                        pubkey: result.pubkey,
                        method: 'nip07',
                        signer: result.signer,
                        authEvent: result.authEvent,
                    };
                }
                if (routeChoice === 'redirect') {
                    // Same-device Signet in the modal must keep this app tab alive and keep
                    // the My Signet tab alive as the ongoing bunker. Use the relay-backed
                    // auth response path here; explicit `login({ mode: 'redirect' })`
                    // remains the same-tab redirect API for mobile/single-device callers.
                    const result = await runRedirectFlow(refs, resolved, { sameDevice: true, cancelled: cancellation.promise });
                    if (userAborted)
                        return null;
                    if (!result) {
                        if (resolved.preferredMethod)
                            return null;
                        continue;
                    }
                    const session = await buildSessionFromRedirectFlowResult(refs, result, resolved, cancellation);
                    if (cancellation.cancelled && session) {
                        await closeCancelledSigner(session.signer);
                        return null;
                    }
                    if (userAborted)
                        return null;
                    if (!session) {
                        if (resolved.preferredMethod)
                            return null;
                        continue;
                    }
                    return session;
                }
                if (routeChoice === 'amber' || routeChoice === 'cambium') {
                    const dark = isDarkMode(resolved.theme);
                    const cambium = routeChoice === 'cambium';
                    const signerLabel = cambium ? 'Cambium' : 'your Android signer';
                    refs.screen.innerHTML = `
            <h2 style="margin:0 0 8px;font-size:1.2rem;">Approve in ${signerLabel}</h2>
            <p data-android-signer-status role="status">Preparing the sign-in request…</p>
            <a data-action="open-android-signer" aria-disabled="true" style="${buttonStyle(dark, true)}box-sizing:border-box;justify-content:center;text-align:center;">${cambium ? 'Open Cambium' : 'Open signer app'}</a>
            <div style="display:flex;gap:8px;justify-content:space-between;">
              <button data-action="back" style="${buttonStyle(dark)}width:auto;padding:8px 16px;">← Back</button>
              <button data-action="cancel" style="${buttonStyle(dark)}width:auto;padding:8px 16px;">Cancel</button>
            </div>
          `;
                    const status = refs.screen.querySelector('[data-android-signer-status]');
                    const openSigner = refs.screen.querySelector('[data-action="open-android-signer"]');
                    const launch = androidLaunchFeedback(status, signerLabel, `Waiting for approval in ${signerLabel}…`);
                    openSigner.addEventListener('click', () => {
                        if (openSigner.hasAttribute('href'))
                            launch.opening();
                    });
                    try {
                        await startAmberSignIn({
                            appName: resolved.appName,
                            challenge: resolved.challenge,
                            origin: resolved.origin,
                            ...(resolved.redirectCallback !== undefined ? { redirectCallback: resolved.redirectCallback } : {}),
                            ...(resolved.storage !== undefined ? { storage: resolved.storage } : {}),
                        }, cancellation, url => {
                            const request = cambium
                                ? url.replace(/^nostrsigner:/, 'intent:') + '#Intent;scheme=nostrsigner;package=dev.forgesworn.cambium;end'
                                : url;
                            openSigner.href = request;
                            openSigner.removeAttribute('aria-disabled');
                            launch.opening();
                            window.location.href = request;
                        });
                    }
                    finally {
                        launch.stop();
                    }
                    if (userAborted || resolved.preferredMethod)
                        return null;
                    continue;
                }
                if (routeChoice === 'qr') {
                    const result = await runRedirectFlow(refs, resolved, { cancelled: cancellation.promise });
                    if (userAborted)
                        return null;
                    if (!result) {
                        if (resolved.preferredMethod)
                            return null;
                        continue;
                    }
                    const session = await buildSessionFromRedirectFlowResult(refs, result, resolved, cancellation);
                    if (cancellation.cancelled && session) {
                        await closeCancelledSigner(session.signer);
                        return null;
                    }
                    if (userAborted)
                        return null;
                    if (!session) {
                        if (resolved.preferredMethod)
                            return null;
                        continue;
                    }
                    return session;
                }
                if (routeChoice === 'bunker' || routeChoice === 'nostrconnect') {
                    const signer = routeChoice === 'bunker'
                        ? await runBunkerFlow(refs, resolved, cancellation.promise)
                        : await runNostrConnectFlow(refs, resolved, cancellation.promise);
                    if (!signer) {
                        if (userAborted || resolved.preferredMethod)
                            return null;
                        continue;
                    }
                    let authEvent;
                    try {
                        authEvent = await requestBunkerLoginProof(signer, resolved, cancellation);
                    }
                    catch (error) {
                        if (routeChoice !== 'nostrconnect' || !resolved.amberNostrConnect)
                            throw error;
                        const status = refs.screen.querySelector('#signet-login-nc-status');
                        if (status) {
                            status.textContent = error instanceof Error && error.message === 'nip46-sign_event-timeout'
                                ? 'Amber did not answer in time. Close and reopen sign-in to start a fresh request.'
                                : 'Amber did not complete this sign-in. Go back to try again or choose another signer.';
                            status.style.color = '#d04848';
                        }
                        await cancellation.promise;
                        authEvent = null;
                    }
                    if (!authEvent) {
                        if (userAborted || resolved.preferredMethod)
                            return null;
                        continue;
                    }
                    return {
                        pubkey: signer.pubkey,
                        method: 'bunker',
                        signer,
                        authEvent,
                    };
                }
                if (routeChoice === 'nsec') {
                    const signer = await Promise.race([runNsecFlow(refs, resolved), aborted]);
                    if (cancellation.cancelled && signer) {
                        await closeCancelledSigner(signer);
                        return null;
                    }
                    if (userAborted)
                        return null;
                    if (!signer) {
                        if (resolved.preferredMethod)
                            return null;
                        continue;
                    }
                    let authEvent;
                    try {
                        authEvent = assertValidLoginAuthEvent(await signer.signEvent({
                            kind: 21236,
                            content: '',
                            tags: [
                                ['challenge', resolved.challenge],
                                ['origin', resolved.origin],
                                ['app', resolved.appName],
                            ],
                        }), {
                            expectedChallenge: resolved.challenge,
                            expectedOrigin: resolved.origin,
                            expectedAppName: resolved.appName,
                            expectedPubkey: signer.pubkey,
                        });
                    }
                    catch (error) {
                        await closeCancelledSigner(signer);
                        if (cancellation.cancelled)
                            return null;
                        throw error;
                    }
                    if (cancellation.cancelled) {
                        await closeCancelledSigner(signer);
                        return null;
                    }
                    return {
                        pubkey: signer.pubkey,
                        method: 'nsec',
                        signer,
                        authEvent,
                    };
                }
            }
            finally {
                cancellation.cleanup();
            }
            // Unknown choice — restart picker
        }
    }
    finally {
        refs.dialog.removeEventListener('cancel', nativeCancel);
        refs.dialog.removeEventListener('close', abort);
        refs.dialog.removeEventListener('click', cancelClick, true);
        tearDown(refs);
    }
}
