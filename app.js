(() => {
  'use strict';

  const PBKDF2_ITERATIONS = 250000;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  const hasSubtle = Boolean(window.crypto && window.crypto.subtle);
  const cryptoWarn = document.getElementById('crypto-warn');
  const toastRegion = document.getElementById('toast-region');

  if (!hasSubtle && cryptoWarn) {
    cryptoWarn.hidden = false;
  }

  function showToast(message, type = 'ok') {
    const el = document.createElement('div');
    el.className = `toast${type === 'err' ? ' err' : type === 'info' ? ' info' : ''}`;
    el.textContent = message;
    toastRegion.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateY(4px)';
      el.style.transition = 'opacity 0.2s ease, transform 0.2s ease';
      setTimeout(() => el.remove(), 220);
    }, 2300);
  }

  async function copyToClipboard(text) {
    if (!text || text === '—') return false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) {
      // Fallback below
    }
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch (_) {
      return false;
    }
  }

  // Chunked Base64 conversion avoids call stack overflow on large payloads
  function toBase64(uint8) {
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < uint8.length; i += chunk) {
      binary += String.fromCharCode.apply(null, uint8.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function toBase64Url(uint8) {
    return toBase64(uint8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function fromBase64(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function toHex(buf) {
    return Array.from(new Uint8Array(buf))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
  }

  // Unbiased CSPRNG random integer in [0, max)
  function csprngInt(max) {
    const limit = Math.floor(0x100000000 / max) * max;
    const arr = new Uint32Array(1);
    let r = 0;
    do {
      crypto.getRandomValues(arr);
      r = arr[0];
    } while (r >= limit);
    return r % max;
  }

  function randomStringFromCharset(length, charset) {
    let out = '';
    for (let i = 0; i < length; i++) {
      out += charset[csprngInt(charset.length)];
    }
    return out;
  }

  // Mode Tabs
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach(b => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      });
      document.querySelectorAll('.pane').forEach(p => p.setAttribute('hidden', ''));
      document.getElementById('pane-' + btn.dataset.tab).removeAttribute('hidden');
    });
  });

  // =========================================================
  // PANE 1: AES-256-GCM (PBKDF2-HMAC-SHA256, 250k iterations)
  // =========================================================
  const passEl = document.getElementById('aes-pass');
  const passStrengthEl = document.getElementById('pass-strength');
  const inEl = document.getElementById('aes-input');
  const inBytesEl = document.getElementById('aes-in-bytes');
  const outEl = document.getElementById('aes-output');
  const statusEl = document.getElementById('aes-status');
  const telTimeEl = document.getElementById('tel-time');

  function updateAesMeta() {
    const pass = passEl.value;
    let pool = 0;
    if (/[a-z]/.test(pass)) pool += 26;
    if (/[A-Z]/.test(pass)) pool += 26;
    if (/[0-9]/.test(pass)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(pass)) pool += 32;
    const bits = pass.length && pool ? Math.round(pass.length * Math.log2(pool)) : 0;
    const label = bits >= 90 ? 'STRONG' : bits >= 56 ? 'MODERATE' : bits > 0 ? 'WEAK' : 'EMPTY';
    passStrengthEl.textContent = `EST. ENTROPY: ${bits} BITS (${label})`;
    passStrengthEl.style.color =
      bits >= 90 ? 'var(--emerald)' : bits >= 56 ? 'var(--cyan)' : '#ff4d6d';

    inBytesEl.textContent = `${enc.encode(inEl.value).length} BYTES`;
  }

  passEl.addEventListener('input', updateAesMeta);
  inEl.addEventListener('input', updateAesMeta);
  updateAesMeta();

  async function deriveAesKey(pass, salt, usage) {
    const baseKey = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      usage
    );
  }

  document.getElementById('btn-toggle-pass').addEventListener('click', (e) => {
    const masked = passEl.type === 'password';
    passEl.type = masked ? 'text' : 'password';
    e.target.textContent = masked ? 'HIDE' : 'SHOW';
  });

  document.getElementById('btn-gen-aes-pass').addEventListener('click', () => {
    const cs = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_+=';
    passEl.value = randomStringFromCharset(24, cs);
    passEl.type = 'text';
    document.getElementById('btn-toggle-pass').textContent = 'HIDE';
    updateAesMeta();
    showToast('Generated 24-char CSPRNG passphrase.', 'info');
  });

  document.getElementById('btn-encrypt').addEventListener('click', async () => {
    try {
      if (!hasSubtle) throw new Error('WebCrypto SubtleCrypto requires HTTPS or localhost.');
      const pass = passEl.value;
      const plain = inEl.value;
      if (!pass || !plain) throw new Error('Enter both a passphrase and plaintext.');

      const t0 = performance.now();
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = await deriveAesKey(pass, salt, ['encrypt']);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plain)));

      const packed = new Uint8Array(salt.length + iv.length + ct.length);
      packed.set(salt, 0);
      packed.set(iv, 16);
      packed.set(ct, 28);

      const elapsed = Math.round(performance.now() - t0);
      outEl.value = 'PX1:' + toBase64(packed);
      telTimeEl.textContent = `ENC ${elapsed}ms`;
      statusEl.className = 'status';
      statusEl.textContent = `✓ Encrypted (${ct.length}B ciphertext + 128-bit GCM auth tag) in ${elapsed}ms.`;
      showToast(`Encrypted with AES-256-GCM in ${elapsed}ms.`);
    } catch (err) {
      statusEl.className = 'status err';
      statusEl.textContent = '✕ ' + err.message;
      showToast(err.message, 'err');
    }
  });

  document.getElementById('btn-decrypt').addEventListener('click', async () => {
    try {
      if (!hasSubtle) throw new Error('WebCrypto SubtleCrypto requires HTTPS or localhost.');
      const pass = passEl.value;
      const raw = inEl.value.trim();
      if (!pass) throw new Error('Enter the passphrase used for encryption.');
      if (!raw.startsWith('PX1:')) throw new Error('Input must be a valid PX1:... armored token.');

      const t0 = performance.now();
      const packed = fromBase64(raw.slice(4));
      if (packed.length < 44) throw new Error('Corrupted or truncated payload.');
      const salt = packed.slice(0, 16);
      const iv = packed.slice(16, 28);
      const ct = packed.slice(28);

      const key = await deriveAesKey(pass, salt, ['decrypt']);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
      const elapsed = Math.round(performance.now() - t0);

      outEl.value = dec.decode(pt);
      telTimeEl.textContent = `DEC ${elapsed}ms`;
      statusEl.className = 'status';
      statusEl.textContent = `✓ GCM authentication tag verified — payload decrypted in ${elapsed}ms.`;
      showToast('GCM tag verified — decrypted cleanly.');
    } catch (_) {
      statusEl.className = 'status err';
      statusEl.textContent = '✕ Decryption failed (wrong passphrase, invalid token, or tampered ciphertext).';
      showToast('Decryption failed — check passphrase or payload integrity.', 'err');
    }
  });

  document.getElementById('btn-swap').addEventListener('click', () => {
    if (!outEl.value) {
      showToast('No output available to swap.', 'info');
      return;
    }
    inEl.value = outEl.value;
    outEl.value = '';
    updateAesMeta();
    showToast('Moved output into input field.', 'info');
  });

  document.getElementById('btn-copy-aes').addEventListener('click', async () => {
    if (!outEl.value) {
      showToast('Nothing in output to copy yet.', 'info');
      return;
    }
    const ok = await copyToClipboard(outEl.value);
    if (ok) {
      statusEl.className = 'status';
      statusEl.textContent = '✓ Output copied to clipboard.';
      showToast('AES output copied to clipboard.');
    } else {
      showToast('Clipboard copy blocked by browser.', 'err');
    }
  });

  document.getElementById('btn-clear-aes').addEventListener('click', () => {
    inEl.value = '';
    outEl.value = '';
    telTimeEl.textContent = '—';
    updateAesMeta();
    statusEl.className = 'status';
    statusEl.textContent = 'Cleared plaintext and output buffers.';
    showToast('Cleared AES buffers.', 'info');
  });

  // =========================================================
  // PANE 2: LIVE SHA-256 / SHA-384 / SHA-512 / HMAC-SHA256
  // =========================================================
  const hashIn = document.getElementById('hash-input');
  const hmacSec = document.getElementById('hmac-secret');
  const hashByteCount = document.getElementById('hash-byte-count');

  async function updateHashes() {
    const bytes = enc.encode(hashIn.value);
    hashByteCount.textContent = `${bytes.length} BYTES (UTF-8)`;

    if (!hasSubtle) {
      ['out-256', 'out-384', 'out-512', 'out-hmac'].forEach(id => {
        document.getElementById(id).textContent = 'SubtleCrypto unavailable in insecure context';
      });
      return;
    }

    const secretBytes = enc.encode(hmacSec.value || 'key');
    const [d256, d384, d512, hKey] = await Promise.all([
      crypto.subtle.digest('SHA-256', bytes),
      crypto.subtle.digest('SHA-384', bytes),
      crypto.subtle.digest('SHA-512', bytes),
      crypto.subtle.importKey('raw', secretBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
    ]);
    const sig = await crypto.subtle.sign('HMAC', hKey, bytes);

    document.getElementById('out-256').textContent = toHex(d256);
    document.getElementById('out-384').textContent = toHex(d384);
    document.getElementById('out-512').textContent = toHex(d512);
    document.getElementById('out-hmac').textContent = toHex(sig);
  }

  hashIn.addEventListener('input', updateHashes);
  hmacSec.addEventListener('input', updateHashes);

  document.querySelectorAll('[data-copy]').forEach(btn => {
    btn.addEventListener('click', async () => {
      const val = document.getElementById(btn.dataset.copy).textContent;
      const ok = await copyToClipboard(val);
      if (ok) {
        const orig = btn.textContent;
        btn.textContent = 'COPIED';
        showToast(`${btn.dataset.label || 'Digest'} copied to clipboard.`);
        setTimeout(() => { btn.textContent = orig; }, 1200);
      } else {
        showToast('Clipboard copy failed.', 'err');
      }
    });
  });

  updateHashes();

  // =========================================================
  // PANE 3: CSPRNG KEY & ENTROPY LAB
  // =========================================================
  const lenSlider = document.getElementById('key-len');
  const lenVal = document.getElementById('len-val');
  const keyOut = document.getElementById('key-output');
  const entropyBitsEl = document.getElementById('entropy-bits');
  const entropyBarEl = document.getElementById('entropy-bar');
  const entropyGradeEl = document.getElementById('entropy-grade');

  const chkUpper = document.getElementById('chk-upper');
  const chkLower = document.getElementById('chk-lower');
  const chkNum = document.getElementById('chk-num');
  const chkSym = document.getElementById('chk-sym');

  function activeCharset() {
    let cs = '';
    if (chkUpper.checked) cs += 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    if (chkLower.checked) cs += 'abcdefghijkmnopqrstuvwxyz';
    if (chkNum.checked) cs += '23456789';
    if (chkSym.checked) cs += '!@#$%^&*-_+=';
    return cs || 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  }

  function renderEntropyMeter(bits, desc, grade) {
    entropyBitsEl.textContent = `ENTROPY: ${bits} BITS (${desc})`;
    entropyBarEl.style.width = `${Math.min(100, Math.max(8, (bits / 256) * 100))}%`;
    entropyGradeEl.textContent = `GRADE: ${grade}`;
    entropyGradeEl.style.color = bits >= 128 ? 'var(--emerald)' : bits >= 80 ? 'var(--cyan)' : 'var(--amber)';
  }

  function genPassword() {
    const len = parseInt(lenSlider.value, 10);
    lenVal.textContent = String(len);
    const charset = activeCharset();
    keyOut.textContent = randomStringFromCharset(len, charset);
    const bits = Math.round(len * Math.log2(charset.length));
    const grade = bits >= 160 ? 'CRYPTOGRAPHIC / UNBREAKABLE' : bits >= 112 ? 'HIGH SECURITY' : 'MODERATE';
    renderEntropyMeter(bits, 'UNBIASED CSPRNG', grade);
  }

  function genHexKey() {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    keyOut.textContent = toHex(bytes);
    renderEntropyMeter(256, 'RAW 256-BIT HEX KEY', '256-BIT SYMMETRIC KEY');
    showToast('Generated 256-bit raw hex key.', 'info');
  }

  function genB64Key() {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    keyOut.textContent = toBase64Url(bytes);
    renderEntropyMeter(256, '256-BIT BASE64URL SECRET', '256-BIT API / JWT SECRET');
    showToast('Generated 256-bit Base64URL secret.', 'info');
  }

  function genUuid() {
    let uuid = '';
    if (crypto.randomUUID) {
      uuid = crypto.randomUUID();
    } else {
      const b = crypto.getRandomValues(new Uint8Array(16));
      b[6] = (b[6] & 0x0f) | 0x40;
      b[8] = (b[8] & 0x3f) | 0x80;
      const h = toHex(b);
      uuid = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
    }
    keyOut.textContent = uuid;
    renderEntropyMeter(122, 'RFC 4122 UUID v4', '122-BIT RANDOM IDENTIFIER');
    showToast('Generated RFC 4122 UUID v4.', 'info');
  }

  lenSlider.addEventListener('input', genPassword);
  [chkUpper, chkLower, chkNum, chkSym].forEach(c => c.addEventListener('change', genPassword));
  document.getElementById('btn-gen-pass').addEventListener('click', () => {
    genPassword();
    showToast('Generated fresh CSPRNG password.', 'info');
  });
  document.getElementById('btn-gen-hex').addEventListener('click', genHexKey);
  document.getElementById('btn-gen-b64').addEventListener('click', genB64Key);
  document.getElementById('btn-gen-uuid').addEventListener('click', genUuid);
  document.getElementById('btn-copy-key').addEventListener('click', async () => {
    const ok = await copyToClipboard(keyOut.textContent);
    if (ok) showToast('Generated key copied to clipboard.');
    else showToast('Clipboard copy failed.', 'err');
  });

  genPassword();
})();
