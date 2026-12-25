'use strict';

const $ = (id) => document.getElementById(id);
const state = { me: null, privateKey: null, myPublicKey: null, users: [], selected: null, messages: [], pollTimer: null, directoryTimer: null, callPollingTimer: null, lastRenderSignature: '', fingerprint: null, activeCall: null, incomingCall: null, seenIncomingCalls: new Set(), callSocket: null, localStream: null, screenStream: null, peerConnections: new Map(), audioSenders: new Map(), videoSenders: new Map(), pendingIce: new Map(), callConfig: null, callTimer: null, callStartedAt: null, localVideoElement: null, incomingCallTimer: null };
const encoder = new TextEncoder();
const decoder = new TextDecoder();

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: 'same-origin',
    cache: 'no-store',
    ...options,
    headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) }
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.detail || `Request failed (${response.status})`);
    error.status = response.status;
    throw error;
  }
  return data;
}

function showNotice(node, message, isError = false) {
  node.textContent = message;
  node.classList.remove('hidden', 'error');
  if (isError) node.classList.add('error');
}
function hideNotice(node) { node.classList.add('hidden'); node.textContent = ''; node.classList.remove('error'); }
function toast(message) {
  const node = $('toast'); node.textContent = message; node.classList.remove('hidden');
  clearTimeout(toast.timer); toast.timer = setTimeout(() => node.classList.add('hidden'), 3200);
}
function initial(email) { return (email || '?').trim().charAt(0).toUpperCase(); }
function displayName(email) { return (email || '').split('@')[0].replace(/[._-]+/g, ' '); }
function escapeForText(value) { return String(value ?? ''); }
function standardBase64(bytes) {
  let binary = ''; const view = new Uint8Array(bytes);
  for (let i = 0; i < view.length; i++) binary += String.fromCharCode(view[i]);
  return btoa(binary);
}
function fromBase64(value) {
  const binary = atob(value); const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}
function stableJwk(jwk) { return { kty: jwk.kty, n: jwk.n, e: jwk.e }; }
function samePublicKey(a, b) { return JSON.stringify(stableJwk(a)) === JSON.stringify(stableJwk(b)); }

function openKeyDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('secure-shell-private-keys', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('keys', { keyPath: 'userId' });
    req.onsuccess = () => resolve(req.result); req.onerror = () => reject(req.error);
  });
}
async function getStoredKey(userId) {
  const db = await openKeyDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('keys', 'readonly'); const req = tx.objectStore('keys').get(userId);
    req.onsuccess = () => { db.close(); resolve(req.result || null); };
    req.onerror = () => { db.close(); reject(req.error); };
  });
}
async function storeKey(record) {
  const db = await openKeyDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('keys', 'readwrite'); tx.objectStore('keys').put(record);
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}
async function generateKeyPairForUser(userId) {
  // Export is used only to re-import the private key as non-extractable. The JWK is
  // held in this page's memory briefly and is never sent to the server or persisted.
  const generated = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['encrypt', 'decrypt']
  );
  const publicJwk = await crypto.subtle.exportKey('jwk', generated.publicKey);
  const privateJwk = await crypto.subtle.exportKey('jwk', generated.privateKey);
  const privateKey = await crypto.subtle.importKey(
    'jwk', privateJwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']
  );
  // Best effort only: JS engines do not guarantee physical memory zeroization.
  for (const key of Object.keys(privateJwk)) privateJwk[key] = '';
  const record = { userId, privateKey, publicJwk };
  await storeKey(record);
  await api('/api/keys', { method: 'POST', body: JSON.stringify({ public_key: publicJwk }) });
  return record;
}
async function initializeEncryption() {
  if (!window.crypto?.subtle || !window.indexedDB) throw new Error('This browser does not support the required Web Crypto or IndexedDB features. Use a current version of Chrome, Edge, or Firefox on localhost/HTTPS.');
  const remoteKey = state.me.public_key;
  let stored;
  try { stored = await getStoredKey(state.me.id); }
  catch { throw new Error('The browser could not open the local private-key store. Check that browser storage is enabled.'); }
  if (remoteKey && !stored) return { lost: true };
  if (remoteKey && stored && !samePublicKey(remoteKey, stored.publicJwk)) return { mismatch: true };
  if (!remoteKey && stored) {
    await api('/api/keys', { method: 'POST', body: JSON.stringify({ public_key: stored.publicJwk }) });
    state.privateKey = stored.privateKey; state.myPublicKey = stored.publicJwk; return { ready: true };
  }
  if (!remoteKey && !stored) {
    const created = await generateKeyPairForUser(state.me.id);
    state.privateKey = created.privateKey; state.myPublicKey = created.publicJwk; return { ready: true };
  }
  state.privateKey = stored.privateKey; state.myPublicKey = stored.publicJwk;
  return { ready: true };
}

async function fingerprintOf(jwk) {
  const stable = stableJwk(jwk);
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(JSON.stringify(stable)));
  const hex = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  return hex.match(/.{1,4}/g).join(' ');
}
async function importPublicKey(jwk) {
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['encrypt']);
}
async function encryptMessage(text, recipient) {
  const aesKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = encoder.encode(text);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, aesKey, plaintext);
  const rawAes = await crypto.subtle.exportKey('raw', aesKey);
  const recipientPublic = await importPublicKey(recipient.public_key);
  const myPublic = await importPublicKey(state.myPublicKey);
  const [wrappedRecipient, wrappedSender] = await Promise.all([
    crypto.subtle.encrypt({ name: 'RSA-OAEP' }, recipientPublic, rawAes),
    crypto.subtle.encrypt({ name: 'RSA-OAEP' }, myPublic, rawAes)
  ]);
  return {
    recipient_id: recipient.id,
    ciphertext: standardBase64(ciphertext), iv: standardBase64(iv),
    wraps: { [String(recipient.id)]: standardBase64(wrappedRecipient), [String(state.me.id)]: standardBase64(wrappedSender) }
  };
}
async function decryptMessage(message) {
  if (!message.wrapped_key) throw new Error('No encrypted message key for this account.');
  const rawAes = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, state.privateKey, fromBase64(message.wrapped_key));
  const aesKey = await crypto.subtle.importKey('raw', rawAes, { name: 'AES-GCM' }, false, ['decrypt']);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(message.iv), tagLength: 128 }, aesKey, fromBase64(message.ciphertext));
  return decoder.decode(plaintext);
}

function setMobileNavigation(open) {
  const sidebar = $('appSidebar');
  const scrim = $('sidebarScrim');
  if (!sidebar || !scrim) return;
  sidebar.classList.toggle('mobile-open', open);
  scrim.classList.toggle('hidden', !open);
  $('mobileMenuBtn')?.setAttribute('aria-expanded', String(open));
  $('mobileMenuBtn')?.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
  document.body.classList.toggle('mobile-nav-open', open);
}

function showAuth(message = '', isError = false) {
  $('authScreen').classList.remove('hidden'); $('chatApp').classList.add('hidden'); $('lostKeyScreen').classList.add('hidden');
  if (message) showNotice($('authMessage'), message, isError); else hideNotice($('authMessage'));
}
function setAuthMode(mode) {
  const login = mode === 'login';
  const register = mode === 'register';
  const resetRequest = mode === 'reset-request';
  const resetConfirm = mode === 'reset-confirm';
  $('loginForm').classList.toggle('hidden', !login);
  $('registerForm').classList.toggle('hidden', !register);
  $('passwordResetRequestForm').classList.toggle('hidden', !resetRequest);
  $('passwordResetConfirmForm').classList.toggle('hidden', !resetConfirm);
  $('authTabs').classList.toggle('hidden', !login && !register);
  $('loginTab').classList.toggle('active', login);
  $('registerTab').classList.toggle('active', register);
  $('authEyebrow').textContent = login ? 'MEMBER ACCESS' : register ? 'INVITATION REQUIRED' : 'ACCOUNT RECOVERY';
  $('authTitle').textContent = login ? 'Welcome back' : register ? 'Join your workspace' : resetConfirm ? 'Choose a new password' : 'Reset your password';
  $('authDescription').textContent = login
    ? 'Sign in to your company workspace.'
    : register
      ? 'Create a member account using an invitation from your administrator.'
      : resetConfirm
        ? 'Enter the one-time code and choose a new password.'
        : 'Enter your work email. If it belongs to an active account, a reset code will be sent.';
  hideNotice($('authMessage'));
}
async function bootstrap() {
  setAuthMode('login');
  $('loginTab').addEventListener('click', () => setAuthMode('login'));
  $('registerTab').addEventListener('click', () => setAuthMode('register'));
  $('forgotPasswordBtn').addEventListener('click', () => {
    $('resetEmail').value = $('loginEmail').value.trim();
    setAuthMode('reset-request');
  });
  $('backToLoginFromRequest').addEventListener('click', () => setAuthMode('login'));
  $('backToLoginFromConfirm').addEventListener('click', () => setAuthMode('login'));
  $('passwordResetRequestForm').addEventListener('submit', async (e) => {
    e.preventDefault(); hideNotice($('authMessage'));
    const email = $('resetEmail').value.trim();
    try {
      const result = await api('/api/password-reset/request', {
        method: 'POST', body: JSON.stringify({ email })
      });
      $('confirmResetEmail').value = email;
      setAuthMode('reset-confirm');
      showNotice($('authMessage'), `${result.message} The code expires in 10 minutes.`);
    } catch (error) {
      showNotice($('authMessage'), error.message, true);
    }
  });
  $('passwordResetConfirmForm').addEventListener('submit', async (e) => {
    e.preventDefault(); hideNotice($('authMessage'));
    const newPassword = $('newResetPassword').value;
    if (newPassword !== $('confirmResetPassword').value) {
      showNotice($('authMessage'), 'The new passwords do not match.', true); return;
    }
    try {
      const result = await api('/api/password-reset/confirm', {
        method: 'POST', body: JSON.stringify({
          email: $('confirmResetEmail').value.trim(),
          code: $('resetCode').value.trim(),
          new_password: newPassword
        })
      });
      $('loginEmail').value = $('confirmResetEmail').value.trim();
      $('loginPassword').value = '';
      $('resetCode').value = ''; $('newResetPassword').value = ''; $('confirmResetPassword').value = '';
      setAuthMode('login');
      showNotice($('authMessage'), result.message);
    } catch (error) {
      showNotice($('authMessage'), error.message, true);
    }
  });
  $('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault(); hideNotice($('authMessage'));
    try { await api('/api/login', { method: 'POST', body: JSON.stringify({ email: $('loginEmail').value, password: $('loginPassword').value }) }); await enterApp(); }
    catch (error) { showAuth(error.message, true); }
  });
  $('registerForm').addEventListener('submit', async (e) => {
    e.preventDefault(); hideNotice($('authMessage'));
    try {
      await api('/api/register', { method: 'POST', body: JSON.stringify({ invite_token: $('inviteToken').value.trim(), email: $('registerEmail').value, password: $('registerPassword').value }) });
      setAuthMode('login'); $('loginEmail').value = $('registerEmail').value; $('loginPassword').value = '';
      showAuth('Account created. Sign in on this browser to initialize your encryption key.', false);
    } catch (error) { showAuth(error.message, true); }
  });
  $('mobileMenuBtn').addEventListener('click', () => {
    const isOpen = $('appSidebar').classList.contains('mobile-open');
    setMobileNavigation(!isOpen);
  });
  $('sidebarScrim').addEventListener('click', () => setMobileNavigation(false));
  $('logoutBtn').addEventListener('click', logout);
  $('lostKeyLogout').addEventListener('click', logout);
  $('memberSearch').addEventListener('input', renderMembers);
  $('messageInput').addEventListener('input', () => { $('charCount').textContent = `${$('messageInput').value.length} / 4000`; $('messageInput').style.height = 'auto'; $('messageInput').style.height = `${Math.min($('messageInput').scrollHeight, 120)}px`; });
  $('messageForm').addEventListener('submit', sendCurrentMessage);
  $('inviteBtn').addEventListener('click', openInviteModal);
  $('createInviteBtn').addEventListener('click', createInvite);
  $('copyInviteBtn').addEventListener('click', () => copyText($('inviteCodeOutput').value, 'Invitation code copied.'));
  $('fingerprintBtn').addEventListener('click', openFingerprintModal);
  $('voiceCallBtn').addEventListener('click', () => startDirectCall(false));
  $('videoCallBtn').addEventListener('click', () => startDirectCall(true));
  $('meetingBtn').addEventListener('click', openMeetingModal);
  $('meetingClose').addEventListener('click', closeMeetingModal);
  $('startMeetingBtn').addEventListener('click', createMeeting);
  $('acceptCallBtn').addEventListener('click', acceptIncomingCall);
  $('declineCallBtn').addEventListener('click', declineIncomingCall);
  $('muteCallBtn').addEventListener('click', toggleCallMute);
  $('cameraCallBtn').addEventListener('click', toggleCallCamera);
  $('shareScreenBtn').addEventListener('click', toggleScreenShare);
  $('endCallBtn').addEventListener('click', endActiveCall);
  $('copyFingerprintBtn').addEventListener('click', () => copyText(state.fingerprint || '', 'Fingerprint copied.'));
  $('modalClose').addEventListener('click', closeModal);
  $('modalOverlay').addEventListener('click', (e) => { if (e.target === $('modalOverlay')) closeModal(); });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { closeModal(); setMobileNavigation(false); }
  });
  try { await enterApp(); } catch (error) { showAuth(''); }
}

async function enterApp() {
  state.me = await api('/api/me');
  let encryption;
  try { encryption = await initializeEncryption(); }
  catch (error) { showAuth(`Encryption initialization failed: ${error.message}`, true); return; }
  if (encryption.lost || encryption.mismatch) {
    $('authScreen').classList.add('hidden'); $('chatApp').classList.add('hidden'); $('lostKeyScreen').classList.remove('hidden');
    $('lostKeyScreen').querySelector('h2').textContent = encryption.lost ? 'This browser cannot unlock your messages.' : 'The local and registered keys do not match.';
    return;
  }
  $('authScreen').classList.add('hidden'); $('lostKeyScreen').classList.add('hidden'); $('chatApp').classList.remove('hidden');
  $('orgName').textContent = state.me.organization; $('orgInitial').textContent = initial(state.me.organization); $('myEmail').textContent = state.me.email; $('myAvatar').textContent = initial(state.me.email); $('myRole').textContent = state.me.role;
  $('inviteBtn').classList.toggle('hidden', state.me.role !== 'admin');
  const summary = await api('/api/users'); state.users = summary.users;
  $('teamCount').textContent = String(state.users.length + 1);
  renderMembers();
  if (state.pollTimer) clearInterval(state.pollTimer);
  if (state.directoryTimer) clearInterval(state.directoryTimer);
  state.pollTimer = setInterval(() => { if (state.selected) loadConversation(true).catch(() => {}); }, 2500);
  state.directoryTimer = setInterval(() => { refreshDirectory().catch(() => {}); }, 12000);
  if (state.callPollingTimer) clearInterval(state.callPollingTimer);
  state.callPollingTimer = setInterval(() => { pollIncomingCalls().catch(() => {}); }, 4000);
  pollIncomingCalls().catch(() => {});
}
async function logout() {
  setMobileNavigation(false);
  if (state.pollTimer) clearInterval(state.pollTimer); if (state.directoryTimer) clearInterval(state.directoryTimer); if (state.callPollingTimer) clearInterval(state.callPollingTimer); if (state.incomingCallTimer) clearTimeout(state.incomingCallTimer); state.incomingCallTimer = null; $('incomingCallOverlay').classList.add('hidden'); state.incomingCall = null; state.pollTimer = null; state.directoryTimer = null; state.callPollingTimer = null; if (state.activeCall) await cleanupCall(); state.selected = null; state.privateKey = null; state.myPublicKey = null; state.me = null; state.users = [];
  try { await api('/api/logout', { method: 'POST', body: JSON.stringify({}) }); } catch (_) {}
  $('chatApp').classList.add('hidden'); $('lostKeyScreen').classList.add('hidden'); showAuth('');
}
function renderMembers() {
  const list = $('memberList'); list.replaceChildren();
  const filter = $('memberSearch').value.trim().toLowerCase();
  const filtered = state.users.filter(u => `${u.email} ${u.role}`.toLowerCase().includes(filter));
  for (const u of filtered) {
    const btn = document.createElement('button'); btn.type = 'button'; btn.className = `member-button${state.selected?.id === u.id ? ' active' : ''}`;
    const avatar = document.createElement('span'); avatar.className = 'member-avatar'; avatar.textContent = initial(u.email);
    const meta = document.createElement('span'); meta.className = 'member-meta';
    const name = document.createElement('strong'); name.textContent = displayName(u.email);
    const status = document.createElement('span'); status.textContent = u.has_key ? 'Encryption ready' : 'Needs first sign-in'; if (!u.has_key) status.className = 'key-warning';
    meta.append(name, status);
    const dot = document.createElement('i'); dot.className = `member-status${u.has_key ? ' ready' : ''}`;
    btn.append(avatar, meta, dot); btn.title = u.email; btn.addEventListener('click', () => selectUser(u)); list.append(btn);
  }
  if (!filtered.length) { const empty = document.createElement('div'); empty.className = 'member-empty-message'; empty.textContent = state.users.length ? 'No teammates match this search.' : 'No teammates yet. Admins can invite employees.'; list.append(empty); }
}
async function refreshDirectory() {
  const selectedId = state.selected?.id;
  const data = await api('/api/users');
  state.users = data.users;
  if (selectedId) state.selected = state.users.find(u => u.id === selectedId) || null;
  renderMembers();
  if (state.selected && !state.selected.has_key) {
    $('keyState').textContent = 'Waiting for teammate key setup';
  } else if (state.selected) {
    $('keyState').textContent = 'Encryption ready';
  }
}
async function selectUser(user) {
  setMobileNavigation(false);
  if (!user.has_key) { toast('This teammate needs to sign in once to set up encryption.'); return; }
  state.selected = user; state.lastRenderSignature = ''; state.messages = [];
  $('conversationEmpty').classList.add('hidden'); $('conversation').classList.remove('hidden');
  $('contactName').textContent = user.email; $('contactAvatar').textContent = initial(user.email); $('keyState').textContent = 'Encryption ready';
  $('messageList').replaceChildren(); renderMembers();
  $('messageInput').focus();
  try { await loadConversation(); } catch (error) { toast(error.message); }
}
async function loadConversation(silent = false) {
  if (!state.selected) return;

  const data = await api(
    `/api/messages?with_user=${encodeURIComponent(state.selected.id)}`
  );

  const signature = data.messages.map(m => {
    const reactionSignature = (m.reactions || [])
      .map(r => `${r.id}:${r.created_at}:${r.ciphertext.length}`)
      .join(',');
    return `${m.id}:${m.ciphertext.length}:${reactionSignature}`;
  }).join('|');

  if (signature === state.lastRenderSignature) return;

  const decrypted = await Promise.all(data.messages.map(async m => {
    const reactions = await Promise.all((m.reactions || []).map(async reaction => {
      try {
        return {
          ...reaction,
          emoji: await decryptMessage(reaction),
          failed: false
        };
      } catch (_) {
        return { ...reaction, emoji: '', failed: true };
      }
    }));

    try {
      return {
        ...m,
        text: await decryptMessage(m),
        reactions,
        failed: false
      };
    } catch (_) {
      return {
        ...m,
        text: 'This message could not be decrypted or failed authentication.',
        reactions,
        failed: true
      };
    }
  }));

  state.messages = decrypted;
  state.lastRenderSignature = signature;
  renderMessages();

  if (!silent) {
    $('messageList').scrollTop = $('messageList').scrollHeight;
  }
}

function formatTime(value) {
  const date = new Date(value); if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}
function formatDate(value) { const d = new Date(value); return d.toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' }); }
function renderMessages() {
  const list = $('messageList'); const oldScroll = list.scrollTop; const wasNearBottom = list.scrollHeight - list.clientHeight - list.scrollTop < 90; list.replaceChildren();
  let currentDay = '';
  for (const m of state.messages) {
    const day = formatDate(m.created_at);
    if (day !== currentDay) { currentDay = day; const divider = document.createElement('div'); divider.className = 'day-divider'; divider.textContent = day; list.append(divider); }
    const mine = m.sender_id === state.me.id; const row = document.createElement('div'); row.className = `message-row${mine ? ' mine' : ''}${m.failed ? ' message-error' : ''}`;
    if (!mine) { const author = document.createElement('div'); author.className = 'message-author'; author.textContent = state.selected.email; row.append(author); }
    const bubble = document.createElement('div'); bubble.className = 'bubble';
    let stickerPayload = null;
    if (!m.failed) {
      try {
        const parsed = JSON.parse(m.text);
        if (parsed && parsed.type === 'sticker' && typeof parsed.emoji === 'string') stickerPayload = parsed;
      } catch (_) { /* ordinary text message */ }
    }
    if (stickerPayload) {
      bubble.classList.add('sticker-message');
      const art = document.createElement('span'); art.className = 'sticker-message-art'; art.textContent = stickerPayload.emoji;
      const caption = document.createElement('span'); caption.className = 'sticker-message-caption'; caption.textContent = stickerPayload.label || 'Sticker';
      bubble.append(art, caption);
    } else {
      bubble.textContent = m.text;
    }
    const time = document.createElement('div'); time.className = 'message-time'; time.textContent = `${formatTime(m.created_at)}${mine ? '  ✓' : ''}`;
    row.append(bubble, time);
    row.dataset.messageId = String(m.id);

    const reactionGroups = new Map();
    for (const reaction of (m.reactions || [])) {
      if (reaction.failed || !reaction.emoji) continue;

      const group = reactionGroups.get(reaction.emoji) || {
        count: 0,
        mine: false
      };

      group.count += 1;
      if (Number(reaction.user_id) === Number(state.me.id)) {
        group.mine = true;
      }

      reactionGroups.set(reaction.emoji, group);
    }

    if (reactionGroups.size) {
      const reactionDisplay = document.createElement('div');
      reactionDisplay.className = 'message-reactions';

      for (const [emoji, group] of reactionGroups) {
        const badge = document.createElement('button');
        badge.type = 'button';
        badge.className = `message-reaction${group.mine ? ' mine' : ''}`;
        badge.textContent = `${emoji} ${group.count}`;
        badge.title = group.mine ? 'Your reaction' : 'Message reaction';

        badge.addEventListener('click', () => {
          window.SSCFeatures?.openReactionPicker?.(m.id);
        });

        reactionDisplay.append(badge);
      }

      row.append(reactionDisplay);
    }
    if (!m.failed && (
      window.SSCFeatures?.createTaskFromMessage ||
      window.SSCFeatures?.openReactionPicker
    )) {
      const tools = document.createElement('div');
      tools.className = 'message-tools';

      if (window.SSCFeatures?.openReactionPicker) {
        const reactionButton = document.createElement('button');
        reactionButton.type = 'button';
        reactionButton.className = 'message-tool-btn';
        reactionButton.textContent = 'React';
        reactionButton.addEventListener('click', () => {
          window.SSCFeatures.openReactionPicker(m.id);
        });
        tools.append(reactionButton);
      }

      if (window.SSCFeatures?.createTaskFromMessage) {
        const taskButton = document.createElement('button');
        taskButton.type = 'button';
        taskButton.className = 'message-tool-btn';
        taskButton.textContent = '\uFF0B Task';
        taskButton.addEventListener('click', () => {
          window.SSCFeatures.createTaskFromMessage(m.text);
        });
        tools.append(taskButton);
      }

      row.append(tools);
    }
    list.append(row);
  }
  if (wasNearBottom || !state.messages.length) list.scrollTop = list.scrollHeight; else list.scrollTop = oldScroll;
}
async function sendCurrentMessage(event) {
  event.preventDefault();
  const text = $('messageInput').value;
  if (!state.selected || !text.trim()) return;
  const target = state.selected;
  $('sendBtn').disabled = true;
  try {
    if (text.length > 4000) throw new Error('Message is too long.');
    const encrypted = await encryptMessage(text, target);
    await api('/api/messages', { method: 'POST', body: JSON.stringify(encrypted) });
    $('messageInput').value = ''; $('messageInput').style.height = 'auto'; $('charCount').textContent = '0 / 4000';
    state.lastRenderSignature = ''; await loadConversation(); $('messageInput').focus();
  } catch (error) { toast(error.message); }
  finally { $('sendBtn').disabled = false; }
}
function openModal(type) {
  $('modalOverlay').classList.remove('hidden'); $('modalMessage').classList.add('hidden');
  $('inviteModalBody').classList.toggle('hidden', type !== 'invite'); $('fingerprintModalBody').classList.toggle('hidden', type !== 'fingerprint');
  $('modalEyebrow').textContent = type === 'invite' ? 'WORKSPACE ADMIN' : 'CONTACT VERIFICATION';
  $('modalTitle').textContent = type === 'invite' ? 'Invite a teammate' : 'Encryption fingerprint';
  $('modalDescription').textContent = type === 'invite' ? 'Create a one-time invitation for an employee.' : 'A fingerprint is a compact identity check for the public encryption key.';
}
function closeModal() { $('modalOverlay').classList.add('hidden'); }
function openInviteModal() { openModal('invite'); $('inviteResult').classList.add('hidden'); $('inviteCodeOutput').value = ''; }
async function createInvite() {
  $('createInviteBtn').disabled = true; hideNotice($('modalMessage'));
  try {
    const result = await api('/api/invites', { method: 'POST', body: JSON.stringify({ expires_hours: Number($('inviteValidity').value) }) });
    $('inviteCodeOutput').value = result.invite_token; $('inviteResult').classList.remove('hidden'); toast('One-time invitation created. Share it privately.');
  } catch (error) { showNotice($('modalMessage'), error.message, true); }
  finally { $('createInviteBtn').disabled = false; }
}
async function openFingerprintModal() {
  if (!state.selected?.public_key) return;
  openModal('fingerprint'); $('fingerprintEmail').textContent = state.selected.email; $('fingerprintValue').textContent = 'Calculating…';
  try { state.fingerprint = await fingerprintOf(state.selected.public_key); $('fingerprintValue').textContent = state.fingerprint; }
  catch (_) { $('fingerprintValue').textContent = 'Could not calculate fingerprint.'; }
}
async function copyText(text, success) {
  try { await navigator.clipboard.writeText(text); toast(success); }
  catch (_) { const area = document.createElement('textarea'); area.value = text; document.body.append(area); area.select(); const ok = document.execCommand('copy'); area.remove(); toast(ok ? success : 'Select and copy the value manually.'); }
}


function openMeetingModal() {
  if (!state.users.length) { toast('Invite teammates before starting a meeting.'); return; }
  const holder = $('meetingParticipants'); holder.replaceChildren();
  for (const user of state.users) {
    const label = document.createElement('label'); label.className = 'meeting-member-option';
    const input = document.createElement('input'); input.type = 'checkbox'; input.value = String(user.id); input.name = 'meetingMember';
    const text = document.createElement('span'); text.textContent = user.email;
    label.append(input, text); holder.append(label);
  }
  $('meetingMessage').classList.add('hidden');
  $('meetingOverlay').classList.remove('hidden');
}
function closeMeetingModal() { $('meetingOverlay').classList.add('hidden'); }
async function createMeeting() {
  const ids = Array.from($('meetingParticipants').querySelectorAll('input:checked')).map(input => Number(input.value));
  if (!ids.length) { showNotice($('meetingMessage'), 'Select at least one teammate.', true); return; }
  if (ids.length > 3) { showNotice($('meetingMessage'), 'The prototype supports up to four participants including you.', true); return; }
  $('startMeetingBtn').disabled = true;
  try {
    const call = await api('/api/calls', { method: 'POST', body: JSON.stringify({ call_type: 'meeting', participant_ids: ids, title: $('meetingName').value.trim() || 'Team meeting', video_enabled: true }) });
    closeMeetingModal(); await openCall(call);
  } catch (error) { showNotice($('meetingMessage'), error.message, true); }
  finally { $('startMeetingBtn').disabled = false; }
}
async function startDirectCall(videoEnabled) {
  if (!state.selected) { toast('Choose a teammate first.'); return; }
  const peer = state.selected;
  try {
    const call = await api('/api/calls', { method: 'POST', body: JSON.stringify({ call_type: 'direct', participant_ids: [peer.id], title: `${videoEnabled ? 'Video' : 'Voice'} call with ${displayName(peer.email)}`, video_enabled: videoEnabled }) });
    await openCall(call);
  } catch (error) { toast(error.message); }
}
function wsUrl(path) {
  const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${scheme}//${location.host}${path}`;
}
async function openCall(call) {
  if (state.activeCall) await cleanupCall();
  state.activeCall = call; state.peerConnections = new Map(); state.audioSenders = new Map(); state.videoSenders = new Map(); state.pendingIce = new Map();
  $('callTitle').textContent = call.title || 'Secure Shell call'; $('callStatus').textContent = 'Requesting microphone and camera…'; $('callTimer').textContent = '00:00';
  $('callVideoGrid').replaceChildren(); $('callOverlay').classList.remove('hidden');
  $('muteCallBtn').classList.remove('active'); $('muteCallBtn').querySelector('small').textContent = 'Mute';
  $('cameraCallBtn').querySelector('small').textContent = call.video_enabled ? 'Camera on' : 'Camera off';
  $('shareScreenBtn').classList.remove('active'); $('shareScreenBtn').querySelector('small').textContent = 'Share screen';
  try {
    try {
      state.localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: call.video_enabled ? { facingMode: 'user' } : false });
    } catch (error) {
      if (call.video_enabled) {
        try { state.localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false }); toast('Camera unavailable. Joining with microphone only.'); }
        catch (_) { throw new Error('Microphone permission is required to join a call. Check browser permissions.'); }
      } else {
        throw new Error('Microphone permission is required to join a call. Check browser permissions.');
      }
    }
    addLocalVideoTile();
    state.callConfig = await api('/api/calls/config');
    await connectCallSocket(call.call_id);
    state.callStartedAt = Date.now();
    if (state.callTimer) clearInterval(state.callTimer);
    state.callTimer = setInterval(() => {
      const seconds = Math.floor((Date.now() - state.callStartedAt) / 1000);
      $('callTimer').textContent = `${String(Math.floor(seconds / 60)).padStart(2, '0')}:${String(seconds % 60).padStart(2, '0')}`;
    }, 1000);
    $('callStatus').textContent = 'Waiting for participants…';
  } catch (error) {
    await cleanupCall();
    throw error;
  }
}

function addLocalVideoTile() {
  const tile = document.createElement('div'); tile.className = 'call-tile local-tile'; tile.id = 'callTileLocal';
  const video = document.createElement('video'); video.autoplay = true; video.playsInline = true; video.muted = true;
  video.srcObject = state.localStream; video.classList.toggle('video-hidden', !state.localStream?.getVideoTracks().length);
  const avatar = document.createElement('div'); avatar.className = 'call-avatar'; avatar.textContent = initial(state.me?.email);
  tile.classList.toggle('audio-only', !state.localStream?.getVideoTracks().length);
  const label = document.createElement('span'); label.className = 'call-tile-label'; label.textContent = 'You';
  tile.append(video, avatar, label); $('callVideoGrid').append(tile); state.localVideoElement = video;
}
function addRemoteVideoTile(peerId, stream) {
  let tile = $(`callTile${peerId}`);
  if (!tile) {
    tile = document.createElement('div'); tile.className = 'call-tile'; tile.id = `callTile${peerId}`;
    const video = document.createElement('video'); video.autoplay = true; video.playsInline = true;
    const audio = document.createElement('audio'); audio.autoplay = true; audio.playsInline = true;
    const avatar = document.createElement('div'); avatar.className = 'call-avatar'; avatar.textContent = initial(state.users.find(u => u.id === peerId)?.email || 'T');
    const label = document.createElement('span'); label.className = 'call-tile-label'; label.textContent = state.users.find(u => u.id === peerId)?.email || `Participant ${peerId}`;
    tile.append(video, audio, avatar, label); $('callVideoGrid').append(tile);
  }
  const video = tile.querySelector('video'); const audio = tile.querySelector('audio');
  const videoTracks = stream.getVideoTracks(); const audioTracks = stream.getAudioTracks();
  video.srcObject = videoTracks.length ? new MediaStream(videoTracks) : null;
  audio.srcObject = audioTracks.length ? new MediaStream(audioTracks) : null;
  video.classList.toggle('video-hidden', videoTracks.length === 0);
  tile.classList.toggle('audio-only', videoTracks.length === 0);
  video.play().catch(() => {}); audio.play().catch(() => {});
}
async function connectCallSocket(callId) {
  return new Promise((resolve, reject) => {
    const socket = new WebSocket(wsUrl(`/ws/calls/${encodeURIComponent(callId)}`)); state.callSocket = socket;
    let settled = false;
    const timeout = setTimeout(() => { if (!settled) { settled = true; reject(new Error('Call signalling timed out.')); socket.close(); } }, 10000);
    socket.onopen = () => { if (!settled) { settled = true; clearTimeout(timeout); resolve(); } };
    socket.onerror = () => { if (!settled) { settled = true; clearTimeout(timeout); reject(new Error('Could not connect to the call service. Check that the server and Tailscale Serve are running.')); } };
    socket.onclose = (event) => { if (!settled) { settled = true; clearTimeout(timeout); reject(new Error(event.reason || 'Call connection was refused.')); } else if (state.activeCall) { $('callStatus').textContent = 'Call connection closed.'; } };
    socket.onmessage = (event) => handleCallSignal(JSON.parse(event.data)).catch(error => toast(error.message));
  });
}
function sendCallSignal(type, to, payload) {
  if (state.callSocket?.readyState === WebSocket.OPEN) state.callSocket.send(JSON.stringify({ type, to, payload }));
}
async function ensurePeerConnection(peerId, offerIfInitiator) {
  if (state.peerConnections.has(peerId)) return state.peerConnections.get(peerId);
  const pc = new RTCPeerConnection(state.callConfig || { iceServers: [{ urls: ['stun:stun.l.google.com:19302'] }] });
  state.peerConnections.set(peerId, pc); state.pendingIce.set(peerId, []);
  const audioTransceiver = pc.addTransceiver('audio', { direction: 'sendrecv' });
  const videoTransceiver = pc.addTransceiver('video', { direction: 'sendrecv' });
  state.audioSenders.set(peerId, audioTransceiver.sender); state.videoSenders.set(peerId, videoTransceiver.sender);
  const audioTrack = state.localStream?.getAudioTracks()[0]; const videoTrack = state.screenStream?.getVideoTracks()[0] || state.localStream?.getVideoTracks()[0];
  await audioTransceiver.sender.replaceTrack(audioTrack || null); await videoTransceiver.sender.replaceTrack(videoTrack || null);
  pc.onicecandidate = event => { if (event.candidate) sendCallSignal('ice', peerId, event.candidate.toJSON()); };
  pc.ontrack = event => {
    const stream = event.streams[0] || new MediaStream([event.track]);
    addRemoteVideoTile(peerId, stream);
    $('callStatus').textContent = 'Connected';
  };
  pc.onconnectionstatechange = () => {
    if (pc.connectionState === 'connected') $('callStatus').textContent = 'Connected';
    if (pc.connectionState === 'failed') $('callStatus').textContent = 'Connection failed. A TURN relay may be required on this network.';
  };
  pc.oniceconnectionstatechange = () => {
    if (pc.iceConnectionState === 'failed') $('callStatus').textContent = 'Network path failed. Configure a TURN relay for restrictive networks.';
  };
  if (offerIfInitiator && Number(state.me.id) < Number(peerId)) {
    const offer = await pc.createOffer(); await pc.setLocalDescription(offer); sendCallSignal('offer', peerId, pc.localDescription.toJSON());
  }
  return pc;
}
async function flushPendingIce(peerId, pc) {
  const pending = state.pendingIce.get(peerId) || [];
  for (const candidate of pending) { try { await pc.addIceCandidate(candidate); } catch (_) {} }
  state.pendingIce.set(peerId, []);
}
async function handleCallSignal(message) {
  if (!state.activeCall) return;
  if (message.type === 'room-state') {
    for (const peerId of message.participants || []) await ensurePeerConnection(Number(peerId), true);
    if (message.participants?.length) $('callStatus').textContent = 'Negotiating media…';
    return;
  }
  if (message.type === 'peer-joined') {
    await ensurePeerConnection(Number(message.user_id), true); $('callStatus').textContent = 'Teammate joining…'; return;
  }
  if (message.type === 'peer-left') {
    const peerId = Number(message.user_id); state.peerConnections.get(peerId)?.close(); state.peerConnections.delete(peerId); state.audioSenders.delete(peerId); state.videoSenders.delete(peerId); state.pendingIce.delete(peerId); $(`callTile${peerId}`)?.remove();
    return;
  }
  if (message.type === 'call-ended') { toast('The meeting has ended.'); await cleanupCall(); return; }
  if (message.type === 'peer-unavailable') { $('callStatus').textContent = 'A participant is not connected yet.'; return; }
  if (message.type === 'error') { toast(message.message || 'Call signalling error.'); return; }
  const peerId = Number(message.from); if (!peerId) return;
  const pc = await ensurePeerConnection(peerId, false);
  if (message.type === 'offer') {
    await pc.setRemoteDescription(new RTCSessionDescription(message.payload)); await flushPendingIce(peerId, pc);
    const answer = await pc.createAnswer(); await pc.setLocalDescription(answer); sendCallSignal('answer', peerId, pc.localDescription.toJSON());
  } else if (message.type === 'answer') {
    await pc.setRemoteDescription(new RTCSessionDescription(message.payload)); await flushPendingIce(peerId, pc);
  } else if (message.type === 'ice') {
    const candidate = new RTCIceCandidate(message.payload);
    if (pc.remoteDescription) await pc.addIceCandidate(candidate); else state.pendingIce.get(peerId)?.push(candidate);
  }
}
async function toggleCallMute() {
  const track = state.localStream?.getAudioTracks()[0]; if (!track) return;
  track.enabled = !track.enabled; $('muteCallBtn').classList.toggle('active', !track.enabled); $('muteCallBtn').querySelector('small').textContent = track.enabled ? 'Mute' : 'Unmute';
}
async function toggleCallCamera() {
  if (!state.activeCall) return;
  try {
    let track = state.localStream?.getVideoTracks()[0];
    if (!track) {
      const camera = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'user' }, audio: false });
      track = camera.getVideoTracks()[0]; state.localStream.addTrack(track);
      for (const sender of state.videoSenders.values()) await sender.replaceTrack(track);
      if (state.localVideoElement) { state.localVideoElement.srcObject = state.localStream; state.localVideoElement.classList.remove('video-hidden'); $('callTileLocal')?.classList.remove('audio-only'); }
    } else {
      track.enabled = !track.enabled;
    }
    const enabled = track.enabled;
    $('cameraCallBtn').classList.toggle('active', enabled); $('cameraCallBtn').querySelector('small').textContent = enabled ? 'Camera on' : 'Camera off';
    if (state.localVideoElement) state.localVideoElement.classList.toggle('video-hidden', !enabled);
    $('callTileLocal')?.classList.toggle('audio-only', !enabled);
  } catch (_) { toast('Camera permission was denied or the camera is unavailable.'); }
}
async function toggleScreenShare() {
  if (!state.activeCall) return;
  if (state.screenStream) {
    state.screenStream.getTracks().forEach(track => track.stop()); return;
  }
  if (!navigator.mediaDevices?.getDisplayMedia) { toast('Screen sharing is not supported by this browser or device. Try Chrome on a desktop.'); return; }
  try {
    state.screenStream = await navigator.mediaDevices.getDisplayMedia({ video: { frameRate: 15 }, audio: false });
    const track = state.screenStream.getVideoTracks()[0];
    for (const sender of state.videoSenders.values()) await sender.replaceTrack(track);
    if (state.localVideoElement) { state.localVideoElement.srcObject = state.screenStream; state.localVideoElement.classList.remove('video-hidden'); $('callTileLocal')?.classList.remove('audio-only'); }
    $('shareScreenBtn').classList.add('active'); $('shareScreenBtn').querySelector('small').textContent = 'Stop sharing';
    track.onended = async () => {
      if (!state.activeCall) return;
      const camera = state.localStream?.getVideoTracks()[0] || null;
      for (const sender of state.videoSenders.values()) { try { await sender.replaceTrack(camera); } catch (_) {} }
      state.screenStream = null; if (state.localVideoElement) { state.localVideoElement.srcObject = state.localStream; state.localVideoElement.classList.toggle('video-hidden', !camera || !camera.enabled); $('callTileLocal')?.classList.toggle('audio-only', !camera || !camera.enabled); }
      $('shareScreenBtn').classList.remove('active'); $('shareScreenBtn').querySelector('small').textContent = 'Share screen';
    };
  } catch (error) { state.screenStream = null; toast(error.name === 'NotAllowedError' ? 'Screen sharing was cancelled.' : 'Could not start screen sharing.'); }
}
async function endActiveCall() {
  if (!state.activeCall) return;
  const id = state.activeCall.call_id;
  try { await api(`/api/calls/${encodeURIComponent(id)}/end`, { method: 'POST', body: JSON.stringify({}) }); }
  catch (error) { toast(error.message); }
  await cleanupCall();
}
async function cleanupCall() {
  if (state.callTimer) clearInterval(state.callTimer); state.callTimer = null; state.callStartedAt = null;
  if (state.callSocket) { const socket = state.callSocket; state.callSocket = null; try { socket.close(); } catch (_) {} }
  for (const pc of state.peerConnections.values()) { try { pc.close(); } catch (_) {} }
  state.peerConnections.clear(); state.audioSenders.clear(); state.videoSenders.clear(); state.pendingIce.clear();
  for (const stream of [state.localStream, state.screenStream]) if (stream) stream.getTracks().forEach(track => track.stop());
  state.localStream = null; state.screenStream = null; state.localVideoElement = null; state.activeCall = null; state.callConfig = null;
  $('callOverlay').classList.add('hidden'); $('callVideoGrid').replaceChildren();
}
async function pollIncomingCalls() {
  if (!state.me || state.activeCall || state.incomingCall) return;
  const data = await api('/api/calls/incoming');
  const call = data.calls.find(item => !state.seenIncomingCalls.has(item.call_id));
  if (!call) return;
  state.incomingCall = call; state.seenIncomingCalls.add(call.call_id);
  if (state.incomingCallTimer) clearTimeout(state.incomingCallTimer);
  state.incomingCallTimer = setTimeout(() => { if (state.incomingCall?.call_id === call.call_id) { $('incomingCallOverlay').classList.add('hidden'); state.incomingCall = null; toast('Missed call invitation.'); } }, call.call_type === 'direct' ? 85000 : 15 * 60 * 1000);
  $('incomingCallTitle').textContent = call.call_type === 'meeting' ? call.title : `${call.video_enabled ? 'Video' : 'Voice'} call`;
  $('incomingCallMeta').textContent = `${call.caller_email} is inviting you to ${call.call_type === 'meeting' ? 'a meeting' : 'a call'}.`;
  $('incomingAvatar').textContent = initial(call.caller_email); $('incomingCallOverlay').classList.remove('hidden');
}
async function acceptIncomingCall() {
  if (!state.incomingCall) return;
  if (state.incomingCallTimer) clearTimeout(state.incomingCallTimer); state.incomingCallTimer = null;
  $('acceptCallBtn').disabled = true;
  try {
    const call = await api(`/api/calls/${encodeURIComponent(state.incomingCall.call_id)}/accept`, { method: 'POST', body: JSON.stringify({}) });
    $('incomingCallOverlay').classList.add('hidden'); state.incomingCall = null; await openCall(call);
  } catch (error) { toast(error.message); $('incomingCallOverlay').classList.add('hidden'); state.incomingCall = null; }
  finally { $('acceptCallBtn').disabled = false; }
}
async function declineIncomingCall() {
  if (!state.incomingCall) return;
  if (state.incomingCallTimer) clearTimeout(state.incomingCallTimer); state.incomingCallTimer = null;
  const id = state.incomingCall.call_id; $('incomingCallOverlay').classList.add('hidden'); state.incomingCall = null;
  try { await api(`/api/calls/${encodeURIComponent(id)}/decline`, { method: 'POST', body: JSON.stringify({}) }); } catch (error) { toast(error.message); }
}

window.addEventListener('DOMContentLoaded', bootstrap);
