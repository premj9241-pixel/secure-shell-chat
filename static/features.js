'use strict';

(() => {
  const stickerSet = [
    ['🎉', 'Celebrate'], ['🚀', 'Ship it'], ['🔥', 'On fire'], ['💡', 'Great idea'],
    ['👏', 'Well done'], ['✅', 'Approved'], ['👀', 'Looking into it'], ['🤝', 'Deal'],
    ['🧠', 'Think mode'], ['☕', 'Coffee break'], ['🫡', 'On it'], ['💯', 'Exactly'],
    ['🥳', 'Big win'], ['🧩', 'Let’s solve it'], ['⚡', 'Quick update'], ['💚', 'Thanks']
  ];
  const quickReactions = ['👍', '❤️', '😂', '🎉', '🔥', '👀'];
  let hub = null;
  let reactionPopover = null;
  let currentProjectId = null;

  const $f = (id) => document.getElementById(id);
  const safeText = (value) => String(value ?? '');
  const addEl = (tag, className, text) => {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  };

  function addUi() {
    const actions = document.querySelector('.topbar-actions');
    if (actions && !$f('workHubBtn')) {
      const btn = addEl('button', 'secondary-btn compact feature-top-btn', '▦ Work hub');
      btn.id = 'workHubBtn'; btn.type = 'button'; btn.addEventListener('click', openHub);
      actions.insertBefore(btn, $f('meetingBtn'));
    }
    const composerBottom = document.querySelector('.composer-bottom');
    if (composerBottom && !$f('stickerBtn')) {
      const btn = addEl('button', 'sticker-trigger', '☺ Stickers');
      btn.id = 'stickerBtn'; btn.type = 'button';
      btn.addEventListener('click', toggleStickerPanel);
      composerBottom.insertBefore(btn, $f('sendBtn'));
      const panel = addEl('div', 'sticker-panel hidden'); panel.id = 'stickerPanel';
      const title = addEl('div', 'sticker-panel-title', 'Quick stickers'); panel.append(title);
      const grid = addEl('div', 'sticker-grid');
      for (const [emoji, label] of stickerSet) {
        const button = addEl('button', 'sticker-choice'); button.type = 'button'; button.title = label;
        const art = addEl('span', 'sticker-choice-art', emoji);
        const caption = addEl('span', 'sticker-choice-caption', label);
        button.append(art, caption); button.addEventListener('click', () => sendSticker(emoji, label)); grid.append(button);
      }
      panel.append(grid);
      const composer = document.querySelector('.composer');
      composer?.insertBefore(panel, composer.firstChild);
    }
    if ($f('conversation') && !$f('decisionBtn')) {
      const actionsNode = document.querySelector('.conversation-actions');
      if (actionsNode) {
        const btn = addEl('button', 'secondary-btn compact feature-decision-btn', '✓ Decision');
        btn.id = 'decisionBtn'; btn.type = 'button'; btn.title = 'Create a verifiable decision receipt';
        btn.addEventListener('click', createDirectDecision); actionsNode.append(btn);
      }
    }
    if (!$f('workHubOverlay')) buildHub();
  }

  function buildHub() {
    hub = addEl('div', 'feature-overlay hidden'); hub.id = 'workHubOverlay';
    hub.setAttribute('role', 'dialog'); hub.setAttribute('aria-modal', 'true');
    const panel = addEl('section', 'feature-panel');
    const header = addEl('header', 'feature-header');
    const heading = addEl('div'); heading.append(addEl('span', 'eyebrow', 'SECURE SHELL WORKSPACE'), addEl('h2', '', 'Work hub'), addEl('p', 'muted', 'Projects, action items, device trust and security controls.'));
    const close = addEl('button', 'feature-close', '×'); close.type = 'button'; close.setAttribute('aria-label', 'Close work hub'); close.addEventListener('click', closeHub);
    header.append(heading, close);
    const tabs = addEl('nav', 'feature-tabs');
    const tabNames = [['projects', 'Project vaults'], ['tasks', 'Tasks'], ['decisions', 'Decision receipts'], ['devices', 'Trust passport'], ['security', 'Security centre']];
    for (const [id, label] of tabNames) {
      const button = addEl('button', 'feature-tab', label); button.type = 'button'; button.dataset.tab = id;
      button.addEventListener('click', () => showTab(id)); tabs.append(button);
    }
    const content = addEl('div', 'feature-content'); content.id = 'workHubContent';
    panel.append(header, tabs, content); hub.append(panel); document.body.append(hub);
    hub.addEventListener('click', (event) => { if (event.target === hub) closeHub(); });
    document.addEventListener('keydown', (event) => { if (event.key === 'Escape') { closeHub(); closeStickerPanel(); closeReactionPopover(); } });
  }

  async function openHub() {
    if (!hub) buildHub();
    hub.classList.remove('hidden');
    await showTab('projects');
  }
  function closeHub() { hub?.classList.add('hidden'); }

  async function showTab(tab) {
    document.querySelectorAll('.feature-tab').forEach(button => button.classList.toggle('active', button.dataset.tab === tab));
    const content = $f('workHubContent'); content.replaceChildren(addEl('div', 'feature-loading', 'Loading…'));
    try {
      if (tab === 'projects') await renderProjects(content);
      else if (tab === 'tasks') await renderTasks(content);
      else if (tab === 'decisions') await renderDecisions(content);
      else if (tab === 'devices') await renderDevices(content);
      else if (tab === 'security') await renderSecurity(content);
    } catch (error) {
      content.replaceChildren(addEl('div', 'feature-error', error.message || 'Could not load this section.'));
    }
  }

  function sectionHeading(title, description, buttonText, onClick) {
    const top = addEl('div', 'feature-section-heading');
    const copy = addEl('div'); copy.append(addEl('h3', '', title), addEl('p', 'muted', description));
    top.append(copy);
    if (buttonText) { const button = addEl('button', 'primary-btn feature-small-btn', buttonText); button.type = 'button'; button.addEventListener('click', onClick); top.append(button); }
    return top;
  }

  async function renderProjects(content) {
    content.replaceChildren(sectionHeading('Project vaults', 'Private project spaces. Project notes and decisions are encrypted for active members in the browser.', '＋ Create project', createProject));
    const data = await api('/api/projects');
    if (!data.projects.length) { content.append(addEl('div', 'feature-empty', 'No project vaults yet. Create one and invite your teammates.')); return; }
    const list = addEl('div', 'feature-card-grid');
    for (const project of data.projects) {
      const card = addEl('button', 'feature-project-card'); card.type = 'button';
      card.append(addEl('span', 'project-icon', '▣'), addEl('strong', '', project.name), addEl('small', '', `${project.member_count} members · Created ${new Date(project.created_at).toLocaleDateString()}`));
      card.addEventListener('click', () => openProject(project)); list.append(card);
    }
    content.append(list);
  }

  async function createProject() {
    const existing = document.querySelector('.project-create-form'); existing?.remove();
    const content = $f('workHubContent');
    const form = addEl('form', 'feature-form project-create-form');
    const name = addEl('input'); name.required = true; name.maxLength = 80; name.placeholder = 'Project name';
    const label = addEl('label', 'feature-field-label', 'Project name'); label.append(name);
    const memberLabel = addEl('label', 'feature-field-label', 'Add teammates');
    const select = addEl('select'); select.multiple = true; select.size = Math.min(5, Math.max(2, state.users.length));
    for (const user of state.users.filter(item => item.has_key)) { const option = addEl('option', '', user.email); option.value = String(user.id); select.append(option); }
    memberLabel.append(select);
    const actions = addEl('div', 'feature-form-actions'); const cancel = addEl('button', 'secondary-btn compact', 'Cancel'); cancel.type = 'button'; cancel.addEventListener('click', () => form.remove());
    const submit = addEl('button', 'primary-btn feature-small-btn', 'Create vault'); submit.type = 'submit'; actions.append(cancel, submit);
    form.append(label, memberLabel, actions); form.addEventListener('submit', async (event) => {
      event.preventDefault(); submit.disabled = true;
      try {
        const member_ids = Array.from(select.selectedOptions).map(option => Number(option.value));
        await api('/api/projects', { method: 'POST', body: JSON.stringify({ name: name.value.trim(), member_ids }) });
        toast('Project vault created.'); await renderProjects(content);
      } catch (error) { toast(error.message); submit.disabled = false; }
    });
    content.append(form); name.focus();
  }

  function runSafeSend(text) {
    const scan = typeof scanSensitiveText === 'function' ? scanSensitiveText(text) : { blocked: [], warnings: [] };
    if (scan.blocked.length) { toast(`SafeSend blocked this record: ${scan.blocked.join(', ')} detected.`); return false; }
    if (scan.warnings.length && !window.confirm(`SafeSend warning: this content may contain ${scan.warnings.join(', ')}. The scan runs only in this browser before encryption. Save anyway?`)) return false;
    return true;
  }

  async function encryptForMembers(text, members) {
    const aesKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, aesKey, encoder.encode(text));
    const rawAes = await crypto.subtle.exportKey('raw', aesKey);
    const wraps = {};
    for (const member of members) {
      const jwk = Number(member.id) === Number(state.me.id) ? state.myPublicKey : member.public_key;
      if (!jwk) throw new Error(`Encryption key is missing for ${member.email || 'a project member'}.`);
      const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['encrypt']);
      wraps[String(member.id)] = standardBase64(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, rawAes));
    }
    return { ciphertext: standardBase64(ciphertext), iv: standardBase64(iv), wraps };
  }

  async function decryptFeatureItem(item) {
    if (!item.wrapped_key) throw new Error('This browser does not have the key for this encrypted record.');
    const rawAes = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, state.privateKey, fromBase64(item.wrapped_key));
    const key = await crypto.subtle.importKey('raw', rawAes, { name: 'AES-GCM' }, false, ['decrypt']);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(item.iv), tagLength: 128 }, key, fromBase64(item.ciphertext));
    return decoder.decode(plain);
  }

  async function openProject(project) {
    currentProjectId = project.id;
    const content = $f('workHubContent'); content.replaceChildren(addEl('div', 'feature-loading', `Opening ${project.name}…`));
    const [membersData, itemsData] = await Promise.all([
      api(`/api/projects/${project.id}/members`), api(`/api/projects/${project.id}/items`)
    ]);
    const members = membersData.members;
    content.replaceChildren();
    const back = addEl('button', 'secondary-btn compact', '← All projects'); back.type = 'button'; back.addEventListener('click', () => renderProjects(content)); content.append(back);
    content.append(sectionHeading(project.name, `${members.length} members · Project vault`, '＋ Add vault item', () => createProjectItem(project, members)));
    const memberLine = addEl('div', 'feature-members-line', members.map(m => m.email).join(' · ')); content.append(memberLine);
    if (!itemsData.items.length) { content.append(addEl('div', 'feature-empty', 'This vault is empty. Add an encrypted note, task or decision.')); return; }
    const list = addEl('div', 'feature-record-list');
    for (const item of itemsData.items) {
      const card = addEl('article', `feature-record ${item.item_type}`);
      const head = addEl('div', 'feature-record-head'); head.append(addEl('strong', '', item.item_type === 'decision' ? '✓ Decision receipt' : item.item_type === 'task' ? '□ Task' : '▤ Encrypted note'), addEl('small', '', new Date(item.created_at).toLocaleString()));
      const body = addEl('p', 'feature-record-body', 'Decrypting…');
      try { body.textContent = await decryptFeatureItem(item); } catch (error) { body.textContent = error.message; body.classList.add('feature-error'); }
      card.append(head, body);
      if (item.item_type === 'task') {
        card.append(addEl('small', 'feature-record-meta', `Status: ${item.status}${item.due_date ? ` · Due ${item.due_date}` : ''}`));
        if ([item.author_id, item.assignee_id].includes(state.me.id)) {
          const toggle = addEl('button', 'secondary-btn compact', item.status === 'completed' ? 'Reopen task' : 'Mark complete'); toggle.type = 'button';
          toggle.addEventListener('click', async () => { await api(`/api/projects/${project.id}/items/${item.id}/complete`, { method: 'POST', body: JSON.stringify({}) }); await openProject(project); }); card.append(toggle);
        }
      }
      if (item.integrity_hash) card.append(addEl('small', 'feature-hash', `Integrity hash: ${item.integrity_hash}`));
      list.append(card);
    }
    content.append(list);
  }

  async function createProjectItem(project, members) {
    const content = $f('workHubContent');
    document.querySelector('.project-item-form')?.remove();
    const form = addEl('form', 'feature-form project-item-form');
    const typeLabel = addEl('label', 'feature-field-label', 'Record type'); const type = addEl('select');
    for (const [value, labelText] of [['note', 'Encrypted note'], ['task', 'Project task'], ['decision', 'Decision receipt']]) { const o = addEl('option', '', labelText); o.value = value; type.append(o); }
    typeLabel.append(type);
    const textLabel = addEl('label', 'feature-field-label', 'Content'); const text = addEl('textarea'); text.required = true; text.maxLength = 4000; text.rows = 4; text.placeholder = 'Write project information. It will be encrypted for project members.'; textLabel.append(text);
    const assigneeLabel = addEl('label', 'feature-field-label hidden', 'Task assignee'); const assignee = addEl('select');
    for (const member of members) { const o = addEl('option', '', member.email); o.value = String(member.id); assignee.append(o); }
    assigneeLabel.append(assignee);
    const dueLabel = addEl('label', 'feature-field-label hidden', 'Due date'); const due = addEl('input'); due.type = 'date'; dueLabel.append(due);
    type.addEventListener('change', () => { assigneeLabel.classList.toggle('hidden', type.value !== 'task'); dueLabel.classList.toggle('hidden', type.value !== 'task'); });
    const actions = addEl('div', 'feature-form-actions'); const cancel = addEl('button', 'secondary-btn compact', 'Cancel'); cancel.type = 'button'; cancel.addEventListener('click', () => form.remove());
    const submit = addEl('button', 'primary-btn feature-small-btn', 'Save encrypted record'); submit.type = 'submit'; actions.append(cancel, submit);
    form.append(typeLabel, textLabel, assigneeLabel, dueLabel, actions);
    form.addEventListener('submit', async (event) => {
      event.preventDefault(); submit.disabled = true;
      try {
        if (!runSafeSend(text.value)) { submit.disabled = false; return; }
        const encrypted = await encryptForMembers(text.value, members);
        const result = await api(`/api/projects/${project.id}/items`, { method: 'POST', body: JSON.stringify({ item_type: type.value, ...encrypted, assignee_id: type.value === 'task' ? Number(assignee.value) : null, due_date: type.value === 'task' && due.value ? due.value : null }) });
        if (result.integrity_hash) toast(`Decision receipt recorded. Hash: ${result.integrity_hash.slice(0, 16)}…`);
        else toast('Encrypted project record saved.');
        await openProject(project);
      } catch (error) { toast(error.message); submit.disabled = false; }
    });
    content.append(form); text.focus();
  }

  async function renderTasks(content) {
    content.replaceChildren(sectionHeading('Tasks', 'Turn a chat message into an assigned action, with a due date and completion tracking.'));
    const data = await api('/api/tasks');
    if (!data.tasks.length) { content.append(addEl('div', 'feature-empty', 'No tasks yet. Open a conversation and use ＋ Task on a message.')); return; }
    const list = addEl('div', 'feature-record-list');
    const today = localDateString();
    for (const item of data.tasks) {
      const card = addEl('article', 'feature-record task');
      const heading = addEl('strong', '', Number(item.assignee_id) === Number(state.me.id) ? 'Assigned to you' : 'Task you created');
      const body = addEl('p', 'feature-record-body', 'Decrypting…');
      let taskPayload = null;
      try {
        const decrypted = await decryptFeatureItem(item);
        try { const parsed = JSON.parse(decrypted); if (parsed && parsed.format === 'ssc-task-v1') taskPayload = parsed; } catch (_) {}
        body.textContent = taskPayload
          ? `${taskPayload.title || 'Untitled task'}${taskPayload.description ? `\n${taskPayload.description}` : ''}`
          : decrypted;
      } catch (error) { body.textContent = error.message; body.classList.add('feature-error'); }

      const assignedUser = Number(item.assignee_id) === Number(state.me.id)
        ? state.me
        : (state.users || []).find(user => Number(user.id) === Number(item.assignee_id));
      const assignedText = assignedUser?.email ? ` · Assigned to ${assignedUser.email}` : '';
      const validDue = typeof item.due_date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(item.due_date);
      const overdue = item.status !== 'completed' && validDue && item.due_date < today;
      const meta = addEl('small', `feature-record-meta${overdue ? ' task-overdue' : ''}`,
        `${item.status}${validDue ? ` · Due ${item.due_date}` : ''}${assignedText}${overdue ? ' · OVERDUE' : ''}`);
      card.append(heading, body);
      if (taskPayload?.priority) {
        const priorityBadge = addEl('span', `task-priority-badge ${taskPayload.priority}`, `${String(taskPayload.priority).toUpperCase()} priority`);
        card.append(priorityBadge);
      }
      card.append(meta);
      const toggle = addEl('button', 'secondary-btn compact', item.status === 'completed' ? 'Reopen' : 'Mark complete'); toggle.type = 'button';
      toggle.addEventListener('click', async () => { await api(`/api/tasks/${item.id}/complete`, { method: 'POST', body: JSON.stringify({}) }); await renderTasks(content); });
      card.append(toggle); list.append(card);
    }
    content.append(list);
  }

  async function renderDecisions(content) {
    content.replaceChildren(sectionHeading('Decision receipts', 'Encrypted decisions with a server-calculated integrity hash. A hash is not a digital signature or legal approval.'));
    const data = await api('/api/decisions');
    if (!data.decisions.length) { content.append(addEl('div', 'feature-empty', 'No decision receipts yet. Open a direct conversation and use ✓ Decision.')); return; }
    const list = addEl('div', 'feature-record-list');
    for (const item of data.decisions) {
      const card = addEl('article', 'feature-record decision');
      card.append(addEl('strong', '', item.author_id === state.me.id ? 'Decision you recorded' : 'Decision shared with you'));
      const body = addEl('p', 'feature-record-body', 'Decrypting…');
      try { body.textContent = await decryptFeatureItem(item); } catch (error) { body.textContent = error.message; }
      card.append(body, addEl('small', 'feature-hash', `Integrity hash: ${item.integrity_hash || 'Unavailable'}`), addEl('small', 'feature-record-meta', new Date(item.created_at).toLocaleString()));
      list.append(card);
    }
    content.append(list);
  }

  async function renderDevices(content) {
    content.replaceChildren(sectionHeading('Trust passport', 'Review registered browser devices. Revoke a lost device or approve a new one. Device labels are helpful indicators, not cryptographic attestation.'));
    const isAdmin = state.me.role === 'admin';
    const data = await api(isAdmin ? '/api/admin/devices' : '/api/devices');
    const devices = data.devices || [];
    if (data.available === false || !devices.length) { content.append(addEl('div', 'feature-empty', 'Device inventory and approval are not enabled in this prototype build. Tailscale access is managed separately in the Tailscale admin console.')); return; }
    const list = addEl('div', 'feature-record-list');
    for (const device of devices) {
      const card = addEl('article', 'feature-record device-record');
      const who = isAdmin ? `${device.email} · ${device.label}` : device.label;
      card.append(addEl('strong', '', who), addEl('small', 'feature-record-meta', `First seen ${new Date(device.first_seen).toLocaleString()} · Last active ${new Date(device.last_seen).toLocaleString()}`));
      const status = device.is_revoked ? 'Revoked' : device.is_approved ? 'Approved' : 'Pending approval';
      card.append(addEl('span', `device-status ${device.is_revoked ? 'revoked' : device.is_approved ? 'approved' : 'pending'}`, status));
      if (isAdmin && !device.is_revoked) {
        const actions = addEl('div', 'feature-form-actions');
        if (!device.is_approved) { const approve = addEl('button', 'primary-btn feature-small-btn', 'Approve device'); approve.type = 'button'; approve.addEventListener('click', async () => { await api(`/api/admin/devices/${device.id}/approve`, { method: 'POST', body: JSON.stringify({}) }); await renderDevices(content); }); actions.append(approve); }
        const revoke = addEl('button', 'secondary-btn compact danger-outline', 'Revoke'); revoke.type = 'button'; revoke.addEventListener('click', async () => { if (!confirm(`Revoke ${device.email}'s ${device.label}?`)) return; await api(`/api/admin/devices/${device.id}/revoke`, { method: 'POST', body: JSON.stringify({}) }); await renderDevices(content); }); actions.append(revoke); card.append(actions);
      }
      list.append(card);
    }
    content.append(list);
  }

  async function renderSecurity(content) {
    if (state.me.role !== 'admin') { content.replaceChildren(addEl('div', 'feature-empty', 'The security centre is available to organization administrators.')); return; }
    content.replaceChildren(sectionHeading('Security command centre', 'Workspace access, session and device overview. Message bodies are not displayed here.'));
    const [data, membersData] = await Promise.all([api('/api/admin/security'), api('/api/admin/members')]);
    const metrics = addEl('div', 'security-metrics');
    for (const [label, value] of [['Active employees', data.counts.active_members], ['Active sessions', data.counts.active_sessions], ['Pending devices', data.counts.pending_devices], ['Revoked devices', data.counts.revoked_devices]]) {
      const metric = addEl('div', 'security-metric'); metric.append(addEl('small', '', label), addEl('strong', '', String(value))); metrics.append(metric);
    }
    content.append(metrics, addEl('h3', 'feature-subheading', 'Employee access'));
    const memberList = addEl('div', 'feature-record-list');
    for (const member of membersData.members) {
      const card = addEl('article', 'feature-record member-admin-row');
      card.append(addEl('strong', '', member.email), addEl('small', 'feature-record-meta', `${member.role} · ${member.is_active ? 'Active' : 'Deactivated'} · Joined ${new Date(member.created_at).toLocaleDateString()}`));
      if (member.role !== 'admin' && member.is_active) {
        const button = addEl('button', 'secondary-btn compact danger-outline', 'Clean Exit · Deactivate'); button.type = 'button';
        button.addEventListener('click', async () => {
          if (!confirm(`Deactivate ${member.email}? Their sessions and registered devices will be revoked.`)) return;
          await api(`/api/admin/users/${member.id}/deactivate`, { method: 'POST', body: JSON.stringify({}) });
          toast(`${member.email} was deactivated.`); await renderSecurity(content);
        }); card.append(button);
      }
      memberList.append(card);
    }
    content.append(memberList, addEl('h3', 'feature-subheading', 'Recent security events'));
    const events = addEl('div', 'feature-record-list');
    for (const event of data.events) {
      const details = Object.entries(event.details || {}).map(([k, v]) => `${k}: ${v}`).join(' · ');
      const card = addEl('article', 'feature-event');
      card.append(addEl('strong', '', event.event_type.replaceAll('_', ' ')), addEl('small', '', `${event.actor_email || 'System'}${event.target_email ? ` → ${event.target_email}` : ''} · ${new Date(event.created_at).toLocaleString()}`));
      if (details) card.append(addEl('span', '', details)); events.append(card);
    }
    if (!data.events.length) events.append(addEl('div', 'feature-empty', 'No security events recorded yet.'));
    content.append(events);
  }

  function toggleStickerPanel() { $f('stickerPanel')?.classList.toggle('hidden'); }
  function closeStickerPanel() { $f('stickerPanel')?.classList.add('hidden'); }
  async function sendSticker(emoji, label) {
    closeStickerPanel();
    if (!state.selected) { toast('Choose a teammate before sending a sticker.'); return; }
    const payload = JSON.stringify({ type: 'sticker', emoji, label });
    const encrypted = await encryptMessage(payload, state.selected);
    await api('/api/messages', { method: 'POST', body: JSON.stringify(encrypted) });
    state.lastRenderSignature = ''; await loadConversation(); toast('Sticker sent.');
  }

  function openReactionPicker(messageId) {
    closeReactionPopover();

    const list = $f('messageList');
    if (!list) return;

    const targetRow = Array.from(
      list.querySelectorAll('.message-row')
    ).find(row => row.dataset.messageId === String(messageId));

    reactionPopover = addEl('div', 'reaction-popover');

    for (const emoji of quickReactions) {
      const button = addEl('button', 'reaction-option', emoji);
      button.type = 'button';
      button.title = `React with ${emoji}`;

      button.addEventListener('click', async () => {
        try {
          const encrypted = await encryptMessage(emoji, state.selected);
          const { recipient_id, ...reactionEnvelope } = encrypted;

          await api(
            `/api/messages/${messageId}/reactions`,
            {
              method: 'POST',
              body: JSON.stringify(reactionEnvelope)
            }
          );

          state.lastRenderSignature = '';
          await loadConversation(true);
          toast('Encrypted reaction sent.');
        } catch (error) {
          toast(error.message);
        }

        closeReactionPopover();
      });

      reactionPopover.append(button);
    }

    (targetRow || list).append(reactionPopover);
  }

  function closeReactionPopover() { reactionPopover?.remove(); reactionPopover = null; }

  function localDateString() {
    const now = new Date();
    return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
  }

  function ensureTaskModalStyles() {
    if ($f('taskModalStyles')) return;
    const style = addEl('style');
    style.id = 'taskModalStyles';
    style.textContent = `
      .task-modal-backdrop{position:fixed;inset:0;z-index:120;background:rgba(5,13,28,.62);backdrop-filter:blur(5px);display:grid;place-items:center;padding:18px}
      .task-modal-card{width:min(560px,100%);max-height:90vh;overflow:auto;background:#fff;border:1px solid #dfe7f2;border-radius:18px;box-shadow:0 28px 90px rgba(0,0,0,.30);padding:24px;color:#17233b}
      .task-modal-header{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;margin-bottom:18px}
      .task-modal-header h2{margin:5px 0;font:750 22px Manrope,sans-serif;letter-spacing:-.04em;color:#1b2b47}
      .task-modal-header p{margin:0;color:#7a879d;font-size:12px;line-height:1.55}
      .task-modal-close{border:1px solid #e1e8f2;background:#fff;border-radius:9px;width:34px;height:34px;font-size:20px;color:#65758f}
      .task-modal-form{display:grid;gap:14px}
      .task-modal-field{display:grid;gap:7px;color:#52627b;font-size:11px;font-weight:700}
      .task-modal-field input,.task-modal-field textarea,.task-modal-field select{width:100%;border:1px solid #dfe6f0;border-radius:9px;padding:11px 12px;background:#fff;color:#283b59;font:13px Manrope,sans-serif;outline:none}
      .task-modal-field input:focus,.task-modal-field textarea:focus,.task-modal-field select:focus{border-color:#8eafff;box-shadow:0 0 0 3px #edf3ff}
      .task-modal-field textarea{resize:vertical;min-height:82px}
      .task-modal-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}
      .task-modal-note{padding:10px 12px;background:#f1f6ff;border:1px solid #e0eaff;border-radius:9px;color:#647895;font-size:10px;line-height:1.55}
      .task-modal-actions{display:flex;justify-content:flex-end;gap:9px;flex-wrap:wrap;margin-top:4px}
      .task-modal-actions .primary-btn{justify-content:center;min-width:145px}
      .task-priority-badge{display:inline-flex;width:max-content;padding:4px 8px;border-radius:99px;background:#edf3ff;color:#4768a8;font-size:9px;font-weight:700}
      .task-priority-badge.high{background:#fff1e8;color:#a75320}.task-priority-badge.urgent{background:#fff0f0;color:#a83232}.task-priority-badge.low{background:#edf7f2;color:#367b60}
      .task-overdue{color:#b33b3b!important;font-weight:700}
      @media(max-width:600px){.task-modal-backdrop{padding:10px}.task-modal-card{padding:18px;border-radius:14px}.task-modal-grid{grid-template-columns:1fr}}
    `;
    document.head.append(style);
  }

  async function createTaskFromMessage(messageText) {
    if (!state.selected) { toast('Open a direct conversation first.'); return; }
    let suggested = messageText;
    try { const parsed = JSON.parse(messageText); if (parsed.type === 'sticker') suggested = parsed.label || 'Follow up on sticker'; } catch (_) {}

    const eligibleUsers = (state.users || []).filter(user => user.has_key && Number(user.id) !== Number(state.me.id));
    if (!eligibleUsers.length) { toast('No teammate with an initialized encryption key is available.'); return; }
    ensureTaskModalStyles();

    const overlay = addEl('div', 'task-modal-backdrop');
    overlay.setAttribute('role', 'presentation');
    const panel = addEl('section', 'task-modal-card');
    panel.setAttribute('role', 'dialog'); panel.setAttribute('aria-modal', 'true');
    panel.setAttribute('aria-labelledby', 'taskModalTitle');

    const header = addEl('header', 'task-modal-header');
    const intro = addEl('div');
    intro.append(addEl('span', 'eyebrow', 'SECURE SHELL · TASKS'));
    const heading = addEl('h2', '', 'Create a task'); heading.id = 'taskModalTitle';
    intro.append(heading, addEl('p', '', 'Turn this conversation into a clear action with an owner and deadline.'));
    const close = addEl('button', 'task-modal-close', '×'); close.type = 'button'; close.setAttribute('aria-label', 'Close task form');
    header.append(intro, close);

    const form = addEl('form', 'task-modal-form');
    const titleLabel = addEl('label', 'task-modal-field', 'Task title');
    const title = addEl('input'); title.type = 'text'; title.required = true; title.maxLength = 120;
    title.value = String(suggested || '').trim().replace(/\s+/g, ' ').slice(0, 120);
    title.placeholder = 'e.g. Complete the homepage redesign'; titleLabel.append(title);

    const descriptionLabel = addEl('label', 'task-modal-field', 'Description (optional)');
    const description = addEl('textarea'); description.maxLength = 1800; description.rows = 3;
    description.placeholder = 'Add context, acceptance criteria or useful details…'; descriptionLabel.append(description);

    const grid = addEl('div', 'task-modal-grid');
    const assigneeLabel = addEl('label', 'task-modal-field', 'Assign to');
    const assignee = addEl('select');
    for (const user of eligibleUsers) {
      const option = addEl('option', '', user.email); option.value = String(user.id); assignee.append(option);
    }
    const preferred = eligibleUsers.find(user => Number(user.id) === Number(state.selected.id));
    if (preferred) assignee.value = String(preferred.id);
    assigneeLabel.append(assignee);

    const dueLabel = addEl('label', 'task-modal-field', 'Due date (optional)');
    const due = addEl('input'); due.type = 'date'; due.min = localDateString(); dueLabel.append(due);
    grid.append(assigneeLabel, dueLabel);

    const priorityLabel = addEl('label', 'task-modal-field', 'Priority');
    const priority = addEl('select');
    for (const value of ['Low', 'Medium', 'High', 'Urgent']) { const option = addEl('option', '', value); option.value = value.toLowerCase(); priority.append(option); }
    priority.value = 'medium'; priorityLabel.append(priority);

    const note = addEl('div', 'task-modal-note', 'Task title, description and priority are encrypted for you and the assignee. The assignee and due date are stored as task metadata so the workspace can route and track the task.');
    const actions = addEl('div', 'task-modal-actions');
    const cancel = addEl('button', 'secondary-btn', 'Cancel'); cancel.type = 'button';
    const submit = addEl('button', 'primary-btn', 'Create encrypted task'); submit.type = 'submit';
    actions.append(cancel, submit);
    form.append(titleLabel, descriptionLabel, grid, priorityLabel, note, actions);
    panel.append(header, form); overlay.append(panel); document.body.append(overlay);

    const dismiss = () => overlay.remove();
    close.addEventListener('click', dismiss); cancel.addEventListener('click', dismiss);
    overlay.addEventListener('click', event => { if (event.target === overlay) dismiss(); });
    form.addEventListener('submit', async event => {
      event.preventDefault();
      const cleanTitle = title.value.trim();
      const cleanDescription = description.value.trim();
      if (!cleanTitle) { title.focus(); return; }
      if (due.value && due.value < localDateString()) { toast('Choose today or a future due date.'); due.focus(); return; }
      const recipient = eligibleUsers.find(user => String(user.id) === assignee.value);
      if (!recipient) { toast('Choose a valid teammate.'); return; }
      const scanText = `${cleanTitle}\n${cleanDescription}`;
      if (!runSafeSend(scanText)) return;

      submit.disabled = true; submit.textContent = 'Encrypting…';
      try {
        const encryptedContent = JSON.stringify({
          format: 'ssc-task-v1', title: cleanTitle, description: cleanDescription,
          priority: priority.value
        });
        const encrypted = await encryptMessage(encryptedContent, recipient);
        await api('/api/tasks', {
          method: 'POST',
          body: JSON.stringify({ ...encrypted, due_date: due.value || null })
        });
        dismiss();
        toast(`Encrypted task assigned to ${recipient.email}.`);
      } catch (error) {
        toast(error.message || 'Could not create the task.');
        submit.disabled = false; submit.textContent = 'Create encrypted task';
      }
    });
    title.focus();
  }

  async function createDirectDecision() {
    if (!state.selected) { toast('Choose a teammate first.'); return; }
    const text = prompt(`Record a decision for ${state.selected.email}:`);
    if (!text?.trim() || !runSafeSend(text)) return;
    try {
      const encrypted = await encryptMessage(text.trim(), state.selected);
      const result = await api('/api/decisions', { method: 'POST', body: JSON.stringify({ ...encrypted, due_date: null }) });
      toast(`Decision receipt created. Integrity hash: ${result.integrity_hash.slice(0, 14)}…`);
    } catch (error) { toast(error.message); }
  }

  window.SSCFeatures = { openReactionPicker, createTaskFromMessage };
  document.addEventListener('DOMContentLoaded', () => {
    addUi();
    // The original chat bootstrap is async; the controls can be added up front,
    // while all feature actions verify authentication before calling the API.
    setInterval(() => { if (!$f('workHubBtn')) addUi(); }, 1000);
  });
})();
