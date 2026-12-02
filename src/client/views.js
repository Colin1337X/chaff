/** @typedef {{screen:string,phase:string,rows:Array<{id:string,text:string}>,error:string,actions:Array<{id:string,label:string,enabled:boolean}>} ViewState */

const iconPaths = {
  brand: ['M5 17h7l7-7M5 12h5l5-5M10 19h5l4-4M5 7h3'],
  inbox: ['M4 4h16v16H4zM4 13h4l2 3h4l2-3h4'],
  person: ['M16 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM5 21v-2a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v2'],
  devices: ['M11 17H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1h15a1 1 0 0 1 1 1v2M8 21h3M15 10h5v11h-5zM17 18h1'],
  shield: ['M12 3c3 2 6 3 8 3v5c0 5-3 8-8 10-5-2-8-5-8-10V6c2 0 5-1 8-3Z', 'm9 12 2 2 4-4'],
  activity: ['M2 12h5l3-7 4 14 3-7h5'],
  appearance: ['M4 5h16v14H4zM4 9h16M9 9v10'],
  'chevron-down': ['m7 10 5 5 5-5'],
  'chevron-right': ['m10 7 5 5-5 5'],
  info: ['M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20ZM12 11v5M12 8h.01'],
  close: ['m6 6 12 12M6 18 18 6'],
  messages: ['M16 3H6a3 3 0 0 0-3 3v10l4-3h9a3 3 0 0 0 3-3V6a3 3 0 0 0-3-3Z', 'M21 9a3 3 0 0 1 1 2v10l-4-3h-8a3 3 0 0 1-3-2'],
  send: ['m3 3 18 9-18 9 3-9-3-9ZM6 12h15'],
  prompt: ['m5 6 6 6-6 6M13 18h6'],
};

export function icon(name) {
  const namespace = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(namespace, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.65');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  for (const data of iconPaths[name]) {
    const path = document.createElementNS(namespace, 'path');
    path.setAttribute('d', data);
    svg.append(path);
  }
  return svg;
}

export function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function iconTile(name, className) {
  const tile = element('span', className);
  tile.setAttribute('aria-hidden', 'true');
  tile.append(icon(name));
  return tile;
}

function pageHeading(title) {
  const heading = element('h1', 'page-heading', title);
  heading.tabIndex = -1;
  return heading;
}

function disabledButton(label) {
  const button = element('button', '', label);
  button.type = 'button';
  button.disabled = true;
  return button;
}

function conversationIndex() {
  const sidebar = element('aside', 'conversation-index');
  sidebar.setAttribute('aria-labelledby', 'conversations-heading');
  const header = element('header', 'index-header');
  const title = element('h2', '', 'Conversations');
  title.id = 'conversations-heading';
  header.append(title, element('span', 'index-count', '0'));

  const empty = element('div', 'index-empty');
  empty.append(iconTile('inbox', 'index-empty-icon'));
  const emptyCopy = element('div');
  emptyCopy.append(
    element('h3', '', 'No conversations yet'),
    element('p', '', 'Conversations will appear here when messaging is available.'),
  );
  empty.append(emptyCopy);

  const account = element('a', 'account-link');
  account.href = '#account';
  account.setAttribute('aria-label', 'Signed out. Account access');
  const accountText = element('span', 'account-label');
  accountText.append(element('strong', '', 'Signed out'), element('small', '', 'Account access'));
  account.append(iconTile('person', 'account-icon'), accountText, icon('chevron-right'));
  sidebar.append(header, empty, account);
  return sidebar;
}

function emptyArtwork() {
  const artwork = element('div', 'empty-art');
  artwork.setAttribute('aria-hidden', 'true');
  artwork.append(
    element('span', 'art-guide art-guide-horizontal'),
    element('span', 'art-guide art-guide-vertical'),
    element('span', 'art-layer art-layer-outer'),
    element('span', 'art-layer art-layer-middle'),
    element('span', 'art-layer art-layer-inner'),
    element('span', 'art-marker art-marker-first'),
    element('span', 'art-marker art-marker-second'),
    iconTile('messages', 'art-tile art-tile-messages'),
    iconTile('prompt', 'art-tile art-tile-prompt'),
  );
  return artwork;
}

function composer() {
  const compose = element('div', 'composer');
  const label = element('label', 'visually-hidden', 'Message');
  label.htmlFor = 'message';
  const textarea = element('textarea');
  textarea.id = 'message';
  textarea.rows = 1;
  textarea.placeholder = 'Sending disabled';
  textarea.disabled = true;
  const send = disabledButton('Send');
  send.className = 'send-button';
  send.prepend(icon('send'));
  compose.append(label, textarea, send);
  return compose;
}

function inbox() {
  const workspace = element('div', 'workspace');
  const transcript = element('div', 'transcript');
  const bar = element('header', 'transcript-bar');
  const title = element('span', 'transcript-label', 'Transcript');
  title.prepend(icon('messages'));
  bar.append(title, element('span', 'transcript-status', 'No conversation selected'));

  const empty = element('div', 'transcript-empty');
  empty.append(
    emptyArtwork(),
    pageHeading('Private conversations'),
    element('p', '', 'Select a conversation to read its messages.'),
  );

  transcript.append(bar, empty, composer());
  workspace.append(conversationIndex(), transcript);
  return workspace;
}

const screens = {
  account: {
    title: 'Account access',
    iconName: 'person',
    description: 'Registration, sign-in, passkeys, and vault unlock are unavailable in this preview.',
    actions: ['Continue'],
  },
  devices: {
    title: 'Devices',
    iconName: 'devices',
    description: 'Device approval and fingerprint comparison are unavailable in this preview.',
    actions: ['Compare device fingerprint', 'Approve device'],
  },
  protection: {
    title: 'Conversation protection',
    iconName: 'shield',
    description: 'Rotation and emergency protection are unavailable in this preview.',
    actions: ['Start rotation', 'Start emergency protection'],
  },
  cover: {
    title: 'Cover traffic',
    iconName: 'activity',
    description: 'Cover traffic controls are unavailable in this preview.',
    actions: ['Enable cover traffic'],
  },
};

function settingsPage(screen) {
  const { title, iconName, description, actions } = screens[screen];
  const panel = element('section', 'settings-panel');
  const heading = pageHeading(title);
  heading.id = 'settings-heading';
  panel.setAttribute('aria-labelledby', heading.id);
  panel.append(iconTile(iconName, 'settings-icon'), heading, element('p', '', description));

  if (screen === 'account') {
    const fields = element('div', 'account-fields');
    for (const [id, label, type, autocomplete] of [
      ['account-identifier', 'Account identifier', 'text', 'username'],
      ['password', 'Password', 'password', 'current-password'],
    ]) {
      const fieldLabel = element('label', '', label);
      fieldLabel.htmlFor = id;
      const input = element('input');
      input.id = id;
      input.type = type;
      input.autocomplete = autocomplete;
      input.disabled = true;
      fields.append(fieldLabel, input);
    }
    panel.append(fields);
  }

  const buttons = element('div', 'settings-actions');
  buttons.append(...actions.map(disabledButton));
  panel.append(buttons);
  return panel;
}

export function button(label, action) {
  const node = element('button', '', label);
  node.type = 'button';
  node.addEventListener('click', action);
  return node;
}

export function field(container, label, type = 'text', autocomplete = 'off') {
  const field = element('label', 'live-field');
  const input = element('input');
  input.type = type;
  input.autocomplete = autocomplete;
  field.append(element('span', '', label), input);
  container.append(field);
  return input;
}

function liveSettings(screen, build) {
  const { title, iconName } = screens[screen];
  const panel = element('section', 'settings-panel');
  panel.append(iconTile(iconName, 'settings-icon'), pageHeading(title));
  const content = element('div', 'live-content');
  panel.append(content);
  build(content);
  return panel;
}

/** @param {ViewState} state @param {HTMLElement} root @returns {void} */
export function render(state, root) {
  const screen = state.screen === 'entry' ? 'account' : state.screen;
  const knownPage = Object.hasOwn(screens, screen);
  const page = knownPage && state.build ? liveSettings(screen, state.build)
    : knownPage ? settingsPage(screen) : inbox();
  if (!knownPage && state.build) state.build(page);
  root.replaceChildren(page);
  root.dataset.screen = state.screen;
  root.dataset.phase = state.phase;
  if (state.error) {
    const error = element('p', 'error-message', state.error);
    error.setAttribute('role', 'alert');
    root.append(error);
  }
}
