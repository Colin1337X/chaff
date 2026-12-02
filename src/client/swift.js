const id = (value) => typeof value === 'string' && value.length === 64 && /^[0-9a-f]+$/.test(value);
const address = (value) => typeof value === 'string' && value.length === 2202 && /^sw2_[A-Za-z0-9_-]{2197}[AQgw]$/.test(value);
const amountOk = (value) => Number.isInteger(value) && value > 0 && value <= 1_000_000_000;
const whole = (value) => typeof value === 'string' && String(Number(value)) === value && amountOk(Number(value));

export function parseSwift(text) {
  if (typeof text !== 'string' || text.length > 2300 || /[^\x21-\x7e]/.test(text)) return undefined;
  const [scheme, version, kind, network, reference, ...details] = text.split(':');
  if (!id(network)) return undefined;
  if (scheme === 'swift-shkl' && version === '2') {
    if (kind === 'address' && address(reference) && !details.length) {
      return { version: 2, kind, network, address: reference };
    }
    const [tag, amount] = details;
    if (kind === 'receipt' && id(reference) && details.length === 2 && id(tag) && whole(amount)) {
      return { version: 2, kind, network, tx: reference, tag, amount: Number(amount) };
    }
  }
  if (scheme === 'swift-scp' && version === '1' && id(reference)) {
    if (kind === 'address' && !details.length) {
      return { version: 1, kind, network, address: reference };
    }
    const [payer, payee, amount] = details;
    if (kind === 'receipt' && details.length === 3 && id(payer) && id(payee) && payer !== payee && whole(amount)) {
      return { version: 1, kind, network, tx: reference, payer, payee, amount: Number(amount) };
    }
  }
  return undefined;
}

function walletTarget(value) {
  if (!value) return undefined;
  let target;
  try {
    target = new URL(value);
  } catch {
    return undefined;
  }
  if (target.protocol !== 'https:' || target.origin === location.origin ||
      target.username || target.password || target.search || target.hash) return undefined;
  return target;
}

export function swiftBridge(url, legacyUrl, onMessage) {
  const wallet = walletTarget(url);
  const legacy = walletTarget(legacyUrl);
  if (!wallet && !legacy) return undefined;
  let request;

  function cancel(active = request) {
    if (!active) return;
    clearTimeout(active.timer);
    if (request === active) request = undefined;
  }

  window.addEventListener('message', (event) => {
    const active = request;
    const data = event.data;
    if (!active || event.origin !== active.origin || event.source !== active.popup || data?.token !== active.token) return;
    if (data.type === 'swift-shkl/v2-ready') {
      if (active.version === 2 && !active.authorized) {
        active.authorized = true;
        active.popup.postMessage({ type: 'swift-shkl/v2-request', token: active.token,
          kind: active.kind, network: active.network, ref: active.ref, tag: active.tag, amount: active.amount }, active.origin);
        if (active.kind === 'verify') cancel(active);
      }
      return;
    }
    if (active.kind === 'verify' || !active.authorized ||
        data.type !== (active.version === 2 ? 'swift-shkl/v2' : 'swift-scp/v1')) return;
    const value = parseSwift(data.text);
    if (!value || value.version !== active.version ||
        value.kind !== (active.kind === 'address' ? 'address' : 'receipt')) return;
    if (active.kind === 'transfer' && (value.network !== active.network ||
        (active.version === 1 && value.payee !== active.ref))) return;
    const { kind, version, network, ref } = active;
    if (!onMessage(active.scope, data.text, { kind, version, network, ref })) return;
    cancel(active);
    if (version === 2) active.popup.postMessage({ type: 'swift-shkl/v2-ack', token: active.token }, active.origin);
  });

  return {
    cancel: () => cancel(),
    supports(version) {
      return Boolean(version === 2 ? wallet : version === 1 && legacy);
    },
    open(kind, scope, payload) {
      if (!['address', 'transfer', 'verify'].includes(kind)) return false;
      const version = payload?.version ?? 2;
      const endpoint = version === 2 ? wallet : version === 1 ? legacy : undefined;
      if (!endpoint || (kind !== 'address' && !id(payload?.network))) return false;
      const ref = kind === 'transfer' ? payload.address : payload?.tx;
      if (kind === 'transfer' && !(version === 2 ? address(ref) : id(ref))) return false;
      if (kind === 'verify' && (!id(ref) || !amountOk(payload.amount) ||
          (version === 2 ? !id(payload.tag) : !id(payload.payer) || !id(payload.payee) || payload.payer === payload.payee))) return false;
      const token = Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) => byte.toString(16).padStart(2, '0')).join('');
      const target = new URL(endpoint);
      const args = new URLSearchParams({ token });
      if (version === 1) {
        args.set('kind', kind);
        args.set('version', '1');
        if (kind !== 'address') {
          args.set('network', payload.network);
          args.set('ref', ref);
        }
        if (kind === 'verify') {
          args.set('payer', payload.payer);
          args.set('payee', payload.payee);
          args.set('amount', String(payload.amount));
        }
      }
      target.hash = args.toString();
      const popup = window.open(target.href, '_blank', 'popup,width=900,height=820');
      if (!popup) return false;
      cancel();
      const active = { kind, scope, popup, token, origin: target.origin, network: payload?.network, ref, version,
        tag: payload?.tag, amount: payload?.amount, authorized: version === 1 };
      if (kind !== 'verify' || version === 2) {
        active.timer = setTimeout(() => cancel(active), 10 * 60 * 1000);
        request = active;
      }
      return true;
    },
  };
}
