// Which saved entries belong to which page. Strict on purpose (phishing protection):
// - only http/https
// - by default the page must be on exactly the saved host and port
//   ("www.example.com" and "example.com" count as the same host)
// - subdomains ("login.example.com" for a saved "example.com") only when the entry opts in,
//   because many hosts serve pages anyone can publish (sites.google.com, *.github.io ...)
// - an entry saved on https is never filled on plain http

export function parseUrl(u) {
  if (!u || typeof u !== 'string') return null;
  const s = u.trim();
  try {
    const m = /^([a-z][a-z0-9+.-]*):(.*)$/i.exec(s);
    if (m && !/^https?$/i.test(m[1]) && !/^\d+(?:\/|$)/.test(m[2])) return null;
    const x = new URL(/^https?:\/\//i.test(s) ? s : 'https://' + s);
    if (x.protocol !== 'https:' && x.protocol !== 'http:') return null;
    if (!x.hostname) return null;
    let host = x.hostname.toLowerCase().replace(/\.$/, '');
    // "www." is dropped only when something with a dot is left: www.com stays www.com, never "com"
    if (/^www\.[^.]+\.[^.]+/.test(host)) host = host.slice(4);
    return { protocol: x.protocol, host, port: x.port, origin: x.origin };
  } catch {
    return null;
  }
}

// opts.subdomains: the entry also fills on subdomains of its host
export function urlMatches(entryUrl, pageUrl, opts = {}) {
  const e = parseUrl(entryUrl);
  const p = parseUrl(pageUrl);
  if (!e || !p) return false;
  if (e.protocol === 'https:' && p.protocol !== 'https:') return false;
  if (e.port !== p.port) return false;
  if (p.host === e.host) return true;
  return !!opts.subdomains && e.host.includes('.') && p.host.endsWith('.' + e.host);
}

// same host and port exactly (used when deciding which saved password a login updates);
// a plain-http page can never update an entry saved on https
export function sameSite(entryUrl, pageUrl) {
  const e = parseUrl(entryUrl);
  const p = parseUrl(pageUrl);
  if (!e || !p) return false;
  if (e.protocol === 'https:' && p.protocol !== 'https:') return false;
  return e.host === p.host && e.port === p.port;
}

export function hostOf(u) {
  return parseUrl(u)?.host || '';
}
