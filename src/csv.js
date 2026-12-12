// CSV import/export. Understands exports from Chrome, Edge, Brave, Opera, Firefox,
// Bitwarden and most password managers (columns are matched by name).

import { parseUrl } from './match.js';

export function parseCSV(text) {
  text = String(text).replace(/^﻿/, '');
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; } else quoted = false;
      } else field += c;
    } else if (c === '"' && field === '') quoted = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field); rows.push(row); row = []; field = '';
    } else field += c;
  }
  if (field !== '' || row.length) { row.push(field); rows.push(row); }
  return rows.filter((r) => r.some((x) => x.trim() !== ''));
}

const COLUMNS = {
  url: ['url', 'login_uri', 'website', 'origin', 'web site', 'uri', 'login url', 'site'],
  username: ['username', 'login_username', 'user', 'email', 'login', 'user name', 'login name'],
  password: ['password', 'login_password', 'pass'],
  name: ['name', 'title'],
  notes: ['note', 'notes', 'extra', 'comment', 'comments'],
  type: ['type'],
};

export function csvToEntries(text) {
  const rows = parseCSV(text);
  if (rows.length < 2) return { entries: [], skipped: 0, error: 'الملف فاضي أو ما فيه إلا سطر العناوين' };
  const header = rows[0].map((x) => x.trim().toLowerCase());
  const idx = {};
  for (const [k, names] of Object.entries(COLUMNS)) idx[k] = header.findIndex((h) => names.includes(h));
  if (idx.password < 0) return { entries: [], skipped: 0, error: 'ما لقيت عمود password في الملف' };
  const get = (r, k) => (idx[k] >= 0 ? (r[idx[k]] ?? '').trim() : '');
  const entries = [];
  let skipped = 0;
  for (const r of rows.slice(1)) {
    const type = get(r, 'type').toLowerCase();
    const password = idx.password >= 0 ? r[idx.password] ?? '' : '';
    if ((type && type !== 'login') || !password) { skipped++; continue; }
    const url = get(r, 'url');
    const host = parseUrl(url)?.host || '';
    entries.push({
      name: get(r, 'name') || host || url || 'بدون اسم',
      url,
      username: get(r, 'username'),
      password,
      notes: idx.notes >= 0 ? r[idx.notes] ?? '' : '',
    });
  }
  return { entries, skipped };
}

const cell = (v) => {
  // values are written exactly as stored (no formula escaping: it would corrupt passwords on re-import)
  const s = String(v ?? '');
  return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
};

export function entriesToCSV(entries) {
  const lines = ['name,url,username,password,note'];
  for (const e of entries) lines.push([e.name, e.url, e.username, e.password, e.notes].map(cell).join(','));
  return lines.join('\r\n') + '\r\n';
}
