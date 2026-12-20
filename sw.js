// Fire District 13 Crew: service worker. It does ONE job: notifications. No caching and no offline copies,
// so the app you open is always the current one from the server.
// A notice may carry two answer words (m.a): a message question, an open shift (Raise hand / Pass), or a pick (Yes / I can't); where the device shows buttons (Android, computers) they are those words,
// and a tap carries "a1" or "a2" to the app. Nothing in a notice is trusted as a link outside this app.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

self.addEventListener('push', e => {
  let m = {};
  try { m = e.data ? e.data.json() : {}; } catch (x) {}
  const tag = typeof m.g === 'string' ? m.g.slice(0, 60) : undefined;
  const answers = /^(msg-m_|shift-sh_|pick-sh_)/.test(tag || '') && Array.isArray(m.a) && m.a.length === 2;
  e.waitUntil(self.registration.showNotification(String(m.t || 'Fire District 13 Crew').slice(0, 80), {
    body: String(m.b || '').slice(0, 160),
    icon: '/icon-192.png', badge: '/icon-192.png',
    tag, renotify: !!tag, requireInteraction: !!m.h,
    data: { u: typeof m.u === 'string' ? m.u : '/' },
    actions: answers ? [{ action: 'a1', title: String(m.a[0]).slice(0, 24) }, { action: 'a2', title: String(m.a[1]).slice(0, 24) }] : []
  }));
});

// The browser threw this device's address away: make a new one with the same key (the app saves it at the next visit).
self.addEventListener('pushsubscriptionchange', e => {
  const key = e.oldSubscription && e.oldSubscription.options && e.oldSubscription.options.applicationServerKey;
  if (!key || e.newSubscription) return;
  e.waitUntil(self.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key }).catch(() => {}));
});

self.addEventListener('notificationclick', e => {
  e.notification.close();
  // Only ever opens a page of this app, never an outside address.
  let u = new URL('/', self.location.origin);
  try { const x = new URL((e.notification.data && e.notification.data.u) || '/', self.location.origin); if (x.origin === self.location.origin) u = x; } catch (x) {}
  if (e.action === 'a1' || e.action === 'a2') u.searchParams.set('answer', e.action);
  const go = u.pathname + u.search + u.hash;
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(cs => {
    for (const c of cs) if (c.url.startsWith(self.location.origin) && 'focus' in c) { try { c.postMessage({ type: 'open', u: go }); } catch (x) {} return c.focus(); }
    return self.clients.openWindow(go);
  }));
});
