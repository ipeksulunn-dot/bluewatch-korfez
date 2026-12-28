/* Decrypts the site in the visitor's browser. The key comes from the QR link. */
const CLOSES_AT = Date.parse("2027-02-01T00:00:00+03:00");
const TYPES = {
  html: "text/html; charset=utf-8",
  js: "text/javascript; charset=utf-8",
  css: "text/css; charset=utf-8",
  json: "application/json",
  csv: "text/csv; charset=utf-8",
  txt: "text/plain; charset=utf-8",
  svg: "image/svg+xml",
  png: "image/png",
  webp: "image/webp",
  woff: "font/woff",
  woff2: "font/woff2",
};

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

function db(mode, run) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("bw-gate", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("s");
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const req = run(open.result.transaction("s", mode).objectStore("s"));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    };
  });
}

async function decrypt(rel, raw) {
  const scope = self.registration.scope;
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(rel),
  );
  const name = [...new Uint8Array(hash)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, 32);
  const res = await fetch(scope + "e/" + name);
  if (!res.ok) return null;
  const data = new Uint8Array(await res.arrayBuffer());
  const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, [
    "decrypt",
  ]);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: data.slice(0, 12) },
    key,
    data.slice(12),
  );
  return new Response(plain, {
    headers: {
      "content-type": TYPES[rel.split(".").pop()] ?? "application/octet-stream",
    },
  });
}

self.addEventListener("message", (e) => {
  e.waitUntil(
    db("readwrite", (s) => s.put(e.data, "key")).then(() =>
      e.ports[0].postMessage("ok"),
    ),
  );
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  const scope = new URL(self.registration.scope);
  if (url.origin !== scope.origin || !url.pathname.startsWith(scope.pathname))
    return;
  const rel = url.pathname.slice(scope.pathname.length) || "index.html";
  if (rel === "sw.js" || rel.startsWith("e/")) return;
  e.respondWith(
    (async () => {
      try {
        const raw =
          Date.now() < CLOSES_AT && (await db("readonly", (s) => s.get("key")));
        const res = raw && (await decrypt(rel, raw));
        if (res) return res;
      } catch {
        // Wrong or damaged key: show the gate page below.
      }
      return fetch(e.request);
    })(),
  );
});
