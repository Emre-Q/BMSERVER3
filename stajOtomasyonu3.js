/**
 * T.C. SELÇUK ÜNİVERSİTESİ TEKNOLOJİ FAKÜLTESİ
 * STAJ OTOMASYONU ALT UYGULAMASI (BAĞIMSIZ SERVİS - stajOtomasyonu3.js)
 *
 * Not: server3.js çalıştırıldığında /staj-app ve Port 4002 zaten otomatik başlar.
 * Bu dosya yalnızca Staj Otomasyonunu tek başına ayrı bir Node.js süreci olarak
 * ayağa kaldırmak istediğinizde kullanılır (node stajOtomasyonu3.js).
 */

const http = require('http');

const PORT = Number(process.env.STAJ_PORT || 4002);
const SSO_BASE_URL = process.env.SSO_BASE_URL || 'http://localhost:4000';

let cachedJwks = null;

async function getSsoPublicKey() {
    if (cachedJwks) return cachedJwks;
    const res = await fetch(`${SSO_BASE_URL}/.well-known/jwks.json`);
    const jwks = await res.json();
    const crypto = require('crypto');
    cachedJwks = crypto.createPublicKey({ key: jwks.keys[0], format: 'jwk' });
    return cachedJwks;
}

async function verifyIncomingJwt(token) {
    try {
        const crypto = require('crypto');
        const parts = String(token || '').split('.');
        if (parts.length !== 3) return null;
        const pubKey = await getSsoPublicKey();
        const valid = crypto.verify(
            'RSA-SHA256',
            Buffer.from(`${parts[0]}.${parts[1]}`),
            pubKey,
            Buffer.from(parts[2], 'base64url')
        );
        if (!valid) return null;
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
        if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) return null;
        return payload;
    } catch {
        return null;
    }
}

const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);

    if (url.pathname === '/api/sistem-durumu') {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        return res.end(JSON.stringify({ uygulama: 'staj-otomasyonu', durum: 'Aktif', bagimsizServis: true }));
    }

    const tokenParam = url.searchParams.get('token');
    if (tokenParam) {
        const verified = await verifyIncomingJwt(tokenParam);
        if (verified) {
            res.writeHead(302, {
                'Set-Cookie': `staj_jwt=${tokenParam}; Path=/; HttpOnly; SameSite=Lax`,
                Location: '/'
            });
            return res.end();
        }
    }

    const cookieHeader = req.headers.cookie || '';
    const match = cookieHeader.match(/staj_jwt=([^;]+)/);
    const payload = match ? await verifyIncomingJwt(match[1]) : null;

    if (!payload) {
        const returnUri = encodeURIComponent(`http://localhost:${PORT}/`);
        res.writeHead(302, {
            Location: `${SSO_BASE_URL}/?redirect_uri=${returnUri}&app_name=${encodeURIComponent('Staj Otomasyonu')}`
        });
        return res.end();
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><title>Staj Otomasyonu</title><script src="https://cdn.tailwindcss.com"></script></head><body class="bg-slate-50 p-8"><div class="max-w-2xl mx-auto bg-white rounded-3xl p-8 shadow border border-slate-200"><div class="text-xs font-bold text-emerald-700 mb-1">BAĞIMSIZ STAJ OTOMASYONU SERVİSİ (JWKS DOĞRULAMALI)</div><h1 class="text-2xl font-extrabold text-slate-900 mb-3">Hoş Geldiniz, ${payload.name}</h1><pre class="bg-slate-900 text-emerald-300 p-4 rounded-2xl text-xs overflow-x-auto mb-5">${JSON.stringify(payload, null, 2)}</pre><a href="${SSO_BASE_URL}/" class="px-4 py-2.5 rounded-xl bg-slate-900 text-white text-xs font-bold">← Merkezi SSO Portalına Dön</a></div></body></html>`);
});

server.listen(PORT, () => {
    console.log(`Bağımsız Staj Otomasyonu çalışıyor -> http://localhost:${PORT} (SSO: ${SSO_BASE_URL})`);
});