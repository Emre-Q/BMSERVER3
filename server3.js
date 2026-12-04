/**
 * T.C. SELÇUK ÜNİVERSİTESİ TEKNOLOJİ FAKÜLTESİ
 * MERKEZİ TEK ŞİFRE GİRİŞ SİSTEMİ (SSO) & STAJ OTOMASYONU SUNUCUSU
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const SSO_PORT = Number(process.env.PORT || 4000);
const UNIV_API_PORT = 4001;
const STAJ_PORT = 4002;
const CAMPUS_NAT_IP = '194.27.18.9';

// 5. hatalı girişten itibaren artımlı bekleme süreleri (dakika):
// 5. giriş -> 15 dk, 6. giriş -> 30 dk, 7. giriş -> 60 dk (1 sa), 8. giriş -> 360 dk (6 sa), 9+ -> 1440 dk (24 sa)
const ESCALATION_MINUTES = [15, 30, 60, 360, 1440];

// =========================================================================
// 1. RS256 ASİMETRİK ANAHTAR ÇİFTİ
// =========================================================================
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});
const publicJwk = crypto.createPublicKey(publicKey).export({ format: 'jwk' });
const JWKS_PAYLOAD = {
    keys: [{ ...publicJwk, kid: 'selcuk-tf-sso-2026-v3', alg: 'RS256', use: 'sig' }]
};

function base64UrlEncode(input) {
    return Buffer.from(input).toString('base64url');
}

function signRs256Jwt(payload) {
    const header = { alg: 'RS256', typ: 'JWT', kid: 'selcuk-tf-sso-2026-v3' };
    const encodedHeader = base64UrlEncode(JSON.stringify(header));
    const encodedPayload = base64UrlEncode(JSON.stringify(payload));
    const unsigned = `${encodedHeader}.${encodedPayload}`;
    const signature = crypto.sign('RSA-SHA256', Buffer.from(unsigned), privateKey).toString('base64url');
    return `${unsigned}.${signature}`;
}

function verifyRs256Jwt(token) {
    try {
        const parts = String(token || '').split('.');
        if (parts.length !== 3) return null;
        const [h, p, s] = parts;
        const isValid = crypto.verify('RSA-SHA256', Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s, 'base64url'));
        if (!isValid) return null;
        const payload = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
        if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) return null;
        return payload;
    } catch {
        return null;
    }
}

// =========================================================================
// 2. MERKEZİ VERİ DURUMU
// =========================================================================
const universityUsers = [
    {
        kullaniciId: 'SU-OGR-213311042',
        username: 'ahmet.yilmaz',
        password: '123',
        adSoyad: 'Ahmet Yılmaz',
        kurumsalEposta: '213311042@ogr.selcuk.edu.tr',
        birim: 'Teknoloji Fakültesi • Bilgisayar Müh. (Anadal) & Elektrik-Elektronik Müh. (ÇAP)',
        birimKodu: 'BM',
        temelTip: 'OGRENCI',
        isSsoAdmin: false,
        unvan: 'Çift Anadal (ÇAP) Lisans Öğrencisi',
        is2FAEnabled: false,
        failedAttempts: 0,
        cooldownUntil: null,
        challengeOtp: null,
        // Alt otomasyonlardan gelen roller (yalnızca bu rollerin eşleştiği otomasyonlar görünür)
        appRoles: [
            { appCode: 'staj-otomasyonu', role: 'Stajyer Öğrenci' },
            { appCode: 'lisans-projeleri', role: 'Proje Öğrencisi' }
        ],
        profiller: [
            { profilId: 'P-BM-213311042', bolumKodu: 'BM', bolumAdi: 'Bilgisayar Mühendisliği', ogrenciNo: '213311042', tur: 'ANADAL', sinif: '3. Sınıf' },
            { profilId: 'P-EEM-233315088', bolumKodu: 'EEM', bolumAdi: 'Elektrik-Elektronik Mühendisliği', ogrenciNo: '233315088', tur: 'CAP', sinif: '2. Sınıf (ÇAP)' }
        ]
    },
    {
        kullaniciId: 'SU-AKD-198401',
        username: 'ayse.demir',
        password: '123',
        adSoyad: 'Prof. Dr. Ayşe Demir',
        kurumsalEposta: 'ayse.demir@selcuk.edu.tr',
        birim: 'Teknoloji Fakültesi • Bilgisayar Mühendisliği Bölümü',
        birimKodu: 'BM',
        temelTip: 'AKADEMISYEN',
        isSsoAdmin: false,
        unvan: 'Öğretim Üyesi (Prof. Dr.)',
        is2FAEnabled: true,
        failedAttempts: 0,
        cooldownUntil: null,
        challengeOtp: null,
        appRoles: [
            { appCode: 'staj-otomasyonu', role: 'Staj Komisyon Üyesi' },
            { appCode: 'bolum-kurul', role: 'Kurul Üyesi' },
            { appCode: 'mudek-otomasyonu', role: 'Akreditasyon Koordinatörü' }
        ],
        profiller: [
            { profilId: 'P-AKD-198401', bolumKodu: 'BM', bolumAdi: 'Bilgisayar Mühendisliği', ogrenciNo: '198401', tur: 'AKADEMISYEN', sinif: 'Öğretim Üyesi' }
        ]
    },
    {
        kullaniciId: 'SU-OGR-263311095',
        username: 'zeynep.kara',
        password: '123',
        adSoyad: 'Zeynep Kara',
        kurumsalEposta: '263311095@ogr.selcuk.edu.tr',
        birim: 'Teknoloji Fakültesi • Bilgisayar Mühendisliği Bölümü',
        birimKodu: 'BM',
        temelTip: 'OGRENCI',
        isSsoAdmin: false,
        unvan: 'Lisans Öğrencisi (1. Sınıf)',
        is2FAEnabled: false,
        failedAttempts: 0,
        cooldownUntil: null,
        challengeOtp: null,
        appRoles: [
            { appCode: 'staj-otomasyonu', role: 'Stajyer Öğrenci' }
        ],
        profiller: [
            { profilId: 'P-BM-263311095', bolumKodu: 'BM', bolumAdi: 'Bilgisayar Mühendisliği', ogrenciNo: '263311095', tur: 'ANADAL', sinif: '1. Sınıf' }
        ]
    },
    {
        kullaniciId: 'SU-ADM-9001',
        username: 'admin',
        password: '123',
        adSoyad: 'SSO Sistem Yöneticisi',
        kurumsalEposta: 'sso.admin@selcuk.edu.tr',
        birim: 'Teknoloji Fakültesi • Bilgi İşlem & SSO Koordinatörlüğü',
        birimKodu: 'TF-BIM',
        temelTip: 'ADMIN',
        isSsoAdmin: true,
        unvan: 'SSO Sistem Yöneticisi',
        is2FAEnabled: true,
        failedAttempts: 0,
        cooldownUntil: null,
        challengeOtp: null,
        appRoles: [],
        profiller: [
            { profilId: 'P-ADM-9001', bolumKodu: 'TF-BIM', bolumAdi: 'Bilgi İşlem & SSO Koordinatörlüğü', ogrenciNo: '9001', tur: 'YONETICI', sinif: 'SSO Admin' }
        ]
    }
];

let applications = [
    { id: 'app-1', code: 'staj-otomasyonu', name: 'Staj Otomasyonu', desc: 'Zorunlu staj başvurusu, çevrimiçi staj defteri girişi ve komisyon onay portalı.', tech: 'Node.js + RS256 OIDC', appUrl: '/staj-app', redirectUri: '/staj-app', ssoLoginUrl: '/', status: 'Aktif', isLiveImplemented: true, maintenanceMsg: '' },
    { id: 'app-2', code: 'mezuniyet-otomasyonu', name: 'Mezuniyet Otomasyonu', desc: 'Mezuniyet süreç başlatma, AKTS/transkript kontrolü ve ilişik kesme sistemi.', tech: 'Node.js + MongoDB', appUrl: 'https://mezuniyet.tf.selcuk.edu.tr', redirectUri: 'https://mezuniyet.tf.selcuk.edu.tr/callback', ssoLoginUrl: '/', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
    { id: 'app-3', code: 'iskur-genclik', name: 'İŞKUR Gençlik Programı', desc: 'Kısmi zamanlı öğrenci başvurusu, günlük devam girişi ve aylık SGK puantaj sistemi.', tech: 'PHP 8 + MySQL', appUrl: 'https://iskur.tf.selcuk.edu.tr', redirectUri: 'https://iskur.tf.selcuk.edu.tr/callback', ssoLoginUrl: '/', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
    { id: 'app-4', code: 'lisans-projeleri', name: 'Lisans Projeleri Takip Sistemi', desc: 'Bitirme projesi konu seçimi, danışman eşleştirme ve jüri değerlendirme portalı.', tech: 'Node.js + MongoDB', appUrl: 'https://projeler.tf.selcuk.edu.tr', redirectUri: 'https://projeler.tf.selcuk.edu.tr/callback', ssoLoginUrl: '/', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
    { id: 'app-5', code: 'bolum-kurul', name: 'Bölüm Kurul Karar Otomasyonu', desc: 'Bölüm kurul gündem maddeleri, dijital toplantı oylaması ve karar tutanak arşivi.', tech: 'ASP.NET Core + MSSQL', appUrl: 'https://kurul.tf.selcuk.edu.tr', redirectUri: 'https://kurul.tf.selcuk.edu.tr/signin-oidc', ssoLoginUrl: '/', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
    { id: 'app-6', code: 'etik-kurul', name: 'Etik Kurul Otomasyonu', desc: 'Akademik araştırma ve lisansüstü tez projeleri etik kurul başvuru portalı.', tech: 'ASP.NET Core + MSSQL', appUrl: 'https://etikkurul.tf.selcuk.edu.tr', redirectUri: 'https://etikkurul.tf.selcuk.edu.tr/signin-oidc', ssoLoginUrl: '/', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
    { id: 'app-7', code: 'mudek-otomasyonu', name: 'MÜDEK Değerlendirme Otomasyonu', desc: 'Program çıktıları (PÇ), ders değerlendirme dosyaları ve akreditasyon sistemi.', tech: 'ASP.NET Core + MSSQL', appUrl: 'https://mudek.tf.selcuk.edu.tr', redirectUri: 'https://mudek.tf.selcuk.edu.tr/signin-oidc', ssoLoginUrl: '/', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
    { id: 'app-8', code: 'akademik-performans', name: 'Akademik Performans & Teşvik', desc: 'Yayın, proje, patent puanlama ve fakülte ön inceleme komisyonu otomasyonu.', tech: 'PHP 8 + MySQL', appUrl: 'https://tesvik.tf.selcuk.edu.tr', redirectUri: 'https://tesvik.tf.selcuk.edu.tr/callback', ssoLoginUrl: '/', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
    { id: 'app-9', code: 'ders-programi', name: 'Ders Programı & Sınav Takvimi', desc: 'Haftalık ders çizelgesi, derslik çakışma kontrolü ve sınav gözetmenlik planlama.', tech: 'ASP.NET Core + MSSQL', appUrl: 'https://dersprogrami.tf.selcuk.edu.tr', redirectUri: 'https://dersprogrami.tf.selcuk.edu.tr/signin-oidc', ssoLoginUrl: '/', status: 'Bakımda', isLiveImplemented: false, maintenanceMsg: '2026–2027 Güz Yarıyılı sınav salonu kapasite güncellemesi yapılmaktadır.' },
    { id: 'app-10', code: 'laboratuvar-envanter', name: 'Laboratuvar Envanter & Zimmet', desc: 'Bölüm laboratuvar cihaz zimmetleme ve deney salonu rezervasyon portalı.', tech: 'Node.js + MongoDB', appUrl: 'https://lab.tf.selcuk.edu.tr', redirectUri: 'https://lab.tf.selcuk.edu.tr/callback', ssoLoginUrl: '/', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' },
    { id: 'app-11', code: 'tez-seminer', name: 'Tez & Seminer Takip Otomasyonu', desc: 'Lisansüstü tez önerisi, seminer sunum takvimi ve TİK tutanak yönetim sistemi.', tech: 'ASP.NET Core + MSSQL', appUrl: 'https://tez.tf.selcuk.edu.tr', redirectUri: 'https://tez.tf.selcuk.edu.tr/signin-oidc', ssoLoginUrl: '/', status: 'Aktif', isLiveImplemented: false, maintenanceMsg: '' }
];

let announcements = [
    { id: 'duy-1', title: '2026–2027 Güz Dönemi Staj Başvuruları Açıldı', body: 'Teknoloji Fakültesi öğrencileri Merkezi SSO üzerinden yetkili oldukları otomasyonlara tek şifre ile erişebilir.', type: 'info', active: true, date: '04.12.2026 09:00' },
    { id: 'duy-2', title: 'Ders Programı Otomasyonu Planlı Bakım Bildirimi', body: 'Sınav takvimi salon eşleştirmeleri nedeniyle Ders Programı modülü kısa süreli bakım modundadır.', type: 'warning', active: true, date: '03.12.2026 16:30' }
];

let activeSessions = [
    { sessionId: 'sess-init-1', kullaniciId: 'SU-OGR-213311042', username: 'ahmet.yilmaz', adSoyad: 'Ahmet Yılmaz', device: 'Chrome 131 • Windows 11', ip: CAMPUS_NAT_IP, loginTime: '04.12.2026 09:10' },
    { sessionId: 'sess-init-2', kullaniciId: 'SU-AKD-198401', username: 'ayse.demir', adSoyad: 'Prof. Dr. Ayşe Demir', device: 'Safari 18 • macOS', ip: CAMPUS_NAT_IP, loginTime: '04.12.2026 08:45' }
];

let auditLogs = [
    { id: 1002, time: '04.12.2026 09:15:10', category: 'AUTH', user: 'ayse.demir', kullaniciId: 'SU-AKD-198401', action: '2FA_VERIFIED', detail: 'Kurumsal E-Posta OTP doğrulaması tamamlandı ve SSO oturumu açıldı.', ip: CAMPUS_NAT_IP, success: true },
    { id: 1001, time: '04.12.2026 08:00:00', category: 'ADMIN', user: 'sistem', kullaniciId: 'SYSTEM', action: 'OIDC_JWKS_READY', detail: 'RS256 imza anahtarı ve JWKS uç noktası başlatıldı.', ip: '127.0.0.1', success: true }
];

const stajDb = {
    localRoles: [
        { kullaniciId: 'SU-OGR-213311042', bolumKodu: 'BM', roleName: 'Bilgisayar Müh. Stajyer Öğrenci' },
        { kullaniciId: 'SU-OGR-213311042', bolumKodu: 'EEM', roleName: 'Elektrik-Elektronik ÇAP Stajyeri' },
        { kullaniciId: 'SU-OGR-263311095', bolumKodu: 'BM', roleName: 'Stajyer Öğrenci' },
        { kullaniciId: 'SU-AKD-198401', bolumKodu: 'ALL', roleName: 'Staj Komisyon Üyesi' }
    ],
    applications: [
        {
            id: 'STJ-2026-001',
            kullaniciId: 'SU-OGR-213311042',
            ogrenciAdi: 'Ahmet Yılmaz',
            ogrenciNo: '213311042',
            bolumKodu: 'BM',
            kurumAdi: 'ASELSAN Konya Silah Sistemleri A.Ş.',
            stajTuru: 'Zorunlu Yazılım Stajı (20 İş Günü)',
            baslangic: '06.07.2026',
            bitis: '03.08.2026',
            durum: 'Onaylandı',
            donemSonuNotu: 'Devam Ediyor'
        }
    ],
    notebooks: [
        {
            id: 'DEF-101',
            stajId: 'STJ-2026-001',
            kullaniciId: 'SU-OGR-213311042',
            ogrenciAdi: 'Ahmet Yılmaz',
            bolumKodu: 'BM',
            gunNo: 1,
            tarih: '06.07.2026',
            konu: 'Gömülü Linux ortam kurulumu ve C++ birim test mimarisi',
            durum: 'Onaylandı'
        }
    ]
};

// =========================================================================
// 3. YARDIMCI FONKSİYONLAR
// =========================================================================
function nowStamp() {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function addAuditLog(category, user, kullaniciId, action, detail, success = true) {
    auditLogs.unshift({
        id: Date.now() + Math.floor(Math.random() * 1000),
        time: nowStamp(),
        category,
        user,
        kullaniciId: kullaniciId || '-',
        action,
        detail,
        ip: CAMPUS_NAT_IP,
        success
    });
    if (auditLogs.length > 300) auditLogs.pop();
}

function getEscalationMinutes(failedCount) {
    // failedCount >= 5 için index: 0 -> 15 dk, 1 -> 30 dk, 2 -> 60 dk, 3 -> 360 dk, 4+ -> 1440 dk
    const idx = Math.min(Math.max(0, failedCount - 5), ESCALATION_MINUTES.length - 1);
    return ESCALATION_MINUTES[idx];
}

function generateOtpCode() {
    return String(crypto.randomInt(100000, 999999));
}

function parseJsonBody(req) {
    return new Promise((resolve) => {
        let data = '';
        req.on('data', chunk => { data += chunk; });
        req.on('end', () => {
            try { resolve(data ? JSON.parse(data) : {}); }
            catch { resolve({}); }
        });
    });
}

function parseCookies(req) {
    const list = {};
    const rc = req.headers.cookie;
    if (!rc) return list;
    rc.split(';').forEach((cookie) => {
        const parts = cookie.split('=');
        list[parts.shift().trim()] = decodeURI(parts.join('='));
    });
    return list;
}

function sendJson(res, statusCode, obj, extraHeaders = {}) {
    res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders });
    res.end(JSON.stringify(obj));
}

function escapeHtml(str) {
    return String(str || '').replace(/[&<>"']/g, (m) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
}

// =========================================================================
// 4. SERVİS 1: SANAL ÜNİVERSİTE MERKEZ API (PORT 4001)
// - İlk 4 hatalı girişte log YOK (sadece sayaç artar)
// - 5. hatalı girişte: 15 dk bekleme + e-postaya doğrulama kodu + log kaydı
// - 5. girişten sonraki HER hatalı girişte: 30 dk -> 1 sa -> 6 sa -> 24 sa artımlı bekleme + e-posta kodu + log kaydı
// =========================================================================
const univApiServer = http.createServer(async (req, res) => {
    if (req.method === 'POST' && req.url === '/api/obs/dogrula') {
        const body = await parseJsonBody(req);
        const cleanUser = String(body.kullaniciAdi || '').trim().toLowerCase();
        const password = String(body.sifre || '');

        const user = universityUsers.find(u => u.username.toLowerCase() === cleanUser);

        if (!user || user.password !== password) {
            if (user) {
                user.failedAttempts = (user.failedAttempts || 0) + 1;
                const count = user.failedAttempts;

                // Sadece 5 ve üzeri üst üste hatalı girişlerde bekleme süresi, e-posta kodu ve log kaydı çalışır
                if (count >= 5) {
                    const waitMinutes = getEscalationMinutes(count);
                    user.cooldownUntil = Date.now() + waitMinutes * 60 * 1000;
                    const otp = generateOtpCode();
                    user.challengeOtp = otp;

                    addAuditLog(
                        'SECURITY',
                        user.username,
                        user.kullaniciId,
                        count === 5 ? 'BRUTE_FORCE_5_THRESHOLD' : 'BRUTE_FORCE_ESCALATED',
                        `Üst üste ${count}. hatalı giriş! Bekleme süresi: ${waitMinutes} dk. ${user.kurumsalEposta} adresine doğrulama kodu (${otp}) gönderildi.`,
                        false
                    );

                    return sendJson(res, 429, {
                        dogrulandi: false,
                        hataliDeneme: count,
                        beklemeDakika: waitMinutes,
                        epostaGonderildi: true,
                        kurumsalEposta: user.kurumsalEposta,
                        demoOtpKod: otp,
                        mesaj: `${count}. kez üst üste hatalı giriş yapıldı. ${waitMinutes} dakika bekleme süresi uygulandı ve ${user.kurumsalEposta} adresine güvenlik kodu gönderildi.`
                    });
                }

                // 1, 2, 3, 4. hatalı girişlerde log yazılmaz
                return sendJson(res, 401, {
                    dogrulandi: false,
                    hataliDeneme: count,
                    mesaj: 'Kullanıcı adı veya parola hatalı.'
                });
            }

            // Sistemde kayıtlı olmayan kullanıcı adı için yalnızca 5. denemede log düş
            univApiServer.anonFails = (univApiServer.anonFails || 0) + 1;
            if (univApiServer.anonFails >= 5) {
                const waitMinutes = getEscalationMinutes(univApiServer.anonFails);
                addAuditLog(
                    'SECURITY',
                    cleanUser || 'bilinmeyen',
                    '-',
                    'UNKNOWN_USER_REPEATED_FAIL',
                    `Kayıtsız kullanıcı "${cleanUser}" için ${univApiServer.anonFails}. hatalı giriş denemesi (${waitMinutes} dk kademeli eşik).`,
                    false
                );
            }
            return sendJson(res, 401, {
                dogrulandi: false,
                mesaj: 'Kullanıcı adı veya parola hatalı.'
            });
        }

        // Parola doğruysa: aktif bekleme süresi varsa kullanıcıyı kademeli bekleme / e-posta kodu ekranına yönlendir
        if (user.cooldownUntil && user.cooldownUntil > Date.now()) {
            const kalanDakika = Math.ceil((user.cooldownUntil - Date.now()) / 60000);
            if (!user.challengeOtp) user.challengeOtp = generateOtpCode();
            return sendJson(res, 200, {
                dogrulandi: true,
                requiresChallenge: true,
                beklemeDakika: kalanDakika,
                kurumsalEposta: user.kurumsalEposta,
                demoOtpKod: user.challengeOtp,
                kullaniciId: user.kullaniciId,
                username: user.username,
                adSoyad: user.adSoyad,
                birim: user.birim,
                birimKodu: user.birimKodu,
                temelTip: user.temelTip,
                isSsoAdmin: user.isSsoAdmin,
                unvan: user.unvan,
                is2FAEnabled: user.is2FAEnabled,
                appRoles: user.appRoles,
                profiller: user.profiller
            });
        }

        // Sorunsuz girişte sayacı sıfırla
        user.failedAttempts = 0;
        user.cooldownUntil = null;
        user.challengeOtp = null;

        return sendJson(res, 200, {
            dogrulandi: true,
            requiresChallenge: false,
            kullaniciId: user.kullaniciId,
            username: user.username,
            adSoyad: user.adSoyad,
            kurumsalEposta: user.kurumsalEposta,
            birim: user.birim,
            birimKodu: user.birimKodu,
            temelTip: user.temelTip,
            isSsoAdmin: user.isSsoAdmin,
            unvan: user.unvan,
            is2FAEnabled: user.is2FAEnabled,
            appRoles: user.appRoles,
            profiller: user.profiller
        });
    }

    sendJson(res, 404, { hata: 'Üniversite API uç noktası bulunamadı.' });
});

// =========================================================================
// 5. STAJ OTOMASYONU GÖRÜNÜM & İŞLEM YÖNETİCİSİ (PORT 4002 & /staj-app)
// =========================================================================
async function handleStajRequest(req, res, isEmbedded = false) {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = isEmbedded ? (parsedUrl.pathname.replace(/^\/staj-app/, '') || '/') : parsedUrl.pathname;
    const basePath = isEmbedded ? '/staj-app' : '';
    const ssoOrigin = isEmbedded ? '' : `http://localhost:${SSO_PORT}`;

    if (req.method === 'GET' && pathname === '/api/sistem-durumu') {
        const stajApp = applications.find(a => a.code === 'staj-otomasyonu');
        return sendJson(res, 200, {
            uygulama: 'staj-otomasyonu',
            durum: stajApp ? stajApp.status : 'Aktif',
            bakimMesaji: stajApp?.maintenanceMsg || '',
            zaman: nowStamp()
        });
    }

    const incomingToken = parsedUrl.searchParams.get('token');
    if (incomingToken) {
        const verified = verifyRs256Jwt(incomingToken);
        if (verified && verified.aud === 'staj-otomasyonu') {
            res.writeHead(302, {
                'Set-Cookie': `staj_jwt=${incomingToken}; Path=/; HttpOnly; SameSite=Lax`,
                Location: basePath || '/'
            });
            return res.end();
        }
    }

    if (pathname === '/logout') {
        res.writeHead(302, {
            'Set-Cookie': 'staj_jwt=; Path=/; Max-Age=0',
            Location: `${ssoOrigin}/?logged_out=1`
        });
        return res.end();
    }

    const stajMeta = applications.find(a => a.code === 'staj-otomasyonu');
    if (stajMeta && stajMeta.status !== 'Aktif') {
        res.writeHead(503, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(`<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><title>Staj Otomasyonu</title><script src="https://cdn.tailwindcss.com"></script></head><body class="bg-slate-100 min-h-screen flex items-center justify-center p-4"><div class="max-w-md w-full bg-white rounded-3xl p-8 shadow-lg border border-amber-200 text-center"><h1 class="text-xl font-extrabold text-slate-900 mb-2">Staj Otomasyonu (${escapeHtml(stajMeta.status)})</h1><p class="text-sm text-slate-600 mb-6">${escapeHtml(stajMeta.maintenanceMsg || 'Geçici olarak kapalı.')}</p><a href="${ssoOrigin}/" class="inline-block px-5 py-2.5 rounded-xl bg-slate-900 text-white text-xs font-bold">← SSO Portalına Dön</a></div></body></html>`);
    }

    const cookies = parseCookies(req);
    const jwtPayload = verifyRs256Jwt(cookies.staj_jwt);
    if (!jwtPayload) {
        const returnTarget = encodeURIComponent(isEmbedded ? '/staj-app' : `http://localhost:${STAJ_PORT}/`);
        res.writeHead(302, {
            Location: `${ssoOrigin}/?redirect_uri=${returnTarget}&app_code=staj-otomasyonu&app_name=${encodeURIComponent('Staj Otomasyonu')}`
        });
        return res.end();
    }

    const activeDept = jwtPayload.bolum_kodu || 'BM';
    const userRoleObj = stajDb.localRoles.find(
        r => r.kullaniciId === jwtPayload.sub && (r.bolumKodu === activeDept || r.bolumKodu === 'ALL')
    );
    const localRole = userRoleObj ? userRoleObj.roleName : (jwtPayload.is_super_admin ? 'SSO Gözlemci' : 'Yetkisiz Kullanıcı');
    const isCommission = localRole.includes('Komisyon');
    const isStudent = localRole.includes('Stajyer');

    if (req.method === 'POST') {
        const body = await parseJsonBody(req);
        if (pathname === '/api/basvuru' && isStudent) {
            const yeniId = `STJ-2026-${String(stajDb.applications.length + 1).padStart(3, '0')}`;
            stajDb.applications.unshift({
                id: yeniId,
                kullaniciId: jwtPayload.sub,
                ogrenciAdi: jwtPayload.name,
                ogrenciNo: jwtPayload.ogrenci_no || '-',
                bolumKodu: activeDept,
                kurumAdi: String(body.kurumAdi || '').trim() || 'Kurum',
                stajTuru: String(body.stajTuru || 'Zorunlu Staj'),
                baslangic: String(body.baslangic || '06.07.2026'),
                bitis: String(body.bitis || '03.08.2026'),
                durum: 'Komisyon İncelemesinde',
                donemSonuNotu: 'Beklemede'
            });
            addAuditLog('STAJ', jwtPayload.name, jwtPayload.sub, 'STAJ_BASVURUSU', `${activeDept} için ${yeniId} başvurusu oluşturuldu.`, true);
            return sendJson(res, 200, { ok: true });
        }
        if (pathname === '/api/defter' && isStudent) {
            stajDb.notebooks.unshift({
                id: `DEF-${Date.now()}`,
                stajId: 'STJ-2026-001',
                kullaniciId: jwtPayload.sub,
                ogrenciAdi: jwtPayload.name,
                bolumKodu: activeDept,
                gunNo: Number(body.gunNo || 1),
                tarih: String(body.tarih || '07.07.2026'),
                konu: String(body.konu || '').trim() || 'Günlük staj notu',
                durum: 'Onaylandı'
            });
            return sendJson(res, 200, { ok: true });
        }
        if (pathname === '/api/komisyon-karar' && isCommission) {
            const targetApp = stajDb.applications.find(a => a.id === body.id);
            if (targetApp) {
                if (body.durum) targetApp.durum = body.durum;
                if (body.donemSonuNotu) targetApp.donemSonuNotu = body.donemSonuNotu;
                addAuditLog('STAJ', jwtPayload.name, jwtPayload.sub, 'KOMISYON_KARARI', `${targetApp.id} -> ${targetApp.durum}`, true);
            }
            return sendJson(res, 200, { ok: true });
        }
        return sendJson(res, 403, { hata: 'Yetkisiz işlem.' });
    }

    const visibleApps = isCommission
        ? stajDb.applications
        : stajDb.applications.filter(a => a.kullaniciId === jwtPayload.sub && a.bolumKodu === activeDept);

    const visibleNotebooks = isCommission
        ? stajDb.notebooks
        : stajDb.notebooks.filter(n => n.kullaniciId === jwtPayload.sub && n.bolumKodu === activeDept);

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Staj Otomasyonu (${escapeHtml(activeDept)})</title>
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-50 text-slate-900 min-h-screen flex flex-col">
    <header class="bg-[#0B2447] text-white shadow-md">
        <div class="max-w-6xl mx-auto px-4 py-4 flex flex-wrap items-center justify-between gap-3">
            <div>
                <div class="text-[11px] uppercase tracking-wider text-amber-300 font-bold">Selçuk Üniversitesi Teknoloji Fakültesi</div>
                <h1 class="text-lg sm:text-xl font-extrabold">Staj Otomasyonu Sistemi</h1>
            </div>
            <div class="flex flex-wrap items-center gap-2 text-xs">
                <span class="px-3 py-1.5 rounded-xl bg-white/10 font-mono">${escapeHtml(jwtPayload.name)} • <strong>${escapeHtml(activeDept)}</strong> (${escapeHtml(localRole)})</span>
                <a href="${ssoOrigin}/" class="px-3.5 py-2 rounded-xl bg-amber-500 text-slate-950 font-extrabold">← SSO Portalına Dön</a>
                <a href="${basePath}/logout" class="px-3.5 py-2 rounded-xl bg-rose-600 text-white font-bold">Çıkış</a>
            </div>
        </div>
    </header>
    <main class="max-w-6xl w-full mx-auto px-4 py-7 space-y-6 flex-1">
        ${isStudent ? `
        <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div class="bg-white rounded-2xl border p-6 shadow-sm">
                <h2 class="text-base font-extrabold text-[#0B2447] mb-3">Yeni Staj Başvurusu (${escapeHtml(activeDept)})</h2>
                <form onsubmit="submitBasvuru(event)" class="space-y-3 text-xs">
                    <input id="kurumAdi" required placeholder="Kurum Adı" class="w-full px-3.5 py-2.5 rounded-xl border" />
                    <input id="stajTuru" value="Zorunlu Mühendislik Stajı (20 İş Günü)" class="w-full px-3.5 py-2.5 rounded-xl border" />
                    <div class="grid grid-cols-2 gap-2">
                        <input id="baslangic" value="06.07.2026" class="px-3.5 py-2 rounded-xl border font-mono" />
                        <input id="bitis" value="03.08.2026" class="px-3.5 py-2 rounded-xl border font-mono" />
                    </div>
                    <button type="submit" class="w-full py-2.5 rounded-xl bg-[#0B2447] text-white font-bold">Başvuruyu Gönder</button>
                </form>
            </div>
            <div class="bg-white rounded-2xl border p-6 shadow-sm">
                <h2 class="text-base font-extrabold text-[#0B2447] mb-3">Günlük Staj Defteri</h2>
                <form onsubmit="submitDefter(event)" class="space-y-3 text-xs">
                    <div class="grid grid-cols-2 gap-2">
                        <input id="gunNo" type="number" min="1" value="2" class="px-3.5 py-2 rounded-xl border" />
                        <input id="tarih" value="07.07.2026" class="px-3.5 py-2 rounded-xl border font-mono" />
                    </div>
                    <textarea id="konu" required rows="2" placeholder="Yapılan çalışma..." class="w-full px-3.5 py-2 rounded-xl border"></textarea>
                    <button type="submit" class="w-full py-2.5 rounded-xl bg-emerald-700 text-white font-bold">Defteri Kaydet</button>
                </form>
            </div>
        </div>` : ''}
        <div class="bg-white rounded-2xl border p-6 shadow-sm">
            <h2 class="text-base font-extrabold text-[#0B2447] mb-4">${isCommission ? 'Komisyon Staj Başvuruları' : `Staj Başvurularım (${escapeHtml(activeDept)})`}</h2>
            <div class="space-y-3">
                ${visibleApps.map(a => `
                    <div class="p-4 rounded-2xl border flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                        <div>
                            <div class="font-extrabold text-[#0B2447]">${escapeHtml(a.id)} • ${escapeHtml(a.ogrenciAdi)} [${escapeHtml(a.bolumKodu)}]</div>
                            <div class="text-slate-700">${escapeHtml(a.kurumAdi)} (${escapeHtml(a.baslangic)} - ${escapeHtml(a.bitis)})</div>
                        </div>
                        <div class="flex items-center gap-2">
                            <span class="px-3 py-1 rounded-full bg-sky-100 text-[#0B2447] font-bold">${escapeHtml(a.durum)}</span>
                            ${isCommission ? `
                                <button onclick="kararVer('${escapeHtml(a.id)}', 'Onaylandı', 'Başarılı')" class="px-3 py-1.5 rounded-xl bg-emerald-600 text-white font-bold">Onayla</button>
                                <button onclick="kararVer('${escapeHtml(a.id)}', 'Reddedildi', 'Başarısız')" class="px-3 py-1.5 rounded-xl bg-rose-600 text-white font-bold">Reddet</button>
                            ` : ''}
                        </div>
                    </div>
                `).join('')}
            </div>
        </div>
        <div class="bg-white rounded-2xl border p-6 shadow-sm">
            <h2 class="text-base font-extrabold text-[#0B2447] mb-3">Staj Defteri Kayıtları</h2>
            <div class="space-y-2 text-xs">
                ${visibleNotebooks.map(n => `<div class="p-3 rounded-xl bg-slate-50 border"><strong>Gün ${n.gunNo} (${escapeHtml(n.tarih)})</strong> • ${escapeHtml(n.ogrenciAdi)} [${escapeHtml(n.bolumKodu)}]: ${escapeHtml(n.konu)}</div>`).join('')}
            </div>
        </div>
    </main>
    <script>
        const BASE = '${basePath}';
        async function submitBasvuru(e) {
            e.preventDefault();
            await fetch(BASE + '/api/basvuru', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kurumAdi: document.getElementById('kurumAdi').value, stajTuru: document.getElementById('stajTuru').value, baslangic: document.getElementById('baslangic').value, bitis: document.getElementById('bitis').value }) });
            location.reload();
        }
        async function submitDefter(e) {
            e.preventDefault();
            await fetch(BASE + '/api/defter', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ gunNo: document.getElementById('gunNo').value, tarih: document.getElementById('tarih').value, konu: document.getElementById('konu').value }) });
            location.reload();
        }
        async function kararVer(id, durum, donemSonuNotu) {
            await fetch(BASE + '/api/komisyon-karar', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id, durum, donemSonuNotu }) });
            location.reload();
        }
    </script>
</body>
</html>`);
}

const stajStandaloneServer = http.createServer((req, res) => handleStajRequest(req, res, false));

// =========================================================================
// 6. SERVİS 3: MERKEZİ SSO SUNUCUSU & PORTAL ARAYÜZÜ (PORT 4000)
// =========================================================================
const ssoServer = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;

    if (pathname === '/staj-app' || pathname.startsWith('/staj-app/')) {
        return handleStajRequest(req, res, true);
    }

    if (req.method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, JWKS_PAYLOAD);
    }

    if (req.method === 'GET' && pathname === '/api/sso/bootstrap') {
        const cookies = parseCookies(req);
        const ssoUser = verifyRs256Jwt(cookies.sso_session);
        const safeUsers = universityUsers.map(u => ({
            kullaniciId: u.kullaniciId,
            username: u.username,
            adSoyad: u.adSoyad,
            kurumsalEposta: u.kurumsalEposta,
            birim: u.birim,
            birimKodu: u.birimKodu,
            temelTip: u.temelTip,
            isSsoAdmin: u.isSsoAdmin,
            unvan: u.unvan,
            is2FAEnabled: u.is2FAEnabled,
            failedAttempts: u.failedAttempts || 0,
            appRoles: u.appRoles || [],
            profiller: u.profiller
        }));
        return sendJson(res, 200, {
            currentSession: ssoUser,
            users: safeUsers,
            applications,
            announcements,
            auditLogs
        });
    }

    if (req.method === 'POST' && pathname === '/api/sso/login') {
        const body = await parseJsonBody(req);
        const verifyRes = await fetch(`http://127.0.0.1:${UNIV_API_PORT}/api/obs/dogrula`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ kullaniciAdi: body.kullaniciAdi, sifre: body.sifre })
        });
        const verifyData = await verifyRes.json();

        if (!verifyData.dogrulandi) {
            return sendJson(res, verifyRes.status, { ...verifyData, auditLogs });
        }

        const sessionToken = signRs256Jwt({
            iss: 'https://sso.tf.selcuk.edu.tr',
            sub: verifyData.kullaniciId,
            username: verifyData.username,
            name: verifyData.adSoyad,
            email: verifyData.kurumsalEposta,
            is_sso_admin: Boolean(verifyData.isSsoAdmin),
            exp: Math.floor(Date.now() / 1000) + 3600
        });

        activeSessions.unshift({
            sessionId: `sess-${Date.now()}`,
            kullaniciId: verifyData.kullaniciId,
            username: verifyData.username,
            adSoyad: verifyData.adSoyad,
            device: String(body.device || 'Web Tarayıcı'),
            ip: CAMPUS_NAT_IP,
            loginTime: nowStamp()
        });

        addAuditLog('AUTH', verifyData.username, verifyData.kullaniciId, 'UNIV_API_AUTH_OK', 'Üniversite Merkez API doğrulaması başarılı; SSO oturumu açıldı.', true);

        return sendJson(
            res,
            200,
            { ok: true, user: verifyData, auditLogs },
            { 'Set-Cookie': `sso_session=${sessionToken}; Path=/; HttpOnly; SameSite=Lax` }
        );
    }

    // 5+ hatalı giriş sonrası e-postaya gönderilen doğrulama kodunu onayla ve bekleme süresini temizle
    if (req.method === 'POST' && pathname === '/api/sso/verify-challenge') {
        const body = await parseJsonBody(req);
        const user = universityUsers.find(u => u.kullaniciId === body.kullaniciId);
        if (!user) return sendJson(res, 404, { ok: false, hata: 'Kullanıcı bulunamadı.' });
        if (String(body.code || '').trim() !== String(user.challengeOtp || '').trim()) {
            return sendJson(res, 400, { ok: false, hata: 'E-postaya gönderilen doğrulama kodu hatalı.' });
        }
        user.failedAttempts = 0;
        user.cooldownUntil = null;
        user.challengeOtp = null;
        addAuditLog('AUTH', user.username, user.kullaniciId, 'EMAIL_CHALLENGE_OK', `${user.kurumsalEposta} doğrulama kodu onaylandı; artımlı bekleme kaldırıldı.`, true);
        return sendJson(res, 200, { ok: true, auditLogs });
    }

    if (req.method === 'POST' && pathname === '/api/sso/issue-app-token') {
        const body = await parseJsonBody(req);
        const app = applications.find(a => a.code === body.appCode || a.id === body.appId);
        const user = universityUsers.find(u => u.kullaniciId === body.kullaniciId);
        if (!app || !user) return sendJson(res, 404, { hata: 'Uygulama veya kullanıcı bulunamadı.' });
        if (app.status !== 'Aktif') {
            return sendJson(res, 403, { hata: `${app.name} şu anda "${app.status}" durumundadır.` });
        }

        const roleEntry = (user.appRoles || []).find(r => r.appCode === app.code);
        if (!user.isSsoAdmin && !roleEntry) {
            return sendJson(res, 403, { hata: `${app.name} için tanımlı bir rolünüz bulunmuyor.` });
        }

        const profil = user.profiller.find(p => p.profilId === body.profilId) || user.profiller[0];
        const token = signRs256Jwt({
            iss: 'https://sso.tf.selcuk.edu.tr',
            sub: user.kullaniciId,
            name: user.adSoyad,
            email: user.kurumsalEposta,
            app_role: roleEntry?.role || 'SSO_ADMIN',
            profil_id: profil?.profilId || null,
            bolum_kodu: profil?.bolumKodu || user.birimKodu,
            ogrenci_no: profil?.ogrenciNo || null,
            is_super_admin: Boolean(user.isSsoAdmin),
            aud: app.code,
            exp: Math.floor(Date.now() / 1000) + 900
        });

        const callbackBase = body.customRedirectUri || app.redirectUri || app.appUrl;
        const joiner = callbackBase.includes('?') ? '&' : '?';
        const redirectUrl = `${callbackBase}${joiner}token=${encodeURIComponent(token)}`;

        addAuditLog('AUTH', user.username, user.kullaniciId, 'DIRECT_SUBAPP_SSO_LAUNCH', `${app.name} (Rol: ${roleEntry?.role || 'SSO_ADMIN'}) için RS256 JWT üretildi.`, true);
        return sendJson(res, 200, { ok: true, token, redirectUrl, app, auditLogs });
    }

    if (req.method === 'GET' && pathname === '/api/admin/user-sessions') {
        const q = String(parsedUrl.searchParams.get('query') || '').trim().toLowerCase();
        if (!q) return sendJson(res, 200, { matchedUsers: [] });

        const matchedUsers = universityUsers
            .filter(u =>
                u.kullaniciId.toLowerCase().includes(q) ||
                u.username.toLowerCase().includes(q) ||
                u.adSoyad.toLowerCase().includes(q)
            )
            .map(u => ({
                kullaniciId: u.kullaniciId,
                username: u.username,
                adSoyad: u.adSoyad,
                failedAttempts: u.failedAttempts || 0,
                remainingMinutes: u.cooldownUntil && u.cooldownUntil > Date.now()
                    ? Math.ceil((u.cooldownUntil - Date.now()) / 60000)
                    : 0,
                activeSessions: activeSessions.filter(s => s.kullaniciId === u.kullaniciId)
            }));

        return sendJson(res, 200, { matchedUsers });
    }

    if (req.method === 'POST' && pathname === '/api/admin/revoke-user-sessions') {
        const body = await parseJsonBody(req);
        const targetId = String(body.kullaniciId || '').trim();
        const targetUser = universityUsers.find(u => u.kullaniciId.toLowerCase() === targetId.toLowerCase());
        if (!targetUser) return sendJson(res, 404, { hata: 'Kullanıcı ID bulunamadı.' });

        const beforeCount = activeSessions.length;
        activeSessions = activeSessions.filter(s => s.kullaniciId !== targetUser.kullaniciId);
        const closedCount = beforeCount - activeSessions.length;

        if (body.clearCooldown) {
            targetUser.failedAttempts = 0;
            targetUser.cooldownUntil = null;
            targetUser.challengeOtp = null;
        }

        addAuditLog(
            'ADMIN',
            'admin',
            targetUser.kullaniciId,
            'USER_ID_SESSIONS_REVOKED',
            `${targetUser.kullaniciId} (${targetUser.adSoyad}) için ${closedCount} oturum kapatıldı${body.clearCooldown ? ' ve artımlı bekleme sıfırlandı' : ''}.`,
            true
        );

        return sendJson(res, 200, { ok: true, closedCount, auditLogs });
    }

    if (req.method === 'POST' && pathname === '/api/admin/applications') {
        const body = await parseJsonBody(req);
        if (body.action === 'create') {
            const slug = String(body.name || 'yeni-otomasyon').toLowerCase().replace(/[^a-z0-9]+/g, '-');
            const appUrl = String(body.appUrl || `https://${slug}.tf.selcuk.edu.tr`).trim();
            const redirectUri = String(body.redirectUri || `${appUrl.replace(/\/$/, '')}/callback`).trim();
            const ssoLoginUrl = String(body.ssoLoginUrl || '/').trim();

            applications.unshift({
                id: `app-${Date.now()}`,
                code: slug,
                name: String(body.name || 'Yeni Otomasyon').trim(),
                desc: String(body.desc || 'Fakülte bünyesine entegre uygulama.').trim(),
                tech: String(body.tech || 'Node.js + OIDC').trim(),
                appUrl,
                redirectUri,
                ssoLoginUrl,
                status: 'Aktif',
                isLiveImplemented: false,
                maintenanceMsg: ''
            });
            addAuditLog('ADMIN', 'admin', 'SU-ADM-9001', 'APP_REGISTERED', `Yeni otomasyon eklendi: ${body.name} (${appUrl} -> ${redirectUri})`, true);
        } else if (body.action === 'status') {
            const app = applications.find(a => a.id === body.id);
            if (app) {
                app.status = body.status;
                if (typeof body.maintenanceMsg === 'string') app.maintenanceMsg = body.maintenanceMsg;
                addAuditLog('ADMIN', 'admin', 'SU-ADM-9001', 'APP_STATUS_UPDATED', `"${app.name}" -> "${app.status}"`, true);
            }
        } else if (body.action === 'delete') {
            const target = applications.find(a => a.id === body.id);
            applications = applications.filter(a => a.id !== body.id);
            addAuditLog('ADMIN', 'admin', 'SU-ADM-9001', 'APP_REMOVED', `"${target?.name || body.id}" kaldırıldı.`, true);
        }
        return sendJson(res, 200, { ok: true, applications, auditLogs });
    }

    if (req.method === 'POST' && pathname === '/api/admin/announcements') {
        const body = await parseJsonBody(req);
        if (body.action === 'create') {
            announcements.unshift({
                id: `duy-${Date.now()}`,
                title: String(body.title || 'Duyuru'),
                body: String(body.body || ''),
                type: String(body.type || 'info'),
                active: true,
                date: nowStamp().slice(0, 16)
            });
            addAuditLog('ADMIN', 'admin', 'SU-ADM-9001', 'ANNOUNCEMENT_CREATED', `Duyuru yayınlandı: "${body.title}"`, true);
        } else if (body.action === 'toggle') {
            const d = announcements.find(x => x.id === body.id);
            if (d) d.active = !d.active;
        } else if (body.action === 'delete') {
            announcements = announcements.filter(x => x.id !== body.id);
            addAuditLog('ADMIN', 'admin', 'SU-ADM-9001', 'ANNOUNCEMENT_DELETED', 'Duyuru silindi.', true);
        }
        return sendJson(res, 200, { ok: true, announcements, auditLogs });
    }

    if (req.method === 'POST' && pathname === '/api/sso/audit') {
        const body = await parseJsonBody(req);
        addAuditLog(body.category || 'AUTH', body.user || 'sistem', body.kullaniciId || '-', body.action || 'EVENT', body.detail || '', body.success !== false);
        return sendJson(res, 200, { ok: true, auditLogs });
    }

    if (req.method === 'POST' && pathname === '/api/sso/logout') {
        const body = await parseJsonBody(req);
        if (body.kullaniciId) {
            activeSessions = activeSessions.filter(s => s.kullaniciId !== body.kullaniciId);
            addAuditLog('AUTH', body.username || 'kullanici', body.kullaniciId, 'SINGLE_SIGN_OUT', 'Merkezi oturum kapatıldı.', true);
        }
        return sendJson(
            res,
            200,
            { ok: true, auditLogs },
            { 'Set-Cookie': ['sso_session=; Path=/; Max-Age=0', 'staj_jwt=; Path=/; Max-Age=0'] }
        );
    }

    if (req.method === 'GET' && (pathname === '/' || pathname === '/index3.html')) {
        const htmlPath = path.join(__dirname, 'index3.html');
        if (fs.existsSync(htmlPath)) {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            return fs.createReadStream(htmlPath).pipe(res);
        }
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('index3.html dosyasi bulunamadi.');
    }

    sendJson(res, 404, { hata: 'Sayfa bulunamadı.' });
});

univApiServer.listen(UNIV_API_PORT, '127.0.0.1', () => {
    console.log(`[1/3] Üniversite Merkez API aktif -> http://127.0.0.1:${UNIV_API_PORT}`);
});

stajStandaloneServer.listen(STAJ_PORT, () => {
    console.log(`[2/3] Staj Otomasyonu aktif -> http://localhost:${STAJ_PORT}`);
});

ssoServer.listen(SSO_PORT, () => {
    console.log(`[3/3] Merkezi SSO Portalı aktif -> http://localhost:${SSO_PORT} (Gömülü Staj: /staj-app)`);
});
