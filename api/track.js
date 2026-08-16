// ═══════════════════════════════════════════════════════════════════════════
// /api/track — צד השרת של גשר איכות ההתאמה
// ---------------------------------------------------------------------------
// שני תפקידים:
//   a=session   נקרא בטעינת כל דף. מקבל fbp/fbc מהדפדפן, מוסיף את כתובת ה-IP
//               ואת סוכן המשתמש האמיתיים שהשרת רואה, וחותם על הכול באסימון.
//   a=checkout  נקרא ברגע שהגולשת שולחת את הטופס. מוסיף לאסימון גם את המייל
//               והשם שהוקלדו אצלנו, ושולח Lead ו-InitiateCheckout דרך ה-API
//               עם אותם מזהי אירוע שהדפדפן שלח — כך אין ספירה כפולה.
//
// האסימון הוא מה שנוסע עם הקונה לקארדקום וחוזר לוובהוק. הוא חתום ב-HMAC
// כדי שלא ניתן יהיה לזייף אותו, ותקף 24 שעות בלבד.
// ═══════════════════════════════════════════════════════════════════════════
const crypto = require('crypto');

const PIXEL_ID = '1608324479735138';
const GRAPH = 'https://graph.facebook.com/v21.0';
const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;

const sha256 = v => crypto.createHash('sha256').update(String(v)).digest('hex');
const b64url = buf => Buffer.from(buf).toString('base64')
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

function signingKey() {
  return process.env.CAPI_SIGNING_KEY || process.env.CARDCOM_WEBHOOK_KEY || '';
}

// אסימון = <מטען מקודד>.<חתימה>
function signToken(payload) {
  const body = b64url(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', signingKey()).update(body).digest('hex').slice(0, 32);
  return body + '.' + sig;
}

// ── נרמול לפי הכללים של מטא ────────────────────────────────────────────────
const normEmail = e => String(e || '').trim().toLowerCase();
const normPhone = p => {
  let d = String(p || '').replace(/\D/g, '');
  if (!d) return '';
  if (d.startsWith('972')) return d;
  if (d.startsWith('0')) return '972' + d.slice(1);
  return d;
};
const normName = n => String(n || '').trim().toLowerCase().replace(/\s+/g, ' ');

// כתובת הדף בלי מחרוזת השאילתה, כדי שהאסימון יישאר קצר
function pageUrl(raw) {
  const s = String(raw || '');
  try { const u = new URL(s); return (u.origin + u.pathname).slice(0, 200); }
  catch (_) { return s.split('?')[0].slice(0, 200); }
}

// ── כתובת ה-IP האמיתית של הגולשת ───────────────────────────────────────────
// מטא מעדיפה IPv6 כשהוא זמין. Vercel שם את כתובת הלקוח ראשונה ברשימה.
function clientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
  const candidates = xff.concat([req.headers['x-real-ip'], req.headers['x-vercel-forwarded-for']].filter(Boolean));
  const v6 = candidates.find(ip => ip.includes(':') && ip !== '::1');
  const v4 = candidates.find(ip => /^\d+\.\d+\.\d+\.\d+$/.test(ip) && !ip.startsWith('127.'));
  return v6 || v4 || '';
}

function readBody(req) {
  return new Promise(resolve => {
    if (req.body && typeof req.body === 'object') return resolve(req.body);
    let raw = '';
    req.on('data', c => { raw += c; });
    req.on('end', () => {
      try { resolve(raw ? JSON.parse(raw) : {}); } catch (_) { resolve({}); }
    });
  });
}

async function sendToMeta(events) {
  const r = await fetch(`${GRAPH}/${PIXEL_ID}/events?access_token=${encodeURIComponent(process.env.META_CAPI_TOKEN || '')}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ data: events }),
  });
  return r.json();
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end(); }
  if (req.method !== 'POST') { res.statusCode = 405; return res.end('method-not-allowed'); }

  const body = await readBody(req);
  const action = String((req.query && req.query.a) || 'session');

  const ip = clientIp(req);
  const ua = String(req.headers['user-agent'] || '');

  // ── המטען החתום שנוסע עם הקונה אל קארדקום וחוזר לוובהוק ────────────────
  // ערכי fbc/fbp/ip/ua נשלחים למטא בלי גיבוב. המייל, הטלפון והשם נשמרים
  // מגובבים כבר כאן, כך שהאסימון לא נושא פרטים אישיים גלויים.
  const payload = {
    v: 1,
    exp: Date.now() + TOKEN_TTL_MS,
    fbp: String(body.fbp || '').slice(0, 128),
    fbc: String(body.fbc || '').slice(0, 512),
    ip,
    ua: ua.slice(0, 512),
    eid: String(body.external_id || '').slice(0, 64),
    // רק הכתובת עצמה בלי הפרמטרים. שמות הקמפיינים של דנה בעברית, וכל אות
    // עברית תופסת שישה תווים אחרי קידוד — מלל ה-utm ניפח את האסימון במאות
    // תווים ודחף את כתובת התשלום של קארדקום מעבר לגבול שלה. מטא צריכה כאן
    // את כתובת הדף בלבד.
    url: pageUrl(body.page_url),
  };
  if (body.email) payload.em = sha256(normEmail(body.email));
  if (body.phone) payload.ph = sha256(normPhone(body.phone));
  if (body.first_name) payload.fn = sha256(normName(body.first_name));
  if (body.last_name) payload.ln = sha256(normName(body.last_name));

  const token = signToken(payload);

  if (action !== 'checkout') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/json');
    return res.end(JSON.stringify({ t: token }));
  }

  // ── שליחת Lead ו-InitiateCheckout מהשרת ────────────────────────────────
  // אותם מזהי אירוע שהדפדפן כבר שלח, ולכן מטא מאחדת ולא סופרת פעמיים.
  const ids = body.event_ids || {};
  const user_data = {
    client_ip_address: ip || undefined,
    client_user_agent: ua || undefined,
    fbp: payload.fbp || undefined,
    fbc: payload.fbc || undefined,
    external_id: payload.eid ? [payload.eid] : undefined,
    em: payload.em ? [payload.em] : undefined,
    ph: payload.ph ? [payload.ph] : undefined,
    fn: payload.fn ? [payload.fn] : undefined,
    ln: payload.ln ? [payload.ln] : undefined,
    country: [sha256('il')],
  };
  Object.keys(user_data).forEach(k => user_data[k] === undefined && delete user_data[k]);

  const now = Math.floor(Date.now() / 1000);
  const base = {
    event_time: now,
    action_source: 'website',
    event_source_url: payload.url || 'https://lp.dana-lachmi.co.il/',
    user_data,
  };
  const value = Number(body.value) || 0;
  const custom_data = {
    currency: 'ILS',
    value,
    content_name: String(body.content_name || ''),
    content_type: 'product',
  };

  const events = [];
  if (ids.lead) events.push({ ...base, event_name: 'Lead', event_id: String(ids.lead), custom_data });
  if (ids.ic) events.push({ ...base, event_name: 'InitiateCheckout', event_id: String(ids.ic), custom_data });

  let meta = null;
  if (events.length) {
    try { meta = await sendToMeta(events); }
    catch (e) { meta = { error: { message: e.message } }; }
  }
  console.log('TRACK_CHECKOUT', JSON.stringify({
    product: body.product || '', value, hasEmail: !!payload.em, hasFbc: !!payload.fbc,
    hasFbp: !!payload.fbp, ip: ip ? 'yes' : 'no', meta,
  }));

  res.statusCode = 200;
  res.setHeader('Content-Type', 'application/json');
  return res.end(JSON.stringify({ t: token }));
};
