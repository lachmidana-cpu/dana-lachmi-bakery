// ═══════════════════════════════════════════════════════════════════════════
// Cardcom → Meta Conversions API
// מקבל דיווח עסקה מקארדקום ושולח Purchase אחד בדיוק לכל עסקה.
//
// event_id = cardcom_<TranzactionId>
//   זה מה שמונע ספירה כפולה: אם קארדקום קוראת פעמיים (הגדרה בפרופיל +
//   NotifyURL שבכתובת), או אם גם ה-sync היומי שולח את אותה עסקה — מטא
//   מזהה את אותו מזהה ומאחדת לאירוע אחד.
//
// שיפור איכות ההתאמה (t=):
//   לקריאה שמגיעה משרת קארדקום אין גישה לדפדפן של הקונה, ולכן חסרים בה
//   fbc, fbp, כתובת IP וסוכן משתמש — בדיוק הפרמטרים שמטא מבקשת.
//   /capi.js אוסף אותם בדף המכירה, /api/track חותם עליהם באסימון,
//   והאסימון נוסע בתוך ה-NotifyURL של קישור התשלום וחוזר לכאן.
// ═══════════════════════════════════════════════════════════════════════════
const crypto = require('crypto');

const PIXEL_ID = '1608324479735138';
const GRAPH = 'https://graph.facebook.com/v21.0';

const sha256 = v => crypto.createHash('sha256').update(String(v)).digest('hex');

// כל דף תשלום בקארדקום מקבל כתובת משלו עם product= משלו.
// זה מה שמאפשר לזהות איזה מוצר נקנה, ומחזיר את ההמרות המותאמות פר מוצר.
const PRODUCTS = {
  'chocolate':         { url: 'https://lp.dana-lachmi.co.il/thank-you-chocolate-cake.html',        name: 'עוגת השוקולד המושלמת' },
  'chocolate-bundle':  { url: 'https://lp.dana-lachmi.co.il/thank-you-chocolate-cake-bundle.html', name: 'עוגת השוקולד - אורדרבאמפ' },
  'babka':             { url: 'https://lp.dana-lachmi.co.il/BABKA/thank-you.html',                 name: 'עוגות שמרים' },
  'babka-bundle':      { url: 'https://lp.dana-lachmi.co.il/BABKA/thank-you-bundle.html',          name: 'עוגות שמרים - אורדרבאמפ' },
  'crumbl':            { url: 'https://lp.dana-lachmi.co.il/crumbl-cookies/thank-you.html',        name: 'קראמבל קוקיז' },
  'crumbl-bundle':     { url: 'https://lp.dana-lachmi.co.il/crumbl-cookies/thank-you-bundle.html', name: 'קראמבל קוקיז - אורדרבאמפ' },
  'megulgalot':        { url: 'https://lp.dana-lachmi.co.il/megulgalot/thank-you.html',            name: 'מגולגלות' },
  'megulgalot-bundle': { url: 'https://lp.dana-lachmi.co.il/megulgalot/thank-you-bundle.html',     name: 'מגולגלות - אורדרבאמפ' },
  'bundle':            { url: 'https://lp.dana-lachmi.co.il/thank-you.html',                       name: 'באנדל סדנאות' },
};

// נרמול לפי הדרישות של מטא: אותיות קטנות, בלי רווחים
const normEmail = e => String(e || '').trim().toLowerCase();
// טלפון ישראלי → פורמט בינלאומי בלי סימנים: 0526875298 → 972526875298
const normPhone = p => {
  let d = String(p || '').replace(/\D/g, '');
  if (!d) return '';
  if (d.startsWith('972')) return d;
  if (d.startsWith('0')) return '972' + d.slice(1);
  return d;
};
const normName = n => String(n || '').trim().toLowerCase().replace(/\s+/g, ' ');

const IL = d => new Date(String(d).replace(' ', 'T') + '+03:00'); // קארדקום = שעון ישראל
const pad = n => String(n).padStart(2, '0');
const ddmmyyyy = d => pad(d.getDate()) + pad(d.getMonth() + 1) + d.getFullYear();

/* ── אימות האסימון ────────────────────────────────────────────────────────
   האסימון גלוי בקוד הדף (הוא חייב להיות, כדי שיוכל להיכנס ל-NotifyURL),
   ולכן הוא לבדו לא מספיק כאישור. הוא חתום כדי שלא ניתן יהיה לשנות את
   תוכנו, תקף 24 שעות, וכל קריאה שמסתמכת עליו נבדקת מול קארדקום.          */
function verifyToken(raw) {
  // אם קארדקום מוסיפה את הפרמטרים שלה עם ? במקום &, הם נדבקים לסוף האסימון
  const t = String(raw || '').split('?')[0].split('#')[0];
  if (!t || t.indexOf('.') < 0) return null;
  const key = process.env.CAPI_SIGNING_KEY || process.env.CARDCOM_WEBHOOK_KEY || '';
  if (!key) return null;
  const [body, sig] = t.split('.');
  const expect = crypto.createHmac('sha256', key).update(body).digest('hex').slice(0, 32);
  const a = Buffer.from(String(sig || ''));
  const b = Buffer.from(expect);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let payload;
  try { payload = JSON.parse(Buffer.from(body.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); }
  catch (_) { return null; }
  if (!payload || !payload.exp || Date.now() > payload.exp) return null;
  return payload;
}

/* ── אימות מול קארדקום ───────────────────────────────────────────────────
   מוודא שהעסקה באמת קיימת אצל קארדקום בסכום שדווח. בלי זה, מי שיצפה
   בקוד המקור של דף המכירה יוכל להזריק רכישות מזויפות לחשבון המודעות.
   אם העסקה לא נמצאת — לא שולחים. ה-sync היומי הוא רשת הביטחון והוא
   ישלח אותה מאוחר יותר עם אותו event_id, כך שכלום לא הולך לאיבוד.        */
async function verifyWithCardcom(tranId, amount) {
  if (!process.env.CARDCOM_API_NAME || !process.env.CARDCOM_API_PASSWORD) return 'no-credentials';
  const now = new Date();
  const from = new Date(now.getTime() - 24 * 3600 * 1000);
  for (let attempt = 0; attempt < 2; attempt++) {
    if (attempt) await new Promise(r => setTimeout(r, 1500)); // העסקה עשויה להירשם רגע אחרי הקריאה
    try {
      const r = await fetch('https://secure.cardcom.solutions/api/v11/Transactions/ListTransactions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ApiName: process.env.CARDCOM_API_NAME,
          ApiPassword: process.env.CARDCOM_API_PASSWORD,
          FromDate: ddmmyyyy(from),
          ToDate: ddmmyyyy(now),
          Page: 1,
          Page_size: 100,
        }),
      });
      const j = await r.json();
      if (j.ResponseCode !== 0) continue;
      const hit = (j.Tranzactions || []).find(t => String(t.TranzactionId) === String(tranId));
      if (hit && Math.abs(Number(hit.Amount) - Number(amount)) < 0.01) return 'verified';
      if (hit) return 'amount-mismatch';
    } catch (_) { /* ננסה שוב */ }
  }
  return 'not-found';
}

function readBody(req) {
  return new Promise(resolve => {
    if (req.body && typeof req.body === 'object') return resolve(req.body);
    let raw = '';
    req.on('data', c => { raw += c; });
    req.on('end', () => {
      if (!raw) return resolve({});
      try { return resolve(JSON.parse(raw)); } catch (_) {}
      const out = {};
      for (const pair of raw.split('&')) {
        const i = pair.indexOf('=');
        if (i < 0) continue;
        try {
          out[decodeURIComponent(pair.slice(0, i).replace(/\+/g, ' '))] =
            decodeURIComponent(pair.slice(i + 1).replace(/\+/g, ' '));
        } catch (_) {}
      }
      resolve(out);
    });
  });
}

/* ── איתור הסכום ──────────────────────────────────────────────────────────
   17.8: האבחון החזיר CCFields_TaER — קארדקום שולחת מזהה עסקה, מייל וקוד תשובה,
   אבל את הסכום בשם שדה שלא היה ברשימה, ולכן כל רכישה נפסלה לפני השליחה למטא.
   במקום לנחש שם אחד, מנסים רשימה רחבה ואז נופלים לחיפוש לפי תבנית: כל שדה
   שהשם שלו רומז על סכום והערך שלו מספר חיובי. מחזירים גם את שם השדה שנמצא
   כדי לדווח אותו באבחון ולסגור את הפינה הזו סופית.                        */
const AMOUNT_NAMES = [
  'Amount', 'SumToBill', 'DealSum', 'Sum', 'SumInStallments', 'suminstallments',
  'TotalSum', 'Total', 'TranzactionSum', 'TransactionSum', 'SumWithVat',
  'sumbeforediscount', 'Price', 'Debit', 'ammount', 'SumPay', 'PaymentSum',
  'SumInAgorot', 'suminagorot',
];

/* 17.8: קארדקום שולחת את הסכום בשדה SumInAgorot — כלומר באגורות, לא בשקלים.
   בלי ההמרה הזאת רכישה של 197 ש"ח נשלחה למטא כ-19,700 ש"ח. כל שדה ששמו מרמז
   על אגורות מחולק ב-100. בנוסף יש בלם ביטחון: אם התוצאה גבוהה בצורה לא סבירה
   ביחס לטווח המחירים של דנה, מניחים שזו יחידה קטנה ומחלקים. עדיף לפספס סכום
   מאשר לדווח פי מאה ולעוות את כל הדוחות.                                    */
const MAX_PLAUSIBLE = 5000;   // העסקה הגדולה ביותר שנצפתה היא כמה מאות ש"ח

function toShekels(key, raw) {
  let v = parseFloat(String(raw).replace(/[^\d.\-]/g, ''));
  if (!isFinite(v) || v <= 0) return 0;
  if (/agor/i.test(String(key))) v = v / 100;
  // בלם: יחידה קטנה שלא זוהתה לפי השם
  if (v > MAX_PLAUSIBLE && v / 100 >= 1) v = v / 100;
  return v;
}

function findAmount(obj) {
  const candidates = [];
  const lower = {};
  for (const k of Object.keys(obj || {})) lower[k.toLowerCase()] = k;

  for (const name of AMOUNT_NAMES) {
    const realKey = lower[name.toLowerCase()];
    if (!realKey) continue;
    const v = toShekels(realKey, obj[realKey]);
    if (v > 0) candidates.push({ value: v, key: realKey, known: true });
  }
  if (!candidates.length) {
    for (const k of Object.keys(obj || {})) {
      if (!/sum|amount|total|price|debit|pay/i.test(k)) continue;
      if (/count|num|installment[s]?$|payments$/i.test(k) && !/sum/i.test(k)) continue;
      const v = toShekels(k, obj[k]);
      if (v > 0) candidates.push({ value: v, key: k, known: false });
    }
  }
  if (!candidates.length) return { value: 0, key: null };
  // שדות שונים של אותה עסקה אמורים להסכים אחרי ההמרה. לוקחים את הגבוה,
  // שהוא הסכום המלא ולא תשלום בודד.
  candidates.sort((a, b) => b.value - a.value);
  return candidates[0];
}

// קארדקום שולחת שמות שדות בכמה וריאציות — מחפשים ללא תלות באותיות גדולות/קטנות
function pick(obj, names) {
  const lower = {};
  for (const k of Object.keys(obj || {})) lower[k.toLowerCase()] = obj[k];
  for (const n of names) {
    const v = lower[n.toLowerCase()];
    if (v !== undefined && v !== null && v !== '') return v;
  }
  return null;
}

/* ── אירוע אבחון: האם קארדקום בכלל קוראת לכאן? ───────────────────────────
   לוגים היסטוריים לא זמינים בתוכנית הנוכחית, ושדות custom_data מותאמים
   אישית לא נחשפים בדוחות של מטא. לכן שולחים אירוע בשם משלו: הוא מופיע
   ב-aggregation=event ואי אפשר לפספס אותו. הוא לא Purchase, לא משפיע על
   אף מספר בדוחות, ונועד להסרה ברגע שנדע את התשובה.                       */
async function pingDiagnostic(name) {
  try {
    await fetch(`${GRAPH}/${PIXEL_ID}/events?access_token=${encodeURIComponent(process.env.META_CAPI_TOKEN || '')}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        data: [{
          event_name: name,
          event_time: Math.floor(Date.now() / 1000),
          event_id: name + '_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8),
          action_source: 'other',
          user_data: { external_id: [sha256('cardcom-hook-diagnostic')] },
        }],
      }),
    });
  } catch (_) { /* אבחון בלבד, לא מפיל את הזרימה */ }
}

/* שם האירוע מקודד מה קארדקום שלחה בפועל, כי אין לוגים היסטוריים ואי אפשר
   לראות ערכים בדוחות. אות גדולה = השדה נמצא, קטנה = חסר.
   T=מזהה עסקה, A=סכום, E=מייל, R=קוד תשובה תקין.
   דוגמה: CCFields_tAer פירושו שאין מזהה עסקה, יש סכום, אין מייל, קוד לא תקין. */
function fieldsTag(tranId, amount, email, respOk) {
  return 'CCFields_' + (tranId ? 'T' : 't') + (amount > 0 ? 'A' : 'a') +
         (email ? 'E' : 'e') + (respOk ? 'R' : 'r');
}

module.exports = async function handler(req, res) {
  const q = req.query || {};

  // 1. אימות — או המפתח הסודי שמוגדר בצד קארדקום, או אסימון חתום מהדף
  const key = q.key || '';
  const hasKey = !!key && key === (process.env.CARDCOM_WEBHOOK_KEY || '');
  const enrich = verifyToken(q.t);
  if (!hasKey && !enrich) {
    res.statusCode = 401;
    return res.end('unauthorized');
  }

  // מסמנים כל קריאה אמיתית שמגיעה לכאן, עוד לפני כל סינון
  if (!q.nodiag) await pingDiagnostic(hasKey ? 'CardcomHookPing' : 'CardcomHookPingTok');

  const body = await readBody(req);
  const merged = Object.assign({}, q, body);

  // 2. שליפת פרטי העסקה
  const respCode = pick(merged, ['ResponseCode', 'DealResponse', 'OperationResponse']);
  const tranId = pick(merged, ['TranzactionId', 'InternalDealNumber', 'internaldealnumber', 'TransactionId', 'DealNumber']);
  const lowProfile = pick(merged, ['LowProfileId', 'lowprofilecode', 'LowProfileCode']);
  const amountInfo = findAmount(merged);
  const amount = amountInfo.value;
  const email = pick(merged, ['CardOwnerEmail', 'Email', 'UserEmail']);
  const phone = pick(merged, ['CardOwnerPhone', 'Phone', 'Mobile']);
  const fullName = pick(merged, ['CardOwnerName', 'CustomerName', 'Name']);
  const isRefund = String(pick(merged, ['IsRefund']) || '').toLowerCase() === 'true';

  const eventId = 'cardcom_' + (tranId || lowProfile || '');
  const productKey = String(q.product || '').trim();
  const product = PRODUCTS[productKey] || null;

  // תמיד מתעדים את מה שקארדקום שלחה — כך אפשר לאתר שמות שדות בבדיקה
  console.log('CARDCOM_IN', JSON.stringify({
    product: productKey || '(none)', keys: Object.keys(merged),
    auth: hasKey ? 'key' : 'token', enriched: !!enrich,
    returnData: pick(merged, ['ReturnData', 'ReturnValue']) || null,
    respCode, tranId, lowProfile, amount, hasEmail: !!email, hasPhone: !!phone,
  }));

  // אפסייל (הצעה בדף התודה) לא נשלח למטא: זו לקוחה שכבר נספרה ברכישה הראשונה,
  // ושליחה שלו תנפח את מספר הרכישות ותעוות את העלות לרכישה. ההכנסה ממנו נשארת בקארדקום.
  if (productKey.endsWith('-bundle')) {
    console.log('UPSELL_SKIPPED', JSON.stringify({ product: productKey, tranId, amount }));
    if (!q.nodiag) await pingDiagnostic('CCHookUpsell');
    res.statusCode = 200;
    return res.end('upsell-not-reported');
  }

  // 3. שולחים רק עסקאות שהצליחו, לא זיכויים, עם מזהה וסכום
  const respOk = (respCode === null || String(respCode) === '0');
  const ok = respOk && !isRefund && !!(tranId || lowProfile) && amount > 0;
  if (!ok) {
    console.log('SKIP', JSON.stringify({ respCode, tranId, lowProfile, amount, isRefund }));
    // מקודדים בשם האירוע אילו שדות קארדקום באמת שלחה, כדי לאתר את הסיבה
    if (!q.nodiag) await pingDiagnostic(fieldsTag(tranId || lowProfile, amount, email, respOk));

    /* ── רשת ביטחון: לא הבנו את המטען, אבל אנחנו כן יודעים שקרתה עסקה ──
       עצם הקריאה לכאן מגיעה מקארדקום ומעידה שמשהו נסלק ברגע זה. במקום
       לוותר, שואבים את העסקאות האחרונות ישירות מה-API של קארדקום ושולחים
       אותן. כך הדיווח נשאר בזמן אמת בלי תלות בשמות השדות שקארדקום שולחת.
       אותו event_id כמו תמיד, ולכן מטא מאחדת ואין ספירה כפולה,
       והסינון של האפסיילים ממשיך לעבוד בתוך הסנכרון.                    */
    if (!q.nosync && hasKey && process.env.CARDCOM_API_NAME) {
      try {
        const r = await fetch('https://lp.dana-lachmi.co.il/api/cardcom-sync?key=' +
          encodeURIComponent(process.env.CARDCOM_WEBHOOK_KEY || '') + '&hours=3');
        const out = await r.json();
        console.log('FALLBACK_SYNC', JSON.stringify({ sent: out.sent, ids: out.ids }));
        if (!q.nodiag) await pingDiagnostic('CCHookFallbackSync');
        res.statusCode = 200;
        return res.end('fallback-synced');
      } catch (e) {
        console.log('FALLBACK_SYNC_FAIL', e.message);
      }
    }
    res.statusCode = 200;
    return res.end('skipped');
  }

  // 3ב. קריאה שנשענת רק על אסימון — מאמתים מול קארדקום שהעסקה אמיתית
  if (!hasKey) {
    const status = await verifyWithCardcom(tranId, amount);
    if (status !== 'verified' && status !== 'no-credentials') {
      console.log('UNVERIFIED', JSON.stringify({ tranId, amount, status }));
      res.statusCode = 200;
      return res.end('unverified');
    }
  }

  // 4. בניית האירוע למטא
  // ── פרטי לקוחה מגובבים ──
  // מטא מקבלת מערך לכל שדה. שולחים גם את המייל מקארדקום וגם את המייל
  // שהוקלד בדף המכירה — לפעמים הם שונים, וכל אחד מהם עשוי להיות זה שמתאים.
  const emails = new Set();
  if (email) emails.add(sha256(normEmail(email)));
  if (enrich && enrich.em) emails.add(enrich.em);

  const phones = new Set();
  if (phone) phones.add(sha256(normPhone(phone)));
  if (enrich && enrich.ph) phones.add(enrich.ph);

  const firstNames = new Set();
  const lastNames = new Set();
  if (fullName) {
    const parts = normName(fullName).split(' ');
    if (parts.length > 1) {
      lastNames.add(sha256(parts[0]));                   // בעברית שם המשפחה מופיע ראשון בקארדקום
      firstNames.add(sha256(parts.slice(1).join(' ')));
    } else if (parts[0]) {
      firstNames.add(sha256(parts[0]));
    }
  }
  if (enrich && enrich.fn) firstNames.add(enrich.fn);
  if (enrich && enrich.ln) lastNames.add(enrich.ln);

  const user_data = { country: [sha256('il')] };
  if (emails.size) user_data.em = [...emails];
  if (phones.size) user_data.ph = [...phones];
  if (firstNames.size) user_data.fn = [...firstNames];
  if (lastNames.size) user_data.ln = [...lastNames];

  // ── הפרמטרים שמטא מבקשת, כולם ללא גיבוב ──
  // fbc הוא החזק שבהם: קישור ישיר בין הרכישה לקליק על המודעה.
  if (enrich) {
    if (enrich.fbc) user_data.fbc = enrich.fbc;
    if (enrich.fbp) user_data.fbp = enrich.fbp;
    if (enrich.ip) user_data.client_ip_address = enrich.ip;
    if (enrich.ua) user_data.client_user_agent = enrich.ua;
  }

  // מזהה חיצוני: מזהה יציב של הדפדפן, כדי שמטא תוכל לקשר בין כל האירועים
  // של אותה גולשת. אם אין — נופלים למזהה העסקה, שלפחות מבטיח שהאירוע יתקבל.
  user_data.external_id = [(enrich && enrich.eid) ? enrich.eid : sha256('cardcom_' + (tranId || lowProfile))];

  const payload = {
    // בבדיקות: מוסיפים test_event_code והאירוע נכנס ל"אירועי בדיקה" בלבד, בלי להשפיע על הדוחות
    ...(q.test_event_code ? { test_event_code: q.test_event_code } : {}),
    data: [{
      event_name: 'Purchase',
      event_time: Math.floor(Date.now() / 1000),
      event_id: eventId,
      action_source: 'website',
      // כתובת דף התודה של המוצר — מה שמאפשר להמרות המותאמות פר מוצר להתאים
      event_source_url: product ? product.url : 'https://lp.dana-lachmi.co.il/',
      user_data,
      custom_data: Object.assign(
        // wh — חותמת מקור. הסנכרון היומי שולח במקומה sy. שני המסלולים משתמשים
        // באותו event_id, ולכן מטא מאחדת אותם ומשאירה רק אחד. בלי החותמת אי אפשר
        // לדעת איזו גרסה שרדה, ואם המידע העשיר של הוובהוק נזרק לטובת הדל.
        // נספר דרך aggregation=custom_data_field בסטטיסטיקות הפיקסל.
        { currency: 'ILS', value: amount, order_id: String(tranId || lowProfile), wh: 1 },
        product ? { content_name: product.name, content_type: 'product' } : {}
      ),
    }],
  };

  try {
    const r = await fetch(`${GRAPH}/${PIXEL_ID}/events?access_token=${encodeURIComponent(process.env.META_CAPI_TOKEN || '')}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const out = await r.json();
    console.log('CAPI', eventId, amount, JSON.stringify({
      params: Object.keys(user_data), enriched: !!enrich, meta: out,
    }));
    if (!q.nodiag) {
      await pingDiagnostic(out.error ? 'CCHookMetaError' : 'CCHookSent');
      // מדווחים באיזה שם שדה נמצא הסכום, כדי לקבע אותו ברשימה ולהסיר את הניחוש
      if (amountInfo.key) {
        await pingDiagnostic('CCAmountKey_' + String(amountInfo.key).replace(/[^A-Za-z0-9]/g, '').slice(0, 30));
      }
    }
    res.statusCode = 200;
    return res.end(out.error ? 'meta-error' : 'ok');
  } catch (e) {
    console.log('CAPI FAIL', eventId, e.message);
    res.statusCode = 200; // מחזירים 200 כדי שקארדקום לא תנסה שוב ותייצר כפילות
    return res.end('error-logged');
  }
};
