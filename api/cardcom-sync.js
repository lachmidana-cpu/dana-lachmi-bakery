// גיבוי ל-webhook: מושך עסקאות מקארדקום ב-API ושולח אותן למטא.
// רץ מתוזמן, לא תלוי בשום הגדרה בצד של קארדקום.
// event_id זהה ל-webhook (cardcom_<TranzactionId>) — מטא מאחדת, אין ספירה כפולה.
const crypto = require('crypto');

const PIXEL_ID = '1608324479735138';
const GRAPH = 'https://graph.facebook.com/v21.0';
const sha256 = v => crypto.createHash('sha256').update(String(v)).digest('hex');

const normEmail = e => String(e || '').trim().toLowerCase();
const normPhone = p => {
  let d = String(p || '').replace(/\D/g, '');
  if (!d) return '';
  if (d.startsWith('972')) return d;
  if (d.startsWith('0')) return '972' + d.slice(1);
  return d;
};
const IL = d => new Date(String(d).replace(" ","T") + "+03:00"); // קארדקום = שעון ישראל
const pad = n => String(n).padStart(2, '0');
const ddmmyyyy = d => pad(d.getDate()) + pad(d.getMonth() + 1) + d.getFullYear();

module.exports = async function handler(req, res) {
  const key = (req.query && req.query.key) || '';
  if (key !== (process.env.CARDCOM_WEBHOOK_KEY || '')) {
    res.statusCode = 401;
    return res.end('unauthorized');
  }

  // כמה שעות אחורה למשוך (ברירת מחדל 6 — חופף בין הרצות, מטא מאחדת לפי event_id)
  const hours = Math.min(parseInt((req.query && req.query.hours) || '6', 10) || 6, 168);
  const testCode = req.query && req.query.test_event_code;
  const dryRun = req.query && req.query.dry === '1';

  const now = new Date();
  const since = new Date(now.getTime() - hours * 3600 * 1000);

  // 1. שליפת עסקאות מקארדקום (התאריכים בפורמט DDMMYYYY)
  let all = [];
  for (let page = 1; page <= 10; page++) {
    const r = await fetch('https://secure.cardcom.solutions/api/v11/Transactions/ListTransactions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ApiName: process.env.CARDCOM_API_NAME,
        ApiPassword: process.env.CARDCOM_API_PASSWORD,
        FromDate: ddmmyyyy(since),
        ToDate: ddmmyyyy(now),
        Page: page,
        Page_size: 100,
      }),
    });
    const j = await r.json();
    if (j.ResponseCode !== 0) {
      res.statusCode = 200;
      return res.end('cardcom-error: ' + (j.Description || 'unknown'));
    }
    const tx = j.Tranzactions || [];
    all.push(...tx);
    if (tx.length < 100) break;
  }

  // 2. סינון: הצליחו, לא זיכויים, בתוך חלון הזמן,
  //    ואחרי הרגע שבו כיבינו את הפיקסל בדפדפן — עסקאות קודמות כבר נספרו שם, אסור לשלוח שוב
  const CUTOFF_MS = 1785410980 * 1000; // 30/07/2026 14:29 — כיבוי ספירת הדפדפן
  const eligible = all.filter(t =>
    t.ResponseCode === 0 && !t.IsRefund && t.Amount > 0 &&
    IL(t.CreateDate).getTime() >= since.getTime() &&
    IL(t.CreateDate).getTime() >= CUTOFF_MS
  );

  // 2ב. סינון אפסיילים: הצעה בדף התודה מתבצעת דקות אחרי הרכישה הראשונה, מאותה לקוחה.
  //     שומרים רק את העסקה הראשונה של כל לקוחה בחלון של שעתיים — כך כל לקוחה נספרת פעם אחת.
  const UPSELL_WINDOW_MS = 2 * 60 * 60 * 1000;
  const idOf = t => String(t.CardOwnerEmail || '').trim().toLowerCase()
                 || String(t.CardOwnerPhone || '').replace(/\D/g, '')
                 || ('tx' + t.TranzactionId); // בלי מזהה לקוחה — לא ניתן לקבץ, נשמר כרכישה עצמאית
  const sorted = [...eligible].sort((a, b) => IL(a.CreateDate) - IL(b.CreateDate));
  const firstSeen = {}, upsells = [];
  const deduped = sorted.filter(t => {
    const k = idOf(t), ts = IL(t.CreateDate).getTime();
    if (firstSeen[k] !== undefined && ts - firstSeen[k] <= UPSELL_WINDOW_MS) { upsells.push(t); return false; }
    firstSeen[k] = ts;
    return true;
  });

  if (dryRun) {
    res.statusCode = 200;
    return res.end(JSON.stringify({
      window_hours: hours, found: all.length, eligible: eligible.length, upsells_filtered: upsells.length, will_send: deduped.length,
      sample: deduped.slice(0, 10).map(t => ({ id: t.TranzactionId, at: t.CreateDate, amount: t.Amount })),
    }, null, 1));
  }

  // 3. שליחה למטא — עד 1000 אירועים בבקשה, כאן תמיד הרבה פחות
  if (!deduped.length) {
    res.statusCode = 200;
    return res.end(JSON.stringify({ sent: 0, window_hours: hours }));
  }

  const data = deduped.map(t => {
    const user_data = { country: [sha256('il')] };
    if (t.CardOwnerEmail) user_data.em = [sha256(normEmail(t.CardOwnerEmail))];
    if (t.CardOwnerPhone) user_data.ph = [sha256(normPhone(t.CardOwnerPhone))];
    return {
      event_name: 'Purchase',
      event_time: Math.floor(IL(t.CreateDate).getTime() / 1000),
      event_id: 'cardcom_' + t.TranzactionId,
      action_source: 'website',
      event_source_url: 'https://lp.dana-lachmi.co.il/',
      user_data,
      // sy — חותמת מקור. הוובהוק שולח במקומה wh. ראה ההסבר ב-cardcom-webhook.js
      custom_data: { currency: 'ILS', value: t.Amount, order_id: String(t.TranzactionId), sy: 1 },
    };
  });

  const payload = Object.assign({ data }, testCode ? { test_event_code: testCode } : {});
  const r = await fetch(`${GRAPH}/${PIXEL_ID}/events?access_token=${encodeURIComponent(process.env.META_CAPI_TOKEN || '')}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const out = await r.json();
  console.log('SYNC', deduped.length, JSON.stringify(out));
  res.statusCode = 200;
  return res.end(JSON.stringify({
    sent: deduped.length, upsells_filtered: upsells.length, window_hours: hours, meta: out,
    ids: deduped.map(t => t.TranzactionId),
  }, null, 1));
};
