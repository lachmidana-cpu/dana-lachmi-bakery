// ═══════════════════════════════════════════════════════════════════════════
// /api/health — בדיקת בריאות המדידה, מהשרת
// ---------------------------------------------------------------------------
// משווה את העסקאות האמיתיות בקארדקום מול מה שמטא סופרת, ומחזיר verdict.
// נבנה כדי שסוכן מתוזמן בענן יוכל לנטר בלי גישה למחשב של דנה ובלי שאף טוקן
// ייצא מהשרת. הסודות נשארים במשתני הסביבה של Vercel.
//
// שימוש: GET /api/health?key=<CARDCOM_WEBHOOK_KEY>
//        &days=2   כמה ימים אחורה למשוך מקארדקום (ברירת מחדל 2)
// ═══════════════════════════════════════════════════════════════════════════
const PIXEL_ID = '1608324479735138';
const GRAPH = 'https://graph.facebook.com/v21.0';

const IL = s => new Date(String(s).replace(' ', 'T') + '+03:00');
const pad = n => String(n).padStart(2, '0');
const ddmmyyyy = d => pad(d.getDate()) + pad(d.getMonth() + 1) + d.getFullYear();
const dayKey = d => d.toLocaleDateString('en-CA', { timeZone: 'Asia/Jerusalem' });
const hhmm = d => d.toLocaleString('he-IL', { timeZone: 'Asia/Jerusalem', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  const q = req.query || {};
  if ((q.key || '') !== (process.env.CARDCOM_WEBHOOK_KEY || '')) {
    res.statusCode = 401;
    return res.end(JSON.stringify({ error: 'unauthorized' }));
  }

  const adsToken = process.env.META_ADS_TOKEN || '';
  const warn = [];
  const now = new Date();
  const today = dayKey(now);
  const days = Math.min(parseInt(q.days || '2', 10) || 2, 7);
  const from = new Date(now.getTime() - days * 86400000);

  // ── 1. העסקאות האמיתיות ──
  let tx = [];
  try {
    for (let page = 1; page <= 5; page++) {
      const r = await fetch('https://secure.cardcom.solutions/api/v11/Transactions/ListTransactions', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ApiName: process.env.CARDCOM_API_NAME, ApiPassword: process.env.CARDCOM_API_PASSWORD,
          FromDate: ddmmyyyy(from), ToDate: ddmmyyyy(now), Page: page, Page_size: 100,
        }),
      });
      const j = await r.json();
      if (j.ResponseCode !== 0) { warn.push('cardcom: ' + (j.Description || 'error')); break; }
      tx.push(...(j.Tranzactions || []));
      if ((j.Tranzactions || []).length < 100) break;
    }
  } catch (e) { warn.push('cardcom: ' + e.message); }

  const good = tx.filter(t => t.ResponseCode === 0 && !t.IsRefund && t.Amount > 0)
    .sort((a, b) => IL(a.CreateDate) - IL(b.CreateDate));

  // אפסייל = אותה לקוחה קנתה שוב תוך שעתיים. לא אמור להיספר במטא.
  const idOf = t => String(t.CardOwnerEmail || '').trim().toLowerCase()
    || String(t.CardOwnerPhone || '').replace(/\D/g, '') || ('tx' + t.TranzactionId);
  const seen = {}, upsell = {};
  good.forEach(t => {
    const k = idOf(t), ts = IL(t.CreateDate).getTime();
    if (seen[k] !== undefined && ts - seen[k] <= 2 * 3600 * 1000) upsell[t.TranzactionId] = 1;
    else seen[k] = ts;
  });

  const todays = good.filter(t => dayKey(IL(t.CreateDate)) === today);
  const mains = todays.filter(t => !upsell[t.TranzactionId]);
  const last = good[good.length - 1];

  // ── 2. מה מטא סופרת ──
  let server = 0, browser = 0, attributed = null, diagnostics = {};
  if (!adsToken) {
    warn.push('META_ADS_TOKEN לא מוגדר — אי אפשר לקרוא את הנתונים ממטא');
  } else {
    const stat = async (agg, ev) => {
      const u = new URL(`${GRAPH}/${PIXEL_ID}/stats`);
      u.searchParams.set('aggregation', agg);
      if (ev) u.searchParams.set('event', ev);
      u.searchParams.set('start_time', today);
      u.searchParams.set('end_time', dayKey(new Date(now.getTime() + 86400000)));
      u.searchParams.set('access_token', adsToken);
      const j = await (await fetch(u)).json();
      if (j.error) throw new Error(j.error.message);
      return j.data || [];
    };
    try {
      (await stat('event_source', 'Purchase')).forEach(b => (b.data || []).forEach(r => {
        if (r.value === 'SERVER') server += r.count;
        if (r.value === 'BROWSER') browser += r.count;
      }));
      (await stat('event')).forEach(b => (b.data || []).forEach(r => {
        if (/^(CC|Cardcom)/.test(r.value)) diagnostics[r.value] = (diagnostics[r.value] || 0) + r.count;
      }));
    } catch (e) { warn.push('meta stats: ' + e.message); }

    try {
      const u = new URL(`${GRAPH}/act_${String(process.env.META_AD_ACCOUNT_ID || '827063558903288').replace(/^act_/, '')}/insights`);
      u.searchParams.set('level', 'account');
      u.searchParams.set('time_range', JSON.stringify({ since: today, until: today }));
      u.searchParams.set('fields', 'actions');
      u.searchParams.set('access_token', adsToken);
      const j = await (await fetch(u)).json();
      if (j.error) throw new Error(j.error.message);
      const a = ((j.data || [])[0] || {}).actions || [];
      const p = a.find(x => x.action_type === 'purchase');
      attributed = p ? +p.value : 0;
    } catch (e) { warn.push('meta insights: ' + e.message); }
  }

  // ── 3. מסקנות ──
  // אירוע מהדפדפן = חזרו הכללים במנהל האירועים. זו התקלה שגרמה לניפוח.
  if (browser > 0) warn.push(`חזרו ${browser} אירועי רכישה מהדפדפן — לבדוק כללים במנהל האירועים`);

  // תת-דיווח: יש רכישות בקארדקום שלא הגיעו למטא בכלל.
  if (mains.length > 0 && server < mains.length) {
    warn.push(`חסרות ${mains.length - server} רכישות במטא (${mains.length} בקארדקום מול ${server} אירועי שרת)`);
  }

  // ספירת יתר אמיתית נמדדת רק על המיוחסות לממומן. מספר אירועי השרת הגולמי
  // עשוי להיות גבוה יותר כשהסנכרון רץ שוב על אותן עסקאות, ומטא מאחדת
  // אותן לפי event_id — זו התנהגות תקינה ולא צריכה להתריע.
  if (attributed !== null && attributed > mains.length) {
    warn.push(`מיוחסות לממומן (${attributed}) יותר מהרכישות בפועל (${mains.length}) — ספירת יתר`);
  }

  // שדות שקארדקום שלחה, מפוענחים משם אירוע האבחון
  const fields = Object.keys(diagnostics).filter(k => /^CCFields_/.test(k) && k !== 'CCFields_Taer')
    .map(k => {
      const c = k.replace('CCFields_', '');
      return { tag: k, count: diagnostics[k], tranId: c[0] === 'T', amount: c[1] === 'A', email: c[2] === 'E', respOk: c[3] === 'R' };
    });
  if (fields.length) warn.push('התקבל אבחון שדות מקריאה אמיתית של קארדקום — יש לתקן את זיהוי השדות');

  // ההנחיות נשלחות מכאן ולא מתוך הפרומפט המתוזמן, כדי שאפשר יהיה לעדכן אותן
  // בפריסה רגילה בלי לגעת בתזמון שרץ בענן.
  const agent_instructions = [
    'דווח תמיד בעברית.',
    'אם verdict הוא OK — פלוט שורה אחת בלבד ושום דבר מעבר, בפורמט: ' +
      '"<checked_at> — קארדקום <cardcom.main_purchases> | מטא <meta.server_events> | ' +
      'מיוחסות <meta.attributed_to_ads> | תקין".',
    'אם verdict הוא WARN — פרט כל אזהרה מתוך warnings והסבר מה המשמעות המעשית.',
    'browser_events גדול מאפס הוא הדחוף מכולם: פירושו שכלל האירוע הנגזר במנהל האירועים ' +
      'של מטא חזר לפעול. הכלל (rule_id 792436736083986) הושבת בכוונה ב-14.8 כי הוא ספר ' +
      'רכישה על כל כניסה לדף תודה, כולל רענון ודף האפסייל, וניפח את הדוחות פי שניים.',
    'חוסר רכישות במטא פירושו שהדיווח נתקע ודנה מדווחת בחסר. זה משפיע על אופטימיזציה של הקמפיינים.',
    'אם cardcom_fields_from_real_call אינו רשימה ריקה — זה הממצא הכי חשוב. הוא מראה אילו ' +
      'שדות קארדקום באמת שולחת לוובהוק (tranId, amount, email, respOk). דווח אותו במלואו ' +
      'ובהבלטה, כי זה המידע החסר לתיקון זיהוי השדות בקוד.',
    'אתה לא יכול לתקן קוד ולא לפרוס. רק לדווח.',
    'אפסיילים (cardcom.upsells) לא אמורים להיספר במטא. זו התנהגות מכוונת ולא תקלה.',
  ];

  res.statusCode = 200;
  return res.end(JSON.stringify({
    agent_instructions,
    checked_at: hhmm(now),
    today,
    cardcom: {
      main_purchases: mains.length,
      upsells: todays.length - mains.length,
      last_transaction: last ? { at: hhmm(IL(last.CreateDate)), amount: last.Amount, id: last.TranzactionId } : null,
    },
    meta: { server_events: server, browser_events: browser, attributed_to_ads: attributed },
    diagnostics,
    cardcom_fields_from_real_call: fields,
    verdict: warn.length ? 'WARN' : 'OK',
    warnings: warn,
  }, null, 1));
};
