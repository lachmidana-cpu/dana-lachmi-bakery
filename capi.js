/* ═══════════════════════════════════════════════════════════════════════════
   DLCAPI — גשר איכות התאמה בין הדפדפן לשרת (Meta Conversions API)
   ---------------------------------------------------------------------------
   הבעיה שהקובץ הזה פותר:
   קארדקום מדווחת על עסקה מהשרת שלה לשרת שלנו. לקריאה הזאת אין גישה לדפדפן
   של הקונה, ולכן חסרים בה בדיוק הפרמטרים שמטא מבקשת כדי לשפר התאמה:
   fbc (מזהה הקליק), fbp (מזהה הדפדפן), כתובת IP וסוכן משתמש.
   הפתרון: אוספים אותם כאן בדפדפן, מקבלים מהשרת שלנו אסימון חתום שמכיל אותם,
   ומדביקים את האסימון לתוך כתובת ה-NotifyURL של קארדקום. כשקארדקום קוראת
   לוובהוק היא נושאת איתה את האסימון, והשרת מצרף את הפרמטרים לאירוע הרכישה.
   ═══════════════════════════════════════════════════════════════════════════ */
(function (w, d) {
  'use strict';

  var API = '/api/track';
  var TOKEN_KEY = 'dl_capi_token';
  var EID_KEY = 'dl_eid';       // מזהה חיצוני יציב לדפדפן הזה
  var FBC_KEY = 'dl_fbc';       // גיבוי ל-_fbc אם העוגייה נמחקת
  var FBP_KEY = 'dl_fbp';

  /* ── עוגיות ──────────────────────────────────────────────────────────── */
  function cookie(name) {
    var m = d.cookie.match(new RegExp('(^|;\\s*)' + name + '=([^;]*)'));
    return m ? decodeURIComponent(m[2]) : '';
  }
  function ls(k, v) {
    try {
      if (v === undefined) return w.localStorage.getItem(k) || '';
      w.localStorage.setItem(k, v);
      return v;
    } catch (_) { return ''; }
  }

  /* ── fbp: מזהה הדפדפן. הפיקסל כותב אותו לעוגייה _fbp ─────────────────
     לא לגעת בערך ולא לשנות אותיות — מטא דורשת אותו בדיוק כפי שהוא.        */
  function getFbp() {
    var v = cookie('_fbp') || ls(FBP_KEY);
    if (v) ls(FBP_KEY, v);
    return v;
  }

  /* ── fbc: מזהה הקליק. הפרמטר הכי חשוב מכולם ────────────────────────────
     לפי מטא: אם אין עוגיית _fbc אבל יש fbclid בכתובת, בונים אותו ידנית
     בפורמט fb.<subdomain_index>.<creation_time_ms>.<fbclid>
     ומשתמשים ב-1 כאינדקס כשהערך נוצר אצלנו ולא על ידי הפיקסל.
     שומרים גם ב-localStorage כדי שיישרד ניקוי עוגיות בתוך חלון 90 הימים.  */
  function getFbc() {
    var fromCookie = cookie('_fbc');
    if (fromCookie) { ls(FBC_KEY, fromCookie); return fromCookie; }

    var fbclid = new URLSearchParams(w.location.search).get('fbclid');
    if (fbclid) {
      var built = 'fb.1.' + Date.now() + '.' + fbclid;
      ls(FBC_KEY, built);
      // כותבים גם לעוגייה כדי שהפיקסל והביקורים הבאים יראו את אותו ערך
      try {
        d.cookie = '_fbc=' + built + ';path=/;max-age=7776000;SameSite=Lax' +
          (w.location.protocol === 'https:' ? ';Secure' : '');
      } catch (_) {}
      return built;
    }
    return ls(FBC_KEY);
  }

  /* ── מזהה חיצוני יציב ──────────────────────────────────────────────────
     מטא מודדת external_id כמזהה משתמש חוזר, לא כמזהה עסקה. ערך אקראי
     שנשמר בדפדפן מקשר בין כל האירועים של אותה גולשת לאורך זמן.
     נשמר באותיות קטנות בלבד כך שנרמול של מטא לא ישנה אותו.               */
  function getExternalId() {
    var v = ls(EID_KEY) || cookie('dl_eid');
    if (!v) {
      var b = new Uint8Array(16);
      (w.crypto && w.crypto.getRandomValues)
        ? w.crypto.getRandomValues(b)
        : b.forEach(function (_, i) { b[i] = Math.floor(Math.random() * 256); });
      v = Array.prototype.map.call(b, function (x) {
        return ('0' + x.toString(16)).slice(-2);
      }).join('');
      ls(EID_KEY, v);
    }
    try {
      d.cookie = 'dl_eid=' + v + ';path=/;max-age=63072000;SameSite=Lax' +
        (w.location.protocol === 'https:' ? ';Secure' : '');
    } catch (_) {}
    return v;
  }

  /* ── מזהה אירוע ייחודי — מה שמונע ספירה כפולה ─────────────────────────
     אותו מזהה נשלח גם מהדפדפן וגם מהשרת, ומטא מאחדת אותם לאירוע אחד.     */
  function newEventId(prefix) {
    return prefix + '_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
  }

  /* ── בקשת אסימון חתום מהשרת ────────────────────────────────────────────
     השרת רואה את כתובת ה-IP ואת סוכן המשתמש האמיתיים של הגולשת, מצרף
     אותם ל-fbp/fbc שנשלחו מכאן, וחותם על הכול.                            */
  var tokenPromise = null;
  function fetchToken(extra) {
    var body = Object.assign({
      fbp: getFbp(),
      fbc: getFbc(),
      external_id: getExternalId(),
      page_url: w.location.href,
    }, extra || {});

    return fetch(API + '?a=session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      credentials: 'omit',
    })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        if (j && j.t) { try { w.sessionStorage.setItem(TOKEN_KEY, j.t); } catch (_) {} }
        return j || {};
      })
      .catch(function () { return {}; });
  }

  function cachedToken() {
    try { return w.sessionStorage.getItem(TOKEN_KEY) || ''; } catch (_) { return ''; }
  }

  /* ── הצמדת האסימון לקישור התשלום של קארדקום ───────────────────────────
     NotifyURL  — כתובת הוובהוק שקארדקום תקרא לה, עם האסימון בתוכה.
     ReturnData — ערוץ גיבוי (250 תווים) שמחזיר לפחות את מזהה האירוע,
                  למקרה שקארדקום מתעלמת מ-NotifyURL שמגיע מהכתובת.        */
  /* השרת של קארדקום חותך כל בקשה שמחרוזת השאילתה שלה עוברת ~2048 תווים
     ומחזיר דף 404 סתמי במקום דף התשלום. שלושה דברים מנפחים את הכתובת יחד:
     האסימון החתום, פרמטרי ה-utm שמטא מזריקה משמות הקמפיינים בעברית
     (כל אות עברית = שישה תווים אחרי קידוד), ו-fbclid. בבדיקה מול קארדקום
     חלק מהמודעות הפעילות חצו את הגבול והקונות קיבלו 404 במקום תשלום.
     לכן נשמר כאן תקציב קשיח, ואם חורגים ממנו מוותרים לפי סדר חשיבות.  */
  /* 15.8 — כרגע לא מצמידים NotifyURL בכלל.
     הסיבה: נמדד שקארדקום לא קוראת לכתובת שמגיעה מה-URL. כל הרכישות מדווחות
     דרך כתובת ה-Notify שמוגדרת בממשק של קארדקום, שעובדת בלי קשר לפרמטר הזה.
     כלומר האסימון הוסיף כאלף תווים לכל קישור תשלום בלי לתת שום תועלת בפועל,
     והתקרב לגבול שמפיל קונות לדף 404. עדיף לוותר על ההעשרה מאשר על רכישה.
     להחזיר ל-true רק אחרי שאירוע CardcomHookPing יוכיח שקארדקום באמת קוראת. */
  var SEND_NOTIFY = false;

  // תקציב הודק מ-1800 ל-1400: מרווח של יותר מ-600 תווים מהגבול של קארדקום (2048)
  var QUERY_BUDGET = 1400;
  var ATTRIBUTION = ['utm_source', 'utm_medium', 'utm_campaign', 'utm_content',
                     'utm_term', 'fbclid', 'REF'];

  function queryLen(u) { return u.search.length ? u.search.length - 1 : 0; }

  function decorate(url, product, token, eventId) {
    try {
      var u = new URL(url, w.location.origin);
      if (SEND_NOTIFY) {
        var notify = 'https://lp.dana-lachmi.co.il/api/cardcom-webhook?product=' +
          encodeURIComponent(product) + '&t=' + encodeURIComponent(token || cachedToken());
        u.searchParams.set('NotifyURL', notify);
        if (eventId) u.searchParams.set('ReturnData', eventId);
      }

      // 1. פרמטרי הייחוס הם הראשונים ליפול. הם נוחים לדוחות של קארדקום,
      //    אבל השרת שלנו מקבל אותם ממילא דרך האסימון ודרך הפיקסל.
      if (queryLen(u) > QUERY_BUDGET) {
        ATTRIBUTION.forEach(function (k) { u.searchParams['delete'](k); });
      }
      // 2. אחר כך מזהה האירוע הגיבוי.
      if (queryLen(u) > QUERY_BUDGET) u.searchParams['delete']('ReturnData');
      // 3. ולבסוף האסימון עצמו. עדיף להפסיד איכות התאמה מאשר את הרכישה:
      //    כתובת הוובהוק שמוגדרת בקארדקום עצמה ממשיכה לעבוד גם בלעדיו.
      if (queryLen(u) > QUERY_BUDGET) u.searchParams['delete']('NotifyURL');

      return u.toString();
    } catch (_) { return url; }
  }

  /* ── רגע התשלום ────────────────────────────────────────────────────────
     כאן יש לנו את המייל והשם שהגולשת הקלידה אצלנו — הסימן החזק ביותר
     להתאמה. שולחים אותם לשרת, שמצרף אותם לאסימון וגם שולח Lead
     ו-InitiateCheckout דרך ה-API עם אותם מזהי אירוע כמו בדפדפן.          */
  function checkout(opts) {
    opts = opts || {};
    // בטופס הגולשת מקלידה שם פרטי קודם, בניגוד לשדה בעל הכרטיס בקארדקום
    if (opts.name && !opts.firstName) {
      var np = String(opts.name).trim().split(/\s+/);
      opts.firstName = np[0] || '';
      opts.lastName = np.slice(1).join(' ');
    }
    var ids = {
      lead: newEventId('lead'),
      ic: newEventId('ic'),
      purchase: newEventId('pur'),
    };

    // אירועי הדפדפן — עם eventID כדי שיאוחדו עם אירועי השרת ולא ייספרו פעמיים
    try {
      if (w.fbq) {
        // התאמה מתקדמת: מטא מגבבת את המייל והשם בדפדפן בעצמה
        var am = { external_id: getExternalId() };
        if (opts.email) am.em = String(opts.email).trim().toLowerCase();
        if (opts.phone) am.ph = String(opts.phone).replace(/\D/g, '');
        if (opts.firstName) am.fn = String(opts.firstName).trim().toLowerCase();
        if (opts.lastName) am.ln = String(opts.lastName).trim().toLowerCase();
        w.fbq('init', '1608324479735138', am);

        w.fbq('track', 'Lead', {
          content_name: opts.contentName || '',
          currency: 'ILS',
          value: opts.value || 0,
        }, { eventID: ids.lead });

        w.fbq('track', 'InitiateCheckout', {
          content_name: opts.contentName || '',
          content_type: 'product',
          currency: 'ILS',
          value: opts.value || 0,
        }, { eventID: ids.ic });
      }
    } catch (_) {}

    // אסימון טרי שכולל גם את המייל והשם, ובמקביל שליחת האירועים מהשרת
    var p = fetch(API + '?a=checkout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fbp: getFbp(),
        fbc: getFbc(),
        external_id: getExternalId(),
        page_url: w.location.href,
        email: opts.email || '',
        phone: opts.phone || '',
        first_name: opts.firstName || '',
        last_name: opts.lastName || '',
        product: opts.product || '',
        content_name: opts.contentName || '',
        value: opts.value || 0,
        event_ids: ids,
      }),
      credentials: 'omit',
    })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        if (j && j.t) { try { w.sessionStorage.setItem(TOKEN_KEY, j.t); } catch (_) {} }
        return (j && j.t) || cachedToken();
      })
      .catch(function () { return cachedToken(); });

    // לא מחכים לנצח: אם השרת מתעכב, ממשיכים עם האסימון שכבר יש מטעינת הדף
    var timeout = new Promise(function (resolve) {
      setTimeout(function () { resolve(cachedToken()); }, opts.timeout || 1100);
    });

    return Promise.race([p, timeout]).then(function (token) {
      return {
        token: token,
        eventId: ids.purchase,
        payUrl: opts.payUrl ? decorate(opts.payUrl, opts.product || '', token, ids.purchase) : '',
      };
    });
  }

  /* ── מעבר לתשלום ───────────────────────────────────────────────────────
     שולח את אירועי הטופס, מצמיד את האסימון לקישור התשלום ומעביר לקארדקום.
     נשאר תמיד מעל 1200 מילישניות כדי שהודעת "מיד מועברת לתשלום" תיראה,
     ומפנה בכל מקרה גם אם משהו בדרך נכשל.                                  */
  function go(payUrl, opts) {
    opts = opts || {};
    opts.payUrl = payUrl;
    var done = false;
    function jump(url) {
      if (done) return;
      done = true;
      var link = d.getElementById('manual-link');
      if (link) link.href = url;
      w.location.href = url;
    }
    var result = checkout(opts).catch(function () { return { payUrl: payUrl }; });
    setTimeout(function () {
      result.then(function (r) { jump((r && r.payUrl) || payUrl); })
            .catch(function () { jump(payUrl); });
    }, 1200);
    // רשת ביטחון: גם אם משהו נתקע, הגולשת מגיעה לתשלום
    setTimeout(function () { jump(payUrl); }, 4000);
  }

  /* ── אתחול בטעינת הדף ──────────────────────────────────────────────────
     מטא מדגישה: לאסוף את העוגיות מוקדם ככל האפשר, כבר בדף הנחיתה,
     ולא רק כשנוצר אירוע בהמשך המשפך.                                     */
  function init() {
    getExternalId();
    getFbc();
    getFbp();
    if (!tokenPromise) tokenPromise = fetchToken();
    // בביקור ראשון הפיקסל עדיין לא כתב את עוגיית _fbp ברגע הטעינה.
    // מרעננים את האסימון אחרי שהיא נוצרת, אחרת נאבד את הפרמטר.
    if (!getFbp()) {
      setTimeout(function () { if (getFbp()) fetchToken(); }, 2500);
    }
    return tokenPromise;
  }

  w.DLCAPI = {
    init: init,
    go: go,
    checkout: checkout,
    decorate: decorate,
    getFbp: getFbp,
    getFbc: getFbc,
    getExternalId: getExternalId,
    newEventId: newEventId,
    token: cachedToken,
  };

  if (d.readyState === 'loading') d.addEventListener('DOMContentLoaded', init);
  else init();
})(window, document);
