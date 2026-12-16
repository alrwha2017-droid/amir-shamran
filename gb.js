// مكتبة مشتركة لنظام الدرجات: تشفير، رموز الطلاب، الحسابات.
// data/students.json : سجل مشفّر لكل طالب، لا يُفتح إلا برمز الطالب.
// data/quizzes.json  : الاختبارات الإلكترونية، مشفّرة لكل شعبة بمفتاح لا يملكه إلا طلابها.
// data/events.json   : الفعاليات (عامة).
// data/lectures.json : المحاضرات (عامة)، وملفاتها في data/lectures/.
// data/admin.enc     : نسخة كاملة مشفّرة بكلمة مرور الأستاذ.
// data/papers/*.bin  : صور أوراق الامتحانات، كل صورة مشفّرة بمفتاح خاص لا يوجد إلا في سجل الطالب المشفّر.
const GB = (() => {
  const te = new TextEncoder(), td = new TextDecoder();
  const ITER = 150000;
  const ALPH = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

  const b64 = buf => { let s = ""; new Uint8Array(buf).forEach(b => s += String.fromCharCode(b)); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
  const rand = n => crypto.getRandomValues(new Uint8Array(n));

  async function pbkdf(secret, salt) {
    const base = await crypto.subtle.importKey("raw", te.encode(secret), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "PBKDF2", salt: te.encode(salt), iterations: ITER, hash: "SHA-256" },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  const rawKey = k => crypto.subtle.importKey("raw", unb64(k), "AES-GCM", false, ["encrypt", "decrypt"]);
  // ---------- ملفات ثنائية (صور أوراق الامتحانات): iv (12 بايت) + النص المشفّر ----------
  async function encBytes(k, bytes) {
    const iv = rand(12), ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await rawKey(k), bytes));
    const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return out;
  }
  async function decBytes(k, buf) {
    const u = new Uint8Array(buf);
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: u.slice(0, 12) }, await rawKey(k), u.slice(12)));
  }
  const newKey = () => b64(rand(32));
  async function enc(key, obj) {
    const iv = rand(12);
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, te.encode(JSON.stringify(obj)));
    return { iv: b64(iv), ct: b64(ct) };
  }
  async function dec(key, rec) {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(rec.iv) }, key, unb64(rec.ct));
    return JSON.parse(td.decode(pt));
  }

  const normCode = c => String(c || "").replace(/[٠-٩۰-۹]/g, d => "0123456789"[(d.charCodeAt(0) & 15)]).toUpperCase().replace(/[^A-Z0-9]/g, "");
  const fmtCode = c => normCode(c).replace(/^(.{4})(.+)$/, "$1-$2");
  function newCode(taken) {
    let c;
    do { c = [...rand(8)].map(b => ALPH[b % 32]).join(""); } while (taken && taken.has(c));
    return c;
  }
  async function lookupId(salt, code) {
    return hex(await crypto.subtle.digest("SHA-256", te.encode("look:" + salt + ":" + normCode(code))));
  }

  // ---------- حسابات ----------
  const num = v => (v === null || v === undefined || v === "" || isNaN(v)) ? null : Number(v);
  const avg = (...xs) => { const v = xs.map(num).filter(x => x !== null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };
  // ترتيب الدرجات: شهر1، شهر2، معدل الفصل الأول، نصف السنة، شهر1، شهر2، معدل الفصل الثاني، السعي السنوي
  function terms(m = {}) {
    // معدل الفصل لا يُحسب إلا بعد إدخال الشهرين معاً
    const both = (a, b) => (num(a) !== null && num(b) !== null) ? avg(a, b) : null;
    const sem1 = both(m.m1a, m.m2a), sem2 = both(m.m1b, m.m2b), mid = num(m.mid);
    const sai = (sem1 !== null && mid !== null && sem2 !== null) ? (sem1 + mid + sem2) / 3 : null;
    return { m1a: num(m.m1a), m2a: num(m.m2a), sem1, mid, m1b: num(m.m1b), m2b: num(m.m2b), sem2, sai };
  }
  // [المفتاح، الاسم، المجموعة]  calc = محسوب تلقائياً
  const COLS = [
    ["m1a", "الشهر الأول", "t1"], ["m2a", "الشهر الثاني", "t1"], ["sem1", "معدل الفصل الأول", "calc"],
    ["mid", "نصف السنة", "mid"],
    ["m1b", "الشهر الأول", "t2"], ["m2b", "الشهر الثاني", "t2"], ["sem2", "معدل الفصل الثاني", "calc"],
    ["sai", "السعي السنوي", "calc"]
  ];
  function dailyAvg(tests) {
    const done = tests.filter(t => num(t.score) !== null && t.max > 0);
    if (!done.length) return null;
    return done.reduce((a, t) => a + num(t.score) / t.max, 0) / done.length * 100;
  }
  const pct = (score, max) => (num(score) === null || !max) ? null : num(score) / max * 100;
  const r1 = v => v === null || v === undefined ? "—" : (Math.round(v * 10) / 10).toString();
  const PAPER_TYPES = { daily: "اختبار يومي", monthly: "امتحان شهري" };
  const BEHAVIOR = ["ممتاز", "جيد جداً", "جيد", "متوسط", "مقبول", "يحتاج متابعة"];

  // ---------- ملف الأستاذ ----------
  async function sealAdmin(password, data) {
    const salt = b64(rand(16));
    return { v: 2, salt, ...(await enc(await pbkdf(password, "admin:" + salt), data)) };
  }
  async function openAdmin(password, file) { return dec(await pbkdf(password, "admin:" + file.salt), file); }

  // ---------- ملف الطلاب ----------
  const groupQuizzes = (data, g) => (data.quizzes || []).filter(q => q.groups.includes(g.id));
  function studentView(data, g, s) {
    return {
      name: s.name, sid: s.id, school: g.school, stage: g.stage, section: g.section, gid: g.id, gk: g.key,
      marks: s.marks || {},
      tests: g.tests.map(t => ({ title: t.title, date: t.date, max: t.max, score: s.scores?.[t.id] ?? null })),
      quizzes: groupQuizzes(data, g).map(q => ({ id: q.id, title: q.title, max: q.questions.length, score: s.quiz?.[q.id] ?? null })),
      absences: [...(s.absences || [])].sort(),
      activities: (s.activities || []).slice().sort((a, b) => (b.date || "").localeCompare(a.date || "")),
      behavior: s.behavior || null,
      papers: (g.papers || []).filter(p => s.papers?.[p.id]?.length)
        .map(p => ({ title: p.title, type: p.type, date: p.date, pages: s.papers[p.id].map(x => ({ f: x.f, k: x.k })) })),
      updated: new Date().toISOString()
    };
  }
  async function buildStudents(data) {
    const salt = b64(rand(16)), recs = {};
    for (const g of data.groups) for (const s of g.students) {
      const key = await pbkdf(normCode(s.code), "stu:" + salt);
      recs[await lookupId(salt, s.code)] = await enc(key, studentView(data, g, s));
    }
    return { v: 2, salt, updated: new Date().toISOString(), ...(data.logUrl ? { log: data.logUrl } : {}), recs };
  }
  async function findStudent(file, code) {
    const rec = file.recs[await lookupId(file.salt, code)];
    if (!rec) return null;
    return dec(await pbkdf(normCode(code), "stu:" + file.salt), rec);
  }

  // ---------- الاختبارات الإلكترونية ----------
  async function buildQuizzes(data) {
    const recs = {};
    for (const g of data.groups) {
      const qs = groupQuizzes(data, g).filter(q => q.open !== false && q.questions.length);
      if (qs.length) recs[g.id] = await enc(await rawKey(g.key), qs);
    }
    return { v: 1, recs };
  }
  async function openQuizzes(file, gid, gk) {
    const rec = file.recs?.[gid];
    return rec ? dec(await rawKey(gk), rec) : [];
  }

  // ---------- التبليغات (مشفّرة لكل شعبة بمفتاحها: ما يقرأها إلا طلابها) ----------
  const noticeFor = (n, g) => !n.to || n.to === "s:" + g.school || n.to === "g:" + g.id;
  async function buildNotices(data) {
    const recs = {};
    for (const g of data.groups) {
      const ns = (data.notices || []).filter(n => noticeFor(n, g)).sort((a, b) => (b.date || "").localeCompare(a.date || ""))
        .map(({ id, title, body, date, urgent }) => ({ id, title, body, date, urgent: !!urgent }));
      if (ns.length) recs[g.id] = await enc(await rawKey(g.key), ns);
    }
    return { v: 1, recs };
  }
  async function openNotices(file, gid, gk) {
    const rec = file.recs?.[gid];
    return rec ? dec(await rawKey(gk), rec) : [];
  }

  // ---------- الفعاليات ----------
  const buildEvents = data => ({ v: 1, events: (data.events || []).slice().sort((a, b) => (b.date || "").localeCompare(a.date || "")) });

  // ---------- المحاضرات (عامة) ----------
  const buildLectures = data => ({ v: 1, lectures: (data.lectures || []).slice().sort((a, b) => (b.date || "").localeCompare(a.date || ""))
    .map(({ id, title, stage, date, body, video, files }) => ({ id, title, stage, date, body, video, files })) });
  // معرّف فيديو يوتيوب من أي شكل رابط
  const ytId = u => (String(u || "").match(/(?:youtu\.be\/|youtube\.com\/(?:watch\?(?:.*&)?v=|shorts\/|embed\/|live\/))([\w-]{11})/) || [])[1] || null;

  return { sealAdmin, openAdmin, buildStudents, findStudent, buildQuizzes, openQuizzes, buildNotices, openNotices, noticeFor, buildEvents, buildLectures, ytId, newKey, encBytes, decBytes, PAPER_TYPES,
    newCode, normCode, fmtCode, terms, COLS, dailyAvg, pct, num, r1, avg, BEHAVIOR };
})();
