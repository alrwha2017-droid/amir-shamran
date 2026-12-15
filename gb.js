// مكتبة مشتركة لنظام الدرجات: تشفير، رموز الطلاب، حساب المعدلات.
// students.json : سجل مشفّر لكل طالب، لا يُفتح إلا برمز الطالب.
// admin.enc     : نسخة كاملة مشفّرة بكلمة مرور الأستاذ (للوحة التحكم).
const GB = (() => {
  const te = new TextEncoder(), td = new TextDecoder();
  const ITER = 150000;
  const ALPH = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // بدون حروف ملتبسة مثل O/0 و I/1

  const b64 = buf => { let s = ""; new Uint8Array(buf).forEach(b => s += String.fromCharCode(b)); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
  const rand = n => crypto.getRandomValues(new Uint8Array(n));

  async function pbkdf(secret, salt) {
    const base = await crypto.subtle.importKey("raw", te.encode(secret), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "PBKDF2", salt: te.encode(salt), iterations: ITER, hash: "SHA-256" },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function enc(key, obj) {
    const iv = rand(12);
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, te.encode(JSON.stringify(obj)));
    return { iv: b64(iv), ct: b64(ct) };
  }
  async function dec(key, rec) {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(rec.iv) }, key, unb64(rec.ct));
    return JSON.parse(td.decode(pt));
  }

  const normCode = c => (c || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  const fmtCode = c => normCode(c).replace(/^(.{4})(.+)$/, "$1-$2");
  function newCode(taken) {
    let c;
    do { c = [...rand(8)].map(b => ALPH[b % 32]).join(""); } while (taken && taken.has(c));
    return c;
  }
  async function lookupId(salt, code) {
    return hex(await crypto.subtle.digest("SHA-256", te.encode("look:" + salt + ":" + normCode(code))));
  }

  // ---- ملف الأستاذ ----
  async function sealAdmin(password, data) {
    const salt = b64(rand(16));
    return { v: 1, salt, ...(await enc(await pbkdf(password, "admin:" + salt), data)) };
  }
  async function openAdmin(password, file) {
    return dec(await pbkdf(password, "admin:" + file.salt), file);
  }

  // ---- ملف الطلاب ----
  function studentView(g, s) {
    return {
      name: s.name, group: g.name, school: g.school || "", stage: g.stage || "", section: g.section || "",
      tests: g.tests.map(t => ({ title: t.title, date: t.date, max: t.max, score: s.scores[t.id] ?? null })),
      final: { max: g.finalMax, score: s.final ?? null },
      updated: new Date().toISOString()
    };
  }
  async function buildStudents(data) {
    const salt = b64(rand(16)), recs = {};
    for (const g of data.groups) for (const s of g.students) {
      const key = await pbkdf(normCode(s.code), "stu:" + salt);
      recs[await lookupId(salt, s.code)] = await enc(key, studentView(g, s));
    }
    return { v: 1, salt, updated: new Date().toISOString(), recs };
  }
  async function findStudent(file, code) {
    const rec = file.recs[await lookupId(file.salt, code)];
    if (!rec) return null;
    return dec(await pbkdf(normCode(code), "stu:" + file.salt), rec);
  }

  // ---- حسابات ----
  const num = v => (v === null || v === undefined || v === "" || isNaN(v)) ? null : Number(v);
  function dailyAvg(tests) { // معدل الاختبارات اليومية كنسبة مئوية
    const done = tests.filter(t => num(t.score) !== null && t.max > 0);
    if (!done.length) return null;
    return done.reduce((a, t) => a + num(t.score) / t.max, 0) / done.length * 100;
  }
  const pct = (score, max) => (num(score) === null || !max) ? null : num(score) / max * 100;
  const r1 = v => v === null ? "—" : (Math.round(v * 10) / 10).toString();

  return { sealAdmin, openAdmin, buildStudents, findStudent, newCode, normCode, fmtCode, dailyAvg, pct, num, r1, b64 };
})();
