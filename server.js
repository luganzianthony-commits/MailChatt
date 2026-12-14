require('dotenv').config();
const express = require('express'), crypto = require('crypto'), fs = require('fs'), path = require('path');
const twilio = require('twilio')(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);
const VERIFY = process.env.TWILIO_VERIFY_SID;
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const DB = path.join(__dirname, 'users.json');
const load = () => (fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB)) : {});
const save = u => fs.writeFileSync(DB, JSON.stringify(u, null, 2));
const validPhone = p => /^\+[1-9]\d{7,14}$/.test(p);
const tokens = new Map();   // signup token -> { phone, exp }
const hits = new Map();     // phone -> [timestamps], simple rate limit

function limited(key, max, ms) {
  const now = Date.now(), list = (hits.get(key) || []).filter(t => now - t < ms);
  list.push(now); hits.set(key, list);
  return list.length > max;
}
const fail = (res, code, error) => res.status(code).json({ error });

app.post('/api/send-code', async (req, res) => {
  const phone = String(req.body.phone || '').replace(/\s/g, '');
  if (!validPhone(phone)) return fail(res, 400, 'Enter the number with country code, like +256700000000.');
  if (load()[phone]) return fail(res, 409, 'This number already has an account.');
  if (limited('send:' + phone, 5, 3600e3)) return fail(res, 429, 'Too many codes requested. Try again later.');
  try {
    await twilio.verify.v2.services(VERIFY).verifications.create({ to: phone, channel: 'sms' });
    res.json({ ok: true });
  } catch (e) { fail(res, 502, 'Could not send the code. Check the number and try again.'); }
});

app.post('/api/verify', async (req, res) => {
  const phone = String(req.body.phone || '').replace(/\s/g, ''), code = String(req.body.code || '');
  if (!validPhone(phone) || !/^\d{4,8}$/.test(code)) return fail(res, 400, 'Enter the code from the SMS.');
  if (limited('check:' + phone, 8, 3600e3)) return fail(res, 429, 'Too many attempts. Request a new code later.');
  try {
    const r = await twilio.verify.v2.services(VERIFY).verificationChecks.create({ to: phone, code });
    if (r.status !== 'approved') return fail(res, 400, 'That code is wrong or has expired.');
    const token = crypto.randomBytes(24).toString('hex');
    tokens.set(token, { phone, exp: Date.now() + 10 * 60e3 });
    res.json({ token });
  } catch (e) { fail(res, 400, 'That code is wrong or has expired.'); }
});

app.post('/api/register', (req, res) => {
  const { token, name, password } = req.body;
  const t = tokens.get(token);
  if (!t || t.exp < Date.now()) return fail(res, 400, 'Verification expired. Start again.');
  if (!String(name || '').trim() || String(password || '').length < 8) return fail(res, 400, 'Enter your name and a password of at least 8 characters.');
  const users = load();
  if (users[t.phone]) return fail(res, 409, 'This number already has an account.');
  const used = new Set(Object.values(users).map(u => u.chatId));
  let chatId; do { chatId = String(10000000 + crypto.randomInt(90000000)); } while (used.has(chatId));
  const salt = crypto.randomBytes(16).toString('hex');
  users[t.phone] = { name: String(name).trim(), chatId, salt, hash: crypto.scryptSync(password, salt, 64).toString('hex'), created: new Date().toISOString() };
  save(users); tokens.delete(token);
  res.json({ chatId });
});

app.listen(process.env.PORT || 3000, () => console.log('Running on port ' + (process.env.PORT || 3000)));
