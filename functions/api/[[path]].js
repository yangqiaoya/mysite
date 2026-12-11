// functions/api/[[path]].js
// 所有 /api/* 请求都进这里。D1 通过 env.DB 访问，密钥通过 env.JWT_SECRET。

const enc = new TextEncoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hmacKey = async (secret) =>
  crypto.subtle.importKey('raw', enc.encode(secret), { name:'HMAC', hash:'SHA-256' }, false, ['sign','verify']);

async function hashPw(password, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const bits = await crypto.subtle.deriveBits(
    { name:'PBKDF2', salt, iterations:100000, hash:'SHA-256' },
    await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']), 256);
  return b64(salt) + ':' + b64(bits);
}
const verifyPw = async (password, stored) => {
  const [s, h] = stored.split(':');
  const check = await hashPw(password, unb64(s));
  return check.split(':')[1] === h;
};
const signToken = async (id, secret) => b64(await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(String(id))));
const verifyToken = async (token, secret) => {
  try { return await crypto.subtle.verify('HMAC', await hmacKey(secret), unb64(token), enc.encode(String(token.split('.')[0] || ''))); }
  catch { return false; }
};
const genCode = () => Math.random().toString(36).slice(2, 10).toUpperCase();

const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type':'application/json' } });
const getCookie = (req, name) => (req.headers.get('cookie') || '').split('; ').find(c => c.startsWith(name + '='))?.split('=')[1];

async function me(req, env) {
  const token = getCookie(req, 'token');
  if (!token) return null;
  const [id, sig] = token.split('.');
  if (!(await verifyToken(sig || '', env.JWT_SECRET || 'dev', id || ''))) return null;
  const row = await env.DB.prepare('select id, username, nickname, invite_code from users where id=?').bind(id).first();
  return row || null;
}

export async function onRequest(context) {
  const { request: req, env } = context;
  const url = new URL(req.url);
  const p = url.pathname.replace(/^\/api/, '');        // /api/login -> /login
  const body = req.method === 'POST' || req.method === 'PUT' ? await req.json().catch(() => ({})) : {};
  const user = await me(req, env);

  try {
    // ---- 注册（支持邀请码自动加好友） ----
    if (p === '/register' && req.method === 'POST') {
      const { username, password, nickname, inviteCode } = body;
      if (!/^[a-zA-Z0-9_]{3,20}$/.test(username || '')) return json({ error:'账号需 3–20 位字母/数字/下划线' }, 400);
      if ((password || '').length < 6) return json({ error:'密码至少 6 位' }, 400);
      const exist = await env.DB.prepare('select 1 from users where username=?').bind(username).first();
      if (exist) return json({ error:'账号已存在' }, 409);
      const invite_code = genCode();
      const r = await env.DB.prepare('insert into users (username,password_hash,nickname,invite_code) values (?,?,?,?)')
        .bind(username, await hashPw(password), nickname || username, invite_code).run();
      const uid = r.meta.last_row_id;
      if (inviteCode) {
        const host = await env.DB.prepare('select id from users where invite_code=?').bind(inviteCode.toUpperCase()).first();
        if (host && host.id !== uid) {
          await env.DB.batch([
            env.DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(uid, host.id),
            env.DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(host.id, uid),
          ]);
        }
      }
      const token = (await signToken(uid, env.JWT_SECRET || 'dev')) + '.' + uid;
      return json({ user:{ id:uid, username, nickname:nickname||username, invite_code } },
        { headers:{ 'Set-Cookie':`token=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=2592000` } });
    }

    // ---- 登录 ----
    if (p === '/login' && req.method === 'POST') {
      const { username, password } = body;
      const row = await env.DB.prepare('select id,username,nickname,password_hash,invite_code from users where username=?').bind(username).first();
      if (!row || !(await verifyPw(password || '', row.password_hash))) return json({ error:'账号或密码不对' }, 401);
      const token = (await signToken(row.id, env.JWT_SECRET || 'dev')) + '.' + row.id;
      return json({ user:{ id:row.id, username:row.username, nickname:row.nickname, invite_code:row.invite_code } },
        { headers:{ 'Set-Cookie':`token=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=2592000` } });
    }

    if (!user) return json({ error:'未登录' }, 401);

    // ---- 我写的 + 收到的（日历用） ----
    if (p === '/calendar') {
      const y = +url.searchParams.get('year'), m = +url.searchParams.get('month'); // month 1-12
      const pre = `${y}-${String(m).padStart(2,'0')}`;
      const mine = await env.DB.prepare("select date,text from wishes where from_id=? and date like ?").bind(user.id, pre+'%').all();
      const rec  = await env.DB.prepare("select w.date,w.text,u.nickname from wishes w join users u on u.id=w.from_id where w.to_id=? and w.date like ?").bind(user.id, pre+'%').all();
      return json({ mine: Object.fromEntries(mine.results.map(r=>[r.date,r.text])),
                    received: rec.results.reduce((a,r)=>((a[r.date]=a[r.date]||[]).push({text:r.text,fromName:r.nickname}),a), {}) });
    }

    // ---- 写/更新祝福 ----
    if (p === '/wishes' && req.method === 'POST') {
      const { date, text, toId } = body;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '') || !(text || '').trim()) return json({ error:'参数不对' }, 400);
      const to = toId || user.id;
      await env.DB.prepare('insert into wishes (from_id,to_id,date,text) values (?,?,?,?) on conflict(from_id,to_id,date) do update set text=excluded.text, created_at=unixepoch()')
        .bind(user.id, to, date, text.trim()).run();
      return json({ ok:true });
    }
    if (p.startsWith('/wishes/') && req.method === 'DELETE') {
      const id = p.split('/')[2];
      await env.DB.prepare('delete from wishes where id=? and from_id=?').bind(id, user.id).run();
      return json({ ok:true });
    }

    // ---- 我写的 / 收到的列表 ----
    if (p === '/wishes') {
      const r = await env.DB.prepare('select id,date,text,to_id from wishes where from_id=? order by date').bind(user.id).all();
      return json(r.results);
    }
    if (p === '/wishes/received') {
      const r = await env.DB.prepare('select w.id,w.date,w.text,u.nickname from wishes w join users u on u.id=w.from_id where w.to_id=? order by w.created_at desc').bind(user.id).all();
      return json(r.results.map(x=>({ ...x, fromName:x.nickname })));
    }

    // ---- 主人信息 / 公开页（免登录） ----
    if (p.startsWith('/user/')) {
      const code = p.split('/')[2];
      const u = await env.DB.prepare('select id,nickname,username from users where invite_code=? or username=?').bind(code.toUpperCase(), code).first();
      if (!u) return json({ error:'链接无效' }, 404);
      const c = await env.DB.prepare('select count(*) as n from wishes where to_id=?').bind(u.id).first();
      return json({ id:u.id, nickname:u.nickname, username:u.username, wishCount:c?.n || 0 });
    }
    if (p.startsWith('/public/')) {
      const code = p.split('/')[2];
      const u = await env.DB.prepare('select id,nickname from users where invite_code=? or username=?').bind(code.toUpperCase(), code).first();
      if (!u) return json({ error:'链接无效' }, 404);
      const r = await env.DB.prepare('select date,text,from_id from wishes where to_id=? or from_id=? order by date').bind(u.id, u.id).all();
      const names = {};
      for (const w of r.results) if (!names[w.from_id]) names[w.from_id] = (await env.DB.prepare('select nickname from users where id=?').bind(w.from_id).first())?.nickname;
      return json({ owner:u.nickname, list: r.results.map(w=>({ date:w.date, text:w.text, fromName: names[w.from_id] })) });
    }

    // ---- 好友 / 搜索 ----
    if (p === '/friends') {
      const r = await env.DB.prepare('select u.id,u.username,u.nickname,u.invite_code from friendships f join users u on u.id=f.friend_id where f.user_id=?').bind(user.id).all();
      return json(r.results);
    }
    if (p === '/users/search') {
      const kw = (url.searchParams.get('kw') || '').trim();
      if (!kw) return json([]);
      const r = await env.DB.prepare("select id,username,nickname from users where (nickname like ? or username like ?) and id!=? limit 20").bind('%'+kw+'%', '%'+kw+'%', user.id).all();
      const fr = await env.DB.prepare('select friend_id from friendships where user_id=?').bind(user.id).all();
      const fset = new Set(fr.results.map(x=>x.friend_id));
      return json(r.results.map(u=>({ ...u, isFriend: fset.has(u.id) })));
    }
    if (p === '/friends' && req.method === 'POST') {
      const { peerId } = body;
      await env.DB.batch([
        env.DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(user.id, peerId),
        env.DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(peerId, user.id),
      ]);
      return json({ ok:true });
    }

    return json({ error:'not found' }, 404);
  } catch (e) {
    return json({ error: e.message || 'server error' }, 500);
  }
}