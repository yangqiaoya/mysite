// functions/api/[[path]].js
// 所有 /api/* 请求都进这里。D1 通过 env.DB 访问，密钥通过 env.JWT_SECRET。

const enc = new TextEncoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(String(s).replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
const hmacKey = async (secret) =>
  crypto.subtle.importKey('raw', enc.encode(secret), { name:'HMAC', hash:'SHA-256' }, false, ['sign','verify']);

async function hashPw(password, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const bits = await crypto.subtle.deriveBits(
    { name:'PBKDF2', salt, iterations:100000, hash:'SHA-256' },
    await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']), 256);
  return b64(salt) + ':' + b64(bits);
}
const verifyPw = async (password, stored) => {
  if (!stored || !String(stored).includes(':')) return false;
  const [s, h] = String(stored).split(':');
  const check = await hashPw(password, unb64(s));
  return check.split(':')[1] === h;
};

// ✅ id 在前、签名在后；验签时用 id 作为被签内容
const signToken = async (id, secret) =>
  `${id}.${b64(await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(String(id))))}`;
const verifyToken = async (token, secret) => {
  const t = String(token || '');
  const i = t.lastIndexOf('.');
  if (i < 1) return false;
  const id = t.slice(0, i), sig = t.slice(i + 1);
  try {
    return await crypto.subtle.verify('HMAC', await hmacKey(secret), unb64(sig), enc.encode(id));
  } catch { return false; }
};

const genCode = () => Math.random().toString(36).slice(2, 10).toUpperCase();

/* ✅ 安全 JSON 返回：兼容 (data) / (data, 400) / (data, { headers }) / (data, 400, { headers })
   彻底杜绝 "Responses may only be constructed with status codes in the range 200 to 599" */
function json(data, statusOrInit = 200, init = {}) {
  let status = 200, opts = {};
  if (typeof statusOrInit === 'number') status = statusOrInit;
  else if (statusOrInit && typeof statusOrInit === 'object') opts = statusOrInit;
  if (init && typeof init === 'object') opts = Object.assign({}, opts, init);

  const raw = opts.status !== undefined ? opts.status : status;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 200 || n > 599) {
    console.warn('[api] 非法 status 已回落 200:', raw);
    status = 200;
  } else {
    status = n;
  }

  const headers = new Headers(opts.headers || {});
  if (!headers.has('Content-Type')) headers.set('Content-Type', 'application/json; charset=utf-8');
  headers.set('Access-Control-Allow-Origin', '*');

  return new Response(JSON.stringify(data ?? {}), { status, headers });
}
const err = (status, msg, extra) =>
  json(Object.assign({ error: msg }, extra || {}), { status });

const getCookie = (req, name) =>
  (req.headers.get('cookie') || '').split('; ').find(c => c.startsWith(name + '='))?.split('=')[1];

async function me(req, env) {
  // 同时支持 Cookie 与 Authorization: Bearer <token>
  const token = getCookie(req, 'token')
    || (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '').trim();
  if (!token) return null;
  if (!(await verifyToken(token, env.JWT_SECRET || 'dev'))) return null;
  const id = token.slice(0, token.lastIndexOf('.'));
  const row = await env.DB.prepare('select id, username, nickname, invite_code from users where id=?').bind(id).first();
  return row || null;
}

async function handle(context) {
  const { request: req, env } = context;
  const url = new URL(req.url);
  const p = url.pathname.replace(/^\/api/, '');        // /api/login -> /login
  const body = (req.method === 'POST' || req.method === 'PUT')
    ? await req.json().catch(() => ({})) : {};
  const user = await me(req, env);

  // 预检
  if (req.method === 'OPTIONS') return json({ ok: true });

  // ---- 注册（支持邀请码自动加好友） ----
  if (p === '/register' && req.method === 'POST') {
    const { username, password, nickname, inviteCode } = body;
    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username || '')) return err(400, '账号需 3–20 位字母/数字/下划线');
    if ((password || '').length < 6) return err(400, '密码至少 6 位');
    const exist = await env.DB.prepare('select 1 from users where username=?').bind(username).first();
    if (exist) return err(409, '账号已存在');
    const invite_code = genCode();
    const r = await env.DB.prepare('insert into users (username,password_hash,nickname,invite_code) values (?,?,?,?)')
      .bind(username, await hashPw(password), nickname || username, invite_code).run();
    const uid = r.meta.last_row_id;
    if (!uid) return err(500, '建号失败，请重试');
    if (inviteCode) {
      const host = await env.DB.prepare('select id from users where invite_code=?').bind(String(inviteCode).toUpperCase()).first();
      if (host && host.id !== uid) {
        await env.DB.batch([
          env.DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(uid, host.id),
          env.DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(host.id, uid),
        ]);
      }
    }
    const token = (await signToken(uid, env.JWT_SECRET || 'dev')) + '.' + uid;
    return json({ ok: true, token, user:{ id:uid, username, nickname:nickname||username, invite_code } },
      { headers:{ 'Set-Cookie':`token=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=2592000` } });
  }

  // ---- 登录 ----
  if (p === '/login' && req.method === 'POST') {
    const { username, password } = body;
    const row = await env.DB.prepare('select id,username,nickname,password_hash,invite_code from users where username=?').bind(username).first();
    if (!row || !(await verifyPw(password || '', row.password_hash))) return err(401, '账号或密码不对');
    const token = (await signToken(row.id, env.JWT_SECRET || 'dev')) + '.' + row.id;
    return json({ ok: true, token, user:{ id:row.id, username:row.username, nickname:row.nickname, invite_code:row.invite_code } },
      { headers:{ 'Set-Cookie':`token=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=2592000` } });
  }

  if (!user) return err(401, '未登录');

  // ---- 我写的 + 收到的（日历用） ----
  if (p === '/calendar') {
    const y = parseInt(url.searchParams.get('year')  || new Date().getFullYear(), 10);
    const m = parseInt(url.searchParams.get('month') || (new Date().getMonth() + 1), 10); // month 1-12
    if (!Number.isInteger(y) || !Number.isInteger(m) || m < 1 || m > 12) return err(400, '月份参数不对');
    const pre = `${y}-${String(m).padStart(2,'0')}`;
    const mine = await env.DB.prepare('select date,text,wish_type from wishes where from_id=? and date like ?').bind(user.id, pre+'%').all();
    const rec  = await env.DB.prepare('select w.date,w.text,w.wish_type,w.from_name,u.nickname from wishes w left join users u on u.id=w.from_id where w.to_id=? and w.date like ?').bind(user.id, pre+'%').all();
    const recList = (rec.results||[]).map(r => ({
      date: r.date, text: r.text, type: r.wish_type,
      fromName: r.from_name || r.nickname || '匿名',
    }));
    return json({
      mine: Object.fromEntries((mine.results||[]).map(r=>[r.date, r.text])),
      received: recList.reduce((a,r)=>((a[r.date]=a[r.date]||[]).push({ text:r.text, fromName:r.fromName, type:r.type }),a), {}),
      friends: recList.map(r=>({ date:r.date, text:r.text, ownerName:r.fromName })),
    });
  }

  // ---- 写/更新祝福 ----
  if (p === '/wishes' && req.method === 'POST') {
    const { date, text, toId, type } = body;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '') || !(text || '').trim()) return err(400, '参数不对');
    const to = parseInt(toId, 10) || user.id;
    const wishType = (type === 'bless' || type === 'praise') ? type : 'bless';
    await env.DB.prepare('insert into wishes (from_id,to_id,from_name,date,text,wish_type) values (?,?,?,?,?,?) on conflict(from_id,to_id,date) do update set text=excluded.text, wish_type=excluded.wish_type, created_at=unixepoch()')
      .bind(user.id, to, null, date, text.trim(), wishType).run();
    return json({ ok:true });
  }
  if (p.startsWith('/wishes/') && req.method === 'DELETE') {
    const id = parseInt(p.split('/')[2], 10);
    if (!id) return err(400, '参数不对');
    await env.DB.prepare('delete from wishes where id=? and from_id=?').bind(id, user.id).run();
    return json({ ok:true });
  }

  // ---- 我写的 / 收到的列表 ----
  if (p === '/wishes' && req.method === 'GET') {
    const r = await env.DB.prepare('select id,date,text,wish_type,to_id from wishes where from_id=? order by date').bind(user.id).all();
    return json((r.results||[]).map(x=>({ id:x.id, date:x.date, text:x.text, type:x.wish_type, toId:x.to_id })));
  }
  if (p === '/wishes/received') {
    const r = await env.DB.prepare('select w.id,w.date,w.text,w.wish_type,w.from_name,u.nickname from wishes w left join users u on u.id=w.from_id where w.to_id=? order by w.created_at desc').bind(user.id).all();
    return json((r.results||[]).map(x=>({
      id:x.id, date:x.date, text:x.text, type:x.wish_type,
      fromName: x.from_name || x.nickname || '匿名',
    })));
  }

  // ---- 主人信息（免登录） ----
  if (p.startsWith('/user/')) {
    const code = decodeURIComponent(p.split('/')[2] || '');
    const u = await env.DB.prepare('select id,nickname,username from users where invite_code=? or username=?').bind(code.toUpperCase(), code).first();
    if (!u) return err(404, '链接无效');
    const c = await env.DB.prepare('select count(*) as n from wishes where to_id=?').bind(u.id).first();
    return json({ id:u.id, nickname:u.nickname, username:u.username, wishCount:(c && c.n) || 0 });
  }

  // ---- 公开页日历（免登录，好友可以写给主人） ----
  if (p.startsWith('/public/')) {
    const code = decodeURIComponent(p.split('/')[2] || '');
    const u = await env.DB.prepare('select id,nickname,username from users where invite_code=? or username=?').bind(code.toUpperCase(), code).first();
    if (!u) return err(404, '链接无效');

    // POST —— 访客/好友写祝福给主人
    if (req.method === 'POST') {
      const { date, text, visitorName } = body;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '') || !(text || '').trim()) return err(400, '参数不对');
      const trimmedText = text.trim();

      // 登录用户：from_id = 用户 id，from_name = null
      // 访客：from_id = null，from_name = 访客填的昵称
      let fromId = null, fromName = null;
      if (user) {
        fromId = user.id;
      } else {
        const name = (visitorName || '').trim();
        if (!name) return err(400, '请填写你的昵称');
        fromName = name.slice(0, 20);
      }

      // 同一天可以覆盖自己的祝福（访客按 from_name+to_id+date 去重，登录用户按 from_id+to_id+date）
      if (user) {
        await env.DB.prepare('insert into wishes (from_id,to_id,from_name,date,text,wish_type) values (?,?,?,?,?,?) on conflict(from_id,to_id,date) do update set text=excluded.text, created_at=unixepoch()')
          .bind(fromId, u.id, null, date, trimmedText, 'bless').run();
      } else {
        // 访客无法 on conflict 去重，先查一下有没有同日同昵称的祝福
        const ex = await env.DB.prepare('select id from wishes where from_name=? and to_id=? and date=?').bind(fromName, u.id, date).first();
        if (ex) {
          await env.DB.prepare('update wishes set text=?, created_at=unixepoch() where id=?').bind(trimmedText, ex.id).run();
        } else {
          await env.DB.prepare('insert into wishes (from_id,to_id,from_name,date,text,wish_type) values (?,?,?,?,?,?)')
            .bind(null, u.id, fromName, date, trimmedText, 'bless').run();
        }
      }
      return json({ ok: true });
    }

    // GET —— 返回主人的资料 + 我的祝福列表（隔离：每人只看到自己写给主人的）
    if (req.method === 'GET') {
      const y = parseInt(url.searchParams.get('year') || '0', 10);
      const m = parseInt(url.searchParams.get('month') || '0', 10);
      const pre = y && m >= 1 && m <= 12
        ? `${y}-${String(m).padStart(2,'0')}%`
        : null;

      // 隔离：只查"我"写给主人的祝福
      let sql, params;
      if (user) {
        // 登录用户按 from_id 查
        sql = pre
          ? 'select id,date,text,from_id,from_name,wish_type from wishes where to_id=? and from_id=? and date like ? order by date'
          : 'select id,date,text,from_id,from_name,wish_type from wishes where to_id=? and from_id=? order by date';
        params = pre ? [u.id, user.id, pre] : [u.id, user.id];
      } else {
        // 访客按 from_name 查（前端从 searchParams 传 visitorName）
        const visitorName = (url.searchParams.get('visitorName') || '').trim();
        if (!visitorName) {
          return json({ owner: u.nickname || u.username, username: u.username, list: [] });
        }
        sql = pre
          ? 'select id,date,text,from_id,from_name,wish_type from wishes where to_id=? and from_name=? and date like ? order by date'
          : 'select id,date,text,from_id,from_name,wish_type from wishes where to_id=? and from_name=? order by date';
        params = pre ? [u.id, visitorName, pre] : [u.id, visitorName];
      }

      const r = await env.DB.prepare(sql).bind(...params).all();

      const names = {};
      const results = [];
      for (const w of (r.results || [])) {
        let fromName = w.from_name || null;
        if (!fromName && w.from_id != null) {
          if (!names[w.from_id]) {
            names[w.from_id] = (await env.DB.prepare('select nickname from users where id=?').bind(w.from_id).first())?.nickname || null;
          }
          fromName = names[w.from_id];
        }
        results.push({
          id: w.id,
          date: w.date,
          text: w.text,
          fromId: w.from_id,
          fromName: fromName || '匿名',
          type: w.wish_type,
        });
      }

      return json({ owner: u.nickname || u.username, username: u.username, list: results });
    }

    return err(405, 'method not allowed');
  }

  // ---- 好友 / 搜索 ----
  if (p === '/friends' && req.method === 'GET') {
    const r = await env.DB.prepare('select u.id,u.username,u.nickname,u.invite_code from friendships f join users u on u.id=f.friend_id where f.user_id=?').bind(user.id).all();
    return json(r.results || []);
  }
  if (p === '/users/search') {
    const kw = (url.searchParams.get('kw') || '').trim();
    if (!kw) return json([]);
    const r = await env.DB.prepare("select id,username,nickname from users where (nickname like ? or username like ?) and id!=? limit 20").bind('%'+kw+'%', '%'+kw+'%', user.id).all();
    const fr = await env.DB.prepare('select friend_id from friendships where user_id=?').bind(user.id).all();
    const fset = new Set((fr.results||[]).map(x=>x.friend_id));
    return json((r.results||[]).map(u=>({ ...u, isFriend: fset.has(u.id) })));
  }
  if (p === '/friends' && req.method === 'POST') {
    const { peerId } = body;
    const pid = parseInt(peerId, 10);
    if (!pid) return err(400, '参数不对');
    await env.DB.batch([
      env.DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(user.id, pid),
      env.DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(pid, user.id),
    ]);
    return json({ ok:true });
  }

  return err(404, 'not found');
}

export async function onRequest(context) {
  try {
    return await handle(context);
  } catch (e) {
    // 任何异常都返回 JSON，不再抛运行时英文错误
    console.error('[api] error:', e && e.stack ? e.stack : e);
    return err(500, String(e && e.message ? e.message : 'server error'));
  }
}
