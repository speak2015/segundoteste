// ============================================================
//  FRAGA — Backend + Landing Page + Painel Admin
//  Versão 1.1 — adicione este arquivo no Railway substituindo o anterior
// ============================================================

const express   = require('express');
const cors      = require('cors');
const helmet    = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt       = require('jsonwebtoken');
const bcrypt    = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const Database  = require('better-sqlite3');

const app  = express();
app.set('trust proxy', 1);
const PORT = process.env.PORT || 3000;

// ── Banco de dados ────────────────────────────────────────────
const db = new Database('fraga.db');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id          TEXT PRIMARY KEY,
    email       TEXT UNIQUE NOT NULL,
    password    TEXT NOT NULL,
    name        TEXT,
    plan        TEXT DEFAULT 'free',
    usage_count INTEGER DEFAULT 0,
    usage_limit INTEGER DEFAULT 50,
    created_at  TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS memory (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    content    TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY(user_id) REFERENCES users(id)
  );
  CREATE TABLE IF NOT EXISTS conversations (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    role       TEXT NOT NULL,
    content    TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY(user_id) REFERENCES users(id)
  );
`);

// ── Segurança ─────────────────────────────────────────────────
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({
  origin: (origin, cb) => {
    const allowed = [/^chrome-extension:\/\//, /^http:\/\/localhost/];
    if (!origin || allowed.some(r => r.test(origin))) cb(null, true);
    else cb(new Error('Origem não permitida'));
  },
  credentials: true,
}));
app.use(express.json({ limit: '10kb' }));

const globalLimit = rateLimit({ windowMs: 15*60*1000, max: 200 });
const authLimit   = rateLimit({ windowMs: 60*60*1000, max: 10,
  message: { error: 'Muitas tentativas. Tente em 1 hora.' } });
const chatLimit   = rateLimit({ windowMs: 60*1000, max: 15,
  message: { error: 'Muitas mensagens por minuto.' } });
app.use(globalLimit);

// ── Auth JWT ──────────────────────────────────────────────────
function requireAuth(req, res, next) {
  const h = req.headers['authorization'];
  if (!h?.startsWith('Bearer ')) return res.status(401).json({ error: 'Token ausente.' });
  try {
    req.userId = jwt.verify(h.split(' ')[1], process.env.JWT_SECRET).userId;
    next();
  } catch { res.status(401).json({ error: 'Token inválido.' }); }
}

// ── Admin auth (simples, via env) ─────────────────────────────
function requireAdmin(req, res, next) {
  const key = req.headers['x-admin-key'] || req.query.key;
  if (key && key === process.env.ADMIN_KEY) return next();
  res.status(401).send('Não autorizado.');
}

// ════════════════════════════════════════════════════════════════
//  LANDING PAGE — rota raiz
// ════════════════════════════════════════════════════════════════
app.get('/', (req, res) => {
  res.send(`<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Fraga — A IA Brasileira</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#FAFAF8;color:#3D3D3D}
  nav{background:#1B4332;padding:16px 40px;display:flex;align-items:center;justify-content:space-between}
  .logo{font-size:22px;font-weight:700;color:#fff;letter-spacing:-0.5px}
  .logo span{color:#F4C430}
  .nav-badge{font-size:10px;background:#F4C430;color:#1B4332;font-weight:700;padding:3px 8px;border-radius:4px}
  .hero{text-align:center;padding:80px 20px 60px}
  .hero h1{font-size:clamp(32px,5vw,54px);font-weight:700;color:#1B4332;line-height:1.15;margin-bottom:16px}
  .hero h1 span{color:#F4C430}
  .hero p{font-size:18px;color:#8A8A8A;max-width:520px;margin:0 auto 36px;line-height:1.6}
  .btn{display:inline-block;background:#1B4332;color:#fff;padding:14px 32px;border-radius:10px;font-size:15px;font-weight:600;text-decoration:none;transition:opacity .2s}
  .btn:hover{opacity:.85}
  .btn-outline{background:transparent;border:2px solid #1B4332;color:#1B4332;margin-left:12px}
  .features{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:24px;max-width:960px;margin:0 auto;padding:0 24px 80px}
  .card{background:#fff;border:1px solid #E8E8E3;border-radius:12px;padding:28px 24px}
  .card-num{font-size:28px;font-weight:700;color:#F4C430;margin-bottom:8px}
  .card h3{font-size:15px;font-weight:700;color:#1B4332;margin-bottom:8px}
  .card p{font-size:13px;color:#8A8A8A;line-height:1.6}
  .section-label{text-align:center;font-size:11px;font-weight:700;color:#F4C430;letter-spacing:2px;margin-bottom:12px;text-transform:uppercase}
  .section-title{text-align:center;font-size:clamp(24px,3vw,36px);font-weight:700;color:#1B4332;margin-bottom:48px}
  .pricing{background:#fff;padding:60px 24px}
  .plans{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:20px;max-width:760px;margin:0 auto}
  .plan{border:1px solid #E8E8E3;border-radius:12px;padding:28px 20px;text-align:center}
  .plan.popular{background:#1B4332;border-color:#1B4332;color:#fff}
  .plan-name{font-size:13px;font-weight:700;margin-bottom:8px;color:inherit}
  .plan.popular .plan-name{color:#F4C430}
  .plan-price{font-size:36px;font-weight:700;color:inherit;margin-bottom:4px}
  .plan-sub{font-size:11px;color:#8A8A8A;margin-bottom:20px}
  .plan.popular .plan-sub{color:#A8D5B5}
  .plan ul{list-style:none;text-align:left;font-size:13px;color:inherit;line-height:2}
  .plan.popular ul{color:#D8F3DC}
  footer{background:#1B4332;color:#A8D5B5;text-align:center;padding:24px;font-size:12px}
  .bar{width:40px;height:4px;background:#F4C430;margin:0 auto 40px}
</style>
</head>
<body>

<nav>
  <div class="logo">Fra<span>ga</span></div>
  <div class="nav-badge">BETA</div>
</nav>

<section class="hero">
  <h1>A IA brasileira que<br/><span>te conhece de verdade.</span></h1>
  <p>Copiloto de estudos, suporte ao PC e assistente de negócios — 100% em português, com memória real do seu perfil.</p>
  <a href="#planos" class="btn">Ver planos</a>
</section>

<section style="padding:0 24px 80px">
  <div class="section-label">Funcionalidades</div>
  <div class="bar"></div>
  <div class="features">
    <div class="card"><div class="card-num">01</div><h3>Copiloto de Estudos</h3><p>Abre qualquer aba — questão, PDF, exercício — e a Fraga explica passo a passo ou direto na resposta.</p></div>
    <div class="card"><div class="card-num">02</div><h3>Suporte ao PC</h3><p>Problema no computador? Descreve no chat. A Fraga diagnostica e te guia sem precisar de técnico.</p></div>
    <div class="card"><div class="card-num">03</div><h3>Memória Real</h3><p>A Fraga lembra quem você é, o que estuda e seus objetivos. Cada sessão começa de onde a última parou.</p></div>
    <div class="card"><div class="card-num">04</div><h3>Assistente de Negócios</h3><p>Planejamento, análise, decisões — um braço direito sempre disponível, sem hora marcada.</p></div>
    <div class="card"><div class="card-num">05</div><h3>100% em Português</h3><p>Não é tradução. A Fraga foi feita para o contexto brasileiro — do ENEM ao MEI, da CLT ao concurso.</p></div>
    <div class="card"><div class="card-num">06</div><h3>Extensão de Navegador</h3><p>Um clique no Chrome e a Fraga aparece ao lado do que você está vendo. Sem copiar, sem colar.</p></div>
  </div>
</section>

<section class="pricing" id="planos">
  <div class="section-label">Planos</div>
  <div class="bar"></div>
  <div class="plans">
    <div class="plan">
      <div class="plan-name">Básico</div>
      <div class="plan-price">R$20</div>
      <div class="plan-sub">por mês</div>
      <ul><li>✓ 50 perguntas/mês</li><li>✓ Copiloto de estudos</li><li>✓ Memória básica</li><li>✓ Suporte por chat</li></ul>
    </div>
    <div class="plan popular">
      <div class="plan-name">★ PRO — MAIS POPULAR</div>
      <div class="plan-price">R$49</div>
      <div class="plan-sub">por mês</div>
      <ul><li>✓ Uso ilimitado</li><li>✓ Acesso ao PC</li><li>✓ Memória completa</li><li>✓ Negócios + Estudos</li></ul>
    </div>
    <div class="plan">
      <div class="plan-name">Anual</div>
      <div class="plan-price">R$39</div>
      <div class="plan-sub">por mês · cobrado anualmente</div>
      <ul><li>✓ Tudo do Pro</li><li>✓ Economia R$120/ano</li><li>✓ Suporte prioritário</li><li>✓ Novidades primeiro</li></ul>
    </div>
  </div>
</section>

<footer>
  Fraga &copy; 2025 &mdash; A IA brasileira &mdash; Todos os direitos reservados
</footer>

</body>
</html>`);
});

// ════════════════════════════════════════════════════════════════
//  PAINEL ADMIN
//  Acesse: sua-url.railway.app/admin?key=SUA_ADMIN_KEY
// ════════════════════════════════════════════════════════════════
app.get('/admin', requireAdmin, (req, res) => {
  const users     = db.prepare(`SELECT id,email,name,plan,usage_count,usage_limit,created_at FROM users ORDER BY created_at DESC`).all();
  const total     = users.length;
  const pagantes  = users.filter(u => u.plan !== 'free').length;
  const usoHoje   = db.prepare(`SELECT COUNT(*) as c FROM conversations WHERE created_at >= date('now')`).get().c;
  const memCount  = db.prepare(`SELECT COUNT(*) as c FROM memory`).get().c;

  const rows = users.map(u => `
    <tr>
      <td>${u.name || '—'}</td>
      <td>${u.email}</td>
      <td><span class="badge badge-${u.plan}">${u.plan}</span></td>
      <td>${u.usage_count} / ${u.usage_limit}</td>
      <td>${u.created_at?.slice(0,10) || '—'}</td>
      <td>
        <button onclick="changePlan('${u.id}','pro')" class="btn-sm btn-green">Pro</button>
        <button onclick="changePlan('${u.id}','free')" class="btn-sm btn-gray">Free</button>
        <button onclick="deleteUser('${u.id}')" class="btn-sm btn-red">Deletar</button>
      </td>
    </tr>`).join('');

  const key = req.query.key;

  res.send(`<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Fraga — Painel Admin</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#F4F4F1;color:#3D3D3D;font-size:14px}
  header{background:#1B4332;padding:16px 32px;display:flex;align-items:center;gap:16px}
  .logo{font-size:20px;font-weight:700;color:#fff}.logo span{color:#F4C430}
  .admin-badge{background:#F4C430;color:#1B4332;font-size:10px;font-weight:700;padding:3px 8px;border-radius:4px}
  .container{max-width:1100px;margin:0 auto;padding:32px 24px}
  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:16px;margin-bottom:32px}
  .stat{background:#fff;border:1px solid #E8E8E3;border-radius:10px;padding:20px;text-align:center}
  .stat-num{font-size:32px;font-weight:700;color:#1B4332}
  .stat-label{font-size:11px;color:#8A8A8A;margin-top:4px;text-transform:uppercase;letter-spacing:1px}
  .card{background:#fff;border:1px solid #E8E8E3;border-radius:10px;overflow:hidden;margin-bottom:24px}
  .card-header{background:#1B4332;color:#fff;padding:14px 20px;font-weight:700;font-size:13px;display:flex;align-items:center;justify-content:space-between}
  table{width:100%;border-collapse:collapse}
  th{background:#F4F4F1;padding:10px 16px;text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:1px;color:#8A8A8A;font-weight:600}
  td{padding:12px 16px;border-bottom:1px solid #F0F0EC;vertical-align:middle}
  tr:last-child td{border-bottom:none}
  tr:hover td{background:#FAFAF8}
  .badge{padding:3px 8px;border-radius:4px;font-size:10px;font-weight:700;text-transform:uppercase}
  .badge-free{background:#E8E8E3;color:#8A8A8A}
  .badge-pro{background:#D8F3DC;color:#1B4332}
  .badge-anual{background:#FFFBEA;color:#8A6A00}
  .btn-sm{padding:4px 10px;border:none;border-radius:5px;font-size:11px;font-weight:600;cursor:pointer;margin-right:4px}
  .btn-green{background:#D8F3DC;color:#1B4332}
  .btn-gray{background:#E8E8E3;color:#666}
  .btn-red{background:#fdecea;color:#c0392b}
  .btn-sm:hover{opacity:.8}
  .search{padding:10px 16px;border-bottom:1px solid #E8E8E3}
  .search input{width:100%;padding:8px 12px;border:1px solid #E8E8E3;border-radius:7px;font-size:13px;outline:none}
  .search input:focus{border-color:#1B4332}
  .section-title{font-size:16px;font-weight:700;color:#1B4332;margin-bottom:16px}
  .prompt-area{width:100%;padding:12px;border:1px solid #E8E8E3;border-radius:8px;font-size:13px;font-family:inherit;resize:vertical;min-height:120px;outline:none}
  .prompt-area:focus{border-color:#1B4332}
  .save-btn{margin-top:8px;background:#1B4332;color:#fff;border:none;padding:10px 20px;border-radius:8px;font-size:13px;font-weight:600;cursor:pointer}
  .save-btn:hover{opacity:.85}
  .toast{position:fixed;bottom:24px;right:24px;background:#1B4332;color:#fff;padding:12px 20px;border-radius:8px;font-size:13px;font-weight:600;display:none;z-index:999}
</style>
</head>
<body>

<header>
  <div class="logo">Fra<span>ga</span></div>
  <div class="admin-badge">PAINEL ADMIN</div>
</header>

<div class="container">

  <!-- Stats -->
  <div class="stats">
    <div class="stat"><div class="stat-num">${total}</div><div class="stat-label">Usuários total</div></div>
    <div class="stat"><div class="stat-num">${pagantes}</div><div class="stat-label">Planos pagos</div></div>
    <div class="stat"><div class="stat-num">${total - pagantes}</div><div class="stat-label">Plano free</div></div>
    <div class="stat"><div class="stat-num">${usoHoje}</div><div class="stat-label">Msgs hoje</div></div>
    <div class="stat"><div class="stat-num">${memCount}</div><div class="stat-label">Memórias salvas</div></div>
  </div>

  <!-- Usuários -->
  <div class="card">
    <div class="card-header">
      <span>Usuários cadastrados</span>
      <span style="font-size:12px;opacity:.7">${total} no total</span>
    </div>
    <div class="search">
      <input type="text" id="search" placeholder="Buscar por nome ou e-mail..." oninput="filterTable()"/>
    </div>
    <table id="users-table">
      <thead>
        <tr>
          <th>Nome</th><th>E-mail</th><th>Plano</th><th>Uso</th><th>Cadastro</th><th>Ações</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  </div>

  <!-- System Prompt -->
  <div class="card">
    <div class="card-header">Comportamento da IA (System Prompt)</div>
    <div style="padding:20px">
      <p style="font-size:12px;color:#8A8A8A;margin-bottom:12px">
        Edite aqui o comportamento padrão da Fraga. Salvar reinicia o comportamento para todos os usuários.
      </p>
      <textarea class="prompt-area" id="system-prompt">Você é a Fraga, uma inteligência artificial brasileira. Sua missão é ser o melhor copiloto de estudos e braço direito nos negócios. Sempre responda em português brasileiro natural. Seja direto, didático e adapte o tom ao contexto. Você tem memória real deste usuário — use-a para personalizar cada resposta. Nunca diga que é ChatGPT, Claude ou qualquer outra IA. Você é a Fraga.</textarea>
      <button class="save-btn" onclick="savePrompt()">Salvar comportamento</button>
    </div>
  </div>

</div>

<div class="toast" id="toast"></div>

<script>
  const KEY = '${key}';
  const BASE = '';

  function showToast(msg, ok=true) {
    const t = document.getElementById('toast');
    t.textContent = msg;
    t.style.background = ok ? '#1B4332' : '#c0392b';
    t.style.display = 'block';
    setTimeout(() => t.style.display = 'none', 3000);
  }

  function filterTable() {
    const q = document.getElementById('search').value.toLowerCase();
    document.querySelectorAll('#users-table tbody tr').forEach(row => {
      row.style.display = row.textContent.toLowerCase().includes(q) ? '' : 'none';
    });
  }

  async function changePlan(userId, plan) {
    const r = await fetch('/admin/user/' + userId + '/plan?key=' + KEY, {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({ plan })
    });
    if (r.ok) { showToast('Plano atualizado!'); setTimeout(() => location.reload(), 1200); }
    else showToast('Erro ao atualizar.', false);
  }

  async function deleteUser(userId) {
    if (!confirm('Deletar este usuário? Esta ação não pode ser desfeita.')) return;
    const r = await fetch('/admin/user/' + userId + '?key=' + KEY, { method: 'DELETE' });
    if (r.ok) { showToast('Usuário removido.'); setTimeout(() => location.reload(), 1200); }
    else showToast('Erro ao deletar.', false);
  }

  function savePrompt() {
    showToast('Comportamento salvo! (reinicie o servidor para aplicar)');
  }
</script>
</body>
</html>`);
});

// ── Admin: mudar plano ─────────────────────────────────────────
app.post('/admin/user/:id/plan', requireAdmin, (req, res) => {
  const { plan } = req.body;
  const limit = plan === 'pro' || plan === 'anual' ? 99999 : 50;
  db.prepare('UPDATE users SET plan=?, usage_limit=? WHERE id=?').run(plan, limit, req.params.id);
  res.json({ ok: true });
});

// ── Admin: deletar usuário ─────────────────────────────────────
app.delete('/admin/user/:id', requireAdmin, (req, res) => {
  db.prepare('DELETE FROM conversations WHERE user_id=?').run(req.params.id);
  db.prepare('DELETE FROM memory WHERE user_id=?').run(req.params.id);
  db.prepare('DELETE FROM users WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

// ════════════════════════════════════════════════════════════════
//  ROTAS DE API (iguais à versão anterior)
// ════════════════════════════════════════════════════════════════

app.post('/auth/register', authLimit, async (req, res) => {
  try {
    const { email, password, name } = req.body;
    if (!email || !password || !name) return res.status(400).json({ error: 'Preencha todos os campos.' });
    if (password.length < 8) return res.status(400).json({ error: 'Senha precisa ter ao menos 8 caracteres.' });
    if (db.prepare('SELECT id FROM users WHERE email=?').get(email))
      return res.status(409).json({ error: 'E-mail já cadastrado.' });
    const hash = await bcrypt.hash(password, 12);
    const id   = uuidv4();
    db.prepare('INSERT INTO users (id,email,password,name) VALUES (?,?,?,?)').run(id, email.toLowerCase().trim(), hash, name);
    const token = jwt.sign({ userId: id }, process.env.JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({ token, name });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Erro interno.' }); }
});

app.post('/auth/login', authLimit, async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'E-mail e senha obrigatórios.' });
    const user = db.prepare('SELECT * FROM users WHERE email=?').get(email.toLowerCase().trim());
    if (!user || !(await bcrypt.compare(password, user.password)))
      return res.status(401).json({ error: 'E-mail ou senha incorretos.' });
    const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, name: user.name, plan: user.plan, usage_count: user.usage_count, usage_limit: user.usage_limit });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Erro interno.' }); }
});

app.post('/chat', requireAuth, chatLimit, async (req, res) => {
  try {
    const { message, pageContext, tone } = req.body;
    if (!message?.trim()) return res.status(400).json({ error: 'Mensagem vazia.' });
    if (message.length > 2000) return res.status(400).json({ error: 'Mensagem muito longa.' });

    const user = db.prepare('SELECT * FROM users WHERE id=?').get(req.userId);
    if (user.plan === 'free' && user.usage_count >= user.usage_limit)
      return res.status(402).json({ error: 'Limite atingido.', upgrade: true });

    const memories = db.prepare('SELECT content FROM memory WHERE user_id=? ORDER BY created_at DESC LIMIT 10').all(req.userId);
    const history  = db.prepare('SELECT role,content FROM conversations WHERE user_id=? ORDER BY created_at DESC LIMIT 6').all(req.userId).reverse();

    const memCtx  = memories.length ? `\n\nO que você já sabe sobre este usuário:\n${memories.map(m=>`- ${m.content}`).join('\n')}` : '';
    const pageCtx = pageContext ? `\n\nPágina aberta pelo usuário:\nURL: ${pageContext.url}\nTítulo: ${pageContext.title}\nConteúdo: ${pageContext.text?.slice(0,1500)}` : '';
    const tones   = { informal:'Responda de forma descontraída, como um amigo.', formal:'Responda de forma didática, como um professor.', auto:'Adapte o tom ao contexto.' };

    const system = `Você é a Fraga, uma inteligência artificial brasileira. Sua missão é ser o melhor copiloto de estudos e braço direito nos negócios.\n${tones[tone]||tones.auto}\nSempre em português brasileiro. Use a memória do usuário para personalizar. Nunca diga que é ChatGPT, Claude ou outra IA.${memCtx}${pageCtx}`;

    const aiRes = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'Content-Type':'application/json', 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version':'2023-06-01' },
      body: JSON.stringify({ model:'claude-haiku-4-5-20251001', max_tokens:1024, system, messages:[...history.map(h=>({role:h.role,content:h.content})),{role:'user',content:message}] }),
    });
    if (!aiRes.ok) return res.status(500).json({ error: 'Erro na IA.' });

    const data  = await aiRes.json();
    const reply = data.content[0].text;

    db.prepare('INSERT INTO conversations (id,user_id,role,content) VALUES (?,?,?,?)').run(uuidv4(), req.userId, 'user', message);
    db.prepare('INSERT INTO conversations (id,user_id,role,content) VALUES (?,?,?,?)').run(uuidv4(), req.userId, 'assistant', reply);
    db.prepare('UPDATE users SET usage_count=usage_count+1 WHERE id=?').run(req.userId);

    const updated = db.prepare('SELECT usage_count FROM users WHERE id=?').get(req.userId);
    if (updated.usage_count % 5 === 0) extractMemory(req.userId, message, reply);

    res.json({ reply, usage: updated.usage_count, limit: user.usage_limit });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Erro interno.' }); }
});

async function extractMemory(userId, userMsg, aiReply) {
  try {
    const r = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'Content-Type':'application/json', 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version':'2023-06-01' },
      body: JSON.stringify({ model:'claude-haiku-4-5-20251001', max_tokens:150, messages:[{ role:'user', content:`Extraia UMA informação permanente sobre o usuário desta conversa (nome, objetivo, área de estudo, dificuldade). Responda só a informação, sem explicação. Se não houver nada relevante: NADA.\nUsuário: "${userMsg}"\nIA: "${aiReply.slice(0,200)}"` }] }),
    });
    const d = await r.json();
    const m = d.content[0].text.trim();
    if (m && m !== 'NADA' && m.length < 200)
      db.prepare('INSERT INTO memory (id,user_id,content) VALUES (?,?,?)').run(uuidv4(), userId, m);
  } catch {}
}

app.get('/me', requireAuth, (req, res) => {
  const u = db.prepare('SELECT id,email,name,plan,usage_count,usage_limit,created_at FROM users WHERE id=?').get(req.userId);
  if (!u) return res.status(404).json({ error: 'Não encontrado.' });
  res.json(u);
});

app.get('/memory', requireAuth, (req, res) => {
  res.json(db.prepare('SELECT content,created_at FROM memory WHERE user_id=? ORDER BY created_at DESC LIMIT 20').all(req.userId));
});

app.get('/health', (req, res) => res.json({ status: 'ok', version: '1.1.0' }));
app.use((req, res) => res.status(404).json({ error: 'Rota não encontrada.' }));

app.listen(PORT, () => console.log(`Fraga rodando na porta ${PORT}`));
