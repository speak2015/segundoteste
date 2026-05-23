// ============================================================
//  FRAGA — Backend Principal
//  Stack: Node.js + Expresss
//  Deploy: Railway.app (gratuito para começar)
// ============================================================

const express    = require('express');
const cors       = require('cors');
const helmet     = require('helmet');
const rateLimit  = require('express-rate-limit');
const jwt        = require('jsonwebtoken');
const bcrypt     = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const Database   = require('better-sqlite3');

const app  = express();
const PORT = process.env.PORT || 3000;

// ── Banco de dados local (SQLite) ─────────────────────────────
const db = new Database('fraga.db');

// Cria tabelas se não existirem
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

// ── Segurança: Helmet (headers HTTP seguros) ──────────────────
app.use(helmet());

// ── CORS: só aceita requisições da extensão Chrome ────────────
app.use(cors({
  origin: (origin, callback) => {
    const allowed = [
      /^chrome-extension:\/\//,
      /^http:\/\/localhost/,
    ];
    if (!origin || allowed.some(r => r.test(origin))) {
      callback(null, true);
    } else {
      callback(new Error('Origem não permitida'));
    }
  },
  credentials: true,
}));

app.use(express.json({ limit: '10kb' }));

// ── Rate Limiting Global ───────────────────────────────────────
const globalLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { error: 'Muitas requisições. Tente em 15 minutos.' },
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(globalLimit);

// Rate limit para auth
const authLimit = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 10,
  message: { error: 'Muitas tentativas de login. Tente em 1 hora.' },
});

// Rate limit para chat
const chatLimit = rateLimit({
  windowMs: 60 * 1000,
  max: 15,
  message: { error: 'Devagar aí! Muitas mensagens por minuto.' },
});

// ── Middleware de autenticação JWT ────────────────────────────
function requireAuth(req, res, next) {
  const header = req.headers['authorization'];
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token ausente.' });
  }
  const token = header.split(' ')[1];
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = payload.userId;
    next();
  } catch {
    return res.status(401).json({ error: 'Token inválido ou expirado.' });
  }
}

// ── Middleware para aceitar token de teste ────────────────────
function allowTestToken(req, res, next) {
  const header = req.headers['authorization'];
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token ausente.' });
  }
  const token = header.split(' ')[1];
  
  // Aceita token de teste
  if (token.startsWith('test-token-')) {
    req.userId = 'test-user-' + token;
    return next();
  }
  
  // Valida JWT normal
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = payload.userId;
    next();
  } catch {
    return res.status(401).json({ error: 'Token inválido ou expirado.' });
  }
}

// ── ROTAS DE AUTENTICAÇÃO ─────────────────────────────────────

// Token de teste (para desenvolvimento)
app.get('/auth/test-token', (req, res) => {
  const testToken = 'test-token-' + Date.now();
  res.json({ token: testToken });
});

// Cadastro
app.post('/auth/register', authLimit, async (req, res) => {
  try {
    const { email, password, name } = req.body;

    if (!email || !password || !name) {
      return res.status(400).json({ error: 'Preencha todos os campos.' });
    }
    if (password.length < 8) {
      return res.status(400).json({ error: 'Senha precisa ter ao menos 8 caracteres.' });
    }

    const existe = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existe) return res.status(409).json({ error: 'E-mail já cadastrado.' });

    const hash = await bcrypt.hash(password, 12);
    const id   = uuidv4();
    db.prepare(
      'INSERT INTO users (id, email, password, name) VALUES (?, ?, ?, ?)'
    ).run(id, email.toLowerCase().trim(), hash, name);

    const token = jwt.sign({ userId: id }, process.env.JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({ token, name });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Erro interno.' });
  }
});

// Login
app.post('/auth/login', authLimit, async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'E-mail e senha obrigatórios.' });
    }

    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email.toLowerCase().trim());
    if (!user) return res.status(401).json({ error: 'E-mail ou senha incorretos.' });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(401).json({ error: 'E-mail ou senha incorretos.' });

    const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, name: user.name, plan: user.plan, usage: user.usage_count, limit: user.usage_limit });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Erro interno.' });
  }
});

// ── ROTA DE CHAT (coração do produto) ────────────────────────
app.post('/chat', allowTestToken, chatLimit, async (req, res) => {
  try {
    const { message, pageContext, tone } = req.body;

    if (!message || message.trim().length === 0) {
      return res.status(400).json({ error: 'Mensagem vazia.' });
    }
    if (message.length > 2000) {
      return res.status(400).json({ error: 'Mensagem muito longa.' });
    }

    // Para token de teste, pula verificação de limite
    let user = null;
    if (!req.userId.startsWith('test-user-')) {
      user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.userId);
      if (!user) return res.status(404).json({ error: 'Usuário não encontrado.' });
      
      if (user.plan === 'free' && user.usage_count >= user.usage_limit) {
        return res.status(402).json({
          error: 'Limite do plano gratuito atingido.',
          upgrade: true
        });
      }
    }

    // Busca memória do usuário (últimas 10 entradas)
    const memories = db.prepare(
      'SELECT content FROM memory WHERE user_id = ? ORDER BY created_at DESC LIMIT 10'
    ).all(req.userId);

    // Busca histórico recente (últimas 6 mensagens = 3 trocas)
    const history = db.prepare(
      'SELECT role, content FROM conversations WHERE user_id = ? ORDER BY created_at DESC LIMIT 6'
    ).all(req.userId).reverse();

    // Monta contexto de memória
    const memoryContext = memories.length > 0
      ? `\n\nO que você já sabe sobre este usuário:\n${memories.map(m => `- ${m.content}`).join('\n')}`
      : '';

    // Contexto da página
    const pageInfo = pageContext
      ? `\n\nO usuário está com esta página aberta:\nURL: ${pageContext.url}\nTítulo: ${pageContext.title}\nConteúdo visível: ${pageContext.text?.slice(0, 1500)}`
      : '';

    // Tom de resposta
    const toneMap = {
      informal: 'Responda de forma descontraída, como um amigo que estuda junto. Use linguagem informal, brasileira.',
      formal:   'Responda de forma clara e didática, como um bom professor.',
      auto:     'Adapte o tom ao contexto: informal no dia a dia, mais didático quando for explicar matéria.'
    };
    const selectedTone = toneMap[tone] || toneMap.auto;

    // System prompt
    const systemPrompt = `Você é a Fraga, uma inteligência artificial brasileira. Sua missão é ser o melhor copiloto de estudos e braço direito nos negócios para o usuário.

Regras de comportamento:
- Sempre responda em português brasileiro natural
- ${selectedTone}
- Você tem memória real deste usuário — use-a para personalizar cada resposta
- Quando o usuário compartilhar contexto de uma página, analise e ajude com aquilo especificamente
- Para questões de estudo: explique o raciocínio, não só a resposta
- Para problemas de negócio: seja direto e prático
- Nunca diga que é ChatGPT, Claude ou qualquer outra IA. Você é a Fraga.
- Se não souber algo, diga claramente — não invente${memoryContext}${pageInfo}`;

    // Monta mensagens para a API
    const messages = [
      ...history.map(h => ({ role: h.role, content: h.content })),
      { role: 'user', content: message }
    ];

    // TODO: Anthropic API temporariamente desabilitada para evitar consumo de créditos.
    // Substituir pelo bloco abaixo quando a integração for reativada:
    //
    // const response = await fetch('https://api.anthropic.com/v1/messages', {
    //   method: 'POST',
    //   headers: {
    //     'Content-Type':         'application/json',
    //     'x-api-key':            process.env.ANTHROPIC_API_KEY,
    //     'anthropic-version':    '2023-06-01',
    //   },
    //   body: JSON.stringify({
    //     model:      'claude-haiku-4-5-20251001',
    //     max_tokens: 1024,
    //     system:     systemPrompt,
    //     messages,
    //   }),
    // });
    //
    // if (!response.ok) {
    //   const err = await response.text();
    //   console.error('Erro Anthropic:', err);
    //   return res.status(500).json({ error: 'Erro ao processar resposta da IA.' });
    // }
    //
    // const data  = await response.json();
    // const reply = data.content[0].text;

    // Resposta mock — remover quando a API for reativada
    const reply = 'Olá! Sou a Fraga. Esta é uma resposta de teste. De noite vamos integrar a API da Anthropic corretamente.';

    // Salva no histórico (apenas para usuários reais, não teste)
    if (!req.userId.startsWith('test-user-')) {
      db.prepare('INSERT INTO conversations (id, user_id, role, content) VALUES (?, ?, ?, ?)')
        .run(uuidv4(), req.userId, 'user', message);
      db.prepare('INSERT INTO conversations (id, user_id, role, content) VALUES (?, ?, ?, ?)')
        .run(uuidv4(), req.userId, 'assistant', reply);

      // Incrementa uso
      db.prepare('UPDATE users SET usage_count = usage_count + 1 WHERE id = ?').run(req.userId);

      // Extrai e salva memória automaticamente (a cada 5 mensagens)
      const updatedUser = db.prepare('SELECT usage_count FROM users WHERE id = ?').get(req.userId);
      if (updatedUser.usage_count % 5 === 0) {
        extractAndSaveMemory(req.userId, message, reply);
      }

      res.json({ reply, usage: updatedUser.usage_count, limit: user.usage_limit });
    } else {
      // Token de teste: retorna resposta sem salvar
      res.json({ reply, usage: 0, limit: 999 });
    }

  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Erro interno.' });
  }
});

// ── MEMÓRIA: extrai informações relevantes do usuário ─────────
async function extractAndSaveMemory(userId, userMsg, aiReply) {
  try {
    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type':      'application/json',
        'x-api-key':         process.env.ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model:      'claude-haiku-4-5-20251001',
        max_tokens: 200,
        messages: [{
          role: 'user',
          content: `Analise essa conversa e extraia UMA informação relevante e permanente sobre o usuário (nome, profissão, objetivo, dificuldade, área de estudo, etc). Responda apenas com a informação em uma linha, sem explicação. Se não houver nada relevante, responda: NADA.

Usuário disse: "${userMsg}"
IA respondeu: "${aiReply.slice(0, 300)}"`
        }]
      }),
    });
    const data   = await response.json();
    const memory = data.content[0].text.trim();
    if (memory && memory !== 'NADA' && memory.length < 200) {
      db.prepare('INSERT INTO memory (id, user_id, content) VALUES (?, ?, ?)')
        .run(uuidv4(), userId, memory);
    }
  } catch (err) {
    console.error('Erro ao extrair memória:', err);
  }
}

// ── ROTA: perfil e uso do usuário ────────────────────────────
app.get('/me', allowTestToken, (req, res) => {
  // Para token de teste, retorna dados fake
  if (req.userId.startsWith('test-user-')) {
    return res.json({
      id: req.userId,
      email: 'teste@fraga.app',
      name: 'Usuário Teste',
      plan: 'free',
      usage_count: 0,
      usage_limit: 999,
      created_at: new Date().toISOString()
    });
  }

  const user = db.prepare(
    'SELECT id, email, name, plan, usage_count, usage_limit, created_at FROM users WHERE id = ?'
  ).get(req.userId);
  if (!user) return res.status(404).json({ error: 'Usuário não encontrado.' });
  res.json(user);
});

// ── ROTA: memórias do usuário ─────────────────────────────────
app.get('/memory', allowTestToken, (req, res) => {
  const memories = db.prepare(
    'SELECT content, created_at FROM memory WHERE user_id = ? ORDER BY created_at DESC LIMIT 20'
  ).all(req.userId);
  res.json(memories);
});

// ── Health check ──────────────────────────────────────────────
app.get('/health', (req, res) => res.json({ status: 'ok', version: '1.0.0' }));

// ── 404 genérico ──────────────────────────────────────────────
app.use((req, res) => res.status(404).json({ error: 'Rota não encontrada.' }));

// ── Inicia servidor ───────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`Fraga backend rodando na porta ${PORT}`);
});
