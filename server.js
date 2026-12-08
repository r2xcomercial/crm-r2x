require("dotenv").config();
const express = require("express");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const path = require("path");
const multer = require("multer");
const XLSX = require("xlsx");
const fs = require("fs");
const PizZip = require("pizzip");
const Docxtemplater = require("docxtemplater");
const crypto = require("crypto");
const db = require("./database");
const OpenAI = require("openai");
const pdfParse = require("pdf-parse");
const Anthropic = require("@anthropic-ai/sdk");
const cron = require("node-cron");
const { google } = require("googleapis");

const openai = process.env.OPENAI_API_KEY ? new OpenAI({ apiKey: process.env.OPENAI_API_KEY }) : null;
const anthropic = process.env.ANTHROPIC_API_KEY ? new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY }) : null;

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 8 * 1024 * 1024 } }); // 8 MB máx

const app = express();

// ─── CORS restrito ao domínio de produção ────────────────────────────────────
const ORIGENS_PERMITIDAS = [
  'https://crm-r2x-production.up.railway.app',
  'http://localhost:3000',
  'http://localhost:3001',
];
app.use(cors({
  origin: (origin, cb) => {
    // Permite requests sem origin (apps mobile, curl, Postman em dev)
    if (!origin || ORIGENS_PERMITIDAS.includes(origin)) return cb(null, true);
    cb(new Error('CORS: origem não permitida'));
  },
  credentials: true,
}));

// ─── Headers de segurança básicos ────────────────────────────────────────────
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// ─── Rate limiting no login: 5 tentativas / 15 min por IP ────────────────────
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: true,   // só conta tentativas FALHAS
  message: { ok: false, error: 'Muitas tentativas de login. Aguarde 15 minutos.' },
  keyGenerator: (req) => req.ip || req.headers['x-forwarded-for'] || 'unknown',
});

app.use(express.json());

// ─── SSE: broadcast de atualizações em tempo real ────────────────────────────
const sseClients = new Map(); // empId → Set<res>

function _broadcastRefresh(empId) {
  const clients = sseClients.get(empId);
  if (!clients?.size) return;
  const msg = 'data: {"tipo":"refresh"}\n\n';
  for (const r of [...clients]) {
    try { r.write(msg); } catch(_) { clients.delete(r); }
  }
}

// ─── AUTENTICAÇÃO MULTI-USUÁRIO ──────────────────────────────────────────────

function gerarSalt() { return crypto.randomBytes(16).toString('hex'); }
function hashSenha(senha, salt) { return crypto.pbkdf2Sync(senha, salt, 10000, 64, 'sha512').toString('hex'); }
function gerarToken() { return crypto.randomBytes(32).toString('hex'); }
function gerarSenhaTemp() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  return Array.from({length: 8}, () => chars[Math.floor(Math.random() * chars.length)]).join('');
}
function _criarLoginCorretor(corretorId, nome, loginEmail) {
  if (!loginEmail) return null;
  const existing = db.prepare('SELECT id FROM usuarios WHERE corretor_id=?').get(corretorId);
  if (existing) return null; // já tem login
  const senhaTemp = gerarSenhaTemp();
  const salt = gerarSalt();
  try {
    db.prepare('INSERT INTO usuarios(nome,email,senha_hash,salt,perfil,corretor_id) VALUES(?,?,?,?,?,?)')
      .run(nome, loginEmail, hashSenha(senhaTemp, salt), salt, 'corretor', corretorId);
    return { login: loginEmail, senha_temp: senhaTemp };
  } catch(e) {
    if (e.message.includes('UNIQUE')) return { erro: 'E-mail já em uso por outro usuário' };
    throw e;
  }
}

const APIs_PUBLICAS = ["/api/corretores/publico", "/api/corretores/imobiliarias", "/api/leads/whatsapp", "/api/auth/login", "/api/webhook/lead", "/api/portal/", "/api/pluggy/webhook", "/api/disponibilidade"];

function autenticar(req, res, next) {
  // Rotas de fichas (não /api/) também precisam de auth via query token
  const precisaAuth = req.path.startsWith('/fichas/') || req.path.startsWith('/ficha/');
  if (!req.path.startsWith("/api/") && !precisaAuth) return next();
  if (APIs_PUBLICAS.some(p => req.path.startsWith(p))) return next();
  const token = req.headers["x-crm-token"] || req.query.token;
  if (!token) return res.status(401).json({ ok: false, error: "Não autorizado" });
  let sessao;
  try {
    sessao = db.prepare(`
      SELECT s.token, u.id, u.nome, u.email, u.perfil, u.corretor_id, u.cliente_id
      FROM sessoes s JOIN usuarios u ON u.id = s.usuario_id
      WHERE s.token=? AND s.expira_em > datetime('now') AND u.ativo=1
    `).get(token);
  } catch(e) {
    console.error('[autenticar]', e.message);
    return res.status(500).json({ ok: false, error: 'Erro interno de autenticação: ' + e.message });
  }
  if (!sessao) return res.status(401).json({ ok: false, error: "Sessão inválida ou expirada" });
  req.usuario = { id: sessao.id, nome: sessao.nome, email: sessao.email, perfil: sessao.perfil, corretor_id: sessao.corretor_id, cliente_id: sessao.cliente_id };
  next();
}

app.use(autenticar);

// ─── PROTEÇÃO GERMÂNIA (empId=19) ────────────────────────────────────────────
// Bloqueia qualquer operação de escrita neste empreendimento por não-admin.
// Leitura é permitida para todos os perfis autorizados.
app.use((req, res, next) => {
  if (!req.path.startsWith('/api/')) return next();
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
  const isAdmin = req.usuario?.perfil === 'admin';
  if (isAdmin) return next();
  // Verifica se a rota contém empreendimento_id=19 na URL
  const matchEmp19 = req.path.match(/\/empreendimentos\/(\d+)/);
  if (matchEmp19 && matchEmp19[1] === '19') {
    return err(res, 'Empreendimento protegido — alterações requerem perfil administrador', 403);
  }
  // Verifica body para operações em unidades/vendas que referenciam empId=19
  const body = req.body || {};
  if (body.empreendimento_id == 19) {
    return err(res, 'Empreendimento protegido — alterações requerem perfil administrador', 403);
  }
  next();
});

// Incorporador só pode acessar /api/auth/*, /api/incorporador/* e espelho público (leitura)
app.use((req, res, next) => {
  if (!req.path.startsWith('/api/')) return next();
  if (req.usuario?.perfil === 'incorporador') {
    const permitido = req.path.startsWith('/api/auth/')
      || req.path.startsWith('/api/incorporador/')
      || (req.method === 'GET' && req.path.startsWith('/api/espelho-publico/'))
      || (req.method === 'GET' && /^\/api\/empreendimentos\/\d+\/kanban$/.test(req.path))
      || (req.method === 'GET' && /^\/api\/leads\/\d+$/.test(req.path))
      || (req.method === 'GET' && /^\/api\/leads\/\d+\/documentos$/.test(req.path))
      || (req.method === 'GET' && /^\/api\/leads\/documentos\/\d+\/arquivo$/.test(req.path))
      || (req.method === 'PUT' && /^\/api\/incorporador\/empreendimentos\/\d+\/investimento$/.test(req.path));
    if (!permitido) return err(res, 'Acesso não autorizado', 403);
  }
  next();
});

// Corretor: acesso restrito — apenas empreendimentos (leitura segura), reserva e auth
app.use((req, res, next) => {
  if (!req.path.startsWith('/api/')) return next();
  if (req.usuario?.perfil !== 'corretor') return next();

  // Rotas de corretor bloqueadas (financeiro interno)
  const bloqueioCorretor = [
    '/api/corretor/vendas-proprias',
    '/api/corretor/despesas',
    '/api/corretor/fluxo',
    '/api/corretor/config',
  ].some(p => req.path.startsWith(p));
  if (bloqueioCorretor) return err(res, 'Acesso não autorizado', 403);

  const liberado =
    req.path.startsWith('/api/auth/')            ||
    req.path.startsWith('/api/corretor/')        ||   // painel, clientes, tarefas, meta, empreendimentos
    req.path.startsWith('/api/espelho-publico/') ||
    req.path.startsWith('/api/lancamento/')      ||   // status do lançamento para espelho
    req.path === '/api/server-time'              ||
    req.path === '/api/vendas/reserva-rapida'   ||
    req.path.match(/^\/api\/pre-reserva\/\d+$/) ||          // cancelar própria pré-reserva
    req.path.match(/^\/api\/vendas\/\d+\/comprovante$/) ||  // upload/visualizar comprovante PIX
    (req.path === '/api/leads' && req.method === 'POST') ||
    req.path === '/api/leads/extrair-documento' ||
    /^\/api\/leads\/\d+\/documentos$/.test(req.path) ||
    /^\/api\/leads\/documentos\/\d+\/arquivo$/.test(req.path) ||
    (req.method === 'GET' && /^\/api\/leads\/\d+$/.test(req.path)) ||
    (req.method === 'PUT' && /^\/api\/leads\/\d+$/.test(req.path));
  // Empreendimentos: apenas leitura de dados necessários para o espelho
  const empSubPermitido = ['/unidades', '/mapa', '/espelho', '/kanban'].some(s => req.path.includes(s));
  const empLeitura = req.method === 'GET' && (
    req.path === '/api/empreendimentos' ||
    /^\/api\/empreendimentos\/\d+$/.test(req.path) ||
    (req.path.startsWith('/api/empreendimentos/') && empSubPermitido) );
  if (!liberado && !empLeitura) return err(res, 'Acesso não autorizado', 403);
  next();
});

// Gestor: sem acesso a financeiro, caixa (pluggy), relatórios nem gestão de vendas
app.use((req, res, next) => {
  if (!req.path.startsWith('/api/')) return next();
  if (req.usuario?.perfil !== 'gestor') return next();
  const bloqueioPath = ['/api/financeiro', '/api/pluggy', '/api/relatorios'].some(p => req.path.startsWith(p));
  if (bloqueioPath) return err(res, 'Acesso restrito à diretoria financeira', 403);
  // Bloqueia criação/edição/exclusão de vendas (gestão de vendas é da diretoria)
  if (req.path.startsWith('/api/vendas') && req.method !== 'GET') return err(res, 'Gestão de vendas restrita à diretoria', 403);
  next();
});

// Arquivos HTML do espelho e do app nunca devem ser cacheados pelo browser
app.use((req, res, next) => {
  if (req.path.endsWith('.html') || req.path === '/' || req.path.startsWith('/espelho')) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  }
  next();
});
app.use(express.static(path.join(__dirname, "public")));

// Rotas sem extensão → arquivos HTML correspondentes
app.get('/login', (req, res) => res.sendFile(path.join(__dirname, 'public', 'login.html')));
app.get('/portal', (req, res) => res.sendFile(path.join(__dirname, 'public', 'portal.html')));
app.get('/portal/:token', (req, res) => res.sendFile(path.join(__dirname, 'public', 'portal.html')));

const PORT = process.env.PORT || 4000;

// Cria admin padrão se não existir nenhum usuário
(function seedAdmin() {
  const existe = db.prepare('SELECT id FROM usuarios LIMIT 1').get();
  if (!existe) {
    const salt = gerarSalt();
    const senhaAdmin = process.env.CRM_PASS || crypto.randomBytes(16).toString('hex');
    const loginAdmin = process.env.CRM_USER || 'r2x';
    db.prepare('INSERT INTO usuarios(nome, email, senha_hash, salt, perfil) VALUES(?,?,?,?,?)')
      .run('Administrador', loginAdmin, hashSenha(senhaAdmin, salt), salt, 'admin');
    if (!process.env.CRM_PASS) {
      console.warn('[SEGURANÇA] CRM_PASS não definida. Senha admin gerada aleatoriamente:', senhaAdmin);
      console.warn('[SEGURANÇA] Defina CRM_PASS e CRM_USER nas variáveis de ambiente do Railway.');
    } else {
      console.log('[auth] Usuário admin criado — login:', loginAdmin);
    }
  }
})();

// ─── UTILS ───────────────────────────────────────────────────────────────────

function ok(res, data) { res.json({ ok: true, data }); }
function err(res, msg, code = 400) { res.status(code).json({ ok: false, error: msg }); }

// ─── Busca de preços reais em ZAP Imóveis e Viva Real ───────────────────────

const _estadosPorSigla = {
  SC:'santa-catarina', PR:'parana', RS:'rio-grande-do-sul', SP:'sao-paulo',
  RJ:'rio-de-janeiro', MG:'minas-gerais', BA:'bahia', GO:'goias',
  DF:'distrito-federal', MT:'mato-grosso', MS:'mato-grosso-do-sul',
  ES:'espirito-santo', CE:'ceara', PE:'pernambuco', MA:'maranhao',
  PA:'para', AM:'amazonas', RN:'rio-grande-do-norte', PB:'paraiba',
  AL:'alagoas', SE:'sergipe', PI:'piaui', RO:'rondonia', TO:'tocantins',
  AC:'acre', AP:'amapa', RR:'roraima'
};

function _slugify(str) {
  return String(str).toLowerCase()
    .normalize('NFD').replace(/[̀-ͯ]/g, '')
    .replace(/[^a-z0-9\s-]/g, '').trim().replace(/\s+/g, '-');
}

function _extrairEstado(cidade) {
  const m = cidade.match(/[,\-]\s*([A-Z]{2})\s*$/);
  return m ? m[1] : 'SC';
}

function _cidadeBase(cidade) {
  return cidade.replace(/[,\-]?\s*[A-Z]{2}\s*$/, '').trim();
}

// Mapa: tipo de produto → unitTypes ZAP/VR + label + slug da URL
const _TIPOS_PRODUTO = {
  lote:         { unitTypes: 'LOT,LotInCondominium',          urlZap: 'lotes-terrenos',  urlVr: 'lote-terreno_lote',        label: 'Lote / Terreno' },
  apartamento:  { unitTypes: 'APARTMENT,Studio,Flat',         urlZap: 'apartamentos',    urlVr: 'apartamento_residencial',  label: 'Apartamento / Vertical' },
  casa:         { unitTypes: 'HOME,TwoStoreyHouse,Condominium',urlZap: 'casas',           urlVr: 'casa_residencial',         label: 'Casa / Sobrado' },
  comercial:    { unitTypes: 'COMMERCIAL_PREMISES,OFFICES,WAREHOUSE,SHOPS', urlZap: 'comerciais', urlVr: 'comercial', label: 'Comercial / Misto' },
};

function _tipoProdutoConfig(tipo) {
  if (!tipo) return _TIPOS_PRODUTO.lote;
  const t = tipo.toLowerCase();
  if (/apart|vertical|apto/.test(t))   return _TIPOS_PRODUTO.apartamento;
  if (/casa|sobrado|village/.test(t))  return _TIPOS_PRODUTO.casa;
  if (/comercial|loja|escritorio|galpao/.test(t)) return _TIPOS_PRODUTO.comercial;
  return _TIPOS_PRODUTO.lote;
}

// ─── Busca preços em múltiplos portais ───────────────────────────────────────

function _parsarListing(l, fonte, cidadeBase, estado) {
  if (!l) return null;
  // Filtra por estado para evitar cidades homônimas
  if (estado && l.address?.stateAcronym && l.address.stateAcronym !== estado) return null;
  // Filtra por cidade (match parcial, case-insensitive sem acento)
  const slug = s => String(s).toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '');
  if (l.address?.city && !slug(l.address.city).includes(slug(cidadeBase).slice(0, 5))) return null;

  const areas = (l.usableAreas || l.totalAreas || []).map(Number).filter(n => n > 0);
  const area = areas[0] || 0;
  const pricing = (l.pricingInfos || []).find(p => p.businessType === 'SALE');
  const preco = pricing?.price ? Number(pricing.price) : 0;
  if (area < 20 || preco < 3000) return null;
  const preco_m2 = Math.round(preco / area);
  if (preco_m2 < 3 || preco_m2 > 150000) return null;
  const bairro = l.address?.neighborhood || l.address?.city || cidadeBase;
  return {
    descricao: `${bairro} · ${area.toLocaleString('pt-BR')}m²`,
    preco_m2, area_m2: area, preco_total: preco, fonte,
    cidade_listing: l.address?.city || ''
  };
}

async function _buscarZapHTML(cidadeBase, estado, tipoCfg) {
  // Fallback: faz scraping do __NEXT_DATA__ da página HTML do ZAP
  const estadoNome = _estadosPorSigla[estado] || estado.toLowerCase();
  const cidadeSlug = _slugify(cidadeBase);
  const url = `https://www.zapimoveis.com.br/venda/${tipoCfg.urlZap}/${estadoNome}+${cidadeSlug}/`;
  try {
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 8000);
    const resp = await fetch(url, {
      headers: {
        'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml',
        'Accept-Language': 'pt-BR,pt;q=0.9'
      },
      signal: ac.signal
    });
    if (!resp.ok) return [];
    const html = await resp.text();
    const m = html.match(/<script id="__NEXT_DATA__" type="application\/json">([^<]{100,})<\/script>/);
    if (!m) return [];
    const nd = JSON.parse(m[1]);
    const listings = nd?.props?.pageProps?.initialState?.search?.result?.listings
      || nd?.props?.initialProps?.pageProps?.initialState?.search?.result?.listings || [];
    return listings.map(item => _parsarListing(item.listing, 'ZAP (página)', cidadeBase, estado)).filter(Boolean);
  } catch(_) { return []; }
}

async function _buscarPrecosImobiliarias(cidade, tipo) {
  const estado = _extrairEstado(cidade);
  const cidadeBase = _cidadeBase(cidade);
  const estadoNome = _estadosPorSigla[estado] || _slugify(estado);
  const cidadeSlug = _slugify(cidadeBase);
  const tipoCfg = _tipoProdutoConfig(tipo);

  const q = encodeURIComponent(`${cidadeBase}, ${estado}`);
  const baseParams = `categoryPage=RESULT&listingType=USED&transactionType=SALE&unitTypes=${tipoCfg.unitTypes}&size=36&from=0&q=${q}&stateAcronym=${estado}`;

  const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
  const hdrsZap = {
    'User-Agent': UA, 'Accept': 'application/json, text/plain, */*',
    'Accept-Language': 'pt-BR,pt;q=0.9',
    'x-domain': 'www.zapimoveis.com.br', 'x-source': 'WEB',
    'Origin': 'https://www.zapimoveis.com.br',
    'Referer': `https://www.zapimoveis.com.br/venda/${tipoCfg.urlZap}/${estadoNome}+${cidadeSlug}/`
  };
  const hdrsVr = {
    'User-Agent': UA, 'Accept': 'application/json, text/plain, */*',
    'Accept-Language': 'pt-BR,pt;q=0.9',
    'x-domain': 'www.vivareal.com.br', 'x-source': 'WEB',
    'Origin': 'https://www.vivareal.com.br',
    'Referer': `https://www.vivareal.com.br/venda/${estadoNome}/${cidadeSlug}/${tipoCfg.urlVr}/`
  };
  // Imovelweb (Grupo OLX) — API pública semelhante
  const hdrsIw = {
    'User-Agent': UA, 'Accept': 'application/json, text/plain, */*',
    'Accept-Language': 'pt-BR,pt;q=0.9',
    'x-domain': 'www.imovelweb.com.br', 'x-source': 'WEB',
    'Origin': 'https://www.imovelweb.com.br',
    'Referer': `https://www.imovelweb.com.br/imoveis-venda-${estadoNome}-${cidadeSlug}.html`
  };

  const ac = new AbortController();
  const tmr = setTimeout(() => ac.abort(), 10000);

  const resultados = [];
  try {
    const [zapRes, vrRes, iwRes] = await Promise.allSettled([
      fetch(`https://glue-api.zapimoveis.com.br/v2/listings?${baseParams}`, { headers: hdrsZap, signal: ac.signal }),
      fetch(`https://glue-api.vivareal.com.br/v2/listings?${baseParams}`, { headers: hdrsVr, signal: ac.signal }),
      fetch(`https://glue-api.imovelweb.com.br/v2/listings?${baseParams}`, { headers: hdrsIw, signal: ac.signal })
    ]);

    for (const [settled, fonte] of [[zapRes, 'ZAP Imóveis'], [vrRes, 'Viva Real'], [iwRes, 'Imovelweb']]) {
      if (settled.status !== 'fulfilled' || !settled.value.ok) continue;
      const ct = settled.value.headers.get('content-type') || '';
      if (!ct.includes('json')) continue; // ignora respostas HTML (Cloudflare block)
      try {
        const json = await settled.value.json();
        const listings = json?.search?.result?.listings || [];
        for (const item of listings) {
          const parsed = _parsarListing(item.listing, fonte, cidadeBase, estado);
          if (parsed) resultados.push(parsed);
        }
      } catch(_) {}
    }
  } catch(_) {} finally { clearTimeout(tmr); }

  // Fallback: ZAP HTML scraping se API retornou poucos dados
  if (resultados.filter(r => r.fonte.includes('ZAP')).length < 3) {
    const html = await _buscarZapHTML(cidadeBase, estado, tipoCfg);
    resultados.push(...html);
  }

  // Deduplicar por (area, preço) e ordenar por preço/m²
  const vistos = new Set();
  const unicos = resultados.filter(r => {
    const key = `${r.area_m2}-${r.preco_total}`;
    if (vistos.has(key)) return false;
    vistos.add(key); return true;
  });
  unicos.sort((a, b) => a.preco_m2 - b.preco_m2);
  return unicos.slice(0, 40);
}

// ─── Dados públicos: IBGE + Plano Diretor ────────────────────────────────────

async function _buscarDadosMunicipio(cidade) {
  const estado = _extrairEstado(cidade);
  const cidadeBase = _cidadeBase(cidade);
  const dados = { municipio: null, populacao: null, pib_pc: null, snippets_pd: [] };

  // IBGE: busca municipio por nome
  try {
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 6000);
    const resp = await fetch(
      `https://servicodados.ibge.gov.br/api/v1/localidades/municipios?nome=${encodeURIComponent(cidadeBase)}`,
      { signal: ac.signal }
    );
    if (resp.ok) {
      const lista = await resp.json();
      const mun = lista.find(m => m.microrregiao?.mesorregiao?.UF?.sigla === estado) || lista[0];
      if (mun) {
        dados.municipio = {
          id: mun.id,
          nome: mun.nome,
          sigla_uf: mun.microrregiao?.mesorregiao?.UF?.sigla,
          uf: mun.microrregiao?.mesorregiao?.UF?.nome,
          mesorregiao: mun.microrregiao?.mesorregiao?.nome,
          microrregiao: mun.microrregiao?.nome
        };
        // Busca população (Censo 2022 — tabela 9514, variável 93)
        try {
          const popAc = new AbortController();
          setTimeout(() => popAc.abort(), 5000);
          const popResp = await fetch(
            `https://apisidra.ibge.gov.br/values/t/9514/n6/${mun.id}/v/93/p/2022/c2/6794?formato=us`,
            { signal: popAc.signal }
          );
          if (popResp.ok) {
            const popJson = await popResp.json();
            const val = popJson?.[1]?.V;
            if (val && val !== '...') dados.populacao = Number(val);
          }
        } catch(_) {}
        // Busca PIB per capita (tabela 5938, variável 37 — último disponível)
        try {
          const pibAc = new AbortController();
          setTimeout(() => pibAc.abort(), 5000);
          const pibResp = await fetch(
            `https://apisidra.ibge.gov.br/values/t/5938/n6/${mun.id}/v/37/p/last%201?formato=us`,
            { signal: pibAc.signal }
          );
          if (pibResp.ok) {
            const pibJson = await pibResp.json();
            const val = pibJson?.[1]?.V;
            if (val && val !== '...') dados.pib_pc = Number(val);
          }
        } catch(_) {}
      }
    }
  } catch(_) {}

  // DuckDuckGo: busca snippets do Plano Diretor da cidade
  try {
    const query = `"${cidadeBase}" "${estado}" plano diretor zoneamento lei uso solo`;
    const acPd = new AbortController();
    setTimeout(() => acPd.abort(), 8000);
    const pdResp = await fetch(
      `https://html.duckduckgo.com/html/?q=${encodeURIComponent(query)}&kl=br-pt`,
      {
        headers: {
          'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
          'Accept': 'text/html', 'Accept-Language': 'pt-BR,pt;q=0.9'
        },
        signal: acPd.signal
      }
    );
    if (pdResp.ok) {
      const html = await pdResp.text();
      // Extrai títulos + snippets dos resultados
      const snippRe = /class="result__snippet"[^>]*>([\s\S]{20,400}?)<\/a>/g;
      const titleRe = /class="result__a"[^>]*>([^<]{5,120})<\/a>/g;
      let m;
      const titulos = [];
      while ((m = titleRe.exec(html)) !== null && titulos.length < 6) {
        titulos.push(m[1].replace(/\s+/g, ' ').trim());
      }
      const snippets = [];
      while ((m = snippRe.exec(html)) !== null && snippets.length < 5) {
        const txt = m[1].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
        if (txt.length > 30) snippets.push(txt);
      }
      dados.snippets_pd = titulos.slice(0, 5).map((t, i) => `${t}${snippets[i] ? ': ' + snippets[i] : ''}`);
    }
  } catch(_) {}

  return dados;
}

// Extrai e parseia JSON de respostas da IA de forma robusta
function _parseAIJson(raw) {
  let text = raw.trim();
  // Remove blocos de código markdown (```json ... ``` ou ``` ... ```)
  if (text.includes('```')) {
    const m = text.match(/```(?:json)?\s*\n?([\s\S]*?)\n?\s*```/);
    if (m) text = m[1].trim();
    else text = text.replace(/```[a-z]*/g, '').replace(/```/g, '').trim();
  }
  // Extrai o primeiro objeto JSON encontrado, ignorando texto antes/depois
  const m = text.match(/\{[\s\S]*\}/);
  if (m) text = m[0];
  // Tenta parse direto
  try { return JSON.parse(text); } catch (_) {}
  // Tenta corrigir aspas curtas/especiais comuns em respostas PT-BR
  const fixed = text
    .replace(/[‘’]/g, "'")   // aspas simples curvas → retas
    .replace(/[“”]/g, '"')   // aspas duplas curvas → retas
    .replace(/\n\s*\/\/[^\n]*/g, '')   // remove comentários JS inline
    .replace(/,\s*}/g, '}')            // vírgula antes de }
    .replace(/,\s*]/g, ']');           // vírgula antes de ]
  return JSON.parse(fixed);
}

// Health check — apenas verifica conectividade do banco
app.get('/api/health', (req, res) => {
  try {
    db.prepare('SELECT 1').get();
    res.json({ ok: true, status: 'online' });
  } catch(e) {
    res.status(503).json({ ok: false, status: 'db_error' });
  }
});

// ─── AUTH ────────────────────────────────────────────────────────────────────

app.post('/api/auth/login', loginLimiter, (req, res) => {
  const { email, senha } = req.body;
  if (!email || !senha) return err(res, 'Email e senha obrigatórios');
  const u = db.prepare('SELECT * FROM usuarios WHERE LOWER(email)=LOWER(?) AND ativo=1').get(email.trim());
  if (!u || hashSenha(senha, u.salt) !== u.senha_hash) {
    console.warn(`[login] Falha — email: ${email} | IP: ${req.ip} | ${new Date().toISOString()}`);
    return err(res, 'Credenciais inválidas', 401);
  }
  const token = gerarToken();
  const expira = new Date(Date.now() + 12 * 60 * 60 * 1000).toISOString().replace('T',' ').slice(0,19); // 12 horas
  db.prepare('INSERT INTO sessoes(token, usuario_id, expira_em) VALUES(?,?,?)').run(token, u.id, expira);
  db.prepare("DELETE FROM sessoes WHERE expira_em < datetime('now')").run();
  console.log(`[login] OK — ${u.email} (${u.perfil}) | IP: ${req.ip} | expira: ${expira}`);
  ok(res, { token, nome: u.nome, email: u.email, perfil: u.perfil, corretor_id: u.corretor_id, cliente_id: u.cliente_id });
});


app.post('/api/auth/logout', (req, res) => {
  const token = req.headers["x-crm-token"] || req.query.token;
  if (token) db.prepare('DELETE FROM sessoes WHERE token=?').run(token);
  ok(res, {});
});

app.get('/api/auth/me', (req, res) => {
  ok(res, req.usuario);
});

// Abre sessão temporária (2h) para visualizar como outro usuário — somente admin
app.post('/api/admin/impersonar', autenticar, soAdmin, (req, res) => {
  const { usuario_id } = req.body;
  if (!usuario_id) return err(res, 'usuario_id obrigatório');
  const u = db.prepare("SELECT id, nome, email, perfil, corretor_id, cliente_id FROM usuarios WHERE id=? AND ativo=1").get(usuario_id);
  if (!u) return err(res, 'Usuário não encontrado', 404);
  const token = gerarToken();
  const expira = new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString().replace('T',' ').slice(0,19);
  db.prepare("INSERT INTO sessoes(token, usuario_id, expira_em) VALUES(?,?,?)").run(token, u.id, expira);
  ok(res, { token, nome: u.nome, perfil: u.perfil, corretor_id: u.corretor_id, cliente_id: u.cliente_id });
});

// ─── USUÁRIOS (admin only) ────────────────────────────────────────────────────

function soAdmin(req, res, next) {
  if (req.usuario?.perfil !== 'admin') return err(res, 'Acesso restrito a administradores', 403);
  next();
}

// ─── AUDITORIA ────────────────────────────────────────────────────────────────
// Registra operações sensíveis: métodos de escrita e rotas /api/admin/*
const _auditInsert = db.prepare(
  'INSERT INTO audit_log(usuario_id,usuario_email,perfil,ip,metodo,rota,status,duracao_ms,detalhe) VALUES(?,?,?,?,?,?,?,?,?)'
);
app.use((req, res, next) => {
  const escrita  = ['POST','PUT','PATCH','DELETE'].includes(req.method);
  const isAdmin  = req.path.startsWith('/api/admin/');
  const isAuth   = req.path.startsWith('/api/auth/');
  if (!escrita && !isAdmin && !isAuth) return next();

  const inicio = Date.now();
  const _end = res.end.bind(res);
  res.end = function(...args) {
    _end(...args);
    try {
      const u = req.usuario;
      _auditInsert.run(
        u?.id   || null,
        u?.email|| null,
        u?.perfil||null,
        req.ip  || req.headers['x-forwarded-for'] || null,
        req.method,
        req.path.slice(0, 200),
        res.statusCode,
        Date.now() - inicio,
        isAuth ? null : JSON.stringify(req.body || {}).slice(0, 500)
      );
    } catch(_) {}
  };
  next();
});

app.get('/api/usuarios', soAdmin, (req, res) => {
  const rows = db.prepare(`
    SELECT u.id, u.nome, u.email, u.perfil, u.corretor_id, u.cliente_id, u.ativo, u.criado_em,
           c.nome as corretor_nome, cl.razao_social as cliente_nome
    FROM usuarios u
    LEFT JOIN corretores c ON c.id = u.corretor_id
    LEFT JOIN clientes cl ON cl.id = u.cliente_id
    ORDER BY u.nome
  `).all();
  ok(res, rows);
});

app.post('/api/usuarios', soAdmin, (req, res) => {
  const { nome, email, senha, perfil, corretor_id, cliente_id } = req.body;
  if (!nome || !email || !senha) return err(res, 'Nome, email e senha obrigatórios');
  const salt = gerarSalt();
  const hash = hashSenha(senha, salt);
  try {
    const r = db.prepare('INSERT INTO usuarios(nome,email,senha_hash,salt,perfil,corretor_id,cliente_id) VALUES(?,?,?,?,?,?,?)').run(nome, email, hash, salt, perfil||'corretor', corretor_id||null, cliente_id||null);
    ok(res, { id: r.lastInsertRowid });
  } catch(e) {
    if (e.message.includes('UNIQUE')) return err(res, 'E-mail já cadastrado');
    throw e;
  }
});

app.put('/api/usuarios/:id', soAdmin, (req, res) => {
  const { nome, email, senha, perfil, corretor_id, cliente_id, ativo } = req.body;
  const u = db.prepare('SELECT * FROM usuarios WHERE id=?').get(parseInt(req.params.id));
  if (!u) return err(res, 'Usuário não encontrado', 404);
  let hash = u.senha_hash, salt = u.salt;
  if (senha) {
    salt = gerarSalt();
    hash = hashSenha(senha, salt);
    db.prepare('DELETE FROM sessoes WHERE usuario_id=?').run(u.id);
  }
  db.prepare('UPDATE usuarios SET nome=?,email=?,senha_hash=?,salt=?,perfil=?,corretor_id=?,cliente_id=?,ativo=? WHERE id=?')
    .run(nome||u.nome, email||u.email, hash, salt, perfil||u.perfil, corretor_id??u.corretor_id, cliente_id??u.cliente_id, ativo??u.ativo, u.id);
  ok(res, {});
});

app.delete('/api/usuarios/:id', soAdmin, (req, res) => {
  db.prepare('DELETE FROM sessoes WHERE usuario_id=?').run(parseInt(req.params.id));
  db.prepare('DELETE FROM usuarios WHERE id=?').run(parseInt(req.params.id));
  ok(res, {});
});

// ─── DASHBOARD ───────────────────────────────────────────────────────────────

app.get("/api/dashboard", (req, res) => {
  try {
  const leads_total = db.prepare("SELECT COUNT(*) as n FROM leads").get().n;
  const leads_novos = db.prepare("SELECT COUNT(*) as n FROM leads WHERE status='novo' OR (status NOT IN ('com_corretor','vendido','sem_venda','qualificado','visitou','proposta','perdido'))").get().n;
  const _vmes = db.prepare(`SELECT COALESCE(SUM(valor),0) as total, COUNT(*) as n FROM vendas WHERE status='ativo' AND strftime('%Y-%m', data_venda) = strftime('%Y-%m','now')`).get();
  const vendas_mes = _vmes.total;
  const vendas_mes_qtd = _vmes.n;
  const _vtotal = db.prepare("SELECT COUNT(*) as n, COALESCE(SUM(valor),0) as total FROM vendas WHERE status='ativo'").get();
  const vendas_total = _vtotal.n;
  const vendas_total_valor = _vtotal.total;
  const entradas_pendentes = db.prepare("SELECT COALESCE(SUM(valor),0) as total FROM financeiro_entradas WHERE status='pendente'").get().total;
  const clientes_total = db.prepare("SELECT COUNT(*) as n FROM clientes").get().n;
  const corretores_ativos = db.prepare("SELECT COUNT(*) as n FROM corretores WHERE ativo=1").get().n;
  const corretores_total = db.prepare("SELECT COUNT(*) as n FROM corretores").get().n;
  const corretores_com_vendas = db.prepare("SELECT COUNT(DISTINCT corretor_id) as n FROM vendas WHERE status='ativo' AND corretor_id IS NOT NULL").get().n;
  const empreendimentos = db.prepare("SELECT COUNT(*) as n FROM empreendimentos").get().n;

  const ranking_vgv = db.prepare(`
    SELECT c.nome, COALESCE(SUM(v.valor),0) as vgv, COUNT(v.id) as qtd
    FROM corretores c
    JOIN vendas v ON v.corretor_id = c.id AND v.status = 'ativo'
    GROUP BY c.id ORDER BY vgv DESC LIMIT 5
  `).all();

  const ranking_qtd = db.prepare(`
    SELECT c.nome, COUNT(v.id) as qtd, COALESCE(SUM(v.valor),0) as vgv
    FROM corretores c
    JOIN vendas v ON v.corretor_id = c.id AND v.status = 'ativo'
    GROUP BY c.id ORDER BY qtd DESC LIMIT 5
  `).all();

  const aniversarios_mes = db.prepare(`
    SELECT * FROM (
      SELECT nome, telefone, aniversario, 'lead' as tipo FROM leads
      WHERE strftime('%m', aniversario) = strftime('%m','now') AND aniversario IS NOT NULL
      UNION ALL
      SELECT nome, telefone, aniversario, 'corretor' as tipo FROM corretores
      WHERE strftime('%m', aniversario) = strftime('%m','now') AND aniversario IS NOT NULL
      UNION ALL
      SELECT nome_contato as nome, telefone, aniversario, 'cliente' as tipo FROM clientes
      WHERE strftime('%m', aniversario) = strftime('%m','now') AND aniversario IS NOT NULL
    )
    ORDER BY strftime('%d', aniversario) ASC
  `).all();

  const proximos_lancamentos = db.prepare(`
    SELECT l.*, e.nome as empreendimento FROM lancamentos_calendario l
    LEFT JOIN empreendimentos e ON e.id = l.empreendimento_id
    WHERE l.data >= date('now') ORDER BY l.data LIMIT 5
  `).all();

  // Consolida status legados nos novos grupos do Kanban
  const funil = db.prepare(`
    SELECT
      CASE status
        WHEN 'qualificado' THEN 'com_corretor'
        WHEN 'visitou'     THEN 'com_corretor'
        WHEN 'proposta'    THEN 'com_corretor'
        WHEN 'perdido'     THEN 'sem_venda'
        ELSE status
      END as status,
      COUNT(*) as n
    FROM leads
    GROUP BY 1
    ORDER BY CASE
      WHEN status='novo'         THEN 1
      WHEN status='com_corretor'
        OR status IN ('qualificado','visitou','proposta') THEN 2
      WHEN status='vendido'      THEN 3
      WHEN status='sem_venda'
        OR status='perdido'      THEN 4
      ELSE 5
    END
  `).all();

  const leads_esquecidos = db.prepare(`
    SELECT id, nome, telefone, status, atualizado_em,
      CAST(julianday('now') - julianday(atualizado_em) AS INTEGER) as dias
    FROM leads
    WHERE status NOT IN ('vendido','perdido')
    AND julianday('now') - julianday(atualizado_em) >= 3
    ORDER BY atualizado_em ASC
    LIMIT 10
  `).all();

  // Follow-ups com data de retorno vencida (lead ainda ativo, follow-up mais recente do lead)
  const followups_vencidos = db.prepare(`
    SELECT f.id, f.tipo, f.descricao, f.data_retorno,
           l.id as lead_id, l.nome as lead_nome, l.telefone as lead_telefone, l.status as lead_status
    FROM followups f
    JOIN leads l ON l.id = f.lead_id
    WHERE f.data_retorno IS NOT NULL
      AND date(f.data_retorno) < date('now')
      AND l.status NOT IN ('vendido','perdido')
      AND f.id = (SELECT MAX(f2.id) FROM followups f2 WHERE f2.lead_id = f.lead_id AND f2.data_retorno IS NOT NULL)
    ORDER BY f.data_retorno ASC
    LIMIT 15
  `).all();

  // Follow-ups agendados para hoje
  const followups_hoje = db.prepare(`
    SELECT f.id, f.tipo, f.descricao, f.data_retorno,
           l.id as lead_id, l.nome as lead_nome, l.telefone as lead_telefone
    FROM followups f
    JOIN leads l ON l.id = f.lead_id
    WHERE date(f.data_retorno) = date('now')
      AND l.status NOT IN ('vendido','perdido')
    ORDER BY f.criado_em DESC
    LIMIT 15
  `).all();

  // VSO por empreendimento (apenas com unidades cadastradas)
  const vso_empreendimentos = db.prepare(`
    SELECT e.id, e.nome,
      COUNT(u.id) as total,
      SUM(CASE WHEN u.status IN ('vendido','entregue') THEN 1 ELSE 0 END) as vendido,
      SUM(CASE WHEN u.status = 'reservado'             THEN 1 ELSE 0 END) as reservado,
      SUM(CASE WHEN u.status = 'disponivel'            THEN 1 ELSE 0 END) as disponivel
    FROM empreendimentos e
    LEFT JOIN unidades u ON u.empreendimento_id = e.id
    GROUP BY e.id
    HAVING COUNT(u.id) > 0
    ORDER BY (SUM(CASE WHEN u.status IN ('vendido','entregue','reservado') THEN 1 ELSE 0 END) * 1.0 / COUNT(u.id)) DESC
  `).all();

  // Funil detalhado com todos os estágios (para calcular taxa de conversão no front-end)
  const funil_detalhado = db.prepare(`
    SELECT status, COUNT(*) as n FROM leads GROUP BY status
  `).all();

  // Vendas por mês (12 meses)
  const vendas_12meses = db.prepare(`
    SELECT strftime('%Y-%m', data_venda) as mes,
      COUNT(*) as qtd,
      COALESCE(SUM(valor), 0) as vgv
    FROM vendas
    WHERE status='ativo' AND data_venda IS NOT NULL
      AND data_venda >= date('now','-11 months','start of month')
    GROUP BY 1 ORDER BY 1
  `).all();

  // Aniversários hoje e esta semana
  const aniversarios_hoje = db.prepare(`
    SELECT nome, telefone, 'lead' as tipo FROM leads
    WHERE strftime('%m-%d', aniversario) = strftime('%m-%d','now') AND aniversario IS NOT NULL
    UNION ALL
    SELECT nome, telefone, 'corretor' as tipo FROM corretores
    WHERE strftime('%m-%d', aniversario) = strftime('%m-%d','now') AND aniversario IS NOT NULL
    UNION ALL
    SELECT nome_contato as nome, telefone, 'cliente' as tipo FROM clientes
    WHERE strftime('%m-%d', aniversario) = strftime('%m-%d','now') AND aniversario IS NOT NULL
  `).all();

  // ── Novos indicadores de mercado imobiliário (VSO, ticket médio, distrato, ciclo, CAC, origem) ──

  // Ticket médio geral e do mês
  const ticket_medio = db.prepare(`
    SELECT COALESCE(AVG(valor),0) as media FROM vendas WHERE status='ativo'
  `).get().media;
  const ticket_medio_mes = db.prepare(`
    SELECT COALESCE(AVG(valor),0) as media FROM vendas
    WHERE status='ativo' AND strftime('%Y-%m', data_venda) = strftime('%Y-%m','now')
  `).get().media;

  // Taxa de distrato: distratos / (vendas ativas + distratos)
  const distrato_stats = db.prepare(`
    SELECT
      SUM(CASE WHEN status='ativo'    THEN 1 ELSE 0 END) as ativas,
      SUM(CASE WHEN status='distrato' THEN 1 ELSE 0 END) as distratos
    FROM vendas
  `).get();
  const taxa_distrato = (distrato_stats.ativas + distrato_stats.distratos) > 0
    ? (distrato_stats.distratos / (distrato_stats.ativas + distrato_stats.distratos)) * 100
    : 0;

  // Ciclo médio de venda: dias entre criação do lead e a data da venda (só leads vinculados a venda ativa)
  const ciclo_medio_dias = db.prepare(`
    SELECT AVG(julianday(v.data_venda) - julianday(l.criado_em)) as media
    FROM vendas v
    JOIN leads l ON l.id = v.lead_id
    WHERE v.status='ativo' AND v.data_venda IS NOT NULL AND l.criado_em IS NOT NULL
  `).get().media || 0;

  // Leads por origem, com taxa de conversão por canal
  const leads_por_origem = db.prepare(`
    SELECT
      COALESCE(NULLIF(TRIM(origem), ''), 'não informado') as origem,
      COUNT(*) as total,
      SUM(CASE WHEN status='vendido' THEN 1 ELSE 0 END) as convertidos
    FROM leads
    GROUP BY 1
    ORDER BY total DESC
  `).all().map(o => ({ ...o, taxa_conversao: o.total > 0 ? (o.convertidos / o.total) * 100 : 0 }));

  // CAC aproximado: gasto de marketing (financeiro_saidas categoria='marketing') no mês / leads e vendas do mês
  const gasto_marketing_mes = db.prepare(`
    SELECT COALESCE(SUM(valor),0) as total FROM financeiro_saidas
    WHERE categoria='marketing' AND strftime('%Y-%m', COALESCE(data_pagamento, criado_em)) = strftime('%Y-%m','now')
  `).get().total;
  const leads_novos_mes_cac = db.prepare(`
    SELECT COUNT(*) as n FROM leads WHERE strftime('%Y-%m', criado_em) = strftime('%Y-%m','now')
  `).get().n;
  const vendas_qtd_mes = db.prepare(`
    SELECT COUNT(*) as n FROM vendas WHERE status='ativo' AND strftime('%Y-%m', data_venda) = strftime('%Y-%m','now')
  `).get().n;
  const cac_por_lead  = leads_novos_mes_cac > 0 ? gasto_marketing_mes / leads_novos_mes_cac : 0;
  const cac_por_venda = vendas_qtd_mes > 0 ? gasto_marketing_mes / vendas_qtd_mes : 0;

  // Taxa de conversão geral do funil (vendido / total de leads)
  const total_leads_funil = funil_detalhado.reduce((s,f) => s + f.n, 0);
  const vendidos_funil = funil_detalhado.filter(f => f.status === 'vendido').reduce((s,f) => s + f.n, 0);
  const taxa_conversao_geral = total_leads_funil > 0 ? (vendidos_funil / total_leads_funil) * 100 : 0;

  // Ranking de corretores com ticket médio e taxa de conversão (leads atendidos x vendidos)
  const ranking_corretores_completo = db.prepare(`
    SELECT c.id, c.nome,
      COUNT(DISTINCT v.id) as qtd_vendas,
      COALESCE(SUM(v.valor),0) as vgv,
      (SELECT COUNT(*) FROM leads WHERE corretor_id = c.id) as leads_atendidos
    FROM corretores c
    LEFT JOIN vendas v ON v.corretor_id = c.id AND v.status = 'ativo'
    WHERE c.ativo = 1
    GROUP BY c.id
    HAVING qtd_vendas > 0 OR leads_atendidos > 0
    ORDER BY vgv DESC
  `).all().map(r => ({
    ...r,
    ticket_medio: r.qtd_vendas > 0 ? r.vgv / r.qtd_vendas : 0,
    taxa_conversao: r.leads_atendidos > 0 ? (r.qtd_vendas / r.leads_atendidos) * 100 : 0,
  }));

  ok(res, {
    kpis: {
      leads_total, leads_novos, vendas_mes, vendas_mes_qtd, vendas_total, vendas_total_valor, entradas_pendentes, clientes_total,
      corretores_ativos, corretores_total, corretores_com_vendas, empreendimentos,
      ticket_medio, ticket_medio_mes, taxa_distrato, ciclo_medio_dias,
      cac_por_lead, cac_por_venda, gasto_marketing_mes, taxa_conversao_geral,
    },
    aniversarios_mes,
    aniversarios_hoje,
    proximos_lancamentos,
    funil,
    funil_detalhado,
    ranking_vgv,
    ranking_qtd,
    ranking_corretores_completo,
    leads_esquecidos,
    followups_vencidos,
    followups_hoje,
    vso_empreendimentos,
    vendas_12meses,
    leads_por_origem,
  });
  } catch(e) {
    console.error('[dashboard]', e.message);
    err(res, 'Dashboard: ' + e.message);
  }
});

// ─── DASHBOARD DE VELOCIDADE DE VENDAS ────────────────────────────────────────
app.get('/api/dashboard/velocidade', autenticar, soAdmin, (req, res) => {
  try {
    // Dados por empreendimento: estoque, VSO, VGV, velocidade
    const emps = db.prepare(`
      SELECT
        e.id, e.nome,
        COUNT(u.id)                                                          AS total,
        SUM(CASE WHEN u.status IN ('vendido','entregue') THEN 1 ELSE 0 END) AS vendido,
        SUM(CASE WHEN u.status = 'reservado'             THEN 1 ELSE 0 END) AS reservado,
        SUM(CASE WHEN u.status = 'disponivel'            THEN 1 ELSE 0 END) AS disponivel,
        COALESCE(SUM(u.preco),0)                                            AS vgv_total,
        COALESCE(SUM(CASE WHEN u.status = 'disponivel' THEN u.preco ELSE 0 END),0) AS vgv_disponivel
      FROM empreendimentos e
      JOIN unidades u ON u.empreendimento_id = e.id
      GROUP BY e.id
      HAVING COUNT(u.id) > 0
      ORDER BY e.nome
    `).all();

    // Vendas dos últimos 6 meses por empreendimento (série temporal)
    const seriesMeses = db.prepare(`
      SELECT
        v.empreendimento_id,
        strftime('%Y-%m', v.data_venda) AS mes,
        COUNT(*) AS qtd,
        COALESCE(SUM(v.valor),0) AS vgv
      FROM vendas v
      WHERE v.status = 'ativo' AND v.data_venda IS NOT NULL
        AND v.data_venda >= date('now', '-5 months', 'start of month')
      GROUP BY 1, 2
      ORDER BY 2
    `).all();

    // Vendas últimos 30 e 90 dias por empreendimento
    const v30 = db.prepare(`
      SELECT empreendimento_id, COUNT(*) as qtd, COALESCE(SUM(valor),0) as vgv
      FROM vendas WHERE status='ativo' AND data_venda >= date('now','-30 days')
      GROUP BY empreendimento_id
    `).all();
    const v90 = db.prepare(`
      SELECT empreendimento_id, COUNT(*) as qtd, COALESCE(SUM(valor),0) as vgv
      FROM vendas WHERE status='ativo' AND data_venda >= date('now','-90 days')
      GROUP BY empreendimento_id
    `).all();

    // VGV vendido por empreendimento
    const vgvVendido = db.prepare(`
      SELECT empreendimento_id, COALESCE(SUM(valor),0) as vgv
      FROM vendas WHERE status='ativo'
      GROUP BY empreendimento_id
    `).all();

    // Data da primeira venda por empreendimento (para calcular velocidade histórica)
    const primVenda = db.prepare(`
      SELECT empreendimento_id, MIN(data_venda) as primeira FROM vendas
      WHERE status='ativo' AND data_venda IS NOT NULL GROUP BY empreendimento_id
    `).all();

    // Indexar por empId para montagem eficiente
    const idx30     = Object.fromEntries(v30.map(r => [r.empreendimento_id, r]));
    const idx90     = Object.fromEntries(v90.map(r => [r.empreendimento_id, r]));
    const idxVgv    = Object.fromEntries(vgvVendido.map(r => [r.empreendimento_id, r]));
    const idxPrim   = Object.fromEntries(primVenda.map(r => [r.empreendimento_id, r]));
    const seriesMap = {};
    for (const s of seriesMeses) {
      if (!seriesMap[s.empreendimento_id]) seriesMap[s.empreendimento_id] = [];
      seriesMap[s.empreendimento_id].push({ mes: s.mes, qtd: s.qtd, vgv: s.vgv });
    }

    const hoje = new Date();
    const result = emps.map(e => {
      const prim = idxPrim[e.id];
      let velocidade_mensal = 0;
      if (prim?.primeira && e.vendido > 0) {
        const meses = Math.max(1, (hoje - new Date(prim.primeira)) / (1000 * 60 * 60 * 24 * 30.5));
        velocidade_mensal = e.vendido / meses;
      }
      const meses_para_esgotar = velocidade_mensal > 0 ? Math.round(e.disponivel / velocidade_mensal) : null;
      const vso_pct = e.total > 0 ? ((e.vendido / e.total) * 100) : 0;

      // Variação MoM: último mês vs penúltimo mês
      const serie = (seriesMap[e.id] || []).sort((a, b) => a.mes.localeCompare(b.mes));
      let variacao_mom = null;
      if (serie.length >= 2) {
        const ult = serie[serie.length - 1].qtd;
        const pen = serie[serie.length - 2].qtd;
        variacao_mom = pen > 0 ? ((ult - pen) / pen) * 100 : (ult > 0 ? 100 : 0);
      }

      return {
        id: e.id, nome: e.nome,
        estoque: { total: e.total, vendido: e.vendido, reservado: e.reservado, disponivel: e.disponivel },
        vgv: {
          total:      e.vgv_total,
          vendido:    idxVgv[e.id]?.vgv || 0,
          disponivel: e.vgv_disponivel,
        },
        indicadores: {
          vso_pct:            Math.round(vso_pct * 10) / 10,
          velocidade_mensal:  Math.round(velocidade_mensal * 10) / 10,
          meses_para_esgotar,
          vendas_30d:  idx30[e.id]?.qtd || 0,
          vgv_30d:     idx30[e.id]?.vgv || 0,
          vendas_90d:  idx90[e.id]?.qtd || 0,
          vgv_90d:     idx90[e.id]?.vgv || 0,
          variacao_mom: variacao_mom !== null ? Math.round(variacao_mom * 10) / 10 : null,
        },
        serie_mensal: serie,
      };
    });

    // Totais consolidados
    const totalVgv      = result.reduce((s, e) => s + e.vgv.total, 0);
    const totalVendido  = result.reduce((s, e) => s + e.vgv.vendido, 0);
    const totalDisp     = result.reduce((s, e) => s + e.vgv.disponivel, 0);
    const totalUnidVend = result.reduce((s, e) => s + e.estoque.vendido, 0);
    const totalUnidDisp = result.reduce((s, e) => s + e.estoque.disponivel, 0);
    const totalUnid     = result.reduce((s, e) => s + e.estoque.total, 0);

    ok(res, {
      empreendimentos: result,
      consolidado: {
        vgv_total:          totalVgv,
        vgv_vendido:        totalVendido,
        vgv_disponivel:     totalDisp,
        unidades_total:     totalUnid,
        unidades_vendidas:  totalUnidVend,
        unidades_disponiveis: totalUnidDisp,
        vso_consolidado:    totalUnid > 0 ? Math.round((totalUnidVend / totalUnid) * 1000) / 10 : 0,
      },
    });
  } catch(e) {
    console.error('[dashboard/velocidade]', e.message);
    err(res, 'Erro ao calcular velocidade: ' + e.message);
  }
});

// ─── CLIENTES ────────────────────────────────────────────────────────────────

app.get("/api/clientes", (req, res) => {
  const rows = db.prepare(`
    SELECT c.*, COUNT(e.id) as total_empreendimentos,
           u.id as usuario_id, u.email as usuario_email, u.ativo as usuario_ativo
    FROM clientes c
    LEFT JOIN empreendimentos e ON e.cliente_id = c.id
    LEFT JOIN usuarios u ON u.cliente_id = c.id
    GROUP BY c.id ORDER BY c.razao_social
  `).all();
  ok(res, rows);
});

app.get("/api/clientes/:id", (req, res) => {
  const cliente = db.prepare("SELECT * FROM clientes WHERE id=?").get(req.params.id);
  if (!cliente) return err(res, "Cliente não encontrado", 404);
  const empreendimentos = db.prepare("SELECT * FROM empreendimentos WHERE cliente_id=?").all(req.params.id);
  ok(res, { ...cliente, empreendimentos });
});

app.post("/api/clientes", (req, res) => {
  const { razao_social, cnpj, nome_contato, telefone, email, cidade, estado, aniversario, observacoes } = req.body;
  if (!razao_social) return err(res, "Razão social obrigatória");
  const r = db.prepare(`INSERT INTO clientes (razao_social,cnpj,nome_contato,telefone,email,cidade,estado,aniversario,observacoes) VALUES (?,?,?,?,?,?,?,?,?)`).run(razao_social, cnpj, nome_contato, telefone, email, cidade, estado, aniversario, observacoes);
  ok(res, { id: r.lastInsertRowid });
});

app.put("/api/clientes/:id", (req, res) => {
  const { razao_social, cnpj, nome_contato, telefone, email, cidade, estado, aniversario, observacoes } = req.body;
  db.prepare(`UPDATE clientes SET razao_social=?,cnpj=?,nome_contato=?,telefone=?,email=?,cidade=?,estado=?,aniversario=?,observacoes=? WHERE id=?`).run(razao_social, cnpj, nome_contato, telefone, email, cidade, estado, aniversario, observacoes, req.params.id);
  ok(res, {});
});

app.delete("/api/clientes/:id", (req, res) => {
  db.prepare("DELETE FROM clientes WHERE id=?").run(req.params.id);
  ok(res, {});
});

// ─── EMPREENDIMENTOS ──────────────────────────────────────────────────────────
try { db.exec(`ALTER TABLE empreendimentos ADD COLUMN plano_json TEXT DEFAULT NULL`); } catch(_) {}

// Lucratividade por empreendimento (receitas - despesas)
app.get("/api/empreendimentos/lucratividade", (req, res) => {
  const rows = db.prepare(`
    SELECT e.id, e.nome, e.cidade, e.estado, e.status,
      (SELECT COALESCE(SUM(valor),0) FROM financeiro_entradas WHERE empreendimento_id=e.id AND status='recebido') as receita_recebida,
      (SELECT COALESCE(SUM(valor),0) FROM financeiro_entradas WHERE empreendimento_id=e.id AND status!='recebido') as receita_pendente,
      (SELECT COALESCE(SUM(valor),0) FROM financeiro_saidas WHERE empreendimento_id=e.id AND status='pago') as despesa_paga,
      (SELECT COALESCE(SUM(valor),0) FROM financeiro_saidas WHERE empreendimento_id=e.id AND status!='pago') as despesa_pendente
    FROM empreendimentos e
    ORDER BY e.nome
  `).all();
  const result = rows.map(r => ({
    ...r,
    receita_total: r.receita_recebida + r.receita_pendente,
    despesa_total: r.despesa_paga + r.despesa_pendente,
    lucro_realizado: r.receita_recebida - r.despesa_paga,
    lucro_total: (r.receita_recebida + r.receita_pendente) - (r.despesa_paga + r.despesa_pendente),
  }));
  ok(res, result);
});

app.get("/api/empreendimentos", (req, res) => {
  const rows = db.prepare(`
    SELECT e.*, c.razao_social as cliente_nome,
      EXISTS(SELECT 1 FROM mapas m WHERE m.empreendimento_id = e.id) as tem_mapa
    FROM empreendimentos e LEFT JOIN clientes c ON c.id = e.cliente_id
    ORDER BY e.nome
  `).all();
  // Corretor não vê dados financeiros/comerciais internos da R2X
  if (req.usuario?.perfil === 'corretor') {
    ok(res, rows.map(e => {
      const { percentual_r2x, vgv_estimado, condicao_pagamento_padrao,
              cliente_id, cliente_nome, incorporacao_protocolo, matricula_registro,
              comarca, vendedora_nome, vendedora_qualificacao, patrimonio_afetacao,
              prazo_entrega_meses, inicio_obra_previsto, valor_cub, ...safe } = e;
      return safe;
    }));
    return;
  }
  ok(res, rows);
});

app.post("/api/empreendimentos", (req, res) => {
  const { cliente_id, nome, tipo, endereco, cidade, estado, num_unidades, vgv_estimado, status,
    data_lancamento, data_inicio_vendas, observacoes, percentual_r2x,
    comarca, matricula_registro, incorporacao_protocolo,
    vendedora_nome, vendedora_qualificacao,
    prazo_entrega_meses, inicio_obra_previsto, valor_cub, patrimonio_afetacao,
    condicao_pagamento_padrao, logo_base64, maps_url, drive_url, social_url, modo_reserva } = req.body;
  if (!nome) return err(res, "Nome obrigatório");
  const cpPadrao = condicao_pagamento_padrao && Array.isArray(condicao_pagamento_padrao) && condicao_pagamento_padrao.length > 0
    ? JSON.stringify(condicao_pagamento_padrao) : null;
  const r = db.prepare(`INSERT INTO empreendimentos
    (cliente_id,nome,tipo,endereco,cidade,estado,num_unidades,vgv_estimado,status,
     data_lancamento,data_inicio_vendas,observacoes,percentual_r2x,
     comarca,matricula_registro,incorporacao_protocolo,
     vendedora_nome,vendedora_qualificacao,prazo_entrega_meses,inicio_obra_previsto,valor_cub,
     patrimonio_afetacao,condicao_pagamento_padrao,logo_base64,maps_url,drive_url,social_url,modo_reserva)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(cliente_id, nome, tipo||'loteamento', endereco, cidade, estado, num_unidades, vgv_estimado,
      status||'prospecto', data_lancamento, data_inicio_vendas, observacoes, percentual_r2x||null,
      comarca||null, matricula_registro||null, incorporacao_protocolo||null,
      vendedora_nome||null, vendedora_qualificacao||null,
      prazo_entrega_meses||null, inicio_obra_previsto||null, valor_cub||null,
      patrimonio_afetacao ? 1 : 0, cpPadrao, logo_base64||null, maps_url||null, drive_url||null, social_url||null,
      modo_reserva||'pre_reserva_pix');
  ok(res, { id: r.lastInsertRowid });
});

app.put("/api/empreendimentos/:id", (req, res) => {
  const { cliente_id, nome, tipo, endereco, cidade, estado, num_unidades, vgv_estimado, status,
    data_lancamento, data_inicio_vendas, observacoes, percentual_r2x,
    comarca, matricula_registro, incorporacao_protocolo,
    vendedora_nome, vendedora_qualificacao,
    prazo_entrega_meses, inicio_obra_previsto, valor_cub, patrimonio_afetacao,
    condicao_pagamento_padrao, logo_base64, maps_url, drive_url, social_url, fase_lancamento,
    config_ver_tabela, config_reservar, config_visivel, modo_reserva, comissao_corretor_pct } = req.body;
  const cpPadrao = condicao_pagamento_padrao && Array.isArray(condicao_pagamento_padrao) && condicao_pagamento_padrao.length > 0
    ? JSON.stringify(condicao_pagamento_padrao) : null;
  db.prepare(`UPDATE empreendimentos SET
    cliente_id=?,nome=?,tipo=?,endereco=?,cidade=?,estado=?,num_unidades=?,vgv_estimado=?,
    status=?,data_lancamento=?,data_inicio_vendas=?,observacoes=?,percentual_r2x=?,
    comarca=?,matricula_registro=?,incorporacao_protocolo=?,
    vendedora_nome=?,vendedora_qualificacao=?,
    prazo_entrega_meses=?,inicio_obra_previsto=?,valor_cub=?,
    patrimonio_afetacao=?,condicao_pagamento_padrao=?,logo_base64=?,maps_url=?,drive_url=?,social_url=?,fase_lancamento=?,
    config_ver_tabela=?,config_reservar=?,config_visivel=?,modo_reserva=?,comissao_corretor_pct=?
    WHERE id=?`).run(
    cliente_id, nome, tipo||'loteamento', endereco, cidade, estado, num_unidades, vgv_estimado,
    status, data_lancamento, data_inicio_vendas, observacoes, percentual_r2x||null,
    comarca||null, matricula_registro||null, incorporacao_protocolo||null,
    vendedora_nome||null, vendedora_qualificacao||null,
    prazo_entrega_meses||null, inicio_obra_previsto||null, valor_cub||null,
    patrimonio_afetacao ? 1 : 0, cpPadrao, logo_base64||null, maps_url||null, drive_url||null, social_url||null,
    fase_lancamento||null,
    config_ver_tabela !== undefined ? (config_ver_tabela ? 1 : 0) : 1,
    config_reservar !== undefined ? (config_reservar ? 1 : 0) : 1,
    config_visivel !== undefined ? (config_visivel ? 1 : 0) : 1,
    modo_reserva||'pre_reserva_pix',
    parseFloat(comissao_corretor_pct)||null,
    req.params.id);
  ok(res, {});
});

app.get('/api/empreendimentos/:id', autenticar, (req, res) => {
  const empId = parseInt(req.params.id);
  if (!corretorTemAcesso(req.usuario, empId)) return err(res, 'Acesso negado a este empreendimento', 404);
  const row = db.prepare('SELECT * FROM empreendimentos WHERE id=?').get(empId);
  if (!row) return err(res, 'Não encontrado', 404);
  if (req.usuario?.perfil === 'corretor') {
    const { percentual_r2x, vgv_estimado, condicao_pagamento_padrao,
            cliente_id, incorporacao_protocolo, matricula_registro,
            comarca, vendedora_nome, vendedora_qualificacao, patrimonio_afetacao,
            prazo_entrega_meses, inicio_obra_previsto, valor_cub, ...safe } = row;
    return ok(res, safe);
  }
  ok(res, row);
});

app.get('/api/empreendimentos/:id/plano', autenticar, (req, res) => {
  const row = db.prepare('SELECT plano_json FROM empreendimentos WHERE id=?').get(req.params.id);
  if (!row) return err(res, 'Não encontrado', 404);
  ok(res, { plano: row.plano_json ? JSON.parse(row.plano_json) : null });
});

app.put('/api/empreendimentos/:id/plano', autenticar, (req, res) => {
  const { plano } = req.body;
  if (!plano) return err(res, 'Plano obrigatório');
  db.prepare('UPDATE empreendimentos SET plano_json=? WHERE id=?').run(JSON.stringify(plano), req.params.id);
  ok(res, {});
});

app.put('/api/empreendimentos/:id/data-lancamento', autenticar, (req, res) => {
  const { data_lancamento } = req.body;
  db.prepare('UPDATE empreendimentos SET data_lancamento=? WHERE id=?').run(data_lancamento||null, req.params.id);
  ok(res, {});
});

// ─── UNIDADES ─────────────────────────────────────────────────────────────────

app.get("/api/empreendimentos/:id/unidades", (req, res) => {
  const empId = parseInt(req.params.id);
  if (!corretorTemAcesso(req.usuario, empId)) return err(res, 'Acesso negado a este empreendimento', 403);
  const rows = db.prepare(`
    SELECT u.*,
      (SELECT COUNT(*) FROM vagas_garagem vg WHERE vg.unidade_id = u.id) as num_vagas,
      (SELECT v.id FROM vendas v WHERE v.unidade_id=u.id AND v.status IN ('pre_reserva','reserva','proposta','ativo') LIMIT 1) as venda_id,
      (SELECT v.corretor_id FROM vendas v WHERE v.unidade_id=u.id AND v.status IN ('pre_reserva','reserva','proposta','ativo') LIMIT 1) as venda_corretor_id,
      (SELECT CASE WHEN v.comprovante_pix IS NOT NULL THEN 1 ELSE 0 END FROM vendas v WHERE v.unidade_id=u.id AND v.status IN ('pre_reserva','reserva','proposta') LIMIT 1) as tem_comprovante,
      (SELECT v.comprovante_prazo_expira_em FROM vendas v WHERE v.unidade_id=u.id AND v.status IN ('pre_reserva','reserva','proposta') LIMIT 1) as comprovante_prazo_expira_em,
      (SELECT l.nome FROM vendas v LEFT JOIN leads l ON l.id=v.lead_id WHERE v.unidade_id=u.id AND v.status IN ('pre_reserva','reserva','proposta','ativo') LIMIT 1) as venda_lead_nome,
      (SELECT COUNT(*) FROM reserva_fila rf WHERE rf.unidade_id=u.id AND rf.status IN ('aguardando','notificado')) as fila_qtd,
      u.fila_prioridade_ate,
      u.fila_prioridade_corretor_id
    FROM unidades u
    WHERE u.empreendimento_id = ?
    ORDER BY CAST(u.quadra AS REAL), CAST(REPLACE(u.lote,'-',' ') AS REAL), u.lote
  `).all(empId);
  ok(res, rows);
});

app.post("/api/empreendimentos/:id/unidades/upload", upload.single("arquivo"), (req, res) => {
  try {
    const wb = XLSX.read(req.file.buffer, { type: "buffer" });
    const ws = wb.Sheets[wb.SheetNames[0]];

    // Lê como array de arrays e detecta linha de cabeçalho automaticamente
    const aoa = XLSX.utils.sheet_to_json(ws, { header: 1, defval: null });
    const norm = s => String(s||'').toLowerCase().replace(/[^a-z0-9]/g,'');

    let headerRow = -1;
    for (let i = 0; i < Math.min(aoa.length, 10); i++) {
      const row = (aoa[i] || []).map(norm);
      const hasUnidade = row.some(c => c === 'lote' || c === 'lt' || c === 'apartamento' || c === 'apto' || c === 'unidade');
      const hasArea = row.some(c => c.startsWith('area') || c.startsWith('rea'));
      const hasPreco = row.some(c => c.includes('preco') || c.includes('valor'));
      if (hasUnidade && (hasArea || hasPreco)) { headerRow = i; break; }
    }
    if (headerRow === -1) return err(res, "Cabeçalho não encontrado. Use o modelo padrão (lotes: QUADRA/LOTE/AREA_M2/PRECO — prédios: ANDAR/APARTAMENTO/TIPOLOGIA/AREA_M2/PRECO).");

    const headers = aoa[headerRow].map(norm);
    const idx = (...names) => {
      for (const n of names) {
        const i = headers.indexOf(norm(n));
        if (i !== -1) return i;
      }
      // busca parcial
      for (const n of names) {
        const i = headers.findIndex(h => h && h.includes(norm(n)));
        if (i !== -1) return i;
      }
      return -1;
    };

    const iLote = idx('LOTE', 'LT', 'APARTAMENTO', 'APTO', 'UNIDADE');
    const iQuadra = idx('QUADRA', 'QD', 'ANDAR');
    const iArea = idx('AREA_M2', 'AREA', 'ÁREA', 'AREA PRIVATIVA');
    const iPreco = idx('PRECO', 'PREÇO DO LOTE', 'PRECO DO LOTE', 'VALOR', 'PREÇO');
    const iTipologia = idx('TIPOLOGIA', 'TIPO');

    const empId = parseInt(req.params.id);
    const insert = db.prepare(`INSERT INTO unidades (empreendimento_id,quadra,lote,area_m2,preco,status) VALUES (?,?,?,?,?,?)`);

    // Limpa unidades disponíveis existentes antes de reimportar
    db.prepare("DELETE FROM unidades WHERE empreendimento_id=? AND status='disponivel'").run(empId);

    let importadas = 0;
    const insertMany = db.transaction(() => {
      for (let i = headerRow + 1; i < aoa.length; i++) {
        const row = aoa[i] || [];
        let lote = iLote >= 0 ? String(row[iLote]||'').trim() : '';
        if (!lote || lote === 'null') continue;
        // Acrescenta tipologia ao lote (ex: "401 - 2 dorms")
        if (iTipologia >= 0 && row[iTipologia]) lote = `${lote} - ${String(row[iTipologia]).trim()}`;
        const quadra = iQuadra >= 0 ? String(row[iQuadra]||'').trim() : null;
        const area = iArea >= 0 ? parseFloat(row[iArea]) || null : null;
        const precoRaw = iPreco >= 0 ? row[iPreco] : null;
        const preco = precoRaw === null ? null : (typeof precoRaw === 'number' ? precoRaw : parseFloat(String(precoRaw).replace(/[R$\s]/g,'').replace(/\./g,'').replace(',','.')) || null);
        insert.run(empId, quadra || null, lote, area, preco, 'disponivel');
        importadas++;
      }
    });
    insertMany();
    const rows = { length: importadas };

    const stats = db.prepare("SELECT COUNT(*) as total, COALESCE(SUM(preco),0) as vgv FROM unidades WHERE empreendimento_id=?").get(empId);

    // Atualiza VGV e nº de unidades do empreendimento automaticamente
    db.prepare("UPDATE empreendimentos SET vgv_estimado=?, num_unidades=? WHERE id=?").run(stats.vgv, stats.total, empId);

    ok(res, { importadas: rows.length, total: stats.total, vgv_total: stats.vgv });
  } catch (e) {
    err(res, "Erro ao processar arquivo: " + e.message);
  }
});

// Gera contrato DOCX preenchido com dados do empreendimento e incorporador
app.get("/api/empreendimentos/:id/contrato", autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor','incorporador'].includes(u.perfil)) return err(res, 'Acesso restrito', 403);
  try {
    const empId = parseInt(req.params.id);
    const emp = db.prepare("SELECT * FROM empreendimentos WHERE id=?").get(empId);
    if (!emp) return err(res, "Empreendimento não encontrado");
    const cliente = emp.cliente_id ? db.prepare("SELECT * FROM clientes WHERE id=?").get(emp.cliente_id) : {};

    // Converte valor para texto por extenso (simplificado para percentuais usuais)
    const extensoPct = { 1: 'um', 1.5: 'um e meio', 2: 'dois', 2.5: 'dois e meio', 3: 'três', 4: 'quatro', 5: 'cinco' };
    const pctValue = emp.percentual_r2x || 0;
    const pctExtenso = extensoPct[pctValue] || pctValue.toString().replace('.',',');

    const fmtMoney = v => v ? `${Number(v).toLocaleString('pt-BR', {minimumFractionDigits: 2, maximumFractionDigits: 2})}` : '';

    const dados = {
      RAZAO_SOCIAL: cliente.razao_social || '____________________',
      CNPJ: cliente.cnpj || '____________________',
      ENDERECO_CLIENTE: cliente.endereco_completo || [cliente.cidade, cliente.estado].filter(Boolean).join(' - ') || '____________________',
      EMAIL: cliente.email || '____________________',
      TELEFONE: cliente.telefone || '____________________',
      NOME_EMPREENDIMENTO: emp.nome || '____________________',
      ENDERECO_EMPREENDIMENTO: [emp.endereco, emp.cidade, emp.estado].filter(Boolean).join(' - ') || '____________________',
      NUM_UNIDADES: emp.num_unidades || '____',
      VGV_ESTIMADO: fmtMoney(emp.vgv_estimado),
      PERCENTUAL_R2X: pctValue.toString().replace('.',',') + '%',
      PERCENTUAL_EXTENSO: pctExtenso,
      NOME_REPRESENTANTE: cliente.nome_contato || '____________________',
      CIDADE_CLIENTE: cliente.cidade || '____________________',
      CIDADE_ASSINATURA: 'Braço do Norte',
    };

    const content = fs.readFileSync(path.join(__dirname, "templates", "contrato-template.docx"), "binary");
    const zip = new PizZip(content);
    const doc = new Docxtemplater(zip, { paragraphLoop: true, linebreaks: true });
    doc.render(dados);
    const buf = doc.getZip().generate({ type: "nodebuffer" });

    const filename = `Contrato_R2X_${(emp.nome||'empreendimento').replace(/[^a-zA-Z0-9]/g,'_')}.docx`;
    res.setHeader("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.send(buf);
  } catch (e) {
    console.error("[contrato]", e);
    err(res, "Erro ao gerar contrato: " + e.message);
  }
});

// ─── CONTRATO DE COMPRA E VENDA (COMPRADOR-INCORPORADOR) ─────────────────────

function numExtenso(valor) {
  if (!valor) return 'zero reais';
  const n = Math.round(Number(valor));
  if (n === 0) return 'zero reais';
  const unidades = ['','um','dois','três','quatro','cinco','seis','sete','oito','nove','dez',
    'onze','doze','treze','quatorze','quinze','dezesseis','dezessete','dezoito','dezenove'];
  const dezenas = ['','dez','vinte','trinta','quarenta','cinquenta','sessenta','setenta','oitenta','noventa'];
  const centenas = ['','cem','duzentos','trezentos','quatrocentos','quinhentos','seiscentos','setecentos','oitocentos','novecentos'];
  function grupo(n, masc) {
    if (n === 0) return '';
    if (n === 100) return 'cem';
    const c = Math.floor(n/100), resto = n%100;
    const partes = [];
    if (c > 0) partes.push(centenas[c] + (c===1 && resto>0 ? 'to' : ''));
    if (resto > 0) {
      if (resto < 20) partes.push(unidades[resto]);
      else {
        const d = Math.floor(resto/10), u = resto%10;
        if (u === 0) partes.push(dezenas[d]);
        else partes.push(dezenas[d] + ' e ' + unidades[u]);
      }
    }
    return partes.join(' e ');
  }
  const milh = Math.floor(n/1000000), mil = Math.floor((n%1000000)/1000), cent = n%1000;
  const partes = [];
  if (milh > 0) partes.push(grupo(milh,true) + (milh===1?' milhão':' milhões'));
  if (mil > 0) partes.push(grupo(mil,true) + ' mil');
  if (cent > 0) partes.push(grupo(cent,true));
  const palavras = partes.join(' e ');
  return palavras + (n===1?' real':' reais');
}

function fmtDataExtenso(dataStr) {
  if (!dataStr) return new Date().toLocaleDateString('pt-BR', {day:'numeric',month:'long',year:'numeric'});
  const d = new Date(dataStr + 'T12:00:00');
  return d.toLocaleDateString('pt-BR', {day:'numeric',month:'long',year:'numeric'});
}

function fmtMoeda(v) {
  return v ? Number(v).toLocaleString('pt-BR', {minimumFractionDigits:2, maximumFractionDigits:2}) : '___';
}

// ─── HELPERS DE GERAÇÃO DE CONTRATO ─────────────────────────────────────────

function gerarContratoLoteamentoBuf(vendaId) {
  const venda = db.prepare(`
    SELECT v.*,
      l.nome as lead_nome, l.cpf as lead_cpf, l.rg as lead_rg,
      l.estado_civil, l.profissao, l.nome_pai, l.nome_mae,
      l.endereco as lead_end, l.numero as lead_num,
      l.complemento as lead_comp, l.bairro as lead_bairro,
      l.cidade as lead_cidade, l.cep as lead_cep, l.estado as lead_uf,
      l.telefone as lead_tel, l.email as lead_email,
      l.pessoa_juridica, l.cnpj, l.razao_social,
      l.inscricao_estadual, l.inscricao_municipal,
      l.representante_nome, l.representante_cpf, l.representante_rg, l.representante_cargo,
      c.nome as corretor_nome,
      u.lote as unid_lote, u.quadra as unid_quadra, u.area_m2,
      e.nome as emp_nome, e.cidade as emp_cidade, e.estado as emp_estado,
      e.vendedora_nome, e.vendedora_qualificacao, e.comarca,
      e.matricula_registro, e.incorporacao_protocolo
    FROM vendas v
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN corretores c ON c.id = v.corretor_id
    LEFT JOIN unidades u ON u.id = v.unidade_id
    LEFT JOIN empreendimentos e ON e.id = v.empreendimento_id
    WHERE v.id = ?
  `).get(vendaId);

  if (!venda) throw new Error("Venda não encontrada");

    // Lote
    const loteResumo = venda.unid_quadra
      ? `LOTE Nº ${venda.unid_lote} Quadra ${venda.unid_quadra}`
      : (venda.unid_lote || venda.imovel || '___');

    const areaStr = venda.area_m2
      ? `${Number(venda.area_m2).toLocaleString('pt-BR',{minimumFractionDigits:2,maximumFractionDigits:2})}m²`
      : '____,__m²';
    const cidadeEmp = venda.emp_cidade || 'São Ludgero';
    const loteDesc = `, ${cidadeEmp}/SC, com área total de ${areaStr}, e as seguintes medidas e confrontações: ___________________`;

    // Endereço do comprador
    const endParts = [venda.lead_end, venda.lead_num, venda.lead_comp, venda.lead_bairro,
      (venda.lead_cidade && venda.lead_uf) ? `${venda.lead_cidade}/${venda.lead_uf}` : (venda.lead_cidade || venda.lead_uf || null),
      venda.lead_cep ? `CEP ${venda.lead_cep}` : null].filter(Boolean);
    const endCompleto = endParts.length > 0 ? endParts.join(', ') : '___________________';

    // Dados do comprador (PF ou PJ)
    let compradorNome, compradorQualificacao, representanteNome, representanteQualificacao;
    if (venda.pessoa_juridica) {
      compradorNome = venda.razao_social || venda.lead_nome || '___';
      const cnpjFmt = venda.cnpj || '__.___.___/____-__';
      compradorQualificacao = `, pessoa jurídica de direito privado inscrita no CNPJ sob o nº ${cnpjFmt}` +
        (venda.inscricao_estadual ? `, Inscrição Estadual ${venda.inscricao_estadual}` : '') +
        `, com endereço na ${endCompleto}, neste ato representado pelo seu ${venda.representante_cargo||'sócio administrador'} `;
      representanteNome = venda.representante_nome || '___';
      representanteQualificacao = `, portador(a) da carteira de identidade nº ${venda.representante_rg||'___'}` +
        `, inscrito(a) no CPF nº ${venda.representante_cpf||'___.___.___-__'}` +
        `, residente e domiciliado(a) na ${endCompleto}.`;
    } else {
      compradorNome = venda.lead_nome || '___';
      const ecMap = {solteiro:'solteiro(a)',casado:'casado(a)',divorciado:'divorciado(a)',viuvo:'viúvo(a)',uniao_estavel:'em união estável'};
      const ec = ecMap[venda.estado_civil] || venda.estado_civil || '___';
      compradorQualificacao = `, ${ec}, ${venda.profissao||'___'}` +
        `, portador(a) da carteira de identidade nº ${venda.lead_rg||'___'}` +
        `, inscrito(a) no CPF nº ${venda.lead_cpf||'___.___.___-__'}` +
        (venda.nome_pai ? `, filho(a) de ${venda.nome_pai}${venda.nome_mae ? ' e '+venda.nome_mae : ''}` : '') +
        `, residente e domiciliado(a) na ${endCompleto}.`;
      representanteNome = '';
      representanteQualificacao = '';
    }

    // Condições de pagamento (ARRAS) a partir de entrada_parcelas
    let arrasDescricao = '___________________';
    let arrasVencimentos = '___________________';
    let parcelas = [];
    try { parcelas = venda.entrada_parcelas ? JSON.parse(venda.entrada_parcelas) : []; } catch(_) {}

    if (parcelas.length > 0) {
      const totalArras = parcelas.reduce((s,p) => s + (Number(p.valor)||0), 0);
      const valParcela = Number(parcelas[0]?.valor||0);
      const sufixoParcelas = parcelas.length === 1 ? 'prestação' : `${parcelas.length} prestações mensais e sucessivas`;
      arrasDescricao = `R$ ${fmtMoeda(totalArras)} a serem pagos em ${sufixoParcelas}, cada uma no valor de R$ ${fmtMoeda(valParcela)}, sendo que`;

      const fmtD = d => d ? new Date(d+'T12:00:00').toLocaleDateString('pt-BR') : '___/___/____';
      if (parcelas.length === 1) {
        arrasVencimentos = `com vencimento em ${fmtD(parcelas[0].data)},`;
      } else if (parcelas.length === 2) {
        arrasVencimentos = `a primeira prestação tem vencimento em ${fmtD(parcelas[0].data)} e a segunda em ${fmtD(parcelas[1].data)},`;
      } else {
        const ordens = ['primeira','segunda','terceira','quarta','quinta','sexta','sétima','oitava','nona','décima'];
        const vs = parcelas.map((p,i) => `a ${ordens[i]||i+1+'ª'} em ${fmtD(p.data)}`).join(', ');
        arrasVencimentos = vs + ',';
      }
    }

    // Saldo devedor — usa saldo_parcelas (novo formato) com encargos e forma
    let saldoParcelas = [];
    try { saldoParcelas = venda.saldo_parcelas ? JSON.parse(venda.saldo_parcelas) : []; } catch(_) {}

    let saldoValorInicio = '___________________';
    let saldoParcelasTexto = '___________________';
    let dadosBancarios = '___________________';

    if (saldoParcelas.length > 0) {
      const fmtD = d => d ? new Date(d+'T12:00:00').toLocaleDateString('pt-BR') : '___/___/____';
      const ordens = ['primeira','segunda','terceira','quarta','quinta','sexta','sétima','oitava','nona','décima'];

      // Valor inicial do saldo (primeira parcela ou soma)
      const primeiraSaldo = saldoParcelas[0];
      if (primeiraSaldo?.valor) {
        saldoValorInicio = `R$ ${fmtMoeda(primeiraSaldo.valor)} (${numExtenso(primeiraSaldo.valor)})`;
      }

      // Descrição completa de cada grupo de parcelas
      const linhas = saldoParcelas.map((p, i) => {
        const encargosPartes = [];
        if (p.correcao && p.correcao !== 'Sem Correção') encargosPartes.push(`correção pelo ${p.correcao}`);
        if (p.juros && p.juros !== 'Sem Juros') encargosPartes.push(`juros de ${p.juros}`);
        const encargosStr = encargosPartes.length > 0 ? ` com ${encargosPartes.join(' e ')}` : ' sem correção e sem juros';
        const formaStr = p.forma_pagamento ? ` — pagamento via ${p.forma_pagamento}` : '';
        const qtd = Number(p.qtd) || 1;
        const sufixo = qtd === 1 ? '1 parcela' : `${qtd} parcelas mensais e sucessivas`;
        return `${sufixo} de R$ ${fmtMoeda(p.valor || 0)} com vencimento a partir de ${fmtD(p.vencimento)} (${p.titulo || `Parcela ${i+1}`})${encargosStr}${formaStr}`;
      });
      saldoParcelasTexto = linhas.join('; ');

      // Forma de pagamento principal (da parcela de maior valor)
      const formas = saldoParcelas.map(p => p.forma_pagamento).filter(Boolean);
      const formaPrincipal = formas[0] || 'PIX';
      const pixExtraido = (venda.vendedora_qualificacao || '').match(/\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}/)?.[0] || '___________________';
      if (formaPrincipal === 'PIX') {
        dadosBancarios = `chave PIX ${pixExtraido}`;
      } else if (formaPrincipal === 'Boleto') {
        dadosBancarios = 'boleto bancário emitido pela VENDEDORA';
      } else if (formaPrincipal === 'Espécie') {
        dadosBancarios = 'pagamento em espécie';
      } else if (formaPrincipal === 'Financiamento Bancário') {
        dadosBancarios = 'financiamento bancário conforme condições da instituição financeira escolhida pelo(a) COMPRADOR(A)';
      }
    }

    // Valor total
    const valorTotal = fmtMoeda(venda.valor);
    const valorTotalExtenso = numExtenso(venda.valor);

    // Corretor
    const corretorNome = venda.corretor_nome || '___________________';
    const corretorComissao = venda.comissao_corretor_valor
      ? `R$ ${fmtMoeda(venda.comissao_corretor_valor)} (${numExtenso(venda.comissao_corretor_valor)})`
      : '___________________';

    // Vendedora — puxa do empreendimento, com fallback genérico
    const vendedoraNome = venda.vendedora_nome || '___________________';
    const vendedoraQual = venda.vendedora_qualificacao
      ? `, ${venda.vendedora_qualificacao}`
      : ', cadastrada sob o CNPJ n. ___, com sede na ___, neste ato representado pelo seu administrador ___';
    const vendedoraPix = venda.vendedora_qualificacao
      ? (venda.vendedora_qualificacao.match(/\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}/) || ['___'])[0]
      : '___';
    const cidadeAssinatura = venda.comarca || venda.emp_cidade || '___';

    const dados = {
      LOTE_RESUMO:               loteResumo,
      EMP_NOME:                  venda.emp_nome || '___________________',
      VENDEDORA_NOME:            vendedoraNome,
      VENDEDORA_QUALIFICACAO:    vendedoraQual,
      VENDEDORA_PIX:             vendedoraPix,
      CIDADE_ASSINATURA:         cidadeAssinatura,
      COMPRADOR_NOME:            compradorNome,
      COMPRADOR_QUALIFICACAO:    compradorQualificacao,
      REPRESENTANTE_NOME:        representanteNome,
      REPRESENTANTE_QUALIFICACAO: representanteQualificacao,
      LOTE_DESCRICAO:            loteDesc,
      VALOR_TOTAL:               valorTotal,
      VALOR_TOTAL_EXTENSO:       valorTotalExtenso,
      ARRAS_DESCRICAO:           arrasDescricao,
      ARRAS_VENCIMENTOS:         arrasVencimentos,
      SALDO_VALOR_INICIO:        saldoValorInicio,
      SALDO_PARCELAS:            saldoParcelasTexto,
      SALDO_COMPLEMENTO:         '___________________',
      SALDO_COMPLEMENTO_TABELA:  saldoParcelasTexto !== '___________________' ? `${saldoParcelasTexto} (ou através de ` : '___________________(ou através de depósito bancário, na conta ',
      DADOS_BANCARIOS:           dadosBancarios,
      INTERCALADAS_DESCRICAO:    '___________________',
      CORRETOR_NOME:             corretorNome,
      CORRETOR_COMISSAO:         corretorComissao,
      DATA_VENDA:                fmtDataExtenso(venda.data_venda),
    };

  const tplPath = path.join(__dirname, 'templates', 'template-loteamento.docx');
  const content = fs.readFileSync(tplPath, 'binary');
  const zip = new PizZip(content);
  const doc = new Docxtemplater(zip, { paragraphLoop: true, linebreaks: true });
  doc.render(dados);
  const buf = doc.getZip().generate({ type: 'nodebuffer' });
  const filename = `Contrato_${(compradorNome||'comprador').replace(/[^a-zA-Z0-9áéíóúÁÉÍÓÚãõÃÕçÇ ]/g,'_').trim().replace(/ /g,'_')}_${loteResumo.replace(/[^a-zA-Z0-9]/g,'_')}.docx`;
  return { buf, filename };
}

app.get("/api/vendas/:id/contrato-compra-venda", autenticar, (req, res) => {
  try {
    const { buf, filename } = gerarContratoLoteamentoBuf(req.params.id);
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
    res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`);
    res.send(buf);
  } catch(e) {
    console.error('[contrato-compra-venda]', e);
    err(res, 'Erro ao gerar contrato: ' + e.message);
  }
});

function gerarContratoVerticalBuf(vendaId) {
  const venda = db.prepare(`
    SELECT v.*, l.nome as lead_nome, l.cpf, l.rg, l.estado_civil, l.profissao,
      l.nome_pai, l.nome_mae, l.endereco as lead_endereco, l.numero as lead_numero,
      l.complemento as lead_complemento, l.bairro as lead_bairro, l.cep as lead_cep,
      l.cidade as lead_cidade, l.estado as lead_estado,
      l.pessoa_juridica, l.cnpj, l.razao_social,
      l.representante_nome, l.representante_cpf, l.representante_rg, l.representante_cargo,
      c.nome as corretor_nome, c.cpf as corretor_cpf, c.creci as corretor_creci,
      u.tipo as unidade_tipo, u.numero as unidade_num, u.area as unidade_area,
      u.quadra, u.lote, u.preco as unidade_preco,
      e.nome as emp_nome, e.endereco as emp_endereco, e.cidade as emp_cidade,
      e.estado as emp_estado, e.matricula_registro, e.incorporacao_protocolo,
      e.prazo_entrega_meses, e.inicio_obra_previsto, e.comarca, e.valor_cub,
      e.vendedora_nome, e.vendedora_qualificacao, e.patrimonio_afetacao
    FROM vendas v
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN corretores c ON c.id = v.corretor_id
    LEFT JOIN unidades u ON u.id = v.unidade_id
    LEFT JOIN empreendimentos e ON e.id = v.empreendimento_id
    WHERE v.id=?`).get(parseInt(vendaId));

  if (!venda) throw new Error('Venda não encontrada');

    const lead = venda;
    const isPJ = !!lead.pessoa_juridica;

    // Qualificação do comprador
    const _endVertical = (end, num, comp, bairro, cidade, estado, cep) => {
      const p = [end];
      if (num) p.push('nº ' + num);
      if (comp) p.push(comp);
      if (bairro) p.push(bairro);
      p.push((cidade || '') + '/' + (estado || 'SC'));
      if (cep) p.push('CEP ' + cep);
      return p.filter(Boolean).join(', ');
    };
    let compradorQual = '';
    if (isPJ) {
      const sedePJ = _endVertical(lead.lead_endereco, lead.lead_numero, lead.lead_complemento, lead.lead_bairro, lead.lead_cidade, lead.lead_estado, lead.lead_cep);
      compradorQual = `${lead.razao_social || '___'}, pessoa jurídica de direito privado, inscrita no CNPJ sob nº ${lead.cnpj || '___'}`;
      if (lead.inscricao_estadual) compradorQual += `, Inscrição Estadual ${lead.inscricao_estadual}`;
      compradorQual += `, com sede na ${sedePJ || '___'}`;
      if (lead.representante_nome) {
        compradorQual += `, neste ato representada pelo seu ${lead.representante_cargo || 'representante legal'} ${lead.representante_nome}`;
        compradorQual += `, portador(a) do RG nº ${lead.representante_rg || '___'}, inscrito(a) no CPF nº ${lead.representante_cpf || '___'}`;
      }
    } else {
      compradorQual = `${lead.lead_nome || '___'}`;
      if (lead.estado_civil) compradorQual += `, ${lead.estado_civil}`;
      if (lead.profissao) compradorQual += `, ${lead.profissao}`;
      compradorQual += `, portador(a) do CPF nº ${lead.cpf || '___'}, RG nº ${lead.rg || '___'}`;
      if (lead.nome_pai || lead.nome_mae) compradorQual += `, filho(a) de ${lead.nome_pai || '___'}${lead.nome_mae ? ' e ' + lead.nome_mae : ''}`;
      if (lead.lead_endereco) compradorQual += `, residente e domiciliado(a) na ${_endVertical(lead.lead_endereco, lead.lead_numero, lead.lead_complemento, lead.lead_bairro, lead.lead_cidade, lead.lead_estado, lead.lead_cep)}`;
    }

    // Vagas de garagem
    const vagas = db.prepare("SELECT * FROM vagas_garagem WHERE venda_id=?").all(venda.id);
    let vagasStr = '';
    if (vagas && vagas.length > 0) {
      vagasStr = vagas.map(v => `Vaga nº ${v.numero}${v.pavimento ? ' ('+v.pavimento+')' : ''}`).join(', ');
    } else {
      vagasStr = '___________________';
    }

    // Valor total
    const valorTotal = venda.valor_total || venda.unidade_preco || 0;
    const valorTotalFmt = fmtMoeda(valorTotal);
    const valorTotalExtenso = numExtenso(valorTotal);

    // CUB value
    const cubVal = venda.valor_cub;
    const cubStr = cubVal ? Number(cubVal).toLocaleString('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 4 }) + ' CUB/SC' : '_____ CUB/SC';

    // Pagamentos (parcelas de entrada)
    // Monta tabela de pagamentos a partir de saldo_parcelas (todas as linhas)
    // Fallback: entrada_parcelas antigas para compatibilidade
    let todasParcelas = [];
    if (venda.saldo_parcelas) {
      try { todasParcelas = JSON.parse(venda.saldo_parcelas); } catch(_) {}
    }
    if (todasParcelas.length === 0 && venda.entrada_parcelas) {
      try {
        const ep = JSON.parse(venda.entrada_parcelas);
        todasParcelas = ep.map((p, i) => ({
          titulo: `Entrada ${i + 1}`,
          vencimento: p.data || null,
          qtd: 1,
          valor: p.valor || 0
        }));
      } catch(_) {}
    }
    const letters = ['A','B','C','D','E','F'];
    const pagtoRows = todasParcelas.slice(0, 6).map((p, i) => {
      // Monta string de encargos: correção + juros + forma de pagamento
      const partes = [];
      if (p.correcao && p.correcao !== 'Sem Correção') partes.push(p.correcao);
      if (p.juros && p.juros !== 'Sem Juros') partes.push(`juros ${p.juros}`);
      if (p.forma_pagamento) partes.push(p.forma_pagamento);
      const encargos = partes.length > 0 ? partes.join(' · ') : 'Sem encargos';
      return {
        letter: letters[i],
        titulo: p.titulo || `Parcela ${i + 1}`,
        vencimento: p.vencimento ? new Date(p.vencimento + 'T12:00:00').toLocaleDateString('pt-BR') : '___',
        qtd: String(p.qtd || 1),
        valor: p.valor ? `R$ ${fmtMoeda(p.valor)}` : '___',
        encargos,
      };
    });
    while (pagtoRows.length < 6) {
      const i = pagtoRows.length;
      pagtoRows.push({ letter: letters[i], titulo: '___', vencimento: '___', qtd: '___', valor: '___', encargos: '___' });
    }

    // Corretor
    let corretorIdent = '___________________';
    let corretorComissao = '___________________';
    if (venda.corretor_nome) {
      corretorIdent = venda.corretor_nome;
      if (venda.corretor_creci) corretorIdent += `, CRECI ${venda.corretor_creci}`;
      if (venda.corretor_cpf) corretorIdent += `, CPF ${venda.corretor_cpf}`;
    }
    if (venda.comissao_valor) {
      corretorComissao = `R$ ${fmtMoeda(venda.comissao_valor)} (${numExtenso(venda.comissao_valor)})`;
    }

    // Prazo entrega
    const prazoMeses = venda.prazo_entrega_meses || '___';
    const prazoExtenso = prazoMeses && prazoMeses !== '___' ? numExtenso(Number(prazoMeses)).replace(' reais','') : '___';
    const inicioObra = venda.inicio_obra_previsto || '___________________';
    const comarca = venda.comarca || venda.emp_cidade || '___';
    const dataAssinatura = fmtDataExtenso(venda.data_venda);
    const cidadeAssinatura = comarca;

    // Vendedora
    const vendedoraNome = venda.vendedora_nome || '___________________';
    const vendedoraQual = venda.vendedora_qualificacao || '___________________';

    // Unidade
    const unidadeTipo = venda.unidade_tipo || 'Apartamento';
    const unidadeNum = venda.unidade_num || '___';
    const unidadeArea = venda.unidade_area || '___';

    const empNome = venda.emp_nome || '___________________';
    const empEnd = [venda.emp_endereco, venda.emp_cidade, venda.emp_estado].filter(Boolean).join(', ');
    const empMatricula = venda.matricula_registro || '___________________';
    const empIncorporacao = venda.incorporacao_protocolo || '___________________';

    // Patrimônio de afetação: textos dinâmicos por cláusula
    const afetacao = !!venda.patrimonio_afetacao;
    const afetacaoRegimeClausula = afetacao
      ? ', em regime de patrimônio de afetação,'
      : ',';
    const afetacaoItem10 = afetacao
      ? '10.1. O adquirente declara-se expressamente ciente de que o empreendimento objeto deste contrato está submetido ao Regime de Patrimônio de Afetação, conforme faculta o Art. 31-A da Lei nº 4.591/64. A adoção deste regime visa garantir a consecução da obra e a entrega das unidades, segregando os ativos do empreendimento do patrimônio geral da Incorporadora.\n10.2. Em razão dessa segregação e do compromisso com a coletividade dos adquirentes, a saúde financeira da obra deve ser preservada. Por este motivo, em caso de resolução contratual por inadimplemento do(a) COMPRADOR(A), aplicam-se as penalidades previstas no Art. 67-A, § 5º da Lei nº 4.591/64 (incluído pela Lei nº 13.786/18), cujo detalhamento segue descrito na Cláusula 13 das condições gerais.'
      : '10.1. O empreendimento objeto deste contrato não está submetido ao Regime de Patrimônio de Afetação, nos termos da Lei nº 4.591/64. Em caso de resolução contratual por inadimplemento do(a) COMPRADOR(A), aplicam-se as penalidades previstas no Art. 67-A da Lei nº 4.591/64 (incluído pela Lei nº 13.786/18), cujo detalhamento segue descrito na Cláusula 13 das condições gerais.';
    const afetacaoMultaTexto = afetacao
      ? 'a) cláusula penal compensatória equivalente a 50% (cinquenta por cento) do valor total pago, nos termos do artigo 67-A, II c/c § 5º, da Lei n. 4.591/64, considerando que o empreendimento é submetido ao regime do patrimônio de afetação, previsto nos arts. 31-A a 31-F da citada lei;'
      : 'a) cláusula penal compensatória equivalente a 25% (vinte e cinco por cento) do valor total pago, nos termos do artigo 67-A, II, da Lei n. 4.591/64;';
    const afetacaoRestituicaoTexto = afetacao
      ? '13.3. Eventual saldo favorável ao(à) COMPRADOR(A) será restituído em até 12 (doze) parcelas mensais, sendo a primeira paga no prazo de até 30 (trinta) dias contados da expedição do "Habite-se" ou documento equivalente expedido pelo órgão público municipal competente, considerando a adoção do regime do patrimônio de afetação, nos termos do artigo 67-A, § 5º, da Lei nº 4.591/64.'
      : '13.3. Eventual saldo favorável ao(à) COMPRADOR(A) será restituído no prazo de até 180 (cento e oitenta) dias corridos, contados da data da resolução contratual, nos termos do artigo 67-A, § 2º, da Lei nº 4.591/64.';

  const templatePath = path.join(__dirname, 'templates', 'template-vertical.docx');
  const content = fs.readFileSync(templatePath, 'binary');
  const zip = new PizZip(content);
  const doct = new Docxtemplater(zip, { paragraphLoop: true, linebreaks: true });

  const data = {
      VENDEDORA_NOME: vendedoraNome,
      VENDEDORA_QUALIFICACAO: vendedoraQual,
      COMPRADOR_QUALIFICACAO: compradorQual,
      EMP_NOME: empNome,
      EMP_ENDERECO: empEnd || '___________________',
      EMP_MATRICULA: empMatricula,
      EMP_COMARCA: comarca,
      EMP_INCORPORACAO: empIncorporacao,
      UNIDADE_TIPO: unidadeTipo,
      UNIDADE_NUM: String(unidadeNum),
      UNIDADE_AREA: String(unidadeArea),
      VAGAS_GARAGEM: vagasStr,
      VALOR_TOTAL: valorTotalFmt,
      VALOR_TOTAL_EXTENSO: valorTotalExtenso,
      VALOR_CUB: cubStr,
      PAGTO_A_TITULO: pagtoRows[0].titulo, PAGTO_A_VENCIMENTO: pagtoRows[0].vencimento, PAGTO_A_QTD: pagtoRows[0].qtd, PAGTO_A_VALOR: pagtoRows[0].valor, PAGTO_A_ENCARGOS: pagtoRows[0].encargos,
      PAGTO_B_TITULO: pagtoRows[1].titulo, PAGTO_B_VENCIMENTO: pagtoRows[1].vencimento, PAGTO_B_QTD: pagtoRows[1].qtd, PAGTO_B_VALOR: pagtoRows[1].valor, PAGTO_B_ENCARGOS: pagtoRows[1].encargos,
      PAGTO_C_TITULO: pagtoRows[2].titulo, PAGTO_C_VENCIMENTO: pagtoRows[2].vencimento, PAGTO_C_QTD: pagtoRows[2].qtd, PAGTO_C_VALOR: pagtoRows[2].valor, PAGTO_C_ENCARGOS: pagtoRows[2].encargos,
      PAGTO_D_TITULO: pagtoRows[3].titulo, PAGTO_D_VENCIMENTO: pagtoRows[3].vencimento, PAGTO_D_QTD: pagtoRows[3].qtd, PAGTO_D_VALOR: pagtoRows[3].valor, PAGTO_D_ENCARGOS: pagtoRows[3].encargos,
      PAGTO_E_TITULO: pagtoRows[4].titulo, PAGTO_E_VENCIMENTO: pagtoRows[4].vencimento, PAGTO_E_QTD: pagtoRows[4].qtd, PAGTO_E_VALOR: pagtoRows[4].valor, PAGTO_E_ENCARGOS: pagtoRows[4].encargos,
      PAGTO_F_TITULO: pagtoRows[5].titulo, PAGTO_F_VENCIMENTO: pagtoRows[5].vencimento, PAGTO_F_QTD: pagtoRows[5].qtd, PAGTO_F_VALOR: pagtoRows[5].valor, PAGTO_F_ENCARGOS: pagtoRows[5].encargos,
      PAGTO_CORRECAO: 'CUB/SC',
      PAGTO_OBSERVACOES: '___________________',
      CORRETOR_IDENTIFICACAO: corretorIdent,
      CORRETOR_COMISSAO: corretorComissao,
      PRAZO_ENTREGA_MESES: String(prazoMeses),
      PRAZO_ENTREGA_EXTENSO: prazoExtenso,
      INICIO_OBRA_PREVISTO: inicioObra,
      CIDADE_ASSINATURA: cidadeAssinatura,
      DATA_ASSINATURA: dataAssinatura,
      COMPRADOR_ASSINATURA_1: lead.lead_nome || lead.razao_social || '___________________',
      COMPRADOR_ASSINATURA_2: '___________________',
      AFETACAO_REGIME_CLAUSULA: afetacaoRegimeClausula,
      AFETACAO_ITEM10: afetacaoItem10,
      AFETACAO_MULTA_TEXTO: afetacaoMultaTexto,
      AFETACAO_RESTITUICAO_TEXTO: afetacaoRestituicaoTexto,
    };

  doct.render(data);
  const buf = doct.getZip().generate({ type: 'nodebuffer', compression: 'DEFLATE' });
  const compNome = (lead.lead_nome || lead.razao_social || 'comprador').replace(/[^a-zA-Z0-9À-ɏ]/g, '-').toLowerCase();
  const filename = `contrato-vertical-${unidadeTipo.toLowerCase()}-${unidadeNum}-${compNome}.docx`;
  return { buf, filename };
}

// Contrato de Compra e Venda - empreendimentos verticais (Oslo/apartamentos)
app.get("/api/vendas/:id/contrato-vertical", autenticar, (req, res) => {
  try {
    const { buf, filename } = gerarContratoVerticalBuf(req.params.id);
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
    res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`);
    res.send(buf);
  } catch(e) {
    console.error('[contrato-vertical]', e);
    err(res, 'Erro ao gerar contrato: ' + e.message);
  }
});

// ─── CONTRATO GOLDEN NORTH ──────────────────────────────────────────────────

function gerarContratoGoldenNorthBuf(vendaId, extra = {}) {
  const venda = db.prepare(`
    SELECT v.*, v.valor as valor_total,
      l.nome as lead_nome, l.cpf as lead_cpf, l.rg as lead_rg,
      l.estado_civil, l.profissao, l.nome_pai, l.nome_mae,
      l.endereco as lead_endereco, l.numero as lead_numero,
      l.complemento as lead_complemento, l.bairro as lead_bairro, l.cep as lead_cep,
      l.cidade as lead_cidade, l.estado as lead_estado,
      l.pessoa_juridica, l.cnpj, l.razao_social, l.inscricao_estadual,
      l.representante_nome, l.representante_cpf, l.representante_rg, l.representante_cargo,
      c.nome as corretor_nome, c.creci as corretor_creci,
      u.lote as unidade_lote, u.quadra as unidade_quadra, u.area_m2 as unidade_area,
      e.nome as emp_nome
    FROM vendas v
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN corretores c ON c.id = v.corretor_id
    LEFT JOIN unidades u ON u.id = v.unidade_id
    LEFT JOIN empreendimentos e ON e.id = v.empreendimento_id
    WHERE v.id=?`).get(parseInt(vendaId));

  if (!venda) throw new Error('Venda não encontrada');

  const isPJ = !!venda.pessoa_juridica;
  let compradorQual = '';
  if (isPJ) {
    const sedeGN = [venda.lead_endereco, venda.lead_numero, venda.lead_complemento, venda.lead_bairro, venda.lead_cidade, venda.lead_estado].filter(Boolean).join(', ');
    compradorQual = `${venda.razao_social || '___'}, pessoa jurídica de direito privado, CNPJ nº ${venda.cnpj || '___'}`;
    if (venda.inscricao_estadual) compradorQual += `, Inscrição Estadual ${venda.inscricao_estadual}`;
    if (sedeGN) compradorQual += `, com sede na ${sedeGN}`;
    if (venda.representante_nome) {
      compradorQual += `, representada pelo seu ${venda.representante_cargo || 'representante legal'} ${venda.representante_nome}`;
      compradorQual += `, RG nº ${venda.representante_rg || '___'}, CPF nº ${venda.representante_cpf || '___'}`;
    }
  } else {
    compradorQual = `${venda.lead_nome || '___'}`;
    if (venda.estado_civil) compradorQual += `, ${venda.estado_civil}`;
    if (venda.profissao) compradorQual += `, ${venda.profissao}`;
    compradorQual += `, inscrito(a) no CPF sob o n. ${venda.lead_cpf || '___'}, RG n. ${venda.lead_rg || '___'}`;
    if (venda.nome_pai || venda.nome_mae) compradorQual += `, filho(a) de ${venda.nome_pai || '___'}${venda.nome_mae ? ' e ' + venda.nome_mae : ''}`;
    const endParts = [venda.lead_endereco, venda.lead_numero, venda.lead_complemento, venda.lead_bairro, venda.lead_cidade, venda.lead_estado].filter(Boolean);
    if (endParts.length) compradorQual += `, residente e domiciliado(a) em ${endParts.join(', ')}`;
  }

  const valor = venda.valor_total || 0;
  const precoTotal = `R$ ${fmtMoeda(valor)} (${numExtenso(valor)})`;

  // Payment info from saldo_parcelas
  let parcelas = [];
  try { parcelas = venda.saldo_parcelas ? JSON.parse(venda.saldo_parcelas) : []; } catch(_) {}

  const entradaPct = extra.entrada_percentual || (parcelas[0] ? '___' : '___');
  const entradaValorNum = extra.entrada_valor_num || (parcelas[0] && parcelas[0].valor ? parcelas[0].valor : 0);
  const entradaValorStr = extra.entrada_valor || (entradaValorNum ? `R$ ${fmtMoeda(entradaValorNum)} (${numExtenso(entradaValorNum)})` : '___');

  const formaEntrada = extra.forma_entrada || (parcelas[0] ? `À vista` : '___');
  const formaPagamento = extra.forma_pagamento || (parcelas.length
    ? parcelas.map(p => `${p.titulo || 'Parcela'}: ${p.qtd || 1}x de R$ ${fmtMoeda(p.valor)} – venc. ${p.vencimento || '___'}`).join('; ')
    : '___');

  const jurosInfo = extra.juros_info || 'Não haverá a aplicação de juros, salvo nos casos das penalidades previstas neste instrumento';
  const sistemaAmortizacao = extra.sistema_amortizacao || 'Não se aplica';

  let corretorBeneficiario = '___________________';
  if (venda.corretor_nome) {
    corretorBeneficiario = venda.corretor_nome;
    if (venda.corretor_creci) corretorBeneficiario += `, CRECI ${venda.corretor_creci}`;
  }

  const unidadeDescricao = extra.unidade_descricao || [
    venda.unidade_lote || '___',
    venda.unidade_quadra ? `Quadra ${venda.unidade_quadra}` : null,
    venda.unidade_area ? `área privativa de ${venda.unidade_area}m²` : null
  ].filter(Boolean).join(', ');

  const hoje = new Date();
  const dataContrato = extra.data_contrato || hoje.toLocaleDateString('pt-BR', { day: 'numeric', month: 'long', year: 'numeric' });
  const veiculo = extra.veiculo_entrega || '___/___/______';

  const comprador1Nome = venda.lead_nome || venda.razao_social || '___________________';
  const comprador1Cpf = `${isPJ ? 'CNPJ' : 'CPF'} n. ${venda.lead_cpf || venda.cnpj || '___'}`;

  const templatePath = path.join(__dirname, 'templates', 'contrato_golden_north_template.docx');
  const content = fs.readFileSync(templatePath, 'binary');
  const zip = new PizZip(content);
  const doct = new Docxtemplater(zip, { paragraphLoop: true, linebreaks: true });

  doct.render({
    comprador_qualificacao: compradorQual,
    unidade_descricao: unidadeDescricao,
    preco_total: precoTotal,
    entrada_valor: entradaValorStr,
    entrada_percentual: String(entradaPct),
    forma_entrada: formaEntrada,
    forma_pagamento: formaPagamento,
    juros_info: jurosInfo,
    sistema_amortizacao: sistemaAmortizacao,
    corretor_beneficiario: corretorBeneficiario,
    veiculo_entrega: veiculo,
    data_contrato: dataContrato,
    comprador1_nome: comprador1Nome,
    comprador1_cpf: comprador1Cpf,
    comprador2_nome: extra.comprador2_nome || '___________________',
    comprador2_cpf: extra.comprador2_cpf || '___________________',
    comprador3_nome: extra.comprador3_nome || '___________________',
    comprador3_cpf: extra.comprador3_cpf || '___________________',
  });

  const buf = doct.getZip().generate({ type: 'nodebuffer', compression: 'DEFLATE' });
  const nomeArq = (comprador1Nome).replace(/[^a-zA-Z0-9À-ɏ ]/g, '').replace(/\s+/g, '-').toLowerCase();
  const filename = `contrato-golden-north-${nomeArq}.docx`;
  return { buf, filename };
}

app.post("/api/vendas/:id/contrato-golden-north", autenticar, (req, res) => {
  try {
    const { buf, filename } = gerarContratoGoldenNorthBuf(req.params.id, req.body || {});
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
    res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`);
    res.send(buf);
  } catch(e) {
    console.error('[contrato-golden-north]', e);
    err(res, 'Erro ao gerar contrato: ' + e.message);
  }
});

// ─── UTILITÁRIOS POR EXTENSO – PORTUGUÊS BR ──────────────────────────────────

const _PEX_UN = ['zero','um','dois','três','quatro','cinco','seis','sete','oito','nove',
  'dez','onze','doze','treze','quatorze','quinze','dezesseis','dezessete','dezoito','dezenove'];
const _PEX_DZ = ['','','vinte','trinta','quarenta','cinquenta','sessenta','setenta','oitenta','noventa'];
const _PEX_CT = ['','cem','duzentos','trezentos','quatrocentos','quinhentos','seiscentos',
  'setecentos','oitocentos','novecentos'];

function _numExt(n) {
  n = Math.abs(Math.floor(n));
  if (n === 0) return 'zero';
  let r = '';
  if (n >= 1000000) {
    const m = Math.floor(n / 1000000); n %= 1000000;
    r += _numExt(m) + (m === 1 ? ' milhão' : ' milhões') + (n > 0 ? ' e ' : '');
  }
  if (n >= 1000) {
    const k = Math.floor(n / 1000); n %= 1000;
    r += _numExt(k) + ' mil' + (n > 0 ? ', ' : '');
  }
  if (n >= 100) {
    const c = Math.floor(n / 100); n %= 100;
    // "cem" só quando exatamente 100; senão "cento", "duzentos", etc.
    r += (n === 0 && c === 1 ? 'cem' : c === 1 ? 'cento' : _PEX_CT[c]) + (n > 0 ? ' e ' : '');
  }
  if (n >= 20) { const d = Math.floor(n / 10); n %= 10; r += _PEX_DZ[d] + (n > 0 ? ' e ' : ''); }
  if (n > 0) r += _PEX_UN[n];
  return r;
}

function _realExt(v) {
  const tot = Math.round(Math.abs(v) * 100);
  const reais = Math.floor(tot / 100);
  const cts = tot % 100;
  let r = _numExt(reais) + (reais === 1 ? ' real' : ' reais');
  if (cts > 0) r += ' e ' + _numExt(cts) + (cts === 1 ? ' centavo' : ' centavos');
  return r;
}

function _cubExt(v, dec = 4) {
  const ip = Math.floor(v);
  const dp = Math.round((v - ip) * Math.pow(10, dec));
  return _numExt(ip) + ' vírgula ' + _numExt(dp);
}

const _MESES_PT = ['janeiro','fevereiro','março','abril','maio','junho',
  'julho','agosto','setembro','outubro','novembro','dezembro'];

function _dataExt(iso) {
  if (!iso) return '___';
  const d = new Date(iso + 'T12:00:00');
  return `${d.getDate()} de ${_MESES_PT[d.getMonth()]} de ${d.getFullYear()}`;
}

function _mesAnoAtual() {
  const n = new Date();
  return `${_MESES_PT[n.getMonth()]} de ${n.getFullYear()}`;
}

function _fBRL(v) {
  return 'R$ ' + Number(v).toLocaleString('pt-BR', {minimumFractionDigits:2, maximumFractionDigits:2});
}

function _fCub(v, dec = 4) {
  return Number(v).toLocaleString('pt-BR', {minimumFractionDigits:dec, maximumFractionDigits:dec});
}

function _gerarTextoParcela(p, cubRef, mesRef, etiqueta) {
  const qtd = parseInt(p.qtd) || 1;
  const valUnit = parseFloat(p.valor) || 0;
  if (!valUnit) return null;
  const valTotal = valUnit * qtd;
  const forma = (p.forma_pagamento || 'boleto bancário').toLowerCase();
  const prefix = etiqueta ? etiqueta + ' ' : '';

  if (cubRef && p.correcao === 'CUB/SC') {
    const cubTotal = valTotal / cubRef;
    const cubUnit  = valUnit  / cubRef;
    const cubTotalFmt = _fCub(cubTotal);
    const cubUnitFmt  = _fCub(cubUnit);

    if (qtd === 1) {
      return `${prefix}${_fBRL(valUnit)} (${_realExt(valUnit)}), equivalente a ${cubUnitFmt} (${_cubExt(cubUnit)}) CUBs/SC, conforme o Custo Unitário Básico da Construção Civil de Santa Catarina – padrão residencial médio – divulgado pelo SINDUSCON/SC, referente ao mês de ${mesRef}, no valor de ${_fBRL(cubRef)} (${_realExt(cubRef)}) por metro quadrado${p.vencimento ? `, com vencimento em ${_dataExt(p.vencimento)}` : ''}, através de ${forma}, a ser reajustado pela variação do CUB/SC (padrão residencial médio), divulgado pelo SINDUSCON/SC, tomando-se como índice-base o do mês de ${mesRef}.`;
    } else {
      return `${prefix}${_fBRL(valTotal)} (${_realExt(valTotal)}), equivalente a ${cubTotalFmt} (${_cubExt(cubTotal)}) CUBs/SC, conforme o Custo Unitário Básico da Construção Civil de Santa Catarina – padrão residencial médio – divulgado pelo SINDUSCON/SC, referente ao mês de ${mesRef}, no valor de ${_fBRL(cubRef)} (${_realExt(cubRef)}) por metro quadrado, parcelado em ${qtd} (${_numExt(qtd)}) parcelas mensais e sucessivas, no valor de ${_fBRL(valUnit)} (${_realExt(valUnit)}) cada uma, equivalente a ${cubUnitFmt} (${_cubExt(cubUnit)}) CUBs/SC, com vencimento a partir de ${p.vencimento ? _dataExt(p.vencimento) : '___'}, através de ${forma}, sendo a primeira parcela devida no prazo estabelecido nesta cláusula e as demais no mesmo dia de cada mês subsequente, até a quitação total da obrigação. As parcelas serão reajustadas mensalmente pela variação do CUB/SC (padrão residencial médio), divulgado pelo SINDUSCON/SC, tomando-se como índice-base o do mês de ${mesRef}, de modo que o valor de cada parcela corresponderá, na data do respectivo vencimento, à quantidade de CUBs acima estabelecida.`;
    }
  } else {
    // parcela sem CUB: texto simples
    const dataStr = p.vencimento ? `, com vencimento em ${_dataExt(p.vencimento)}` : '';
    const corrStr = p.correcao && p.correcao !== 'Sem Correção' ? `, corrigido pelo ${p.correcao}` : '';
    if (qtd === 1) {
      return `${prefix}${_fBRL(valUnit)} (${_realExt(valUnit)})${dataStr}, através de ${forma}${corrStr}.`;
    } else {
      return `${prefix}${_fBRL(valTotal)} (${_realExt(valTotal)}), dividido em ${qtd} (${_numExt(qtd)}) parcelas de ${_fBRL(valUnit)} (${_realExt(valUnit)}) cada uma${dataStr}, através de ${forma}${corrStr}.`;
    }
  }
}

// ─── CUB/SC CONFIGURAÇÃO ────────────────────────────────────────────────────

app.get("/api/config/cub-sc", autenticar, (req, res) => {
  const row = db.prepare("SELECT valor, atualizado_em FROM configuracoes WHERE chave = 'cub_sc'").get();
  ok(res, { valor: row ? parseFloat(row.valor) : null, atualizado_em: row?.atualizado_em || null });
});

app.put("/api/config/cub-sc", autenticar, (req, res) => {
  const { valor } = req.body;
  const v = parseFloat(valor);
  if (!v || isNaN(v) || v <= 0) return err(res, 'Valor CUB inválido');
  const agora = new Date().toISOString();
  db.prepare("INSERT OR REPLACE INTO configuracoes (chave, valor, atualizado_em) VALUES ('cub_sc', ?, ?)").run(String(v), agora);
  ok(res, { valor: v, atualizado_em: agora });
});

// Gera texto descritivo da forma de pagamento via IA
app.post("/api/vendas/:id/gerar-forma-pagamento", autenticar, async (req, res) => {
  const venda = db.prepare(`
    SELECT v.*, l.nome as lead_nome, e.nome as emp_nome, e.valor_cub
    FROM vendas v
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN empreendimentos e ON e.id = v.empreendimento_id
    WHERE v.id=?
  `).get(req.params.id);
  if (!venda) return err(res, 'Venda não encontrada');

  const cubRef = venda.valor_cub ? parseFloat(venda.valor_cub) : null;
  const mesRef = _mesAnoAtual();

  let saldoParcelas = [];
  try { saldoParcelas = venda.saldo_parcelas ? JSON.parse(venda.saldo_parcelas) : []; } catch(_) {}
  let entradaParcelas = [];
  try { entradaParcelas = venda.entrada_parcelas ? JSON.parse(venda.entrada_parcelas) : []; } catch(_) {}
  let permuta = [];
  try { permuta = venda.permuta ? JSON.parse(venda.permuta) : []; } catch(_) {}

  // Processa cada item em ordem: CUB → programático, demais → IA
  const letras = ['a','b','c','d','e','f','g','h','i','j','k','l','m'];
  let idxLetra = 0;
  const totalItens = saldoParcelas.filter(p => parseFloat(p.valor) > 0).length + permuta.length;

  const itensProgramaticos = [];
  const itensParaIA = [];

  saldoParcelas.forEach(p => {
    if (!parseFloat(p.valor)) return;
    const etiqueta = totalItens > 1 ? letras[idxLetra++] + ')' : (idxLetra++, '');
    if (cubRef && p.correcao === 'CUB/SC') {
      const t = _gerarTextoParcela(p, cubRef, mesRef, etiqueta);
      if (t) itensProgramaticos.push(t);
    } else {
      itensParaIA.push({ tipo: 'parcela', dados: p, etiqueta });
    }
  });

  permuta.forEach(pm => {
    if (!pm.descricao && !pm.valor) return;
    const etiqueta = totalItens > 1 ? letras[idxLetra++] + ')' : (idxLetra++, '');
    itensParaIA.push({ tipo: 'permuta', dados: pm, etiqueta });
  });

  // Se não tem itens para IA, retorna só os programáticos
  if (itensParaIA.length === 0) {
    if (itensProgramaticos.length === 0) return err(res, 'Nenhuma parcela com valor cadastrada');
    return ok(res, { texto: itensProgramaticos.join('\n\n') });
  }

  // Monta contexto para a IA (apenas itens não-CUB)
  if (!process.env.ANTHROPIC_API_KEY) {
    // Sem API key: retorna só os programáticos
    return ok(res, { texto: itensProgramaticos.join('\n\n') || 'Sem itens' });
  }

  const fmtVal = n => Number(n||0).toLocaleString('pt-BR', {style:'currency', currency:'BRL', minimumFractionDigits:2});
  let ctx = '';

  entradaParcelas.forEach((p, i) => {
    const dt = p.data ? new Date(p.data + 'T12:00:00').toLocaleDateString('pt-BR') : 'sem data';
    ctx += `Entrada ${i+1}: ${fmtVal(p.valor)} em ${dt}\n`;
  });

  itensParaIA.forEach(item => {
    if (item.tipo === 'parcela') {
      const p = item.dados;
      const qtdN = parseInt(p.qtd) || 1;
      const dt = p.vencimento ? new Date(p.vencimento + 'T12:00:00').toLocaleDateString('pt-BR') : '';
      ctx += `${item.etiqueta || '-'} ${p.titulo || 'Parcela'}: ${qtdN > 1 ? qtdN + 'x ' : ''}${fmtVal(p.valor)}${dt ? `, venc. ${dt}` : ''}${p.forma_pagamento ? `, ${p.forma_pagamento}` : ''}${p.correcao && p.correcao !== 'Sem Correção' ? `, corrigido pelo ${p.correcao}` : ''}${p.juros ? `, juros ${p.juros}` : ''}\n`;
    } else {
      const pm = item.dados;
      ctx += `${item.etiqueta || '-'} Permuta (${pm.tipo}): ${pm.descricao || ''}${pm.valor ? `, avaliado em ${fmtVal(pm.valor)}` : ''}\n`;
    }
  });

  const multi = itensParaIA.length > 1;
  const prompt = `Você é assistente jurídico imobiliário brasileiro. Com base nos dados abaixo, redija ${multi ? 'um parágrafo por item (iniciando pela etiqueta de letra correspondente)' : 'um parágrafo'} descrevendo as condições de pagamento para inserção em contrato de compra e venda. Use linguagem jurídica formal. Não use títulos nem markdown — apenas texto corrido. Para permuta, descreva o bem e mencione que é dado em dação em pagamento. Para cheques, especifique condição de entrega se informada.

${ctx}

Redija apenas o(s) texto(s) das cláusulas, sem introdução nem rodapé.`;

  try {
    const resposta = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
      body: JSON.stringify({ model: 'claude-haiku-4-5-20251001', max_tokens: 800, messages: [{ role: 'user', content: prompt }] })
    });
    const json = await resposta.json();
    if (!resposta.ok) return err(res, json.error?.message || 'Erro na API Claude');
    const textoIA = json.content?.[0]?.text?.trim() || '';
    const partes = [...itensProgramaticos, textoIA].filter(Boolean);
    ok(res, { texto: partes.join('\n\n') });
  } catch(e) {
    console.error('[gerar-forma-pagamento]', e.message);
    err(res, 'Erro ao gerar texto: ' + e.message);
  }
});

// Atualiza status de uma unidade (disponivel / reservado / vendido / indisponivel)
app.post("/api/empreendimentos/:id/unidades", (req, res) => {
  const empId = parseInt(req.params.id);
  const emp = db.prepare("SELECT tipo FROM empreendimentos WHERE id=?").get(empId);
  if (!emp) return err(res, "Empreendimento não encontrado", 404);
  const { quadra, lote, lote_fim, area_m2, preco } = req.body;
  if (!lote && lote !== 0) return err(res, "Lote/unidade obrigatório");
  const insert = db.prepare("INSERT INTO unidades (empreendimento_id,quadra,lote,area_m2,preco,status) VALUES (?,?,?,?,?,?)");
  let inseridas = 0;
  const loteInicio = parseInt(lote);
  const loteFim = lote_fim !== undefined && lote_fim !== '' ? parseInt(lote_fim) : NaN;
  if (!isNaN(loteFim) && !isNaN(loteInicio) && lote_fim !== '') {
    if (loteInicio > loteFim) return err(res, "Lote inicial maior que lote final");
    if (loteFim - loteInicio > 999) return err(res, "Intervalo máximo de 1000 unidades por vez");
    db.transaction(() => {
      for (let i = loteInicio; i <= loteFim; i++) {
        insert.run(empId, quadra || null, String(i), parseFloat(area_m2) || null, parseFloat(preco) || null, 'disponivel');
        inseridas++;
      }
    })();
  } else {
    insert.run(empId, quadra || null, String(lote).trim(), parseFloat(area_m2) || null, parseFloat(preco) || null, 'disponivel');
    inseridas = 1;
  }
  const stats = db.prepare("SELECT COUNT(*) as total, COALESCE(SUM(preco),0) as vgv FROM unidades WHERE empreendimento_id=?").get(empId);
  db.prepare("UPDATE empreendimentos SET num_unidades=?, vgv_estimado=? WHERE id=?").run(stats.total, stats.vgv, empId);
  ok(res, { inseridas, total: stats.total, vgv: stats.vgv });
});

app.put("/api/unidades/:id/status", autenticar, (req, res) => {
  const { status } = req.body;
  if (!['disponivel','reservado','vendido','indisponivel'].includes(status)) return err(res, "Status inválido");
  const unidadeId = parseInt(req.params.id);
  const uAntes = db.prepare("SELECT status FROM unidades WHERE id=?").get(unidadeId);
  db.transaction(() => {
    db.prepare("UPDATE unidades SET status=?, fila_prioridade_ate=NULL, fila_prioridade_corretor_id=NULL WHERE id=?").run(status, unidadeId);
    // Ao liberar uma unidade, cancela a venda ativa (reserva, proposta ou pré-reserva) e reverte o lead
    if (status === 'disponivel') {
      const venda = db.prepare(
        "SELECT id, lead_id, status as vstatus FROM vendas WHERE unidade_id=? AND status IN ('pre_reserva','reserva','proposta') ORDER BY id DESC LIMIT 1"
      ).get(unidadeId);
      if (venda) {
        db.prepare("UPDATE vendas SET status='cancelado' WHERE id=?").run(venda.id);
        db.prepare("UPDATE leads SET status='novo' WHERE id=? AND status IN ('pre_reserva','reserva','proposta')").run(venda.lead_id);
      }
      // Limpa fila de espera da unidade
      try { db.prepare("DELETE FROM reserva_fila WHERE unidade_id=?").run(unidadeId); } catch(_) {}
    }
  })();
  _logUnidade(unidadeId, uAntes?.status, status, req.usuario, null, 'Alteração manual de status');
  const empRow = db.prepare("SELECT empreendimento_id FROM unidades WHERE id=?").get(unidadeId);
  if (empRow) _broadcastRefresh(empRow.empreendimento_id);
  ok(res, {});
});

app.put("/api/unidades/:id", (req, res) => {
  const unidadeId = parseInt(req.params.id);
  const u = db.prepare("SELECT * FROM unidades WHERE id=?").get(unidadeId);
  if (!u) return err(res, "Unidade não encontrada", 404);
  const { quadra, lote, area_m2, preco } = req.body;
  const novaQuadra = quadra !== undefined ? (quadra || null) : u.quadra;
  const novoLote  = lote  !== undefined ? (lote  || u.lote) : u.lote;
  const novaArea  = area_m2 !== undefined ? (parseFloat(area_m2) || null) : u.area_m2;
  const novoPreco = preco   !== undefined ? (parseFloat(preco)   || null) : u.preco;
  db.prepare("UPDATE unidades SET quadra=?,lote=?,area_m2=?,preco=? WHERE id=?")
    .run(novaQuadra, novoLote, novaArea, novoPreco, unidadeId);
  const stats = db.prepare("SELECT COUNT(*) as total, COALESCE(SUM(preco),0) as vgv FROM unidades WHERE empreendimento_id=?").get(u.empreendimento_id);
  db.prepare("UPDATE empreendimentos SET num_unidades=?,vgv_estimado=? WHERE id=?").run(stats.total, stats.vgv, u.empreendimento_id);
  ok(res, {});
});

app.delete("/api/unidades/:id", autenticar, (req, res) => {
  if (!['admin','gestor'].includes(req.usuario?.perfil)) return err(res, "Sem permissão", 403);
  const unidadeId = parseInt(req.params.id);
  const u = db.prepare("SELECT * FROM unidades WHERE id=?").get(unidadeId);
  if (!u) return err(res, "Unidade não encontrada", 404);
  db.prepare("DELETE FROM unidades WHERE id=?").run(unidadeId);
  // Atualiza contadores do empreendimento
  const stats = db.prepare("SELECT COUNT(*) as total, COALESCE(SUM(preco),0) as vgv FROM unidades WHERE empreendimento_id=?").get(u.empreendimento_id);
  db.prepare("UPDATE empreendimentos SET num_unidades=?, vgv_estimado=? WHERE id=?").run(stats.total, stats.vgv, u.empreendimento_id);
  ok(res, {});
});

app.delete("/api/empreendimentos/:id/unidades", (req, res) => {
  db.prepare("DELETE FROM unidades WHERE empreendimento_id=? AND status='disponivel'").run(req.params.id);
  ok(res, {});
});

app.delete("/api/empreendimentos/:id", (req, res) => {
  db.prepare("DELETE FROM empreendimentos WHERE id=?").run(req.params.id);
  ok(res, {});
});

// ─── VAGAS DE GARAGEM ─────────────────────────────────────────────────────────

app.get("/api/empreendimentos/:id/vagas", autenticar, (req, res) => {
  const empId = parseInt(req.params.id);
  if (!corretorTemAcesso(req.usuario, empId)) return err(res, 'Acesso negado a este empreendimento', 403);
  const rows = db.prepare(`
    SELECT vg.*,
      v.id as venda_ref_id,
      l.nome as comprador,
      v.imovel,
      u.lote as unidade_lote,
      u.quadra as unidade_quadra
    FROM vagas_garagem vg
    LEFT JOIN vendas v ON v.id = vg.venda_id AND v.status = 'ativo'
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN unidades u ON u.id = vg.unidade_id
    WHERE vg.empreendimento_id = ?
    ORDER BY CAST(vg.numero AS INTEGER), vg.numero
  `).all(req.params.id);
  ok(res, rows);
});

// Vagas vinculadas a uma unidade específica
app.get("/api/unidades/:id/vagas", (req, res) => {
  const rows = db.prepare(`SELECT * FROM vagas_garagem WHERE unidade_id=? ORDER BY CAST(numero AS INTEGER), numero`).all(req.params.id);
  ok(res, rows);
});

app.get("/api/unidades/:id/reserva", autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor','incorporador'].includes(u?.perfil)) return err(res, 'Acesso restrito', 403);
  const row = db.prepare(`
    SELECT v.id, v.status, v.criado_em, v.condicao_proposta,
           l.id AS lead_id, l.nome AS lead_nome, l.telefone AS lead_telefone, l.cpf AS lead_cpf,
           c.id AS corretor_id, c.nome AS corretor_nome, c.telefone AS corretor_telefone
    FROM vendas v
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN corretores c ON c.id = v.corretor_id
    WHERE v.unidade_id = ? AND v.status NOT IN ('distrato','cancelado')
    ORDER BY v.id DESC LIMIT 1
  `).get(parseInt(req.params.id));
  ok(res, row || null);
});

// Vincular/desvincular vaga de uma unidade
app.put("/api/vagas/:id/unidade", (req, res) => {
  const { unidade_id } = req.body;
  const vaga = db.prepare("SELECT * FROM vagas_garagem WHERE id=?").get(req.params.id);
  if (!vaga) return err(res, "Vaga não encontrada", 404);
  db.prepare("UPDATE vagas_garagem SET unidade_id=? WHERE id=?").run(unidade_id||null, req.params.id);
  ok(res, {});
});

app.post("/api/empreendimentos/:id/vagas", (req, res) => {
  const { numero, box, bloco, tipo, tamanho, pavimento, preco, observacoes, unidade_id } = req.body;
  if (!numero) return err(res, "Número da vaga é obrigatório");
  const r = db.prepare(`
    INSERT INTO vagas_garagem (empreendimento_id, numero, box, bloco, tipo, tamanho, pavimento, preco, observacoes, unidade_id)
    VALUES (?,?,?,?,?,?,?,?,?,?)
  `).run(req.params.id, numero, box||null, bloco||null, tipo||'simples', tamanho||null, pavimento||null, preco||null, observacoes||null, unidade_id||null);
  ok(res, { id: r.lastInsertRowid });
});

// Extrai vagas de garagem de matrícula/registro de incorporação (PDF)
const uploadMatricula = multer({ storage: multer.memoryStorage(), limits: { fileSize: 30 * 1024 * 1024 } });
app.post('/api/empreendimentos/:id/extrair-vagas-matricula', autenticar, uploadMatricula.single('arquivo'), async (req, res) => {
  if (!process.env.ANTHROPIC_API_KEY) return err(res, 'ANTHROPIC_API_KEY não configurada');
  if (!req.file) return err(res, 'Nenhum arquivo enviado');
  if (req.file.mimetype !== 'application/pdf') return err(res, 'Envie o arquivo em PDF');

  const b64 = req.file.buffer.toString('base64');

  const prompt = `Você está analisando uma matrícula imobiliária ou registro de incorporação de um edifício brasileiro.

O documento contém uma tabela de unidades autônomas com colunas tipicamente nesta ordem:
  Unidade | Pavimento/Andar | Área Total (m²) | Área Privativa (m²) | Área Comum (m²) | Fração Ideal | %

Extraia APENAS as linhas referentes a VAGAS DE GARAGEM (ignore apartamentos, salas comerciais, etc.).
As vagas aparecem com nomenclaturas como: "Vaga de Garagem nº 01", "Vaga nº 01", "VG-01", "PVE-01", etc.

REGRAS IMPORTANTES:
1. "numero": extraia apenas o número/código da vaga, sem o texto "Vaga de Garagem nº" (ex: "01", "30-A", "P1-05")
2. "tipo": identifique pelo número de letras/sufixos na designação:
   - "dupla" se o número tiver dois identificadores como "30-A/30-B" ou "30A e 30B" (área dobrada ~36-50m²)
   - "simples" para vaga individual padrão (~10-25m² de área privativa)
   - "moto" se explicitamente mencionado ou área muito pequena (<8m²)
   - "deficiente" se mencionado PCD, acessível, ou deficiente
3. "pavimento": extraia o andar/pavimento da coluna "Pavimento/Andar"; formatos comuns: "Térreo", "Subsolo", "1º/Térreo", "2º/1º", "3º/2º" — mantenha como está no documento
4. "tamanho": use o valor da coluna ÁREA PRIVATIVA (segunda coluna numérica, geralmente menor que a total)
5. "preco": null se não houver valor monetário na tabela (matrículas raramente têm preço)
6. "unidade_vinculada": null para vagas de garagem autônomas (na maioria dos registros de incorporação as vagas são unidades autônomas independentes)
7. "observacoes": inclua se houver indicação de localização especial ou vaga dupla/tripla

Retorne APENAS JSON válido (sem markdown, sem texto antes ou depois):
{
  "vagas": [
    {"numero": "01", "box": null, "tipo": "simples", "pavimento": "2º/1º", "tamanho": 13.82, "preco": null, "unidade_vinculada": null, "observacoes": null},
    {"numero": "30-A/30-B", "box": null, "tipo": "dupla", "pavimento": "4º/3º", "tamanho": 28.00, "preco": null, "unidade_vinculada": null, "observacoes": "Vaga dupla"}
  ],
  "total_encontradas": 2,
  "observacoes_gerais": "31 vagas de garagem distribuídas entre os pavimentos 2º/1º a 4º/3º"
}

Se não encontrar vagas: {"vagas": [], "total_encontradas": 0, "observacoes_gerais": "Nenhuma vaga de garagem identificada"}`;

  try {
    const resposta = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': process.env.ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01',
        'anthropic-beta': 'pdfs-2024-09-25'
      },
      body: JSON.stringify({
        model: 'claude-haiku-4-5-20251001',
        max_tokens: 4096,
        messages: [{
          role: 'user',
          content: [
            { type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: b64 } },
            { type: 'text', text: prompt }
          ]
        }]
      })
    });

    const json = await resposta.json();
    if (!resposta.ok) return err(res, json.error?.message || 'Erro na API Claude');

    const texto = (json.content?.[0]?.text || '{}').trim().replace(/^```json\n?|^```\n?|```$/g, '').trim();
    const dados = JSON.parse(texto);
    ok(res, dados);
  } catch(e) {
    console.error('[extrair-vagas-matricula]', e.message);
    err(res, 'Erro ao processar PDF: ' + e.message);
  }
});

// Importa múltiplas vagas de uma vez (lote)
app.post('/api/empreendimentos/:id/vagas/importar-lote', autenticar, (req, res) => {
  const empId = parseInt(req.params.id);
  const { vagas } = req.body;
  if (!Array.isArray(vagas) || vagas.length === 0) return err(res, 'Nenhuma vaga para importar', 400);

  const insert = db.prepare(`
    INSERT INTO vagas_garagem (empreendimento_id, numero, box, bloco, tipo, tamanho, pavimento, preco, observacoes, unidade_id)
    VALUES (?,?,?,?,?,?,?,?,?,?)
  `);

  // Tenta vincular unidades por número se unidade_vinculada fornecida
  const unidades = db.prepare(`SELECT id, lote FROM unidades WHERE empreendimento_id=?`).all(empId);

  const importar = db.transaction(() => {
    let salvos = 0;
    for (const v of vagas) {
      let unidade_id = null;
      if (v.unidade_vinculada) {
        const u = unidades.find(u => String(u.lote) === String(v.unidade_vinculada));
        if (u) unidade_id = u.id;
      }
      insert.run(empId, v.numero, v.box||null, v.bloco||null, v.tipo||'simples', v.tamanho||null, v.pavimento||null, v.preco||null, v.observacoes||null, unidade_id);
      salvos++;
    }
    return salvos;
  });

  const salvos = importar();
  ok(res, { importadas: salvos });
});

app.put("/api/vagas/:id", (req, res) => {
  const { numero, box, bloco, tipo, tamanho, pavimento, preco, status, observacoes, unidade_id } = req.body;
  const vaga = db.prepare("SELECT * FROM vagas_garagem WHERE id=?").get(req.params.id);
  if (!vaga) return err(res, "Vaga não encontrada", 404);
  db.prepare(`UPDATE vagas_garagem SET numero=?, box=?, bloco=?, tipo=?, tamanho=?, pavimento=?, preco=?, status=?, observacoes=?, unidade_id=? WHERE id=?`)
    .run(numero||vaga.numero, box||null, bloco||null, tipo||vaga.tipo, tamanho||null, pavimento||null, preco||null, status||vaga.status, observacoes||null, unidade_id??vaga.unidade_id, req.params.id);
  ok(res, {});
});

app.delete("/api/vagas/:id", (req, res) => {
  const vaga = db.prepare("SELECT * FROM vagas_garagem WHERE id=?").get(req.params.id);
  if (!vaga) return err(res, "Vaga não encontrada", 404);
  if (vaga.status === 'vendida') return err(res, "Não é possível excluir uma vaga vendida. Cancele a venda primeiro.");
  db.prepare("DELETE FROM vagas_garagem WHERE id=?").run(req.params.id);
  ok(res, {});
});

// ─── CORRETORES ───────────────────────────────────────────────────────────────

app.get("/api/corretores/imobiliarias", (req, res) => {
  const rows = db.prepare(`
    SELECT DISTINCT imobiliaria FROM corretores
    WHERE imobiliaria IS NOT NULL AND TRIM(imobiliaria) != ''
    ORDER BY imobiliaria COLLATE NOCASE
  `).all();
  ok(res, rows.map(r => r.imobiliaria));
});

app.get("/api/corretores", (req, res) => {
  const empId = req.query.empreendimento_id ? parseInt(req.query.empreendimento_id) : null;
  let rows;
  if (empId) {
    rows = db.prepare(`
      SELECT c.*, COUNT(DISTINCT v.id) as total_vendas, COALESCE(SUM(v.valor),0) as vgv_vendido,
             u.id as usuario_id, u.email as usuario_email, u.ativo as usuario_ativo,
             COUNT(DISTINCT l.id) as total_pastas
      FROM corretores c
      JOIN leads l ON l.corretor_id = c.id AND l.empreendimento_id = ? AND l.tipo_cadastro = 'pasta'
      LEFT JOIN vendas v ON v.corretor_id = c.id AND v.status='ativo'
      LEFT JOIN usuarios u ON u.corretor_id = c.id
      GROUP BY c.id ORDER BY total_pastas DESC, c.nome
    `).all(empId);
  } else {
    rows = db.prepare(`
      SELECT c.*, COUNT(v.id) as total_vendas, COALESCE(SUM(v.valor),0) as vgv_vendido,
             u.id as usuario_id, u.email as usuario_email, u.ativo as usuario_ativo
      FROM corretores c
      LEFT JOIN vendas v ON v.corretor_id = c.id AND v.status='ativo'
      LEFT JOIN usuarios u ON u.corretor_id = c.id
      GROUP BY c.id ORDER BY vgv_vendido DESC
    `).all();
  }
  ok(res, rows);
});

app.post("/api/corretores", (req, res) => {
  const { nome, cpf, creci, telefone, email, imobiliaria, cidade, estado, aniversario } = req.body;
  if (!nome) return err(res, "Nome obrigatório");
  const r = db.prepare(`INSERT INTO corretores (nome,cpf,creci,telefone,email,imobiliaria,cidade,estado,aniversario) VALUES (?,?,?,?,?,?,?,?,?)`).run(nome, cpf, creci, telefone, email, imobiliaria, cidade, estado, aniversario);
  const id = r.lastInsertRowid;
  const loginInfo = email ? _criarLoginCorretor(id, nome, email) : null;
  ok(res, { id, loginInfo });
});

app.put("/api/corretores/:id", (req, res) => {
  const { nome, cpf, creci, telefone, email, imobiliaria, cidade, estado, aniversario, ativo } = req.body;
  db.prepare(`UPDATE corretores SET nome=?,cpf=?,creci=?,telefone=?,email=?,imobiliaria=?,cidade=?,estado=?,aniversario=?,ativo=? WHERE id=?`).run(nome, cpf, creci, telefone, email, imobiliaria, cidade, estado, aniversario, ativo !== undefined ? ativo : 1, req.params.id);
  ok(res, {});
});

app.delete("/api/corretores/:id", (req, res) => {
  db.prepare("DELETE FROM corretores WHERE id=?").run(req.params.id);
  ok(res, {});
});

app.post("/api/corretores/:id/reset-senha", (req, res) => {
  const c = db.prepare("SELECT nome, email FROM corretores WHERE id=?").get(req.params.id);
  if (!c) return err(res, "Corretor não encontrado", 404);
  const loginEmail = req.body.email || c.email;
  if (!loginEmail) return err(res, "E-mail obrigatório para criar acesso");
  const senhaTemp = gerarSenhaTemp();
  const salt = gerarSalt();
  const hash = hashSenha(senhaTemp, salt);
  const existing = db.prepare("SELECT id FROM usuarios WHERE corretor_id=?").get(req.params.id);
  if (existing) {
    db.prepare("UPDATE usuarios SET email=?,senha_hash=?,salt=?,ativo=1 WHERE corretor_id=?")
      .run(loginEmail, hash, salt, req.params.id);
  } else {
    try {
      db.prepare("INSERT INTO usuarios(nome,email,senha_hash,salt,perfil,corretor_id) VALUES(?,?,?,?,?,?)")
        .run(c.nome, loginEmail, hash, salt, 'corretor', req.params.id);
    } catch(e) {
      if (e.message.includes('UNIQUE')) return err(res, "E-mail já em uso por outro usuário");
      throw e;
    }
  }
  ok(res, { loginInfo: { login: loginEmail, senha_temp: senhaTemp } });
});

// Endpoint público — cadastro via link (sem autenticação)
app.get("/cadastro-corretor", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "cadastro-corretor.html"));
});

app.post("/api/corretores/publico", async (req, res) => {
  const { nome, creci, telefone, email, imobiliaria, cidade, estado, tipo_vinculo, senha, confirmar_senha } = req.body;
  if (!nome || !email || !creci || !telefone || !cidade || !estado || !tipo_vinculo || !senha)
    return err(res, "Preencha todos os campos obrigatórios");
  if (tipo_vinculo === 'imobiliaria' && !imobiliaria)
    return err(res, "Informe o nome da imobiliária");
  if (senha !== confirmar_senha)
    return err(res, "As senhas não conferem");
  if (senha.length < 6 || !/[a-zA-Z]/.test(senha) || !/\d/.test(senha))
    return err(res, "A senha deve ter no mínimo 6 caracteres com letras e números");
  const emailLower = email.toLowerCase().trim();
  const emailEmUso = db.prepare("SELECT id FROM usuarios WHERE LOWER(email)=?").get(emailLower)
    || db.prepare("SELECT id FROM corretores WHERE LOWER(email)=?").get(emailLower);
  if (emailEmUso) return err(res, "E-mail já cadastrado no sistema");
  const r = db.prepare(`INSERT INTO corretores (nome,creci,telefone,email,imobiliaria,cidade,estado,tipo_vinculo) VALUES (?,?,?,?,?,?,?,?)`)
    .run(nome, creci, telefone.replace(/\D/g,''), emailLower, imobiliaria||null, cidade, estado, tipo_vinculo);
  const id = r.lastInsertRowid;
  const salt = gerarSalt();
  try {
    db.prepare('INSERT INTO usuarios(nome,email,senha_hash,salt,perfil,corretor_id) VALUES(?,?,?,?,?,?)')
      .run(nome, emailLower, hashSenha(senha, salt), salt, 'corretor', id);
  } catch(e) {
    db.prepare('DELETE FROM corretores WHERE id=?').run(id);
    return err(res, 'Erro ao criar login: ' + (e.message.includes('UNIQUE') ? 'E-mail já em uso' : e.message));
  }
  ok(res, { id, mensagem: "Cadastro realizado com sucesso!" });
});

// ─── LEADS ───────────────────────────────────────────────────────────────────

app.get("/api/leads", (req, res) => {
  const { status, empreendimento_id } = req.query;
  let sql = `
    SELECT l.*, c.nome as corretor_nome, e.nome as empreendimento_nome
    FROM leads l
    LEFT JOIN corretores c ON c.id = l.corretor_id
    LEFT JOIN empreendimentos e ON e.id = l.empreendimento_id
    WHERE 1=1
  `;
  const params = [];
  if (req.usuario?.perfil === 'corretor' && req.usuario?.corretor_id) {
    sql += " AND l.corretor_id=?"; params.push(req.usuario.corretor_id);
  }
  if (status) { sql += " AND l.status=?"; params.push(status); }
  if (empreendimento_id) { sql += " AND l.empreendimento_id=?"; params.push(empreendimento_id); }
  sql += " ORDER BY l.criado_em DESC";
  ok(res, aplicarMascara(db.prepare(sql).all(...params), req.usuario?.perfil));
});

app.get("/api/leads/:id", autenticar, (req, res) => {
  const id = Number(req.params.id);
  const lead = db.prepare(`
    SELECT l.*, c.nome as corretor_nome, e.nome as empreendimento_nome
    FROM leads l
    LEFT JOIN corretores c ON c.id = l.corretor_id
    LEFT JOIN empreendimentos e ON e.id = l.empreendimento_id
    WHERE l.id=?
  `).get(id);
  if (!lead) return err(res, 'Lead não encontrado', 404);
  // Corretor só vê seus próprios leads
  if (req.usuario?.perfil === 'corretor' && lead.corretor_id !== req.usuario.corretor_id)
    return err(res, 'Acesso negado', 403);
  ok(res, aplicarMascara(lead, req.usuario?.perfil));
});

app.post("/api/leads", autenticar, (req, res) => {
  const { nome, telefone, email, cidade, objetivo, faixa_investimento, prazo, empreendimento_interesse, empreendimento_id, status, origem, observacoes, aniversario, tipo, creci, imobiliaria, cpf, rg, estado_civil, profissao, nome_pai, nome_mae, endereco, numero, complemento, bairro, cep, estado, pessoa_juridica, cnpj, razao_social, nome_fantasia, inscricao_estadual, inscricao_municipal, representante_nome, representante_cpf, representante_rg, representante_cargo } = req.body;
  // Corretor só pode registrar leads em seu próprio nome
  const perfil = req.usuario?.perfil || 'admin';
  if (perfil === 'corretor' && !req.usuario.corretor_id)
    return err(res, 'Conta de corretor não vinculada. Contate o administrador.', 403);
  const corretor_id = perfil === 'corretor' ? req.usuario.corretor_id : req.body.corretor_id;
  // tipo_cadastro: 'pasta' se criado por corretor ou se admin/gestor enviou tipo_cadastro='pasta'; senão 'lead'
  const tipo_cadastro = req.body.tipo_cadastro === 'pasta' || perfil === 'corretor' ? 'pasta' : 'lead';
  const criado_por_perfil = perfil === 'corretor' ? 'corretor' : (origem === 'whatsapp' || origem === 'debora' ? 'debora' : 'admin');
  const MSG_DUP = 'Cliente já cadastrado, favor entrar em contato com a R2X.';
  if (telefone) {
    const telLimpo = telefone.replace(/\D/g, '');
    if (telLimpo.length >= 10) {
      const dup = db.prepare("SELECT id FROM leads WHERE REPLACE(REPLACE(REPLACE(REPLACE(telefone,' ',''),'-',''),'(',''),')','')=? LIMIT 1").get(telLimpo);
      if (dup) return err(res, MSG_DUP, 409);
    }
  }
  if (cpf) {
    const cpfLimpo = cpf.replace(/\D/g, '');
    if (cpfLimpo.length >= 11) {
      const dup = db.prepare("SELECT id FROM leads WHERE REPLACE(REPLACE(REPLACE(cpf,'.',''),'-',''),'/','')=? LIMIT 1").get(cpfLimpo);
      if (dup) return err(res, MSG_DUP, 409);
    }
  }
  const r = db.prepare(`INSERT INTO leads (nome,telefone,email,cidade,objetivo,faixa_investimento,prazo,empreendimento_interesse,empreendimento_id,corretor_id,status,origem,observacoes,aniversario,tipo,creci,imobiliaria,cpf,rg,estado_civil,profissao,nome_pai,nome_mae,endereco,numero,complemento,bairro,cep,estado,pessoa_juridica,cnpj,razao_social,nome_fantasia,inscricao_estadual,inscricao_municipal,representante_nome,representante_cpf,representante_rg,representante_cargo,tipo_cadastro,criado_por_perfil) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(nome, telefone, email, cidade, objetivo, faixa_investimento, prazo, empreendimento_interesse, empreendimento_id, corretor_id, status || 'novo', origem || 'manual', observacoes, aniversario||null, tipo||null, creci||null, imobiliaria||null, cpf||null, rg||null, estado_civil||null, profissao||null, nome_pai||null, nome_mae||null, endereco||null, numero||null, complemento||null, bairro||null, cep||null, estado||null, pessoa_juridica?1:0, cnpj||null, razao_social||null, nome_fantasia||null, inscricao_estadual||null, inscricao_municipal||null, representante_nome||null, representante_cpf||null, representante_rg||null, representante_cargo||null, tipo_cadastro, criado_por_perfil);
  ok(res, { id: r.lastInsertRowid });
});

app.put("/api/leads/:id", autenticar, (req, res) => {
  const lead = db.prepare('SELECT * FROM leads WHERE id=?').get(req.params.id);
  if (!lead) return err(res, "Lead não encontrado", 404);
  // Corretor só pode editar leads atribuídos a si mesmo
  if (req.usuario?.perfil === 'corretor' && lead.corretor_id !== req.usuario.corretor_id)
    return err(res, 'Acesso negado', 403);
  const b = req.body;
  // Merge: usa valor do body se explicitamente enviado, senão mantém o valor atual
  const val = (key, fallback) => key in b ? b[key] : (lead[key] !== undefined ? lead[key] : fallback);
  // Auto-move para com_corretor quando corretor é atribuído e ainda está em 'novo' ou 'qualificado'
  const corretor_id = val('corretor_id', null);
  let novoStatus = val('status', lead.status);
  const statusFunil = ['novo','qualificado','com_corretor','visitou','proposta','reserva','vendido','sem_venda','perdido'];
  if (!statusFunil.includes(novoStatus)) novoStatus = lead.status;
  if (corretor_id && ['novo','qualificado'].includes(novoStatus)) novoStatus = 'com_corretor';
  // Registra quando corretor foi atribuído pela primeira vez
  const atribuido_em = (corretor_id && !lead.corretor_id) ? new Date().toISOString() : val('atribuido_em', lead.atribuido_em || null);
  // Regra de score: vendido = 100, não-vendido = máximo 90
  let novoScore = val('score', lead.score);
  if (novoStatus === 'vendido') novoScore = 100;
  else if (novoScore >= 100) novoScore = 90;
  db.prepare(`UPDATE leads SET nome=?,telefone=?,email=?,cidade=?,objetivo=?,faixa_investimento=?,prazo=?,empreendimento_interesse=?,empreendimento_id=?,corretor_id=?,status=?,score=?,observacoes=?,aniversario=?,tipo=?,creci=?,imobiliaria=?,cpf=?,rg=?,estado_civil=?,profissao=?,nome_pai=?,nome_mae=?,endereco=?,numero=?,complemento=?,bairro=?,cep=?,estado=?,pessoa_juridica=?,cnpj=?,razao_social=?,nome_fantasia=?,inscricao_estadual=?,inscricao_municipal=?,representante_nome=?,representante_cpf=?,representante_rg=?,representante_cargo=?,motivo_perda=?,motivo_perda_outro=?,atribuido_em=?,origem=?,tipo_cadastro=?,atualizado_em=CURRENT_TIMESTAMP WHERE id=?`).run(
    val('nome', null), val('telefone', null), val('email', null), val('cidade', null),
    val('objetivo', null), val('faixa_investimento', null), val('prazo', null),
    'empreendimento_id' in b && b.empreendimento_id ? null : val('empreendimento_interesse', null), val('empreendimento_id', null),
    corretor_id, novoStatus, novoScore, val('observacoes', null),
    val('aniversario', null), val('tipo', null), val('creci', null), val('imobiliaria', null),
    val('cpf', null), val('rg', null), val('estado_civil', null), val('profissao', null),
    val('nome_pai', null), val('nome_mae', null), val('endereco', null), val('numero', null),
    val('complemento', null), val('bairro', null), val('cep', null), val('estado', null),
    'pessoa_juridica' in b ? (b.pessoa_juridica ? 1 : 0) : val('pessoa_juridica', 0),
    val('cnpj', null), val('razao_social', null), val('nome_fantasia', null),
    val('inscricao_estadual', null), val('inscricao_municipal', null),
    val('representante_nome', null), val('representante_cpf', null),
    val('representante_rg', null), val('representante_cargo', null),
    val('motivo_perda', null), val('motivo_perda_outro', null), atribuido_em,
    val('origem', lead.origem || 'manual'),
    val('tipo_cadastro', lead.tipo_cadastro || 'lead'),
    req.params.id
  );
  ok(res, {});
});

app.delete("/api/leads/:id", autenticar, (req, res) => {
  const perfil = req.usuario?.perfil;
  if (!['admin','gestor'].includes(perfil)) return err(res, 'Acesso restrito', 403);
  const id = Number(req.params.id);
  // Verifica se há venda associada (sem CASCADE) — bloqueia exclusão nesse caso
  const venda = db.prepare("SELECT id FROM vendas WHERE lead_id=?").get(id);
  if (venda) return err(res, 'Não é possível excluir: cliente possui venda registrada no Kanban. Remova a venda primeiro.', 409);
  const r = db.prepare("DELETE FROM leads WHERE id=?").run(id);
  if (!r.changes) return err(res, 'Lead não encontrado', 404);
  ok(res, {});
});

// Extrai dados de documentos via Claude Vision
// tipo: 'identidade' (CNH/RG) | 'empresa' (CNPJ/Contrato Social) | 'endereco' (comprovante de residência)
app.post("/api/leads/extrair-documento", autenticar, upload.single('arquivo'), async (req, res) => {
  if (!process.env.ANTHROPIC_API_KEY) return err(res, 'ANTHROPIC_API_KEY não configurada no servidor');
  if (!req.file) return err(res, 'Nenhum arquivo enviado');

  const mime = req.file.mimetype;
  const isPdf = mime === 'application/pdf';
  const isImage = mime.startsWith('image/');
  if (!isPdf && !isImage) return err(res, 'Envie uma imagem (JPG, PNG) ou PDF');

  const tipo = req.body.tipo || req.query.tipo || 'identidade';
  const b64 = req.file.buffer.toString('base64');

  const content = isPdf
    ? [{ type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: b64 } }]
    : [{ type: 'image', source: { type: 'base64', media_type: mime, data: b64 } }];

  const prompts = {
    identidade: `Analise este documento brasileiro (CNH ou RG) e extraia as informações no formato JSON. Se algum campo não estiver visível, deixe como null. Retorne APENAS o JSON.\n\n{"nome": null, "cpf": null, "rg": null, "data_nascimento": null, "nome_pai": null, "nome_mae": null, "endereco": null, "numero": null, "complemento": null, "bairro": null, "cep": null, "cidade": null, "estado": null, "naturalidade": null, "nacionalidade": null}\n\nFormato de datas: DD/MM/AAAA. CPF: 000.000.000-00. RG: com pontos e traço se visível.`,

    empresa: `Analise este documento brasileiro (Cartão CNPJ, Contrato Social ou documento empresarial) e extraia as informações no formato JSON. Se algum campo não estiver visível, deixe como null. Retorne APENAS o JSON.\n\n{"razao_social": null, "nome_fantasia": null, "cnpj": null, "inscricao_estadual": null, "inscricao_municipal": null, "endereco": null, "numero": null, "complemento": null, "bairro": null, "cep": null, "cidade": null, "estado": null, "representante_nome": null, "representante_cpf": null, "representante_cargo": null, "email": null, "telefone": null}\n\nCNPJ formato: 00.000.000/0000-00.`,

    endereco: `Analise este comprovante de residência (conta de luz, água, gás, fatura de cartão, condomínio ou similar) e extraia o endereço do titular. Se algum campo não estiver visível, deixe como null. Retorne APENAS o JSON.\n\n{"nome_titular": null, "endereco": null, "numero": null, "complemento": null, "bairro": null, "cep": null, "cidade": null, "estado": null}\n\nExtraia o endereço de correspondência/entrega, não o endereço da empresa emissora.`
  };

  content.push({ type: 'text', text: prompts[tipo] || prompts.identidade });

  try {
    const resposta = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': process.env.ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01',
        'anthropic-beta': 'pdfs-2024-09-25'
      },
      body: JSON.stringify({
        model: 'claude-haiku-4-5-20251001',
        max_tokens: 512,
        messages: [{ role: 'user', content }]
      })
    });
    const json = await resposta.json();
    if (!resposta.ok) return err(res, json.error?.message || 'Erro na API do Claude');
    const texto = json.content?.[0]?.text || '{}';
    const dados = JSON.parse(texto.trim().replace(/^```json\n?|```$/g, ''));
    ok(res, dados);
  } catch(e) {
    err(res, 'Erro ao processar documento: ' + e.message);
  }
});

// Extrai condições de pagamento (tabela de parcelas) de um contrato PDF
app.post("/api/vendas/extrair-condicoes-pagamento", autenticar, upload.single("arquivo"), async (req, res) => {
  if (!process.env.ANTHROPIC_API_KEY) return err(res, 'ANTHROPIC_API_KEY não configurada no servidor');
  if (!req.file) return err(res, 'Nenhum arquivo enviado');

  const mime = req.file.mimetype;
  const isPdf = mime === 'application/pdf';
  if (!isPdf) return err(res, 'Envie o contrato em PDF');

  const b64 = req.file.buffer.toString('base64');

  const prompt = `Analise este contrato imobiliário e extraia SOMENTE a tabela de condições de pagamento (geralmente chamada "Forma de Pagamento", "ITEM VI", ou similar).

Retorne APENAS um JSON com o seguinte formato:
{
  "parcelas": [
    {"titulo": "Entrada / Ato", "vencimento": "2026-04-22", "qtd": 1, "valor": 10000.00},
    {"titulo": "Parcela Mensal", "vencimento": "2025-10-25", "qtd": 54, "valor": 13027.77},
    {"titulo": "Reforço Anual", "vencimento": "2027-04-25", "qtd": 4, "valor": 60000.00}
  ]
}

Regras:
- "titulo": nome do tipo de parcela (ex: "Entrada 1", "Parcela Mensal", "Reforço Anual", "Balão")
- "vencimento": data do primeiro vencimento no formato YYYY-MM-DD (converta de qualquer formato)
- "qtd": número inteiro de parcelas desse tipo
- "valor": valor numérico da parcela (sem R$ ou formatação)
- Inclua TODAS as linhas da tabela de pagamentos, incluindo entradas e saldos
- Se uma linha tiver vencimento "na assinatura" ou "ato", use a data de assinatura do contrato se disponível, senão null
- Se não encontrar tabela de pagamento, retorne {"parcelas": []}
- Retorne APENAS o JSON, sem texto adicional`;

  try {
    const resposta = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': process.env.ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01',
        'anthropic-beta': 'pdfs-2024-09-25'
      },
      body: JSON.stringify({
        model: 'claude-haiku-4-5-20251001',
        max_tokens: 1024,
        messages: [{
          role: 'user',
          content: [
            { type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: b64 } },
            { type: 'text', text: prompt }
          ]
        }]
      })
    });
    const json = await resposta.json();
    if (!resposta.ok) return err(res, json.error?.message || 'Erro na API do Claude');
    const texto = json.content?.[0]?.text || '{}';
    const dados = JSON.parse(texto.trim().replace(/^```json\n?|```$/g, ''));
    ok(res, dados);
  } catch(e) {
    err(res, 'Erro ao processar contrato: ' + e.message);
  }
});

// ─── EXTRAÇÃO DE DOCUMENTO DE PERMUTA (IA) ──────────────────────────────────

app.post('/api/permuta/extrair-documento', autenticar, upload.single('arquivo'), async (req, res) => {
  if (!process.env.ANTHROPIC_API_KEY) return err(res, 'ANTHROPIC_API_KEY não configurada');
  if (!req.file) return err(res, 'Nenhum arquivo enviado');

  const tipo = (req.body.tipo || 'imovel').toLowerCase();
  const mime = req.file.mimetype;
  const nome = req.file.originalname.toLowerCase();
  const ehImagem = mime.startsWith('image/') || ['.jpg','.jpeg','.png','.webp','.heic','.heif'].some(e => nome.endsWith(e));
  const ehPdf = mime === 'application/pdf' || nome.endsWith('.pdf');
  if (!ehImagem && !ehPdf) return err(res, 'Envie PDF ou imagem (JPG, PNG, WEBP)');

  const promptImovel = `Analise este documento de imóvel (matrícula, escritura ou certidão) e extraia as informações.
Retorne APENAS um JSON válido:
{
  "descricao": "endereço completo do imóvel, número de matrícula, área e proprietário(s) — em uma linha descritiva",
  "matricula": "número da matrícula ou registro",
  "endereco": "endereço completo do imóvel",
  "area": "área total em m² (somente número, ex: 250.00)",
  "proprietario": "nome(s) do(s) proprietário(s)"
}
Se algum campo não for encontrado, use null. Retorne APENAS o JSON, sem texto adicional.`;

  const promptVeiculo = `Analise este documento de veículo (CRLV, DUT, nota fiscal ou documento de transferência) e extraia as informações.
Retorne APENAS um JSON válido:
{
  "descricao": "marca, modelo, ano, cor e placa em uma linha descritiva",
  "marca": "marca do veículo",
  "modelo": "modelo do veículo",
  "ano_fabricacao": "ano de fabricação",
  "ano_modelo": "ano do modelo",
  "placa": "placa no formato ABC-1234 ou ABC1D23",
  "renavam": "número do RENAVAM",
  "chassi": "número do chassi/VIN",
  "cor": "cor do veículo",
  "proprietario": "nome do proprietário"
}
Se algum campo não for encontrado, use null. Retorne APENAS o JSON, sem texto adicional.`;

  const prompt = tipo === 'veiculo' ? promptVeiculo : promptImovel;
  const b64 = req.file.buffer.toString('base64');

  try {
    let content;
    if (ehPdf) {
      content = [
        { type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: b64 } },
        { type: 'text', text: prompt }
      ];
    } else {
      const mimeReal = mime.startsWith('image/') ? mime : 'image/jpeg';
      content = [
        { type: 'image', source: { type: 'base64', media_type: mimeReal, data: b64 } },
        { type: 'text', text: prompt }
      ];
    }

    const resposta = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': process.env.ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01',
        'anthropic-beta': 'pdfs-2024-09-25'
      },
      body: JSON.stringify({
        model: 'claude-haiku-4-5-20251001',
        max_tokens: 800,
        messages: [{ role: 'user', content }]
      })
    });

    const json = await resposta.json();
    if (!resposta.ok) return err(res, json.error?.message || 'Erro na API Claude');
    const texto = json.content?.[0]?.text || '{}';
    const dados = JSON.parse(texto.trim().replace(/^```json\n?|```$/g, ''));

    // Monta descricao automática se não veio preenchida
    if (!dados.descricao) {
      if (tipo === 'veiculo') {
        const partes = [dados.marca, dados.modelo, dados.ano_modelo || dados.ano_fabricacao, dados.cor, dados.placa ? `placa ${dados.placa}` : null].filter(Boolean);
        dados.descricao = partes.join(' ') || 'Veículo sem dados identificados';
      } else {
        const partes = [dados.endereco, dados.matricula ? `Matr. ${dados.matricula}` : null, dados.area ? `${dados.area}m²` : null].filter(Boolean);
        dados.descricao = partes.join(', ') || 'Imóvel sem dados identificados';
      }
    }

    ok(res, dados);
  } catch(e) {
    console.error('[permuta/extrair-documento]', e.message);
    err(res, 'Erro ao processar documento: ' + e.message);
  }
});

// Compradores adicionais (cônjuge, sócio, condomínio)
app.get("/api/leads/:id/compradores", autenticar, (req, res) => {
  ok(res, db.prepare("SELECT * FROM lead_compradores WHERE lead_id=? ORDER BY id").all(req.params.id));
});

app.post("/api/leads/:id/compradores", autenticar, (req, res) => {
  const { tipo, nome, cpf, rg, estado_civil, profissao, endereco, numero, complemento, bairro, cep, cidade, estado, email, telefone, nome_pai, nome_mae } = req.body;
  const r = db.prepare(`INSERT INTO lead_compradores (lead_id,tipo,nome,cpf,rg,estado_civil,profissao,endereco,numero,complemento,bairro,cep,cidade,estado,email,telefone,nome_pai,nome_mae) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(req.params.id, tipo||'conjuge', nome||null, cpf||null, rg||null, estado_civil||null, profissao||null, endereco||null, numero||null, complemento||null, bairro||null, cep||null, cidade||null, estado||null, email||null, telefone||null, nome_pai||null, nome_mae||null);
  ok(res, { id: r.lastInsertRowid });
});

app.put("/api/leads/:leadId/compradores/:id", autenticar, (req, res) => {
  const { tipo, nome, cpf, rg, estado_civil, profissao, endereco, numero, complemento, bairro, cep, cidade, estado, email, telefone, nome_pai, nome_mae } = req.body;
  db.prepare(`UPDATE lead_compradores SET tipo=?,nome=?,cpf=?,rg=?,estado_civil=?,profissao=?,endereco=?,numero=?,complemento=?,bairro=?,cep=?,cidade=?,estado=?,email=?,telefone=?,nome_pai=?,nome_mae=? WHERE id=? AND lead_id=?`).run(tipo||'conjuge', nome||null, cpf||null, rg||null, estado_civil||null, profissao||null, endereco||null, numero||null, complemento||null, bairro||null, cep||null, cidade||null, estado||null, email||null, telefone||null, nome_pai||null, nome_mae||null, req.params.id, req.params.leadId);
  ok(res, {});
});

app.delete("/api/leads/:leadId/compradores/:id", autenticar, (req, res) => {
  db.prepare("DELETE FROM lead_compradores WHERE id=? AND lead_id=?").run(req.params.id, req.params.leadId);
  ok(res, {});
});

// Converter lead-corretor em parceiro (cria registro em corretores)
app.post("/api/leads/:id/converter-corretor", (req, res) => {
  const lead = db.prepare("SELECT * FROM leads WHERE id=?").get(req.params.id);
  if (!lead) return err(res, "Lead não encontrado", 404);
  const r = db.prepare(`
    INSERT INTO corretores (nome, telefone, email, cidade, creci, imobiliaria, ativo)
    VALUES (?,?,?,?,?,?,1)
  `).run(lead.nome||'', lead.telefone||null, lead.email||null, lead.cidade||null, lead.creci||null, lead.imobiliaria||null);
  // Marca lead como qualificado e registra que virou parceiro
  db.prepare("UPDATE leads SET tipo='corretor', status='com_corretor', atualizado_em=CURRENT_TIMESTAMP WHERE id=?").run(lead.id);
  ok(res, { corretor_id: r.lastInsertRowid });
});

// Follow-ups de leads
app.get("/api/leads/:id/followups", (req, res) => {
  const rows = db.prepare("SELECT * FROM followups WHERE lead_id=? ORDER BY criado_em DESC").all(req.params.id);
  ok(res, rows);
});

app.post("/api/leads/:id/followups", (req, res) => {
  const { tipo, descricao, data_retorno } = req.body;
  if (!tipo) return err(res, "Tipo obrigatório");
  const r = db.prepare("INSERT INTO followups (lead_id,tipo,descricao,data_retorno) VALUES (?,?,?,?)").run(req.params.id, tipo, descricao || null, data_retorno || null);
  db.prepare("UPDATE leads SET atualizado_em=CURRENT_TIMESTAMP WHERE id=?").run(req.params.id);
  ok(res, { id: r.lastInsertRowid });
});

// ─── HISTÓRICO DE INTERAÇÕES COM LEAD ────────────────────────────────────────

app.get('/api/leads/:id/interacoes', (req, res) => {
  const rows = db.prepare('SELECT * FROM interacoes WHERE lead_id=? ORDER BY criado_em DESC').all(parseInt(req.params.id));
  ok(res, rows);
});

app.post('/api/leads/:id/interacoes', (req, res) => {
  const { tipo, descricao } = req.body;
  if (!descricao) return err(res, 'Descrição obrigatória');
  const r = db.prepare('INSERT INTO interacoes(lead_id,tipo,descricao,usuario_nome) VALUES(?,?,?,?)').run(parseInt(req.params.id), tipo||'nota', descricao, req.usuario?.nome||'Sistema');
  ok(res, { id: r.lastInsertRowid });
});

app.delete('/api/interacoes/:id', (req, res) => {
  db.prepare('DELETE FROM interacoes WHERE id=?').run(parseInt(req.params.id));
  ok(res, {});
});

// ─── SOLICITAÇÕES DE TRANSFERÊNCIA ────────────────────────────────────────────

app.post('/api/leads/:id/solicitar-transferencia', (req, res) => {
  const leadId = parseInt(req.params.id);
  const usuario = req.usuario;
  const lead = db.prepare('SELECT id, nome, corretor_id FROM leads WHERE id=?').get(leadId);
  if (!lead) return err(res, 'Lead não encontrado');
  const corretorAtual = lead.corretor_id
    ? (db.prepare('SELECT nome FROM corretores WHERE id=?').get(lead.corretor_id)||{}).nome || `Corretor #${lead.corretor_id}`
    : 'sem corretor';
  db.prepare('INSERT INTO interacoes(lead_id,tipo,descricao,usuario_nome) VALUES(?,?,?,?)')
    .run(leadId, 'solicitacao_transferencia',
      `Solicitação de transferência de ${usuario.nome} (ID corretor: ${usuario.corretor_id||usuario.id}). Lead atual com: ${corretorAtual}.`,
      usuario.nome);
  ok(res, {});
});

app.get('/api/admin/transferencias-pendentes', (req, res) => {
  if (!['admin','gestor'].includes(req.usuario?.perfil)) return err(res, 'Sem permissão');
  const rows = db.prepare(`
    SELECT l.id, l.nome, l.telefone, l.empreendimento_id, l.corretor_id,
           c.nome AS corretor_nome,
           e.nome AS empreendimento_nome,
           i.descricao AS solicitacao_descricao,
           i.usuario_nome AS solicitante_nome,
           i.criado_em AS solicitacao_em,
           i.id AS interacao_id,
           (SELECT cor2.id FROM corretores cor2
            WHERE i.descricao LIKE '%ID corretor: ' || cor2.id || '%') AS solicitante_corretor_id
    FROM interacoes i
    JOIN leads l ON l.id = i.lead_id
    LEFT JOIN corretores c ON c.id = l.corretor_id
    LEFT JOIN empreendimentos e ON e.id = l.empreendimento_id
    WHERE i.tipo = 'solicitacao_transferencia'
      AND i.criado_em >= datetime('now', '-30 days', 'localtime')
      AND NOT EXISTS (
        SELECT 1 FROM interacoes i2
        WHERE i2.lead_id = i.lead_id
          AND i2.tipo = 'transferencia_resolvida'
          AND i2.criado_em > i.criado_em
      )
    GROUP BY l.id
    ORDER BY i.criado_em DESC
  `).all();
  ok(res, rows);
});

app.post('/api/admin/transferencias-pendentes/:interacaoId/resolver', (req, res) => {
  if (!['admin','gestor'].includes(req.usuario?.perfil)) return err(res, 'Sem permissão');
  const { lead_id, acao, corretor_id } = req.body;
  if (acao === 'transferir' && corretor_id) {
    db.prepare('UPDATE leads SET corretor_id=?, status=? WHERE id=?').run(corretor_id, 'com_corretor', lead_id);
  }
  db.prepare('INSERT INTO interacoes(lead_id,tipo,descricao,usuario_nome) VALUES(?,?,?,?)')
    .run(lead_id, 'transferencia_resolvida',
      acao === 'transferir' ? `Transferência aprovada por ${req.usuario.nome}.` : `Solicitação negada por ${req.usuario.nome}.`,
      req.usuario.nome);
  ok(res, {});
});

// ─── VISITAS ──────────────────────────────────────────────────────────────────

app.get('/api/leads/:id/visitas', (req, res) => {
  const rows = db.prepare('SELECT v.*, c.nome as corretor_nome, e.nome as emp_nome FROM visitas v LEFT JOIN corretores c ON c.id=v.corretor_id LEFT JOIN empreendimentos e ON e.id=v.empreendimento_id WHERE v.lead_id=? ORDER BY v.data_visita DESC').all(parseInt(req.params.id));
  ok(res, rows);
});

app.post('/api/leads/:id/visitas', (req, res) => {
  const { corretor_id, empreendimento_id, data_visita, unidade_interesse, proximo_passo, observacoes } = req.body;
  if (!data_visita) return err(res, 'Data da visita obrigatória');
  const r = db.prepare('INSERT INTO visitas(lead_id,corretor_id,empreendimento_id,data_visita,unidade_interesse,proximo_passo,observacoes) VALUES(?,?,?,?,?,?,?)').run(parseInt(req.params.id), corretor_id||null, empreendimento_id||null, data_visita, unidade_interesse||null, proximo_passo||null, observacoes||null);
  ok(res, { id: r.lastInsertRowid });
});

app.delete('/api/visitas/:id', (req, res) => {
  db.prepare('DELETE FROM visitas WHERE id=?').run(parseInt(req.params.id));
  ok(res, {});
});

// Webhook para receber leads do chatbot WhatsApp
app.post("/api/leads/whatsapp", (req, res) => {
  const { telefone, nome, email, cidade, objetivo, faixa_investimento, prazo, empreendimento_interesse, tipo, score, resumo, historico } = req.body;
  if (!telefone) return err(res, "Telefone obrigatório");

  // Serializa o histórico de conversa (últimas 30 mensagens) para armazenar
  const conversa_whatsapp = historico && historico.length > 0
    ? JSON.stringify(historico.slice(-30))
    : null;

  // Resolve empreendimento_id a partir do interesse (texto livre da Débora)
  let empId = null;
  if (empreendimento_interesse) {
    const empMatch = db.prepare("SELECT id FROM empreendimentos WHERE nome LIKE ? ORDER BY id LIMIT 1")
      .get(`%${empreendimento_interesse.substring(0, 20)}%`);
    if (!empMatch && empreendimento_interesse.length > 5) {
      // Tenta com os primeiros 6 chars (pega "Germân" de "Germânia Loteamento", etc.)
      const empMatch2 = db.prepare("SELECT id FROM empreendimentos WHERE nome LIKE ? ORDER BY id LIMIT 1")
        .get(`%${empreendimento_interesse.substring(0, 6)}%`);
      empId = empMatch2?.id || null;
    } else {
      empId = empMatch?.id || null;
    }
  }

  const existente = db.prepare("SELECT id, status FROM leads WHERE telefone=?").get(telefone);
  if (existente) {
    let novoStatus = existente.status;
    if (score >= 60 && existente.status === 'novo') novoStatus = 'qualificado';
    const scoreAjustado = novoStatus === 'vendido' ? 100 : Math.min(score || 0, 90);
    db.prepare(`UPDATE leads SET
      nome=COALESCE(?,nome), email=COALESCE(?,email), cidade=COALESCE(?,cidade), objetivo=COALESCE(?,objetivo),
      faixa_investimento=COALESCE(?,faixa_investimento), prazo=COALESCE(?,prazo),
      empreendimento_interesse=COALESCE(?,empreendimento_interesse),
      empreendimento_id=COALESCE(empreendimento_id,?),
      tipo=COALESCE(?,tipo), score=COALESCE(?,score), resumo=COALESCE(?,resumo),
      conversa_whatsapp=COALESCE(?,conversa_whatsapp),
      status=?, atualizado_em=CURRENT_TIMESTAMP WHERE id=?`)
      .run(nome||null, email||null, cidade||null, objetivo||null, faixa_investimento||null, prazo||null,
           empreendimento_interesse||null, empId,
           tipo||null, scoreAjustado||null, resumo||null,
           conversa_whatsapp, novoStatus, existente.id);
    return ok(res, { id: existente.id, atualizado: true });
  }
  const r = db.prepare(`INSERT INTO leads
    (nome,email,telefone,cidade,objetivo,faixa_investimento,prazo,empreendimento_interesse,empreendimento_id,tipo,score,resumo,conversa_whatsapp,status,origem)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'novo','whatsapp')`)
    .run(nome, email||null, telefone, cidade, objetivo, faixa_investimento, prazo, empreendimento_interesse, empId, tipo||null, score||0, resumo||null, conversa_whatsapp);
  ok(res, { id: r.lastInsertRowid, criado: true });
});

// GET /api/disponibilidade — resumo público de unidades por empreendimento (uso: chatbot Débora)
app.get("/api/disponibilidade", (req, res) => {
  const emps = db.prepare("SELECT id, nome, espelho_slug FROM empreendimentos WHERE id IN (SELECT DISTINCT empreendimento_id FROM unidades)").all();
  const result = emps.map(e => {
    const rows = db.prepare("SELECT status FROM unidades WHERE empreendimento_id=?").all(e.id);
    const total = rows.length;
    const disponiveis = rows.filter(u => u.status === 'disponivel').length;
    const ocupados = rows.filter(u => ['vendido','reservado','pre_reserva','proposta','ativo'].includes(u.status)).length;
    return { id: e.id, nome: e.nome, slug: e.espelho_slug, total, disponiveis, ocupados };
  });
  ok(res, result);

});

// GET /api/leads/por-telefone/:telefone — busca lead e conversa whatsapp pelo número
app.get("/api/leads/por-telefone/:telefone", (req, res) => {
  let tel = req.params.telefone.replace(/\D/g, '');
  if (!tel.startsWith('55')) tel = '55' + tel;
  const lead = db.prepare("SELECT id, nome, score, resumo, conversa_whatsapp, objetivo, cidade, empreendimento_interesse, tipo, faixa_investimento FROM leads WHERE telefone=? OR telefone=?").get(tel, tel.replace(/^55/, ''));
  if (!lead) return res.status(404).json({ erro: 'Lead não encontrado' });
  ok(res, lead);
});

// ─── VENDAS ───────────────────────────────────────────────────────────────────

app.get("/api/vendas", (req, res) => {
  let sql = `
    SELECT v.*,
           l.nome as lead_nome, l.telefone as lead_telefone,
           c.nome as corretor_nome, e.nome as empreendimento_nome,
           COALESCE(v.cliente_id, e.cliente_id) as cliente_id,
           COALESCE(cl.razao_social, cl2.razao_social) as cliente_nome,
           vg.numero as vaga_numero, vg.bloco as vaga_bloco, vg.tipo as vaga_tipo,
           COALESCE(NULLIF(v.imovel,''),
             CASE WHEN u.lote IS NOT NULL THEN
               'Lote ' || u.lote || CASE WHEN u.quadra IS NOT NULL AND u.quadra != '' THEN ' · Q' || u.quadra ELSE '' END
             END
           ) as imovel
    FROM vendas v
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN corretores c ON c.id = v.corretor_id
    LEFT JOIN empreendimentos e ON e.id = v.empreendimento_id
    LEFT JOIN clientes cl ON cl.id = v.cliente_id
    LEFT JOIN clientes cl2 ON cl2.id = e.cliente_id
    LEFT JOIN vagas_garagem vg ON vg.id = v.vaga_id
    LEFT JOIN unidades u ON u.id = v.unidade_id
    WHERE 1=1
  `;
  const params = [];
  // Corretor só vê as próprias vendas
  if (req.usuario?.perfil === 'corretor' && req.usuario?.corretor_id) {
    sql += " AND v.corretor_id=?"; params.push(req.usuario.corretor_id);
  }
  sql += " ORDER BY v.data_venda DESC";
  ok(res, aplicarMascara(db.prepare(sql).all(...params), req.usuario?.perfil));
});

// ─── MASCARAMENTO DE PII PARA CORRETORES (LGPD) ──────────────────────────────

function mascaraTelefone(tel) {
  if (!tel) return tel;
  const digits = tel.replace(/\D/g, '');
  if (digits.length < 10) return tel;
  // Formato: (DD) 9.****-XXXX — mantém DDD e últimos 4 dígitos
  const ddd = digits.slice(-10, -8);
  const ultimos4 = digits.slice(-4);
  return `(${ddd}) *.****-${ultimos4}`;
}

function mascaraEmail(email) {
  if (!email) return email;
  const [local, dominio] = email.split('@');
  if (!dominio) return email;
  return `${local[0] || ''}***@${dominio}`;
}

function mascaraCpf(cpf) {
  if (!cpf) return cpf;
  return cpf.replace(/\d(?=\d{2})/g, '*').replace(/(\*+)(\d{2})-(\d{2})/, '***.$1-**').slice(0, 14) || '***.***.***.***';
}

function mascararPII(obj) {
  if (!obj) return obj;
  const r = { ...obj };
  if (r.telefone)          r.telefone          = mascaraTelefone(r.telefone);
  if (r.lead_telefone)     r.lead_telefone     = mascaraTelefone(r.lead_telefone);
  if (r.email)             r.email             = mascaraEmail(r.email);
  if (r.cpf)               r.cpf               = '***.***.***-**';
  if (r.lead_cpf)          r.lead_cpf          = '***.***.***-**';
  if (r.rg)                r.rg                = '**.***.***-*';
  if (r.representante_cpf) r.representante_cpf = '***.***.***-**';
  if (r.representante_rg)  r.representante_rg  = '**.***.***-*';
  if (r.cnpj)              r.cnpj              = '**.***.***/****-**';
  return r;
}

function aplicarMascara(dados, perfil) {
  if (perfil !== 'corretor') return dados;
  return Array.isArray(dados) ? dados.map(mascararPII) : mascararPII(dados);
}

// ─── PAINEL DO CORRETOR ───────────────────────────────────────────────────────

function guardaCorretor(req, res) {
  const id = req.usuario?.corretor_id;
  if (!id) { err(res, 'Usuário não vinculado a um corretor'); return null; }
  return id;
}

// Verifica se o corretor tem acesso a um empreendimento específico.
// Retorna true se admin/gestor/incorporador, ou se o corretor tem liberado=1.
function corretorTemAcesso(usuario, empId) {
  if (!usuario) return false;
  if (['admin','gestor','incorporador'].includes(usuario.perfil)) return true;
  if (usuario.perfil !== 'corretor' || !usuario.corretor_id) return false;
  const temRegistro = db.prepare('SELECT 1 FROM corretor_empreendimento_acesso WHERE corretor_id=? LIMIT 1').get(usuario.corretor_id);
  if (!temRegistro) {
    // Sem registros: usa visibilidade global do empreendimento
    const emp = db.prepare('SELECT COALESCE(config_visivel,1) AS visivel FROM empreendimentos WHERE id=?').get(empId);
    return emp?.visivel === 1;
  }
  const acesso = db.prepare('SELECT liberado FROM corretor_empreendimento_acesso WHERE corretor_id=? AND empreendimento_id=?').get(usuario.corretor_id, empId);
  return acesso?.liberado === 1;
}

app.get("/api/corretor/painel", (req, res) => {
  const corretorId = guardaCorretor(req, res); if (!corretorId) return;
  const corretor   = db.prepare('SELECT * FROM corretores WHERE id=?').get(corretorId);

  // Vendas R2X
  const vendasR2X = db.prepare(`
    SELECT v.*, e.nome as empreendimento_nome, l.nome as lead_nome, l.telefone as lead_tel
    FROM vendas v
    LEFT JOIN empreendimentos e ON e.id = v.empreendimento_id
    LEFT JOIN leads l ON l.id = v.lead_id
    WHERE v.corretor_id=? AND v.status='ativo'
    ORDER BY v.data_venda DESC
  `).all(corretorId);

  // Vendas próprias (externas)
  const vendasProprias = db.prepare(
    `SELECT * FROM corretor_vendas_proprias WHERE corretor_id=? ORDER BY data_venda DESC`
  ).all(corretorId);

  // KPIs R2X
  const r2xTotalVendido = vendasR2X.reduce((s,v)=>s+(v.valor||0),0);
  const r2xComPend      = vendasR2X.filter(v=>v.comissao_corretor_status==='pendente').reduce((s,v)=>s+(v.comissao_corretor_valor||0),0);
  const r2xComPaga      = vendasR2X.filter(v=>v.comissao_corretor_status==='pago').reduce((s,v)=>s+(v.comissao_corretor_valor||0),0);

  // KPIs próprios
  const propTotalVendido = vendasProprias.reduce((s,v)=>s+(v.valor_venda||0),0);
  const propComPend      = vendasProprias.filter(v=>v.status_comissao!=='recebido').reduce((s,v)=>s+Math.max(0,(v.comissao_valor||0)-(v.valor_recebido||0)),0);
  const propComPaga      = vendasProprias.reduce((s,v)=>s+(v.valor_recebido||0),0);

  // Meta do mês atual
  const agora = new Date();
  const mesAtual = agora.getMonth() + 1;
  const anoAtual = agora.getFullYear();
  const meta = db.prepare(`SELECT * FROM corretor_metas_mensais WHERE corretor_id=? AND mes=? AND ano=?`)
    .get(corretorId, mesAtual, anoAtual) || { meta_vgv: 0, meta_qtd: 0, meta_comissao: 0 };

  // Clientes (para aniversariantes)
  const clientes = db.prepare(`SELECT * FROM corretor_clientes WHERE corretor_id=? ORDER BY nome ASC`).all(corretorId);

  // Tarefas de hoje e atrasadas
  const hoje = agora.toISOString().split('T')[0];
  const tarefasHoje      = db.prepare(`SELECT * FROM corretor_tarefas WHERE corretor_id=? AND data_tarefa=? AND concluida=0 ORDER BY hora ASC`).all(corretorId, hoje);
  const tarefasAtrasadas = db.prepare(`SELECT * FROM corretor_tarefas WHERE corretor_id=? AND data_tarefa<? AND concluida=0 ORDER BY data_tarefa ASC`).all(corretorId, hoje);

  // Corretor vê suas próprias vendas (sem campos internos R2X: percentual_r2x, comissao_r2x)
  if (req.usuario?.perfil === 'corretor') {
    const vendasSanitizadas = vendasR2X.map(({ percentual_r2x, comissao_r2x, ...v }) => v);
    return ok(res, {
      corretor,
      vendasR2X    : vendasSanitizadas,
      vendasProprias: [],
      r2xTotalVendido, r2xComPend, r2xComPaga,
      propTotalVendido: 0, propComPend: 0, propComPaga: 0,
      totalVendido : r2xTotalVendido,
      comPendente  : r2xComPend,
      comPaga      : r2xComPaga,
      qtdVendas    : vendasR2X.length,
      meta, clientes, tarefasHoje, tarefasAtrasadas,
    });
  }
  ok(res, {
    corretor,
    vendasR2X, r2xTotalVendido, r2xComPend, r2xComPaga,
    vendasProprias, propTotalVendido, propComPend, propComPaga,
    totalVendido : r2xTotalVendido + propTotalVendido,
    comPendente  : r2xComPend + propComPend,
    comPaga      : r2xComPaga + propComPaga,
    qtdVendas    : vendasR2X.length + vendasProprias.length,
    meta, clientes, tarefasHoje, tarefasAtrasadas,
  });
});

// CRUD — Vendas próprias do corretor
app.get("/api/corretor/vendas-proprias", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  ok(res, db.prepare(`SELECT * FROM corretor_vendas_proprias WHERE corretor_id=? ORDER BY data_venda DESC`).all(cid));
});

app.post("/api/corretor/vendas-proprias", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const { data_venda, empreendimento, imovel, cliente_nome, valor_venda, comissao_pct, comissao_valor, status_comissao, valor_recebido, observacoes } = req.body;
  if (!data_venda || !valor_venda) return err(res, 'Data e valor são obrigatórios');
  const r = db.prepare(`
    INSERT INTO corretor_vendas_proprias
      (corretor_id, data_venda, empreendimento, imovel, cliente_nome, valor_venda, comissao_pct, comissao_valor, status_comissao, valor_recebido, observacoes)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)
  `).run(cid, data_venda, empreendimento||null, imovel||null, cliente_nome||null,
         parseFloat(valor_venda)||0, parseFloat(comissao_pct)||null,
         parseFloat(comissao_valor)||null, status_comissao||'pendente',
         parseFloat(valor_recebido)||0, observacoes||null);
  ok(res, { id: r.lastInsertRowid });
});

app.put("/api/corretor/vendas-proprias/:id", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const id = parseInt(req.params.id);
  const row = db.prepare('SELECT * FROM corretor_vendas_proprias WHERE id=? AND corretor_id=?').get(id, cid);
  if (!row) return err(res, 'Não encontrado', 404);
  const { data_venda, empreendimento, imovel, cliente_nome, valor_venda, comissao_pct, comissao_valor, status_comissao, valor_recebido, observacoes } = req.body;
  db.prepare(`
    UPDATE corretor_vendas_proprias
    SET data_venda=?, empreendimento=?, imovel=?, cliente_nome=?, valor_venda=?,
        comissao_pct=?, comissao_valor=?, status_comissao=?, valor_recebido=?, observacoes=?
    WHERE id=? AND corretor_id=?
  `).run(data_venda||row.data_venda, empreendimento??row.empreendimento,
         imovel??row.imovel, cliente_nome??row.cliente_nome,
         parseFloat(valor_venda)||row.valor_venda, parseFloat(comissao_pct)||row.comissao_pct,
         parseFloat(comissao_valor)||row.comissao_valor, status_comissao||row.status_comissao,
         parseFloat(valor_recebido)??row.valor_recebido, observacoes??row.observacoes,
         id, cid);
  ok(res, {});
});

app.delete("/api/corretor/vendas-proprias/:id", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  db.prepare('DELETE FROM corretor_vendas_proprias WHERE id=? AND corretor_id=?').run(parseInt(req.params.id), cid);
  ok(res, {});
});

// ─── CORRETOR: CONFIGURAÇÃO FINANCEIRA ───────────────────────────────────────
app.get("/api/corretor/config", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const row = db.prepare('SELECT * FROM corretor_config WHERE corretor_id=?').get(cid);
  ok(res, row || { imobiliaria_nome: null, imobiliaria_split_pct: 0 });
});

app.put("/api/corretor/config", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const { imobiliaria_nome, imobiliaria_split_pct } = req.body;
  db.prepare(`
    INSERT INTO corretor_config (corretor_id, imobiliaria_nome, imobiliaria_split_pct)
    VALUES (?,?,?)
    ON CONFLICT(corretor_id) DO UPDATE SET imobiliaria_nome=excluded.imobiliaria_nome, imobiliaria_split_pct=excluded.imobiliaria_split_pct
  `).run(cid, imobiliaria_nome||null, parseFloat(imobiliaria_split_pct)||0);
  ok(res, {});
});

// ─── CORRETOR: ALTERAR SENHA ─────────────────────────────────────────────────
app.put("/api/corretor/senha", autenticar, (req, res) => {
  const u = req.usuario;
  if (!u) return err(res, 'Não autenticado', 401);
  const { senha_atual, senha_nova } = req.body;
  if (!senha_atual || !senha_nova) return err(res, 'Campos obrigatórios');
  if (senha_nova.length < 6) return err(res, 'A nova senha deve ter pelo menos 6 caracteres');
  const usuario = db.prepare('SELECT * FROM usuarios WHERE id=?').get(u.id);
  if (!usuario) return err(res, 'Usuário não encontrado', 404);
  if (hashSenha(senha_atual, usuario.salt) !== usuario.senha_hash) return err(res, 'Senha atual incorreta', 400);
  const novoSalt = gerarSalt();
  const novoHash = hashSenha(senha_nova, novoSalt);
  db.prepare('UPDATE usuarios SET senha_hash=?, salt=? WHERE id=?').run(novoHash, novoSalt, u.id);
  ok(res, {});
});

// ─── CORRETOR: DESPESAS ───────────────────────────────────────────────────────
app.get("/api/corretor/despesas", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  ok(res, db.prepare(`SELECT * FROM corretor_despesas WHERE corretor_id=? ORDER BY recorrente DESC, data_pagamento DESC`).all(cid));
});

app.post("/api/corretor/despesas", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const { descricao, categoria, valor, data_pagamento, recorrente, status, observacoes } = req.body;
  if (!descricao || !valor) return err(res, 'Descrição e valor obrigatórios');
  const r = db.prepare(`
    INSERT INTO corretor_despesas (corretor_id, descricao, categoria, valor, data_pagamento, recorrente, status, observacoes)
    VALUES (?,?,?,?,?,?,?,?)
  `).run(cid, descricao, categoria||'outros', parseFloat(valor), data_pagamento||null, recorrente?1:0, status||'pago', observacoes||null);
  ok(res, { id: r.lastInsertRowid });
});

app.put("/api/corretor/despesas/:id", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const id = parseInt(req.params.id);
  const row = db.prepare('SELECT * FROM corretor_despesas WHERE id=? AND corretor_id=?').get(id, cid);
  if (!row) return err(res, 'Não encontrado');
  const { descricao, categoria, valor, data_pagamento, recorrente, status, observacoes } = req.body;
  db.prepare(`
    UPDATE corretor_despesas SET descricao=?, categoria=?, valor=?, data_pagamento=?, recorrente=?, status=?, observacoes=?
    WHERE id=? AND corretor_id=?
  `).run(descricao||row.descricao, categoria||row.categoria, parseFloat(valor)||row.valor,
         data_pagamento||null, recorrente!==undefined?parseInt(recorrente):row.recorrente,
         status||row.status, observacoes||null, id, cid);
  ok(res, {});
});

app.delete("/api/corretor/despesas/:id", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  db.prepare('DELETE FROM corretor_despesas WHERE id=? AND corretor_id=?').run(parseInt(req.params.id), cid);
  ok(res, {});
});

// ─── CORRETOR: FLUXO DE CAIXA PROJETADO ──────────────────────────────────────
app.get("/api/corretor/fluxo", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;

  const config    = db.prepare('SELECT * FROM corretor_config WHERE corretor_id=?').get(cid) || {};
  const splitPct  = config.imobiliaria_split_pct || 0;
  const despesas  = db.prepare('SELECT * FROM corretor_despesas WHERE corretor_id=?').all(cid);

  // Comissões pendentes R2X
  const comR2X = db.prepare(`
    SELECT comissao_corretor_valor, data_venda FROM vendas
    WHERE corretor_id=? AND status='ativo' AND comissao_corretor_status='pendente' AND comissao_corretor_valor > 0
  `).all(cid);

  // Comissões pendentes vendas próprias
  const comProp = db.prepare(`
    SELECT comissao_valor, valor_recebido, data_venda FROM corretor_vendas_proprias
    WHERE corretor_id=? AND status_comissao != 'recebido' AND comissao_valor > 0
  `).all(cid);

  const hoje = new Date();
  const meses = [];

  for (let i = 0; i < 6; i++) {
    const d    = new Date(hoje.getFullYear(), hoje.getMonth() + i, 1);
    const mes  = d.getMonth() + 1;
    const ano  = d.getFullYear();
    const msStr = `${ano}-${String(mes).padStart(2,'0')}`;

    // Despesas recorrentes (todo mês)
    const recorrentes = despesas.filter(x => x.recorrente).reduce((s,x) => s + x.valor, 0);

    // Despesas avulsas pendentes com data neste mês
    const pontual = despesas
      .filter(x => !x.recorrente && x.status === 'pendente' && (x.data_pagamento||'').startsWith(msStr))
      .reduce((s,x) => s + x.valor, 0);

    // Entradas: comissões pendentes vão para o mês atual apenas (sem data exata conhecida)
    let entR2X = 0, entProp = 0;
    if (i === 0) {
      entR2X  = comR2X.reduce((s,v) => s + (v.comissao_corretor_valor||0), 0);
      entProp = comProp.reduce((s,v) => s + Math.max(0, (v.comissao_valor||0) - (v.valor_recebido||0)), 0);
    }
    const entBruta   = entR2X + entProp;
    const split      = entBruta * splitPct / 100;
    const entLiquida = entBruta - split;
    const saidas     = recorrentes + pontual;

    meses.push({ mes, ano, msStr, entBruta, entLiquida, split, splitPct, entR2X, entProp, recorrentes, pontual, saidas, saldo: entLiquida - saidas });
  }

  // Saldo acumulado
  let acumulado = 0;
  for (const m of meses) { acumulado += m.saldo; m.acumulado = acumulado; }

  ok(res, { meses, config, despesas, splitPct });
});

// ─── CORRETOR: AGENDA DE TAREFAS ─────────────────────────────────────────────
app.get("/api/corretor/tarefas", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const { concluida } = req.query;
  let sql = `SELECT * FROM corretor_tarefas WHERE corretor_id=?`;
  const params = [cid];
  if (concluida !== undefined) { sql += ` AND concluida=?`; params.push(parseInt(concluida)); }
  sql += ` ORDER BY concluida ASC, data_tarefa ASC, hora ASC`;
  ok(res, db.prepare(sql).all(...params));
});

app.post("/api/corretor/tarefas", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const { titulo, tipo, cliente_nome, data_tarefa, hora, observacoes } = req.body;
  if (!titulo) return err(res, 'Título obrigatório');
  const r = db.prepare(`
    INSERT INTO corretor_tarefas (corretor_id, titulo, tipo, cliente_nome, data_tarefa, hora, observacoes)
    VALUES (?,?,?,?,?,?,?)
  `).run(cid, titulo, tipo||'ligacao', cliente_nome||null, data_tarefa||null, hora||null, observacoes||null);
  ok(res, { id: r.lastInsertRowid });
});

app.put("/api/corretor/tarefas/:id", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const id = parseInt(req.params.id);
  const row = db.prepare('SELECT * FROM corretor_tarefas WHERE id=? AND corretor_id=?').get(id, cid);
  if (!row) return err(res, 'Não encontrado');
  const { titulo, tipo, cliente_nome, data_tarefa, hora, concluida, observacoes } = req.body;
  db.prepare(`
    UPDATE corretor_tarefas SET titulo=?, tipo=?, cliente_nome=?, data_tarefa=?, hora=?, concluida=?, observacoes=?
    WHERE id=? AND corretor_id=?
  `).run(titulo??row.titulo, tipo??row.tipo, cliente_nome??null, data_tarefa??null, hora??null,
         concluida!==undefined?parseInt(concluida):row.concluida, observacoes??null, id, cid);
  ok(res, {});
});

app.delete("/api/corretor/tarefas/:id", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  db.prepare('DELETE FROM corretor_tarefas WHERE id=? AND corretor_id=?').run(parseInt(req.params.id), cid);
  ok(res, {});
});

// ─── CORRETOR: META MENSAL ────────────────────────────────────────────────────
app.get("/api/corretor/meta", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const mes = parseInt(req.query.mes) || (new Date().getMonth() + 1);
  const ano = parseInt(req.query.ano) || new Date().getFullYear();
  const row = db.prepare(`SELECT * FROM corretor_metas_mensais WHERE corretor_id=? AND mes=? AND ano=?`).get(cid, mes, ano);
  ok(res, row || { meta_vgv: 0, meta_qtd: 0, meta_comissao: 0, mes, ano });
});

app.post("/api/corretor/meta", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const { mes, ano, meta_vgv, meta_qtd, meta_comissao } = req.body;
  db.prepare(`
    INSERT INTO corretor_metas_mensais (corretor_id, mes, ano, meta_vgv, meta_qtd, meta_comissao)
    VALUES (?,?,?,?,?,?)
    ON CONFLICT(corretor_id, mes, ano) DO UPDATE SET meta_vgv=excluded.meta_vgv, meta_qtd=excluded.meta_qtd, meta_comissao=excluded.meta_comissao
  `).run(cid, mes, ano, meta_vgv||0, meta_qtd||0, meta_comissao||0);
  ok(res, {});
});

// ─── CORRETOR: CLIENTES PRÓPRIOS ──────────────────────────────────────────────
app.get("/api/corretor/clientes", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  // Clientes cadastrados diretamente pelo corretor
  const proprios = db.prepare(`SELECT *, 'proprio' AS origem_tipo FROM corretor_clientes WHERE corretor_id=?`).all(cid);
  // Leads da tabela principal atribuídos a este corretor (com nome do empreendimento e status de venda)
  const leadsAtrib = db.prepare(`
    SELECT l.id, l.nome, l.cpf, l.telefone, l.email, l.cidade, l.estado, l.aniversario, l.observacoes,
           l.empreendimento_id, e.nome AS empreendimento_nome,
           l.status AS lead_status, l.criado_em, 'lead' AS origem_tipo,
           CASE WHEN v.id IS NOT NULL THEN 1 ELSE 0 END AS tem_venda,
           v.status AS venda_status
    FROM leads l
    LEFT JOIN empreendimentos e ON e.id = l.empreendimento_id
    LEFT JOIN vendas v ON v.lead_id = l.id AND v.status IN ('proposta','aprovado','ativo')
    WHERE l.corretor_id=?
    GROUP BY l.id
    ORDER BY l.nome ASC
  `).all(cid);
  // Unifica: leads primeiro (mais completos), depois clientes próprios não duplicados por CPF
  const cpfsSeen = new Set(leadsAtrib.filter(l => l.cpf).map(l => l.cpf));
  const filtrados = proprios.filter(p => !p.cpf || !cpfsSeen.has(p.cpf));
  const todos = [...leadsAtrib, ...filtrados].sort((a,b) => (a.nome||'').localeCompare(b.nome||''));
  ok(res, aplicarMascara(todos, req.usuario?.perfil));
});

app.post("/api/corretor/clientes", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const { nome, cpf, telefone, email, cidade, estado, aniversario, observacoes, empreendimento_id } = req.body;
  if (!nome) return err(res, 'Nome obrigatório');
  if (!empreendimento_id) return err(res, 'Empreendimento obrigatório');
  const empId = parseInt(empreendimento_id);
  if (!db.prepare("SELECT id FROM empreendimentos WHERE id=?").get(empId)) return err(res, 'Empreendimento não encontrado', 404);
  const MSG_DUP = 'Cliente já cadastrado, favor entrar em contato com a R2X.';
  if (telefone) {
    const telLimpo = telefone.replace(/\D/g, '');
    if (telLimpo.length >= 10) {
      const dup = db.prepare("SELECT id FROM corretor_clientes WHERE REPLACE(REPLACE(REPLACE(REPLACE(telefone,' ',''),'-',''),'(',''),')','')=? LIMIT 1").get(telLimpo)
              || db.prepare("SELECT id FROM leads WHERE REPLACE(REPLACE(REPLACE(REPLACE(telefone,' ',''),'-',''),'(',''),')','')=? LIMIT 1").get(telLimpo);
      if (dup) return err(res, MSG_DUP, 409);
    }
  }
  if (cpf) {
    const cpfLimpo = cpf.replace(/\D/g, '');
    if (cpfLimpo.length >= 11) {
      const dup = db.prepare("SELECT id FROM corretor_clientes WHERE REPLACE(REPLACE(REPLACE(cpf,'.',''),'-',''),'/','')=? LIMIT 1").get(cpfLimpo)
              || db.prepare("SELECT id FROM leads WHERE REPLACE(REPLACE(REPLACE(cpf,'.',''),'-',''),'/','')=? LIMIT 1").get(cpfLimpo);
      if (dup) return err(res, MSG_DUP, 409);
    }
  }
  // Insere diretamente em leads para entrar no kanban do empreendimento
  const r = db.prepare(`
    INSERT INTO leads (corretor_id, empreendimento_id, nome, cpf, telefone, email, cidade, estado, aniversario, observacoes, status, origem, tipo_cadastro)
    VALUES (?,?,?,?,?,?,?,?,?,?,'novo','corretor_crm','pasta')
  `).run(cid, empId, nome, cpf||null, telefone||null, email||null, cidade||null, estado||null, aniversario||null, observacoes||null);
  ok(res, { id: r.lastInsertRowid });
});

app.put("/api/corretor/clientes/:id", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  const id = parseInt(req.params.id);
  const row = db.prepare('SELECT * FROM corretor_clientes WHERE id=? AND corretor_id=?').get(id, cid);
  if (!row) return err(res, 'Não encontrado');
  const { nome, cpf, telefone, email, cidade, estado, aniversario, observacoes, empreendimento_id } = req.body;
  if (empreendimento_id) {
    // Migra para leads e remove de corretor_clientes
    const empId = parseInt(empreendimento_id);
    if (!db.prepare("SELECT id FROM empreendimentos WHERE id=?").get(empId)) return err(res, 'Empreendimento não encontrado', 404);
    const r = db.prepare(`
      INSERT INTO leads (corretor_id, empreendimento_id, nome, cpf, telefone, email, cidade, estado, aniversario, observacoes, status, origem, tipo_cadastro)
      VALUES (?,?,?,?,?,?,?,?,?,?,'novo','corretor_crm','pasta')
    `).run(cid, empId, nome||row.nome, cpf||null, telefone||null, email||null, cidade||null, estado||null, aniversario||null, observacoes||null);
    db.prepare('DELETE FROM corretor_clientes WHERE id=? AND corretor_id=?').run(id, cid);
    return ok(res, { id: r.lastInsertRowid, migrated: true });
  }
  db.prepare(`
    UPDATE corretor_clientes SET nome=?, cpf=?, telefone=?, email=?, cidade=?, estado=?, aniversario=?, observacoes=?
    WHERE id=? AND corretor_id=?
  `).run(nome||row.nome, cpf||null, telefone||null, email||null, cidade||null, estado||null, aniversario||null, observacoes||null, id, cid);
  ok(res, {});
});

app.delete("/api/corretor/clientes/:id", (req, res) => {
  const cid = guardaCorretor(req, res); if (!cid) return;
  db.prepare('DELETE FROM corretor_clientes WHERE id=? AND corretor_id=?').run(parseInt(req.params.id), cid);
  ok(res, {});
});

// Helper: gera/atualiza entradas financeiras de comissão de uma venda
function sincronizarComissaoVenda(vendaId) {
  const v = db.prepare("SELECT * FROM vendas WHERE id=?").get(vendaId);
  if (!v) return null;

  // Remove entradas antigas vinculadas
  db.prepare("DELETE FROM financeiro_entradas WHERE venda_id=? AND tipo='comissao_venda'").run(vendaId);

  if (v.status === 'distrato' || !v.empreendimento_id) return null;
  const emp = db.prepare("SELECT percentual_r2x, nome FROM empreendimentos WHERE id=?").get(v.empreendimento_id);

  // Usa override da venda se informado, senão usa % padrão do empreendimento
  const pctUsado = v.percentual_r2x_override ?? emp?.percentual_r2x;
  if (!pctUsado) return null;

  const comissao = parseFloat(((v.valor * pctUsado) / 100).toFixed(2));

  // Deriva descrição do imóvel: usa campo salvo ou busca na unidade
  let imovelDesc = v.imovel || '';
  if (!imovelDesc && v.unidade_id) {
    const u = db.prepare("SELECT lote, quadra, area_m2 FROM unidades WHERE id=?").get(v.unidade_id);
    if (u) {
      imovelDesc = 'Lote ' + u.lote
        + (u.quadra ? ' · Q' + u.quadra : '')
        + (u.area_m2 ? ' (' + u.area_m2 + 'm²)' : '');
    }
  }
  const imovelPart = imovelDesc ? `${imovelDesc} — ` : '';
  const descBase = `${imovelPart}${emp.nome}`;

  // Tenta ler parcelas de entrada (JSON: [{data, valor}, ...])
  let parcelas = null;
  try { parcelas = v.entrada_parcelas ? JSON.parse(v.entrada_parcelas) : null; } catch(_) {}

  if (parcelas && parcelas.length > 0) {
    // Comissão parcelada — uma entrada financeira por parcela de entrada
    const totalEntrada = parcelas.reduce((s, p) => s + (Number(p.valor) || 0), 0);
    const n = parcelas.length;
    let somaAlocada = 0;
    parcelas.forEach((p, i) => {
      const isUltima = i === n - 1;
      const pesoValor = totalEntrada > 0 ? (Number(p.valor) / totalEntrada) : (1 / n);
      // Última parcela leva o restante para evitar diferença de arredondamento
      const valorParcela = isUltima
        ? parseFloat((comissao - somaAlocada).toFixed(2))
        : parseFloat((comissao * pesoValor).toFixed(2));
      somaAlocada += valorParcela;
      const pad = x => String(x).padStart(2,'0');
      const desc = n > 1 ? `${descBase} ${pad(i+1)}/${pad(n)}` : descBase;
      db.prepare(`INSERT INTO financeiro_entradas
        (empreendimento_id,venda_id,descricao,tipo,valor,data_prevista,status,parcela_num,parcela_total)
        VALUES (?,?,?,?,?,?,?,?,?)`)
        .run(v.empreendimento_id, vendaId, desc, 'comissao_venda',
             valorParcela, p.data || v.data_venda, 'pendente',
             n > 1 ? i+1 : null, n > 1 ? n : null);
    });
  } else {
    // Sem parcelas de entrada — entrada única na data da venda
    db.prepare(`INSERT INTO financeiro_entradas
      (empreendimento_id,venda_id,descricao,tipo,valor,data_prevista,status)
      VALUES (?,?,?,?,?,?,?)`)
      .run(v.empreendimento_id, vendaId, descBase, 'comissao_venda', comissao, v.data_venda, 'pendente');
  }

  // Atualiza valores calculados na venda (salva o % efetivamente usado)
  db.prepare("UPDATE vendas SET percentual_r2x=?, comissao_r2x=? WHERE id=?").run(pctUsado, comissao, vendaId);
  return comissao;
}

// Retorna unidades vinculadas a uma venda
app.get("/api/vendas/:id/unidades", autenticar, (req, res) => {
  const rows = db.prepare(`
    SELECT u.id, u.quadra, u.lote, u.area_m2, u.preco, u.status,
           e.tipo as emp_tipo
    FROM venda_unidades vu
    JOIN unidades u ON u.id = vu.unidade_id
    JOIN empreendimentos e ON e.id = u.empreendimento_id
    WHERE vu.venda_id = ?
  `).all(req.params.id);
  ok(res, rows);
});

// ─── RESERVA RÁPIDA ──────────────────────────────────────────────────────────
app.post("/api/vendas/reserva-rapida", autenticar, (req, res) => {
  const u = req.usuario;
  const { empreendimento_id, unidade_id, lead_nome, lead_telefone, corretor_id, condicao_proposta, from_espelho } = req.body;
  let lead_id = req.body.lead_id;
  if (!empreendimento_id || !unidade_id) return err(res, "Empreendimento e unidade obrigatórios");

  // Bloqueia corretor sem acesso ao empreendimento
  if (u?.perfil === 'corretor' && !corretorTemAcesso(u, parseInt(empreendimento_id)))
    return err(res, 'Acesso negado a este empreendimento', 403);

  // Corretor deve obrigatoriamente fornecer lead_id
  if (u?.perfil === 'corretor') {
    if (!lead_id) return err(res, "Selecione um lead cadastrado antes de reservar a unidade");
    let leadCheck = db.prepare("SELECT id, corretor_id FROM leads WHERE id=?").get(parseInt(lead_id));
    if (!leadCheck) {
      // Pode ser um cliente de corretor_clientes — migra automaticamente para leads
      const proprio = db.prepare("SELECT * FROM corretor_clientes WHERE id=? AND corretor_id=?").get(parseInt(lead_id), u.corretor_id);
      if (!proprio) return err(res, "Lead não encontrado");
      const migrado = db.prepare(`
        INSERT INTO leads (corretor_id, empreendimento_id, nome, cpf, telefone, email, cidade, estado, aniversario, observacoes, status, origem, tipo_cadastro)
        VALUES (?,?,?,?,?,?,?,?,?,?,'novo','corretor_crm','pasta')
      `).run(u.corretor_id, parseInt(empreendimento_id), proprio.nome, proprio.cpf||null, proprio.telefone||null, proprio.email||null, proprio.cidade||null, proprio.estado||null, proprio.aniversario||null, proprio.observacoes||null);
      db.prepare("DELETE FROM corretor_clientes WHERE id=?").run(proprio.id);
      lead_id = migrado.lastInsertRowid;
      leadCheck = { id: migrado.lastInsertRowid, corretor_id: u.corretor_id };
    }
    if (leadCheck.corretor_id && u.corretor_id && leadCheck.corretor_id !== u.corretor_id)
      return err(res, "Este lead não pertence ao seu cadastro");
  }
  // Admin/gestor: lead é opcional — pode reservar sem cliente

  // Verificar janela do lançamento (admin e gestor passam sem restrição)
  const lancAtivo = _getLancAtivo(empreendimento_id);
  if (lancAtivo && !['admin','gestor'].includes(u?.perfil)) {
    if (lancAtivo.status === 'agendado') {
      const msLeft = Math.max(0, new Date(lancAtivo.data_hora_inicio) - Date.now());
      const h = Math.floor(msLeft / 3600000);
      const m = Math.ceil((msLeft % 3600000) / 60000);
      const tempo = h > 0 ? `${h}h ${m}min` : `${m} minuto(s)`;
      return err(res, `Lançamento ainda não aberto. Inicia em ${tempo}.`, 403);
    }
    if (lancAtivo.status === 'encerrado') {
      return err(res, 'O período de lançamento foi encerrado. Reservas não aceitas.', 403);
    }
    // status === 'ativo' → prossegue
  }

  // Lê modo de reserva do empreendimento
  const empRow = db.prepare("SELECT modo_reserva FROM empreendimentos WHERE id=?").get(parseInt(empreendimento_id));
  const modoReserva = empRow?.modo_reserva || 'pre_reserva_pix';

  // Via espelho (from_espelho=true), todos os perfis seguem o modo_reserva configurado — sem bypass de admin.
  // Via CRM admin (from_espelho=false/null), admin/gestor/incorporador fazem reserva direta —
  // salvo quando passam modo='pre_reserva' explicitamente para forçar pré-reserva.
  const forcaPreReserva = req.body.modo === 'pre_reserva';
  const isAdminReserva = ['admin','gestor','incorporador'].includes(u?.perfil) && !from_espelho && !forcaPreReserva;
  const reservaDireta  = isAdminReserva || (!forcaPreReserva && modoReserva === 'reserva_direta');
  // Em modo pre_reserva_pix, condicao_proposta é apenas dado — status sempre pre_reserva para que o fluxo PIX funcione
  const statusInicial = reservaDireta ? 'reserva'
    : (condicao_proposta && modoReserva !== 'pre_reserva_pix' ? 'proposta' : 'pre_reserva');
  const statusUnidade = statusInicial === 'proposta' ? 'pre_reserva'
    : (statusInicial === 'reserva' ? 'reservado' : 'pre_reserva');

  try {
    const resultado = db.transaction(() => {
      // Reserva atômica: UPDATE só executa se disponível ou se este corretor tem janela de prioridade
      const uid = u?.corretor_id;
      const unidadeAtual = db.prepare("SELECT status, fila_prioridade_ate, fila_prioridade_corretor_id FROM unidades WHERE id=?").get(unidade_id);
      if (!unidadeAtual) throw Object.assign(new Error("Unidade não encontrada"), { status: 404 });

      const temPrioridade = unidadeAtual.fila_prioridade_ate && new Date(unidadeAtual.fila_prioridade_ate) > new Date();
      const estaDisponivel = unidadeAtual.status === 'disponivel';
      // Permite reservar unidade em pre_reserva se o corretor tem janela de prioridade ativa (próximo da fila)
      const podeComPrioridade = unidadeAtual.status === 'pre_reserva' && temPrioridade && unidadeAtual.fila_prioridade_corretor_id === uid;

      if (!estaDisponivel && !podeComPrioridade) {
        throw Object.assign(new Error(
          unidadeAtual.status === 'reservado' || unidadeAtual.status === 'pre_reserva'
            ? 'Esta unidade já está reservada por outro atendimento.'
            : 'Esta unidade não está disponível para reserva.'
        ), { status: 409 });
      }
      if (estaDisponivel && temPrioridade && unidadeAtual.fila_prioridade_corretor_id !== uid && u?.perfil === 'corretor') {
        throw Object.assign(new Error('Esta unidade está reservada temporariamente para outro corretor (janela de prioridade ativa). Aguarde.'), { status: 409 });
      }

      // Marca a unidade com o status correto (pre_reserva ou reserva)
      const upd = db.prepare(`UPDATE unidades SET status=?, fila_prioridade_ate=NULL, fila_prioridade_corretor_id=NULL WHERE id=? AND (status='disponivel' OR (status='pre_reserva' AND fila_prioridade_corretor_id=?))`).run(statusUnidade, unidade_id, uid);
      if (upd.changes === 0) {
        throw Object.assign(new Error('Esta unidade acabou de ser reservada por outro atendimento. Escolha outra.'), { status: 409 });
      }
      const unidade = db.prepare("SELECT preco FROM unidades WHERE id=?").get(unidade_id);

      const hoje = new Date().toISOString().slice(0, 10);
      let lead = null;
      if (lead_id) {
        lead = db.prepare("SELECT id FROM leads WHERE id=?").get(parseInt(lead_id));
      } else if (lead_nome && lead_telefone) {
        lead = db.prepare("SELECT id FROM leads WHERE telefone=? LIMIT 1").get(lead_telefone);
        if (!lead) {
          const r = db.prepare("INSERT INTO leads (nome, telefone, status, empreendimento_id) VALUES (?,?,?,?)")
            .run(lead_nome.trim(), lead_telefone.trim(), statusInicial, empreendimento_id);
          lead = { id: r.lastInsertRowid };
        }
      }
      // lead pode ser null para admin — venda fica sem cliente vinculado

      const cid = u?.corretor_id || corretor_id || null;
      const preco = unidade?.preco || 0;
      const cpJson = condicao_proposta ? JSON.stringify(condicao_proposta) : null;
      const valorTotal = condicao_proposta?.valor_total || preco;
      // prazo de 15 min só para pré-reserva com pix
      const prazoExpira = statusInicial === 'pre_reserva'
        ? new Date(Date.now() + 15 * 60 * 1000).toISOString().replace('T',' ').slice(0,19)
        : null;
      const rv = db.prepare(`INSERT INTO vendas
        (lead_id, empreendimento_id, corretor_id, unidade_id, valor, valor_total, data_venda, status, condicao_proposta, observacoes, comprovante_prazo_expira_em)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
        .run(lead?.id||null, empreendimento_id, cid, unidade_id, preco, valorTotal, hoje, statusInicial, cpJson,
          statusInicial === 'reserva' ? null : (condicao_proposta ? null : 'Reserva rápida — dados pendentes'),
          prazoExpira);

      db.prepare("INSERT OR IGNORE INTO venda_unidades (venda_id, unidade_id) VALUES (?,?)").run(rv.lastInsertRowid, unidade_id);
      if (lead?.id) {
        db.prepare("UPDATE leads SET status=?, empreendimento_id=COALESCE(empreendimento_id,?) WHERE id=?")
          .run(statusInicial, empreendimento_id, lead.id);
      }
      return { venda_id: rv.lastInsertRowid, lead_id: lead?.id||null, status: statusInicial, modo_reserva: modoReserva, comprovante_prazo_expira_em: prazoExpira };
    })();

    const logMsg = statusInicial === 'reserva' ? 'Reserva direta (sem PIX)' : 'Pré-reserva — aguardando comprovante Pix';
    _logUnidade(unidade_id, 'disponivel', statusUnidade, req.usuario, resultado.venda_id, logMsg);
    _broadcastRefresh(parseInt(empreendimento_id));
    ok(res, resultado);
  } catch(e) {
    err(res, e.message, e.status || 400);
  }
});

// POST /api/vendas/:id/comprovante — upload do comprovante de Pix (corretor dono ou admin/gestor)
app.post('/api/vendas/:id/comprovante', autenticar, upload.single('arquivo'), (req, res) => {
  const u = req.usuario;
  const vendaId = parseInt(req.params.id);
  if (!req.file) return err(res, 'Nenhum arquivo enviado');
  const { mimetype, buffer, originalname, size } = req.file;
  const tiposPermitidos = ['image/jpeg','image/png','image/webp','image/heic','application/pdf'];
  if (!tiposPermitidos.includes(mimetype)) return err(res, 'Formato não suportado. Use JPG, PNG, WEBP ou PDF.');
  if (size > 8 * 1024 * 1024) return err(res, 'Arquivo muito grande (máx 8 MB)');

  const venda = db.prepare('SELECT id, corretor_id, status, unidade_id, empreendimento_id, comprovante_prazo_expira_em FROM vendas WHERE id=?').get(vendaId);
  if (!venda) return err(res, 'Venda não encontrada', 404);
  if (u?.perfil === 'corretor' && venda.corretor_id !== u.corretor_id)
    return err(res, 'Sem permissão para esta reserva', 403);
  if (!['pre_reserva','reserva','proposta'].includes(venda.status))
    return err(res, 'Comprovante só pode ser anexado em reservas ativas');

  const base64 = buffer.toString('base64');
  db.transaction(() => {
    const novoStatus = ['pre_reserva','proposta'].includes(venda.status) ? 'reserva' : venda.status;
    db.prepare(`UPDATE vendas SET comprovante_pix=?, comprovante_pix_nome=?, comprovante_pix_tipo=?, comprovante_prazo_expira_em=NULL, status=? WHERE id=?`)
      .run(base64, originalname, mimetype, novoStatus, vendaId);
    if (['pre_reserva','proposta'].includes(venda.status) && venda.unidade_id) {
      db.prepare("UPDATE unidades SET status='reservado' WHERE id=? AND status='pre_reserva'").run(venda.unidade_id);
      // Encerrar fila desta unidade (pré-reserva virou reserva confirmada)
      db.prepare("UPDATE reserva_fila SET status='encerrado' WHERE unidade_id=? AND status IN ('aguardando','notificado')").run(venda.unidade_id);
    }
  })();
  if (['pre_reserva','proposta'].includes(venda.status)) {
    _logUnidade(venda.unidade_id, 'pre_reserva', 'reservado', u, vendaId, 'Comprovante Pix recebido — pré-reserva confirmada');
  }
  _broadcastRefresh(venda.empreendimento_id);
  ok(res, { ok: true, novoStatus: venda.status === 'pre_reserva' ? 'reserva' : venda.status });
});

// DELETE /api/pre-reserva/:vendaId — corretor cancela própria pré-reserva (ou admin/gestor cancela qualquer uma)
app.delete('/api/pre-reserva/:vendaId', autenticar, (req, res) => {
  const u = req.usuario;
  const vendaId = parseInt(req.params.vendaId);
  const venda = db.prepare("SELECT id, corretor_id, unidade_id, lead_id, empreendimento_id, status FROM vendas WHERE id=?").get(vendaId);
  if (!venda) return err(res, 'Venda não encontrada', 404);
  if (venda.status !== 'pre_reserva') return err(res, 'Apenas pré-reservas podem ser canceladas aqui', 400);
  const isAdmin = ['admin','gestor'].includes(u?.perfil);
  const isOwner = u?.corretor_id && venda.corretor_id === u.corretor_id;
  if (!isAdmin && !isOwner) return err(res, 'Sem permissão para cancelar esta pré-reserva', 403);
  db.transaction(() => {
    db.prepare("UPDATE unidades SET status='disponivel', fila_prioridade_ate=NULL, fila_prioridade_corretor_id=NULL WHERE id=?").run(venda.unidade_id);
    db.prepare("UPDATE vendas SET status='cancelado' WHERE id=?").run(vendaId);
    if (venda.lead_id) db.prepare("UPDATE leads SET status='novo' WHERE id=? AND status='pre_reserva'").run(venda.lead_id);
    try { db.prepare("DELETE FROM reserva_fila WHERE unidade_id=?").run(venda.unidade_id); } catch(_) {}
  })();
  _logUnidade(venda.unidade_id, 'pre_reserva', 'disponivel', u, vendaId, 'Pré-reserva cancelada pelo corretor');
  _broadcastRefresh(venda.empreendimento_id);
  ok(res, { ok: true });
});

// PATCH /api/admin/vendas/:id/editar-reserva — altera cliente, corretor e/ou condição de pagamento sem cancelar (só admin)
app.patch('/api/admin/vendas/:id/editar-reserva', autenticar, soAdmin, (req, res) => {
  const vendaId = parseInt(req.params.id);
  const { lead_id, corretor_id, condicao_proposta, valor_negociado, converter_para_venda } = req.body;
  const venda = db.prepare("SELECT id, lead_id, corretor_id, unidade_id, empreendimento_id, status, valor FROM vendas WHERE id=?").get(vendaId);
  if (!venda) return err(res, 'Venda não encontrada', 404);
  if (!['pre_reserva','reserva','proposta','aprovado','ativo'].includes(venda.status)) return err(res, 'Esta venda não pode ser editada', 400);

  const novoLead = lead_id != null ? parseInt(lead_id) || null : venda.lead_id;
  const novoCorretor = corretor_id != null ? parseInt(corretor_id) || null : venda.corretor_id;

  // Valida lead se informado
  if (novoLead && !db.prepare("SELECT id FROM leads WHERE id=?").get(novoLead)) return err(res, 'Cliente não encontrado', 404);
  // Valida corretor se informado
  if (novoCorretor && !db.prepare("SELECT id FROM corretores WHERE id=?").get(novoCorretor)) return err(res, 'Corretor não encontrado', 404);

  let cpJson = undefined;
  let novoValorTotal = undefined;
  let novoStatus = venda.status;

  if (converter_para_venda) {
    novoStatus = 'ativo';
  } else if (condicao_proposta !== undefined) {
    if (condicao_proposta === null) {
      cpJson = null;
      if (venda.status === 'proposta') novoStatus = 'reserva';
    } else {
      cpJson = JSON.stringify(condicao_proposta);
      novoValorTotal = condicao_proposta.valor_total || venda.valor;
      if (['pre_reserva','reserva'].includes(venda.status)) novoStatus = 'proposta';
    }
  }

  if (condicao_proposta !== undefined && converter_para_venda) {
    if (condicao_proposta === null) {
      cpJson = null;
    } else {
      cpJson = JSON.stringify(condicao_proposta);
      novoValorTotal = condicao_proposta.valor_total || venda.valor;
    }
  }

  const updates = ["lead_id=?", "corretor_id=?", "status=?"];
  const params = [novoLead, novoCorretor, novoStatus];
  if (cpJson !== undefined) { updates.push("condicao_proposta=?"); params.push(cpJson); }
  const vn = valor_negociado != null && !isNaN(parseFloat(valor_negociado)) ? parseFloat(valor_negociado) : null;
  const valorFinal = vn !== null ? vn : novoValorTotal;
  if (valorFinal !== undefined) { updates.push("valor_total=?"); params.push(valorFinal); }
  params.push(vendaId);

  db.prepare(`UPDATE vendas SET ${updates.join(',')} WHERE id=?`).run(...params);

  // Ao converter para venda: atualiza status do lead para vendido
  if (converter_para_venda && novoLead) {
    db.prepare("UPDATE leads SET status='vendido', atualizado_em=datetime('now') WHERE id=? AND status NOT IN ('vendido','sem_venda','perdido')").run(novoLead);
  }

  _logUnidade(venda.unidade_id, venda.status, novoStatus, req.usuario, vendaId, converter_para_venda
    ? `Admin converteu reserva para venda: lead_id=${novoLead}, corretor_id=${novoCorretor}`
    : `Admin editou reserva: lead_id=${novoLead}, corretor_id=${novoCorretor}, condicao=${cpJson ? 'definida' : 'removida'}${valor_negociado != null ? ', valor_negociado='+valor_negociado : ''}`
  );
  _broadcastRefresh(venda.empreendimento_id);
  ok(res, { ok: true, convertido: !!converter_para_venda });
});

// GET /api/vendas/:id/comprovante — baixar/visualizar o comprovante
app.get('/api/vendas/:id/comprovante', autenticar, (req, res) => {
  const u = req.usuario;
  const vendaId = parseInt(req.params.id);
  const venda = db.prepare('SELECT corretor_id, comprovante_pix, comprovante_pix_nome, comprovante_pix_tipo FROM vendas WHERE id=?').get(vendaId);
  if (!venda) return err(res, 'Venda não encontrada', 404);
  if (!['admin','gestor','incorporador'].includes(u?.perfil))
    return err(res, 'Sem permissão', 403);
  if (!venda.comprovante_pix) return err(res, 'Comprovante não anexado', 404);

  try {
    const raw = venda.comprovante_pix;
    // raw pode ser string (base64) ou Buffer (BLOB legacy) — normaliza para Buffer
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw, 'base64');
    res.setHeader('Content-Type', venda.comprovante_pix_tipo || 'application/octet-stream');
    res.setHeader('Content-Disposition', `inline; filename="${venda.comprovante_pix_nome || 'comprovante'}"`);
    res.setHeader('Content-Length', buf.length);
    res.send(buf);
  } catch(e) {
    console.error('Erro ao servir comprovante venda', vendaId, e.message);
    err(res, 'Erro interno ao carregar comprovante', 500);
  }
});

// ─── DOCUMENTOS DO LEAD ──────────────────────────────────────────────────────
app.post('/api/leads/:id/documentos', autenticar, upload.single('arquivo'), (req, res) => {
  const leadId = parseInt(req.params.id);
  if (!req.file) return err(res, 'Nenhum arquivo enviado');
  const { mimetype, buffer, originalname, size } = req.file;
  const tiposPermitidos = ['image/jpeg','image/png','image/webp','image/heic','application/pdf'];
  if (!tiposPermitidos.includes(mimetype)) return err(res, 'Formato não suportado. Use JPG, PNG, WEBP ou PDF.');
  if (size > 10 * 1024 * 1024) return err(res, 'Arquivo muito grande (máx 10 MB)');
  const tipo = req.body.tipo || 'outro';
  const base64 = buffer.toString('base64');
  const r = db.prepare(
    `INSERT INTO documentos_lead (lead_id, tipo, nome_original, dados, mime_type, tamanho, criado_por) VALUES (?,?,?,?,?,?,?)`
  ).run(leadId, tipo, originalname, base64, mimetype, size, req.usuario?.id || null);
  ok(res, { id: r.lastInsertRowid, tipo, nome_original: originalname, mime_type: mimetype, tamanho: size });
});

app.get('/api/leads/:id/documentos', autenticar, (req, res) => {
  const docs = db.prepare(
    `SELECT id, tipo, nome_original, mime_type, tamanho, criado_em FROM documentos_lead WHERE lead_id=? ORDER BY criado_em ASC`
  ).all(parseInt(req.params.id));
  ok(res, docs);
});

app.get('/api/leads/documentos/:docId/arquivo', autenticar, (req, res) => {
  const doc = db.prepare(`SELECT * FROM documentos_lead WHERE id=?`).get(parseInt(req.params.docId));
  if (!doc) return err(res, 'Documento não encontrado', 404);
  try {
    const raw = doc.dados;
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw, 'base64');
    res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
    res.setHeader('Content-Disposition', `inline; filename="${doc.nome_original || 'documento'}"`);
    res.setHeader('Content-Length', buf.length);
    res.send(buf);
  } catch(e) {
    err(res, 'Erro ao carregar documento', 500);
  }
});

app.delete('/api/leads/documentos/:docId', autenticar, soAdmin, (req, res) => {
  const doc = db.prepare(`SELECT id FROM documentos_lead WHERE id=?`).get(parseInt(req.params.docId));
  if (!doc) return err(res, 'Documento não encontrado', 404);
  db.prepare(`DELETE FROM documentos_lead WHERE id=?`).run(parseInt(req.params.docId));
  ok(res, { ok: true });
});

// ─── JOB: cancela pré-reservas expiradas + avança fila de prioridade ──────────
function _avancarFila(unidadeId) {
  const proximo = db.prepare(
    "SELECT * FROM reserva_fila WHERE unidade_id=? AND status='aguardando' ORDER BY posicao ASC, criado_em ASC LIMIT 1"
  ).get(unidadeId);
  if (proximo) {
    const expiraJanela = new Date(Date.now() + 10 * 60 * 1000).toISOString().replace('T',' ').slice(0,19);
    db.prepare("UPDATE reserva_fila SET status='notificado', notificado_em=datetime('now','localtime'), janela_expira_em=? WHERE id=?")
      .run(expiraJanela, proximo.id);
    db.prepare("UPDATE unidades SET fila_prioridade_ate=?, fila_prioridade_corretor_id=? WHERE id=?")
      .run(expiraJanela, proximo.corretor_id, unidadeId);
    console.log(`[fila-job] Janela de prioridade aberta para corretor_id=${proximo.corretor_id} na unidade_id=${unidadeId}`);
    return true; // tem próximo na fila
  } else {
    // Sem fila — limpa prioridade e libera unidade
    db.prepare("UPDATE unidades SET fila_prioridade_ate=NULL, fila_prioridade_corretor_id=NULL WHERE id=?").run(unidadeId);
    return false; // sem fila
  }
}

setInterval(() => {
  try {
    // 1) Cancela pré-reservas com prazo expirado
    const expiradas = db.prepare(`
      SELECT v.id, v.unidade_id, v.corretor_id, v.empreendimento_id
      FROM vendas v
      WHERE v.status = 'pre_reserva'
        AND v.comprovante_pix IS NULL
        AND v.comprovante_prazo_expira_em IS NOT NULL
        AND datetime(v.comprovante_prazo_expira_em) < datetime('now')
    `).all();

    for (const v of expiradas) {
      try {
        db.transaction(() => {
          db.prepare("UPDATE vendas SET status='perdida', observacoes=COALESCE(observacoes||' | ','')|| 'Cancelado automaticamente: comprovante Pix não enviado em 15 minutos', comprovante_prazo_expira_em=NULL WHERE id=?").run(v.id);
          db.prepare("UPDATE leads SET status='lead' WHERE id=(SELECT lead_id FROM vendas WHERE id=?)").run(v.id);
          // NÃO seta disponivel ainda — _avancarFila decide baseado na fila
        })();
        const temFila = _avancarFila(v.unidade_id);
        if (temFila) {
          // Mantém pre_reserva — próximo da fila assumiu a janela de prioridade
          _logUnidade(v.unidade_id, 'pre_reserva', 'pre_reserva', null, v.id, 'Pré-reserva cancelada: próximo da fila notificado');
        } else {
          // Sem fila — libera a unidade
          db.prepare("UPDATE unidades SET status='disponivel' WHERE id=? AND status='pre_reserva'").run(v.unidade_id);
          _logUnidade(v.unidade_id, 'pre_reserva', 'disponivel', null, v.id, 'Pré-reserva cancelada: comprovante Pix não enviado em 15 min');
        }
      } catch(_) {}
    }
    if (expiradas.length > 0) {
      console.log(`[comprovante-job] ${expiradas.length} pré-reserva(s) cancelada(s)`);
      const empIds = [...new Set(expiradas.map(v => v.empreendimento_id).filter(Boolean))];
      empIds.forEach(id => _broadcastRefresh(id));
    }

    // 2) Verifica janelas de prioridade expiradas (corretor da fila não agiu)
    const janelasExpiradas = db.prepare(`
      SELECT rf.id, rf.unidade_id
      FROM reserva_fila rf
      WHERE rf.status = 'notificado'
        AND rf.janela_expira_em IS NOT NULL
        AND datetime(rf.janela_expira_em) < datetime('now')
    `).all();

    for (const rf of janelasExpiradas) {
      try {
        db.prepare("UPDATE reserva_fila SET status='expirado' WHERE id=?").run(rf.id);
        db.prepare("UPDATE unidades SET fila_prioridade_ate=NULL, fila_prioridade_corretor_id=NULL WHERE id=?").run(rf.unidade_id);
        const temFila = _avancarFila(rf.unidade_id);
        if (!temFila) {
          // Sem mais fila e sem venda ativa de pre_reserva → libera a unidade
          const vendaAtiva = db.prepare("SELECT id FROM vendas WHERE unidade_id=? AND status='pre_reserva'").get(rf.unidade_id);
          if (!vendaAtiva) {
            db.prepare("UPDATE unidades SET status='disponivel' WHERE id=? AND status='pre_reserva'").run(rf.unidade_id);
            _logUnidade(rf.unidade_id, 'pre_reserva', 'disponivel', null, null, 'Janela de prioridade expirada sem fila — unidade liberada');
          }
        }
      } catch(_) {}
    }
    if (janelasExpiradas.length > 0) {
      console.log(`[fila-job] ${janelasExpiradas.length} janela(s) de prioridade expirada(s)`);
      const empIds = [...new Set(janelasExpiradas.map(rf => {
        const u = db.prepare("SELECT empreendimento_id FROM unidades WHERE id=?").get(rf.unidade_id);
        return u?.empreendimento_id;
      }).filter(Boolean))];
      empIds.forEach(id => _broadcastRefresh(id));
    }
  } catch(_) {}
}, 60_000);

// ─── FILA DE RESERVA ──────────────────────────────────────────────────────────

// POST /api/lancamento/:empId/fila — entra na fila de uma unidade
app.post('/api/lancamento/:empId/fila', autenticar, (req, res) => {
  const u = req.usuario;
  const empId = parseInt(req.params.empId);
  const { unidade_id, lead_id } = req.body;
  if (!unidade_id) return err(res, 'unidade_id obrigatório');

  // Corretor: só seus leads, admin: qualquer
  if (u?.perfil === 'corretor') {
    if (!lead_id) return err(res, 'Selecione um cliente para entrar na fila');
    const lead = db.prepare("SELECT id, corretor_id FROM leads WHERE id=?").get(parseInt(lead_id));
    if (!lead) return err(res, 'Lead não encontrado');
    if (lead.corretor_id && u.corretor_id && lead.corretor_id !== u.corretor_id)
      return err(res, 'Este lead não pertence ao seu cadastro');
  }

  const unidade = db.prepare("SELECT id, status FROM unidades WHERE id=? AND empreendimento_id=?").get(unidade_id, empId);
  if (!unidade) return err(res, 'Unidade não encontrada', 404);
  if (unidade.status === 'disponivel') return err(res, 'Unidade disponível — reserve diretamente ao invés de entrar na fila');
  if (unidade.status === 'vendido') return err(res, 'Unidade já vendida. Não é possível entrar na fila.');

  // Corretor só pode ter UMA entrada ativa em qualquer fila do empreendimento
  if (u?.perfil === 'corretor' && u?.corretor_id) {
    const jaEmFila = db.prepare(`
      SELECT rf.id, u2.lote, u2.quadra FROM reserva_fila rf
      JOIN unidades u2 ON u2.id = rf.unidade_id
      WHERE rf.corretor_id=? AND rf.empreendimento_id=? AND rf.status IN ('aguardando','notificado')
      LIMIT 1
    `).get(u.corretor_id, empId);
    if (jaEmFila) {
      const loc = jaEmFila.lote ? `Lote ${jaEmFila.lote}${jaEmFila.quadra ? ' Qd '+jaEmFila.quadra : ''}` : 'outra unidade';
      return err(res, `Você já tem um cliente na fila de ${loc}. Remova-o antes de entrar em outra fila.`);
    }
  }

  const posicao = (db.prepare("SELECT COALESCE(MAX(posicao),0)+1 AS p FROM reserva_fila WHERE unidade_id=? AND status IN ('aguardando','notificado')").get(unidade_id).p);

  db.prepare("INSERT INTO reserva_fila (unidade_id, empreendimento_id, corretor_id, lead_id, posicao) VALUES (?,?,?,?,?)")
    .run(unidade_id, empId, u?.corretor_id, lead_id || null, posicao);
  ok(res, { posicao });
});

// GET /api/lancamento/:empId/fila/:unidadeId — lista fila de uma unidade
app.get('/api/lancamento/:empId/fila/:unidadeId', autenticar, (req, res) => {
  const empId = parseInt(req.params.empId);
  const unidadeId = parseInt(req.params.unidadeId);
  const u = req.usuario;
  const rows = db.prepare(`
    SELECT rf.id, rf.posicao, rf.status, rf.criado_em, rf.notificado_em, rf.janela_expira_em,
      rf.corretor_id, c.nome AS corretor_nome,
      rf.lead_id, l.nome AS lead_nome
    FROM reserva_fila rf
    LEFT JOIN corretores c ON c.id = rf.corretor_id
    LEFT JOIN leads l ON l.id = rf.lead_id
    WHERE rf.unidade_id=? AND rf.empreendimento_id=? AND rf.status IN ('aguardando','notificado')
    ORDER BY rf.posicao ASC, rf.criado_em ASC
  `).all(unidadeId, empId);

  // Corretor só vê sua própria entrada (sem ver os concorrentes)
  const filtrado = u?.perfil === 'corretor'
    ? rows.filter(r => r.corretor_id === u.corretor_id).map(r => ({ ...r, posicao: rows.findIndex(x => x.id === r.id) + 1, total: rows.length }))
    : rows;
  ok(res, filtrado);
});

// DELETE /api/lancamento/fila/:id — sai da fila
app.delete('/api/lancamento/fila/:id', autenticar, (req, res) => {
  const u = req.usuario;
  const id = parseInt(req.params.id);
  const row = db.prepare("SELECT corretor_id, unidade_id FROM reserva_fila WHERE id=?").get(id);
  if (!row) return err(res, 'Entrada não encontrada', 404);
  if (u?.perfil === 'corretor' && row.corretor_id !== u.corretor_id)
    return err(res, 'Sem permissão', 403);
  db.prepare("UPDATE reserva_fila SET status='cancelado' WHERE id=?").run(id);
  // Reordena posições restantes
  db.prepare("UPDATE reserva_fila SET posicao = posicao - 1 WHERE unidade_id=? AND status='aguardando' AND posicao > (SELECT posicao FROM reserva_fila WHERE id=?)").run(row.unidade_id, id);
  ok(res, {});
});

// GET /api/lancamento/:empId/minha-prioridade — unidades com janela prioritária para este corretor
app.get('/api/lancamento/:empId/minha-prioridade', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u?.corretor_id) return ok(res, []);
  const empId = parseInt(req.params.empId);
  const rows = db.prepare(`
    SELECT u.id, u.lote, u.quadra, u.fila_prioridade_ate
    FROM unidades u
    WHERE u.empreendimento_id=?
      AND u.fila_prioridade_corretor_id=?
      AND u.status IN ('disponivel','pre_reserva')
      AND u.fila_prioridade_ate IS NOT NULL
      AND datetime(u.fila_prioridade_ate) > datetime('now')
  `).all(empId, u.corretor_id);
  ok(res, rows);
});

// GET /api/lancamento/:empId/minha-pre-reserva — pré-reservas ativas do corretor (comprovante pendente)
app.get('/api/lancamento/:empId/minha-pre-reserva', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u?.corretor_id) return ok(res, []);
  const empId = parseInt(req.params.empId);
  const rows = db.prepare(`
    SELECT v.id as venda_id, v.comprovante_prazo_expira_em, v.lead_id,
           un.id as unidade_id, un.lote, un.quadra,
           l.nome as lead_nome
    FROM vendas v
    JOIN unidades un ON un.id = v.unidade_id
    LEFT JOIN leads l ON l.id = v.lead_id
    WHERE v.empreendimento_id=?
      AND v.corretor_id=?
      AND v.status='pre_reserva'
      AND v.comprovante_pix IS NULL
      AND (v.comprovante_prazo_expira_em IS NULL OR datetime(v.comprovante_prazo_expira_em) > datetime('now'))
  `).all(empId, u.corretor_id);
  ok(res, rows);
});

// GET /api/lancamento/:empId/pre-reservas-pendentes — lista pré-reservas com comprovante pendente (admin/gestor)
app.get('/api/lancamento/:empId/pre-reservas-pendentes', autenticar, (req, res) => {
  const u = req.usuario;
  if (!['admin','gestor'].includes(u?.perfil)) return err(res, 'Sem permissão', 403);
  const empId = parseInt(req.params.empId);
  const rows = db.prepare(`
    SELECT v.id as venda_id, v.comprovante_prazo_expira_em, v.comprovante_pix IS NOT NULL as tem_comprovante,
           un.lote, un.quadra,
           l.nome as lead_nome, l.telefone as lead_tel,
           c.nome as corretor_nome, c.telefone as corretor_tel
    FROM vendas v
    JOIN unidades un ON un.id = v.unidade_id
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN corretores c ON c.id = v.corretor_id
    WHERE v.empreendimento_id=?
      AND v.status='pre_reserva'
    ORDER BY v.comprovante_prazo_expira_em ASC
  `).all(empId);
  ok(res, rows);
});

// ─── KANBAN POR EMPREENDIMENTO ───────────────────────────────────────────────

// GET /api/empreendimentos/:id/kanban — retorna dados das 5 colunas do funil
app.get('/api/empreendimentos/:id/kanban', autenticar, (req, res) => {
  const empId = parseInt(req.params.id);
  if (!empId) return err(res, 'ID inválido');
  const u = req.usuario;
  const perfilPermitido = ['admin','gestor','incorporador'].includes(u?.perfil);
  const ehCorretor = u?.perfil === 'corretor' && u?.corretor_id;
  if (!perfilPermitido && !ehCorretor) return err(res, 'Acesso negado', 403);

  // Colunas de vendas ativas
  const KANBAN_STATUS = ['reserva', 'proposta', 'aprovado', 'ativo'];
  const vendasBase = `
    SELECT v.id, v.status, v.valor, v.valor_total, v.condicao_proposta,
           v.data_venda, v.criado_em, v.unidade_id, v.corretor_id,
           l.id as lead_id, l.nome as lead_nome, l.telefone as lead_tel,
           l.email as lead_email, l.cpf as lead_cpf,
           u.lote, u.quadra, u.area_m2, u.preco as unidade_preco,
           c.nome as corretor_nome
    FROM vendas v
    JOIN leads l ON l.id = v.lead_id
    LEFT JOIN unidades u ON u.id = v.unidade_id
    LEFT JOIN corretores c ON c.id = v.corretor_id
    WHERE v.empreendimento_id = ?
      AND v.status IN ('pre_reserva','reserva','proposta','aprovado','ativo','perdida')
  `;
  let allVendas;
  if (u?.perfil === 'corretor' && u?.corretor_id) {
    allVendas = db.prepare(vendasBase + ' AND v.corretor_id = ? ORDER BY v.criado_em DESC')
      .all(empId, u.corretor_id);
  } else {
    allVendas = db.prepare(vendasBase + ' ORDER BY v.criado_em DESC').all(empId);
  }

  // pre_reserva, reserva e proposta → mesma coluna "proposta"
  const byStatus = { proposta: [], aprovado: [], ativo: [], perdida: [] };
  allVendas.forEach(v => {
    const col = (v.status === 'reserva' || v.status === 'pre_reserva') ? byStatus.proposta : byStatus[v.status];
    if (col) {
      col.push({ ...v, condicao_proposta: v.condicao_proposta ? JSON.parse(v.condicao_proposta) : null });
    }
  });

  // Coluna Cadastros: leads com empreendimento_id=X sem venda ativa neste empreendimento
  const cadastrosQuery = `
    SELECT l.id, l.nome, l.telefone, l.email, l.status as lead_status,
           l.corretor_id, l.criado_em,
           c.nome as corretor_nome
    FROM leads l
    LEFT JOIN corretores c ON c.id = l.corretor_id
    WHERE l.empreendimento_id = ?
      AND l.tipo_cadastro = 'pasta'
      AND NOT EXISTS (
        SELECT 1 FROM vendas v
        WHERE v.lead_id = l.id AND v.empreendimento_id = ?
          AND v.status NOT IN ('distrato','cancelado','perdida')
      )
  `;
  let cadastros;
  if (u?.perfil === 'corretor' && u?.corretor_id) {
    cadastros = db.prepare(cadastrosQuery + ' AND l.corretor_id = ? ORDER BY l.criado_em DESC')
      .all(empId, empId, u.corretor_id);
  } else {
    cadastros = db.prepare(cadastrosQuery + ' ORDER BY l.criado_em DESC').all(empId, empId);
  }

  const empInfo = db.prepare('SELECT nome FROM empreendimentos WHERE id=?').get(empId);
  ok(res, {
    empreendimento_nome: empInfo?.nome || '',
    cadastros,
    proposta: byStatus.proposta,
    aprovado: byStatus.aprovado,
    ativo:    byStatus.ativo,
    perdida:  byStatus.perdida,
    funil: {
      cadastros: cadastros.length,
      proposta:  byStatus.proposta.length,
      aprovado:  byStatus.aprovado.length,
      ativo:     byStatus.ativo.length,
      perdida:   byStatus.perdida.length,
    }
  });
});

// PUT /api/vendas/:id/kanban-status — move card entre colunas do funil
app.put('/api/vendas/:id/kanban-status', autenticar, (req, res) => {
  const vendaId = parseInt(req.params.id);
  const { status: novoStatus, condicao_proposta } = req.body;
  const u = req.usuario;

  const VALIDOS = ['cadastros', 'reserva', 'proposta', 'aprovado', 'ativo', 'perdida'];
  if (!VALIDOS.includes(novoStatus)) return err(res, 'Status inválido');

  const venda = db.prepare('SELECT * FROM vendas WHERE id=?').get(vendaId);
  if (!venda) return err(res, 'Venda não encontrada', 404);
  if (venda.status === novoStatus) return ok(res, { id: vendaId, status: novoStatus });

  // Mover para cadastros = cancelar reserva e liberar unidade
  if (novoStatus === 'cadastros') {
    if (!['admin','gestor'].includes(u?.perfil)) return err(res, 'Sem permissão', 403);
    const uAntesCad = db.prepare("SELECT status FROM unidades WHERE id=?").get(venda.unidade_id);
    db.transaction(() => {
      db.prepare("UPDATE vendas SET status='cancelado' WHERE id=?").run(vendaId);
      db.prepare("UPDATE unidades SET status='disponivel' WHERE id=?").run(venda.unidade_id);
      db.prepare("UPDATE leads SET status='novo' WHERE id=?").run(venda.lead_id);
    })();
    _logUnidade(venda.unidade_id, uAntesCad?.status, 'disponivel', u, vendaId, 'Cancelado (venda movida para cadastros)');
    return ok(res, { id: vendaId, status: 'cancelado' });
  }

  // Mover para perdida = rejeitar proposta, liberar unidade, lead → sem_venda
  if (novoStatus === 'perdida') {
    if (!['admin','gestor'].includes(u?.perfil)) return err(res, 'Sem permissão', 403);
    const uAntesPerd = db.prepare("SELECT status FROM unidades WHERE id=?").get(venda.unidade_id);
    db.transaction(() => {
      db.prepare("UPDATE vendas SET status='perdida' WHERE id=?").run(vendaId);
      db.prepare("UPDATE unidades SET status='disponivel' WHERE id=?").run(venda.unidade_id);
      db.prepare("UPDATE leads SET status='sem_venda' WHERE id=?").run(venda.lead_id);
    })();
    _logUnidade(venda.unidade_id, uAntesPerd?.status, 'disponivel', u, vendaId, 'Cancelado (venda perdida)');
    return ok(res, { id: vendaId, status: 'perdida' });
  }

  // Corretor só pode mover reserva → proposta (com condição obrigatória)
  if (u?.perfil === 'corretor') {
    if (venda.corretor_id !== u.corretor_id) return err(res, 'Sem permissão', 403);
    if (novoStatus !== 'proposta') return err(res, 'Corretores só podem enviar proposta', 403);
    if (venda.status !== 'reserva') return err(res, 'Apenas reservas podem virar proposta');
    if (!condicao_proposta) return err(res, 'Informe a condição de pagamento da proposta');
  }
  // Gestor/admin: movimento livre entre todos os status de venda

  const updates = ['status=?'];
  const params = [novoStatus];
  if (condicao_proposta) { updates.push('condicao_proposta=?'); params.push(JSON.stringify(condicao_proposta)); }
  if (novoStatus === 'ativo') { updates.push('data_venda=?'); params.push(new Date().toISOString().slice(0,10)); }

  // Ao aprovar ou ativar: preenche comissões automaticamente se ainda estiverem nulas
  if (['aprovado','ativo'].includes(novoStatus) && !venda.percentual_r2x) {
    const emp = db.prepare('SELECT percentual_r2x, comissao_corretor_pct FROM empreendimentos WHERE id=?').get(venda.empreendimento_id);
    const valorBase = venda.valor_total || venda.valor || 0;
    if (emp?.percentual_r2x) {
      const pctR2X = parseFloat(emp.percentual_r2x);
      updates.push('percentual_r2x=?', 'comissao_r2x=?');
      params.push(pctR2X, valorBase * pctR2X / 100);
    }
    if (emp?.comissao_corretor_pct && !venda.comissao_corretor_pct) {
      const pctCor = parseFloat(emp.comissao_corretor_pct);
      updates.push('comissao_corretor_pct=?', 'comissao_corretor_valor=?', 'comissao_corretor_status=?');
      params.push(pctCor, valorBase * pctCor / 100, 'pendente');
    }
  }

  params.push(vendaId);

  db.transaction(() => {
    db.prepare(`UPDATE vendas SET ${updates.join(',')} WHERE id=?`).run(...params);

    // Sincroniza status do lead conforme posição no funil
    const leadStatus = { reserva: 'reserva', proposta: 'proposta', aprovado: 'vendido', ativo: 'vendido' };
    if (leadStatus[novoStatus]) {
      db.prepare("UPDATE leads SET status=? WHERE id=?").run(leadStatus[novoStatus], venda.lead_id);
    }

    // Sincroniza status da unidade
    if (novoStatus === 'ativo') {
      // Chegou no contrato → unidade vendida
      db.prepare("UPDATE unidades SET status='vendido' WHERE id=?").run(venda.unidade_id);
    } else if (venda.status === 'ativo') {
      // Saiu do contrato (movimento regressivo) → volta pra reservado
      db.prepare("UPDATE unidades SET status='reservado' WHERE id=?").run(venda.unidade_id);
    }
  })();

  if (novoStatus === 'ativo') {
    _logUnidade(venda.unidade_id, 'reservado', 'vendido', u, vendaId, 'Contrato ativo');
    // Gera crédito a receber no financeiro ao chegar no Contrato
    try { sincronizarComissaoVenda(vendaId); } catch(e) { console.error('sincronizarComissaoVenda:', e.message); }
  } else if (venda.status === 'ativo') {
    _logUnidade(venda.unidade_id, 'vendido', 'reservado', u, vendaId, 'Saiu do contrato (movimento regressivo)');
  }

  ok(res, { id: vendaId, status: novoStatus });
});

// ─── ASSINATURA DIGITAL (ClickSign) ──────────────────────────────────────────

app.post("/api/vendas/:id/enviar-assinatura", autenticar, async (req, res) => {
  const token = process.env.CLICKSIGN_ACCESS_TOKEN;
  if (!token) return err(res, 'ClickSign não configurado. Adicione CLICKSIGN_ACCESS_TOKEN nas variáveis de ambiente.');

  const venda = db.prepare(`
    SELECT v.*, e.tipo as emp_tipo,
      l.nome as lead_nome, l.email as lead_email, l.telefone as lead_tel
    FROM vendas v
    LEFT JOIN empreendimentos e ON e.id = v.empreendimento_id
    LEFT JOIN leads l ON l.id = v.lead_id
    WHERE v.id = ?
  `).get(req.params.id);

  if (!venda) return err(res, 'Venda não encontrada', 404);
  if (!venda.lead_email) return err(res, 'Comprador precisa ter e-mail cadastrado para assinatura digital.');

  try {
    let buf, filename;
    if (venda.emp_tipo === 'vertical' || venda.emp_tipo === 'predio') {
      ({ buf, filename } = gerarContratoVerticalBuf(req.params.id));
    } else {
      ({ buf, filename } = gerarContratoLoteamentoBuf(req.params.id));
    }

    const base = 'https://app.clicksign.com/api/v1';
    const deadline = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();

    // 1. Upload document
    const docResp = await fetch(`${base}/documents?access_token=${token}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        document: {
          path: `/${Date.now()}_${filename}`,
          content_base64: `data:application/vnd.openxmlformats-officedocument.wordprocessingml.document;base64,${buf.toString('base64')}`,
          deadline_at: deadline,
          auto_close: true,
          locale: 'pt-BR',
          sequence_enabled: false,
        }
      })
    });

    if (!docResp.ok) {
      const txt = await docResp.text();
      throw new Error(`ClickSign upload falhou (${docResp.status}): ${txt}`);
    }

    const docData = await docResp.json();
    const docKey = docData.document?.key;
    if (!docKey) throw new Error('ClickSign não retornou key do documento');

    // 2. Create signer
    const signerResp = await fetch(`${base}/signers?access_token=${token}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        signer: {
          email: venda.lead_email,
          phone_number: (venda.lead_tel || '').replace(/\D/g, ''),
          name: venda.lead_nome || 'Comprador',
          has_documentation: false,
          delivery: 'email',
          auth: 'email',
        }
      })
    });

    if (!signerResp.ok) {
      const txt = await signerResp.text();
      throw new Error(`ClickSign signatário falhou (${signerResp.status}): ${txt}`);
    }

    const signerData = await signerResp.json();
    const signerKey = signerData.signer?.key;
    if (!signerKey) throw new Error('ClickSign não retornou key do signatário');

    // 3. Link signer to document
    const listResp = await fetch(`${base}/lists?access_token=${token}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        list: { document_key: docKey, signer_key: signerKey, sign_as: 'sign', refusable: true }
      })
    });

    if (!listResp.ok) {
      const txt = await listResp.text();
      throw new Error(`ClickSign vínculo falhou (${listResp.status}): ${txt}`);
    }

    const listData = await listResp.json();
    const signingUrl = listData.list?.url || `https://app.clicksign.com/sign/${signerKey}`;

    // 4. Notify via email
    await fetch(`${base}/notifications?access_token=${token}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message: {
          email: venda.lead_email,
          message: `Olá ${venda.lead_nome || ''}! Seu contrato está disponível para assinatura digital. Clique no link enviado por e-mail para assinar.`
        }
      })
    }).catch(() => {}); // notificação é best-effort

    // 5. Save to DB
    db.prepare("UPDATE vendas SET clicksign_key=?, clicksign_status='pendente' WHERE id=?").run(docKey, req.params.id);

    ok(res, { docKey, signerKey, signingUrl });
  } catch(e) {
    console.error('[enviar-assinatura]', e);
    err(res, e.message);
  }
});

app.get("/api/vendas/:id/status-assinatura", autenticar, async (req, res) => {
  const token = process.env.CLICKSIGN_ACCESS_TOKEN;
  if (!token) return err(res, 'ClickSign não configurado');

  const venda = db.prepare("SELECT clicksign_key, clicksign_status FROM vendas WHERE id=?").get(req.params.id);
  if (!venda) return err(res, 'Venda não encontrada', 404);
  if (!venda.clicksign_key) return err(res, 'Nenhum documento enviado para assinatura', 404);

  try {
    const resp = await fetch(`https://app.clicksign.com/api/v1/documents/${venda.clicksign_key}?access_token=${token}`);
    if (!resp.ok) throw new Error(`ClickSign retornou ${resp.status}`);
    const data = await resp.json();
    const status = data.document?.status || venda.clicksign_status;
    db.prepare("UPDATE vendas SET clicksign_status=? WHERE id=?").run(status, req.params.id);
    ok(res, { status, document: data.document });
  } catch(e) {
    console.error('[status-assinatura]', e);
    err(res, e.message);
  }
});

// ─── CONDIÇÃO DE PAGAMENTO PADRÃO ─────────────────────────────────────────────
app.get("/api/empreendimentos/:id/condicao-padrao", autenticar, (req, res) => {
  const emp = db.prepare("SELECT condicao_pagamento_padrao FROM empreendimentos WHERE id=?").get(req.params.id);
  if (!emp) return err(res, "Empreendimento não encontrado", 404);
  let parcelas = [];
  try { parcelas = emp.condicao_pagamento_padrao ? JSON.parse(emp.condicao_pagamento_padrao) : []; } catch(_) {}
  ok(res, parcelas);
});

// ─── VALIDAÇÃO DE CONTRATO ────────────────────────────────────────────────────
app.get("/api/vendas/:id/validar-contrato", autenticar, (req, res) => {
  const venda = db.prepare(`
    SELECT v.*, l.nome as lead_nome, l.cpf, l.rg, l.endereco as lead_end,
      e.nome as emp_nome, e.tipo as emp_tipo, e.comarca, e.vendedora_nome,
      e.vendedora_qualificacao, e.matricula_registro, e.incorporacao_protocolo,
      e.prazo_entrega_meses, e.inicio_obra_previsto
    FROM vendas v
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN empreendimentos e ON e.id = v.empreendimento_id
    WHERE v.id=?`).get(req.params.id);
  if (!venda) return err(res, "Venda não encontrada", 404);

  const erros = [];
  const avisos = [];

  // Campos do lead
  if (!venda.lead_nome) erros.push("Cliente: nome não preenchido");
  if (!venda.cpf && !venda.rg) avisos.push("Cliente: CPF e RG ausentes — contrato sairá com espaços em branco");
  if (!venda.lead_end) avisos.push("Cliente: endereço não preenchido");

  // Campos do empreendimento
  if (!venda.comarca) erros.push("Empreendimento: comarca/foro não preenchido");
  if (!venda.vendedora_nome) erros.push("Empreendimento: nome da vendedora não preenchido");
  if (!venda.vendedora_qualificacao) avisos.push("Empreendimento: qualificação da vendedora não preenchida");

  // Específicos para vertical
  if (venda.emp_tipo === 'predio') {
    if (!venda.matricula_registro) erros.push("Empreendimento: matrícula do registro de imóveis não preenchida");
    if (!venda.incorporacao_protocolo) avisos.push("Empreendimento: nº da incorporação não preenchido");
    if (!venda.prazo_entrega_meses) avisos.push("Empreendimento: prazo de entrega (meses) não preenchido");
    if (!venda.inicio_obra_previsto) avisos.push("Empreendimento: início de obra previsto não preenchido");
  }

  // Campos da venda
  if (!venda.valor || venda.valor <= 0) erros.push("Venda: valor total não informado");
  if (!venda.data_venda) erros.push("Venda: data não informada");
  if (!venda.unidade_id) avisos.push("Venda: nenhuma unidade vinculada");

  // Parcelas de pagamento
  let parcelas = [];
  try { parcelas = venda.saldo_parcelas ? JSON.parse(venda.saldo_parcelas) : []; } catch(_) {}
  if (parcelas.length === 0) avisos.push("Condições de pagamento: nenhuma parcela cadastrada — tabela de pagamento ficará em branco");

  ok(res, { erros, avisos, pode_gerar: erros.length === 0 });
});

app.post("/api/vendas", (req, res) => {
  const { lead_id, empreendimento_id, corretor_id, cliente_id, imovel, unidade_id, unidade_ids, vaga_id, valor, data_venda, observacoes, comissao_corretor_pct, comissao_corretor_valor, comissao_corretor_status, comissao_corretor_detalhes, valor_entrada, entrada_parcelas, saldo_parcelas, percentual_r2x_override, permuta } = req.body;
  if (!valor || !data_venda) return err(res, "Valor e data obrigatórios");

  // Suporte a múltiplas unidades: unidade_ids tem prioridade, fallback para unidade_id único
  const idsArray = [...new Set(
    Array.isArray(unidade_ids) && unidade_ids.length > 0
      ? unidade_ids.map(Number).filter(Boolean)
      : (unidade_id ? [Number(unidade_id)] : [])
  )];
  const primeiraUnidade = idsArray[0] || null;

  // Serializa parcelas como JSON
  const parcelasJson = entrada_parcelas && Array.isArray(entrada_parcelas) && entrada_parcelas.length > 0
    ? JSON.stringify(entrada_parcelas) : null;
  const saldoParcelasJson = saldo_parcelas && Array.isArray(saldo_parcelas) && saldo_parcelas.length > 0
    ? JSON.stringify(saldo_parcelas) : null;
  const permutaJson = permuta && Array.isArray(permuta) && permuta.length > 0
    ? JSON.stringify(permuta) : null;
  const detalhesJson = comissao_corretor_detalhes ? JSON.stringify(comissao_corretor_detalhes) : null;

  const r = db.prepare(`INSERT INTO vendas
    (lead_id,empreendimento_id,corretor_id,cliente_id,imovel,unidade_id,vaga_id,valor,data_venda,observacoes,status,
     comissao_corretor_pct,comissao_corretor_valor,comissao_corretor_status,comissao_corretor_detalhes,valor_entrada,entrada_parcelas,saldo_parcelas,percentual_r2x_override,permuta)
    VALUES (?,?,?,?,?,?,?,?,?,?,'ativo',?,?,?,?,?,?,?,?,?)`)
    .run(lead_id, empreendimento_id, corretor_id, cliente_id, imovel, primeiraUnidade, vaga_id || null,
         valor, data_venda, observacoes,
         comissao_corretor_pct||null, comissao_corretor_valor||null, comissao_corretor_status||'pendente',
         detalhesJson, valor_entrada||null, parcelasJson, saldoParcelasJson, percentual_r2x_override||null, permutaJson);

  const vendaId = r.lastInsertRowid;
  if (lead_id) {
    // Sincroniza lead com os dados da venda: status, score e corretor/empreendimento se ausentes
    const leadAtual = db.prepare("SELECT corretor_id, empreendimento_id FROM leads WHERE id=?").get(lead_id);
    const updateFields = ['status=\'vendido\'', 'score=100'];
    const updateParams = [];
    if (corretor_id && !leadAtual?.corretor_id) { updateFields.push('corretor_id=?'); updateParams.push(corretor_id); }
    if (empreendimento_id && !leadAtual?.empreendimento_id) { updateFields.push('empreendimento_id=?'); updateParams.push(empreendimento_id); }
    updateParams.push(lead_id);
    db.prepare(`UPDATE leads SET ${updateFields.join(',')} WHERE id=?`).run(...updateParams);
  }
  // Insere todas as unidades na junction table e marca como vendido
  const insVU = db.prepare("INSERT OR IGNORE INTO venda_unidades (venda_id, unidade_id) VALUES (?,?)");
  for (const uid of idsArray) {
    insVU.run(vendaId, uid);
    const uAntesPV = db.prepare("SELECT status FROM unidades WHERE id=?").get(uid);
    db.prepare("UPDATE unidades SET status='vendido' WHERE id=?").run(uid);
    _logUnidade(uid, uAntesPV?.status, 'vendido', null, vendaId, 'Nova venda cadastrada');
  }
  if (vaga_id) db.prepare("UPDATE vagas_garagem SET status='vendida', venda_id=? WHERE id=?").run(vendaId, vaga_id);

  const comissao = sincronizarComissaoVenda(vendaId);
  const aviso = (empreendimento_id && !comissao) ? 'Atenção: empreendimento sem % R2X cadastrado. Comissão não foi gerada.' : null;

  ok(res, { id: vendaId, comissao_r2x: comissao, aviso });
});

app.get("/api/vendas/:id", autenticar, (req, res) => {
  const u = req.usuario;
  if (!u) return err(res, 'Não autenticado', 401);
  const vendaId = parseInt(req.params.id);
  const row = db.prepare(`
    SELECT v.*, l.nome as lead_nome, l.telefone as lead_telefone, l.cpf as lead_cpf, l.id as lead_id,
           c.nome as corretor_nome, c.telefone as corretor_telefone,
           u.lote, u.quadra, u.area_m2, u.preco as unidade_preco,
           e.nome as empreendimento_nome
    FROM vendas v
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN corretores c ON c.id = v.corretor_id
    LEFT JOIN unidades u ON u.id = v.unidade_id
    LEFT JOIN empreendimentos e ON e.id = v.empreendimento_id
    WHERE v.id = ?
  `).get(vendaId);
  if (!row) return err(res, 'Venda não encontrada', 404);
  if (u.perfil === 'corretor' && row.corretor_id !== u.corretor_id) return err(res, 'Sem acesso', 403);
  const result = {
    ...row,
    condicao_proposta: row.condicao_proposta ? JSON.parse(row.condicao_proposta) : null,
    unidade: { lote: row.lote, quadra: row.quadra, area_m2: row.area_m2, preco: row.unidade_preco },
  };
  ok(res, result);
});

app.put("/api/vendas/:id", (req, res) => {
  const { lead_id, empreendimento_id, corretor_id, cliente_id, imovel, unidade_id, unidade_ids, vaga_id, valor, data_venda, status, observacoes, comissao_corretor_pct, comissao_corretor_valor, comissao_corretor_status, comissao_corretor_detalhes, valor_entrada, entrada_parcelas, saldo_parcelas, percentual_r2x_override, permuta } = req.body;
  const vendaAntiga = db.prepare("SELECT unidade_id, vaga_id, status FROM vendas WHERE id=?").get(req.params.id);

  const idsArray = [...new Set(
    Array.isArray(unidade_ids) && unidade_ids.length > 0
      ? unidade_ids.map(Number).filter(Boolean)
      : (unidade_id ? [Number(unidade_id)] : [])
  )];
  const primeiraUnidade = idsArray[0] || null;

  // Serializa parcelas como JSON
  const parcelasJson = entrada_parcelas && Array.isArray(entrada_parcelas) && entrada_parcelas.length > 0
    ? JSON.stringify(entrada_parcelas) : null;
  const saldoParcelasJson = saldo_parcelas && Array.isArray(saldo_parcelas) && saldo_parcelas.length > 0
    ? JSON.stringify(saldo_parcelas) : null;
  const permutaJson = permuta && Array.isArray(permuta) && permuta.length > 0
    ? JSON.stringify(permuta) : null;
  const detalhesJson = comissao_corretor_detalhes ? JSON.stringify(comissao_corretor_detalhes) : null;

  db.prepare(`UPDATE vendas SET
    lead_id=?,empreendimento_id=?,corretor_id=?,cliente_id=?,imovel=?,unidade_id=?,vaga_id=?,valor=?,data_venda=?,
    status=?,observacoes=?,comissao_corretor_pct=?,comissao_corretor_valor=?,comissao_corretor_status=?,
    comissao_corretor_detalhes=?,valor_entrada=?,entrada_parcelas=?,saldo_parcelas=?,percentual_r2x_override=?,permuta=?
    WHERE id=?`)
    .run(lead_id, empreendimento_id, corretor_id, cliente_id, imovel, primeiraUnidade, vaga_id || null,
         valor, data_venda, status, observacoes,
         comissao_corretor_pct||null, comissao_corretor_valor||null, comissao_corretor_status||'pendente',
         detalhesJson, valor_entrada||null, parcelasJson, saldoParcelasJson, percentual_r2x_override||null, permutaJson,
         req.params.id);

  // Libera todas as unidades antigas e atualiza para as novas
  const antigasUnidades = db.prepare("SELECT unidade_id FROM venda_unidades WHERE venda_id=?").all(req.params.id).map(r => r.unidade_id);
  for (const uid of antigasUnidades) {
    if (!idsArray.includes(uid)) {
      const uAntesLib = db.prepare("SELECT status FROM unidades WHERE id=?").get(uid);
      db.prepare("UPDATE unidades SET status='disponivel' WHERE id=?").run(uid);
      _logUnidade(uid, uAntesLib?.status, 'disponivel', null, parseInt(req.params.id), 'Venda atualizada (unidade removida)');
    }
  }
  db.prepare("DELETE FROM venda_unidades WHERE venda_id=?").run(req.params.id);
  const insVU = db.prepare("INSERT OR IGNORE INTO venda_unidades (venda_id, unidade_id) VALUES (?,?)");
  const unitStatus = status === 'distrato' ? 'disponivel' : 'vendido';
  for (const uid of idsArray) {
    insVU.run(req.params.id, uid);
    const uAntesUpd = db.prepare("SELECT status FROM unidades WHERE id=?").get(uid);
    db.prepare("UPDATE unidades SET status=? WHERE id=?").run(unitStatus, uid);
    _logUnidade(uid, uAntesUpd?.status, unitStatus, null, parseInt(req.params.id), 'Venda atualizada');
  }

  // Gerencia vaga: libera a anterior se trocou, marca a nova
  if (vendaAntiga?.vaga_id && vendaAntiga.vaga_id != vaga_id) {
    db.prepare("UPDATE vagas_garagem SET status='disponivel', venda_id=NULL WHERE id=?").run(vendaAntiga.vaga_id);
  }
  if (vaga_id) {
    const vagaStatus = status === 'distrato' ? 'disponivel' : 'vendida';
    const vagaVendaId = status === 'distrato' ? null : req.params.id;
    db.prepare("UPDATE vagas_garagem SET status=?, venda_id=? WHERE id=?").run(vagaStatus, vagaVendaId, vaga_id);
  }

  // Sincroniza lead: score, status, corretor e empreendimento com base na venda
  if (lead_id) {
    const leadAtual = db.prepare("SELECT corretor_id, empreendimento_id FROM leads WHERE id=?").get(lead_id);
    const isVendido = !status || status === 'ativo';
    const updateFields = [`status='${isVendido ? 'vendido' : 'sem_venda'}'`, `score=${isVendido ? 100 : 0}`];
    const updateParams = [];
    if (corretor_id && !leadAtual?.corretor_id) { updateFields.push('corretor_id=?'); updateParams.push(corretor_id); }
    if (empreendimento_id && !leadAtual?.empreendimento_id) { updateFields.push('empreendimento_id=?'); updateParams.push(empreendimento_id); }
    updateParams.push(lead_id);
    db.prepare(`UPDATE leads SET ${updateFields.join(',')} WHERE id=?`).run(...updateParams);
  }

  // Recalcula comissão (cria, atualiza ou remove dependendo do estado)
  const comissao = sincronizarComissaoVenda(req.params.id);
  ok(res, { comissao_r2x: comissao });
});

app.post("/api/vendas/:id/distrato", (req, res) => {
  const vendaId = parseInt(req.params.id);
  const { distrato_data, distrato_motivo, distrato_comissao_r2x } = req.body;
  const v = db.prepare("SELECT id, lead_id, status FROM vendas WHERE id=?").get(vendaId);
  if (!v) return err(res, "Venda não encontrada", 404);
  if (v.status === 'distrato') return err(res, "Venda já está em distrato");

  const hoje = distrato_data || new Date().toISOString().slice(0, 10);

  db.transaction(() => {
    // Marca a venda como distrato
    db.prepare(`UPDATE vendas SET status='distrato', distrato_data=?, distrato_motivo=?, distrato_comissao_r2x=? WHERE id=?`)
      .run(hoje, distrato_motivo || null, distrato_comissao_r2x || null, vendaId);

    // Devolve todas as unidades para disponível
    const unids = db.prepare("SELECT unidade_id FROM venda_unidades WHERE venda_id=?").all(vendaId);
    for (const { unidade_id: uid } of unids) {
      const uAntesDist = db.prepare("SELECT status FROM unidades WHERE id=?").get(uid);
      db.prepare("UPDATE unidades SET status='disponivel' WHERE id=?").run(uid);
      _logUnidade(uid, uAntesDist?.status, 'disponivel', null, vendaId, 'Distrato');
    }

    // Libera vaga de garagem
    const vaga = db.prepare("SELECT vaga_id FROM vendas WHERE id=?").get(vendaId);
    if (vaga?.vaga_id) {
      db.prepare("UPDATE vagas_garagem SET status='disponivel', venda_id=NULL WHERE id=?").run(vaga.vaga_id);
    }

    // Atualiza status do lead para sem_venda
    if (v.lead_id) {
      db.prepare("UPDATE leads SET status='sem_venda', score=0 WHERE id=?").run(v.lead_id);
    }
  })();

  ok(res, { distrato_data: hoje });
});

app.delete("/api/vendas/:id", (req, res) => {
  const v = db.prepare("SELECT vaga_id FROM vendas WHERE id=?").get(req.params.id);
  // Libera todas as unidades vinculadas
  const unidsVenda = db.prepare("SELECT unidade_id FROM venda_unidades WHERE venda_id=?").all(req.params.id);
  for (const { unidade_id: uid } of unidsVenda) {
    db.prepare("UPDATE unidades SET status='disponivel' WHERE id=?").run(uid);
  }
  // Remove entradas financeiras vinculadas
  db.prepare("DELETE FROM financeiro_entradas WHERE venda_id=?").run(req.params.id);
  if (v?.vaga_id) db.prepare("UPDATE vagas_garagem SET status='disponivel', venda_id=NULL WHERE id=?").run(v.vaga_id);
  db.prepare("DELETE FROM vendas WHERE id=?").run(req.params.id);
  ok(res, {});
});

// Ranking corretores
app.get("/api/vendas/ranking", (req, res) => {
  const { empreendimento_id, periodo } = req.query;
  let sql = `
    SELECT COALESCE(c.nome, 'Sem corretor') as nome, c.imobiliaria, COUNT(v.id) as vendas, COALESCE(SUM(v.valor),0) as vgv
    FROM vendas v LEFT JOIN corretores c ON c.id=v.corretor_id
    WHERE v.status IN ('pre_reserva','reserva','proposta','aprovado','ativo')
  `;
  const params = [];
  if (empreendimento_id) { sql += " AND v.empreendimento_id=?"; params.push(empreendimento_id); }
  if (periodo === 'mes') { sql += " AND (v.data_venda IS NULL OR strftime('%Y-%m',v.data_venda)=strftime('%Y-%m','now'))"; }
  sql += " GROUP BY v.corretor_id ORDER BY vgv DESC LIMIT 20";
  const rows = db.prepare(sql).all(...params);
  ok(res, rows);
});

// ─── FINANCEIRO ENTRADAS ──────────────────────────────────────────────────────

app.get("/api/financeiro/entradas", (req, res) => {
  const rows = db.prepare(`
    SELECT f.*, e.nome as empreendimento_nome, c.razao_social as incorporador_nome
    FROM financeiro_entradas f
    LEFT JOIN empreendimentos e ON e.id = f.empreendimento_id
    LEFT JOIN clientes c ON c.id = e.cliente_id
    ORDER BY f.data_prevista DESC
  `).all();
  ok(res, rows);
});

// ─── RELATÓRIO A RECEBER POR VENDA ───────────────────────────────────────────
app.get('/api/financeiro/a-receber', autenticar, soAdmin, (req, res) => {
  try {
    // Uma linha por venda com totais de entradas financeiras vinculadas
    const vendas = db.prepare(`
      SELECT
        v.id, v.data_venda, v.valor as vgv, v.status as venda_status,
        v.comissao_r2x, v.percentual_r2x,
        v.imovel,
        l.nome  as cliente_nome, l.telefone as cliente_tel,
        c.nome  as corretor_nome,
        e.nome  as emp_nome, e.id as emp_id,
        (SELECT COALESCE(SUM(f.valor),0) FROM financeiro_entradas f WHERE f.venda_id=v.id AND f.status='recebido')  as recebido,
        (SELECT COALESCE(SUM(f.valor),0) FROM financeiro_entradas f WHERE f.venda_id=v.id AND f.status!='recebido') as pendente,
        (SELECT COUNT(*) FROM financeiro_entradas f WHERE f.venda_id=v.id) as total_parcelas,
        (SELECT COUNT(*) FROM financeiro_entradas f WHERE f.venda_id=v.id AND f.status='recebido') as parcelas_recebidas,
        (SELECT MIN(f.data_prevista) FROM financeiro_entradas f WHERE f.venda_id=v.id AND f.status!='recebido') as proxima_data,
        (SELECT f.valor FROM financeiro_entradas f WHERE f.venda_id=v.id AND f.status!='recebido' ORDER BY f.data_prevista ASC LIMIT 1) as proxima_valor,
        (SELECT GROUP_CONCAT(u.lote||COALESCE('·Q'||u.quadra,''),', ')
           FROM venda_unidades vu JOIN unidades u ON u.id=vu.unidade_id WHERE vu.venda_id=v.id) as unidades_desc
      FROM vendas v
      LEFT JOIN leads l ON l.id=v.lead_id
      LEFT JOIN corretores c ON c.id=v.corretor_id
      LEFT JOIN empreendimentos e ON e.id=v.empreendimento_id
      WHERE v.status IN ('ativo','reserva')
      ORDER BY v.data_venda DESC
    `).all();

    // Totais consolidados
    const totalVgv      = vendas.reduce((s, v) => s + (v.vgv || 0), 0);
    const totalComissao = vendas.reduce((s, v) => s + (v.comissao_r2x || 0), 0);
    const totalRecebido = vendas.reduce((s, v) => s + (v.recebido || 0), 0);
    const totalPendente = vendas.reduce((s, v) => s + (v.pendente || 0), 0);

    // Próximos 30 dias
    const hoje = new Date().toISOString().slice(0, 10);
    const em30 = new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10);
    const vencendo30d = db.prepare(`
      SELECT COALESCE(SUM(f.valor),0) as total FROM financeiro_entradas f
      WHERE f.status!='recebido' AND f.data_prevista >= ? AND f.data_prevista <= ?
    `).get(hoje, em30).total;

    // Vencidas (data_prevista < hoje e status pendente)
    const vencidas = db.prepare(`
      SELECT COALESCE(SUM(f.valor),0) as total FROM financeiro_entradas f
      WHERE f.status!='recebido' AND f.data_prevista IS NOT NULL AND f.data_prevista < ?
    `).get(hoje).total;

    ok(res, {
      vendas,
      consolidado: { total_vendas: vendas.length, totalVgv, totalComissao, totalRecebido, totalPendente, vencendo30d, vencidas }
    });
  } catch(e) {
    console.error('[a-receber]', e.message);
    err(res, 'Erro: ' + e.message);
  }
});

// ─── A RECEBER POR EMPREENDIMENTO ─────────────────────────────────────────────
app.get('/api/financeiro/a-receber-emp', autenticar, soAdmin, (req, res) => {
  try {
    const emps = db.prepare(`
      SELECT
        e.id, e.nome as emp_nome,
        COUNT(DISTINCT v.id) as total_vendas,
        COALESCE(SUM(v.valor),0) as vgv_total,
        COALESCE(SUM(v.comissao_r2x),0) as comissao_total,
        COALESCE(SUM(CASE WHEN f.status='recebido' THEN f.valor ELSE 0 END),0) as recebido,
        COALESCE(SUM(CASE WHEN f.status!='recebido' THEN f.valor ELSE 0 END),0) as pendente,
        COUNT(DISTINCT CASE WHEN f.status='recebido' AND f.venda_id IS NOT NULL THEN f.venda_id END) as vendas_quitadas
      FROM empreendimentos e
      JOIN vendas v ON v.empreendimento_id = e.id AND v.status IN ('ativo','reserva')
      LEFT JOIN financeiro_entradas f ON f.venda_id = v.id
      GROUP BY e.id
      ORDER BY pendente DESC
    `).all();

    const hoje = new Date().toISOString().slice(0, 10);
    const em30 = new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10);

    // Para cada emp: próxima parcela e vencido
    const result = emps.map(e => {
      const prox = db.prepare(`
        SELECT MIN(f.data_prevista) as data, SUM(f.valor) as valor
        FROM financeiro_entradas f
        JOIN vendas v ON v.id=f.venda_id
        WHERE v.empreendimento_id=? AND f.status!='recebido' AND f.data_prevista >= ?
        LIMIT 1
      `).get(e.id, hoje);
      const venc = db.prepare(`
        SELECT COALESCE(SUM(f.valor),0) as total
        FROM financeiro_entradas f
        JOIN vendas v ON v.id=f.venda_id
        WHERE v.empreendimento_id=? AND f.status!='recebido' AND f.data_prevista < ?
      `).get(e.id, hoje);
      const em30q = db.prepare(`
        SELECT COALESCE(SUM(f.valor),0) as total
        FROM financeiro_entradas f
        JOIN vendas v ON v.id=f.venda_id
        WHERE v.empreendimento_id=? AND f.status!='recebido' AND f.data_prevista >= ? AND f.data_prevista <= ?
      `).get(e.id, hoje, em30);
      return { ...e, proxima_data: prox?.data, proxima_valor: prox?.valor, vencido: venc?.total || 0, vence30d: em30q?.total || 0 };
    });

    const c = result.reduce((acc, e) => ({
      total_emps: acc.total_emps + 1,
      total_vendas: acc.total_vendas + e.total_vendas,
      vgv_total: acc.vgv_total + e.vgv_total,
      comissao_total: acc.comissao_total + e.comissao_total,
      recebido: acc.recebido + e.recebido,
      pendente: acc.pendente + e.pendente,
      vencido: acc.vencido + e.vencido,
      vence30d: acc.vence30d + e.vence30d,
    }), { total_emps: 0, total_vendas: 0, vgv_total: 0, comissao_total: 0, recebido: 0, pendente: 0, vencido: 0, vence30d: 0 });

    ok(res, { empreendimentos: result, consolidado: c });
  } catch(e) {
    console.error('[a-receber-emp]', e.message);
    err(res, 'Erro: ' + e.message);
  }
});

app.post("/api/financeiro/entradas", (req, res) => {
  const { empreendimento_id, venda_id, descricao, tipo, valor, data_prevista, data_recebimento, status, observacoes, parcela_num, parcela_total, tem_nf_propria, nf_numero, nf_data, conta_id } = req.body;
  if (!descricao || !valor) return err(res, "Descrição e valor obrigatórios");
  const nfFlag = tem_nf_propria === false || tem_nf_propria === 0 || tem_nf_propria === '0' ? 0 : 1;
  const r = db.prepare(`INSERT INTO financeiro_entradas (empreendimento_id,venda_id,descricao,tipo,valor,data_prevista,data_recebimento,status,observacoes,parcela_num,parcela_total,tem_nf_propria,nf_numero,nf_data,conta_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(empreendimento_id, venda_id, descricao, tipo, valor, data_prevista, data_recebimento, status || 'pendente', observacoes, parcela_num||null, parcela_total||null, nfFlag, nf_numero||null, nf_data||null, conta_id||null);
  ok(res, { id: r.lastInsertRowid });
});

app.put("/api/financeiro/entradas/:id", (req, res) => {
  const { empreendimento_id, descricao, tipo, valor, data_prevista, data_recebimento, status, observacoes, parcela_num, parcela_total, tem_nf_propria, nf_numero, nf_data, conta_id } = req.body;
  const nfFlag = tem_nf_propria === false || tem_nf_propria === 0 || tem_nf_propria === '0' ? 0 : 1;
  try {
    db.prepare(`UPDATE financeiro_entradas SET empreendimento_id=?,descricao=?,tipo=?,valor=?,data_prevista=?,data_recebimento=?,status=?,observacoes=?,parcela_num=?,parcela_total=?,tem_nf_propria=?,nf_numero=?,nf_data=?,conta_id=? WHERE id=?`).run(empreendimento_id||null, descricao, tipo, valor, data_prevista, data_recebimento, status, observacoes, parcela_num||null, parcela_total||null, nfFlag, nf_numero||null, nf_data||null, conta_id||null, req.params.id);
    ok(res, {});
  } catch(e) {
    if (e.message.includes('FOREIGN KEY')) return err(res, 'Referência inválida: empreendimento ou venda não encontrado', 400);
    throw e;
  }
});

// Multer disk storage para arquivos de NF
const uploadNF = multer({
  storage: multer.diskStorage({
    destination: path.join(__dirname, 'public', 'nfs'),
    filename: (req, file, cb) => {
      const ts = Date.now();
      const ext = path.extname(file.originalname) || '.pdf';
      cb(null, `nf_${ts}${ext}`);
    }
  }),
  limits: { fileSize: 20 * 1024 * 1024 }
});

// Extrai dados da NF via IA
app.post('/api/financeiro/entradas/extrair-nf', autenticar, uploadNF.single('arquivo'), async (req, res) => {
  if (!req.file) return res.json({ ok: false, error: 'Arquivo não enviado' });
  if (!process.env.ANTHROPIC_API_KEY) return res.json({ ok: false, error: 'ANTHROPIC_API_KEY não configurada' });
  try {
    const b64 = req.file.buffer
      ? req.file.buffer.toString('base64')
      : require('fs').readFileSync(req.file.path).toString('base64');
    const resposta = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-api-key': process.env.ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01',
        'anthropic-beta': 'pdfs-2024-09-25'
      },
      body: JSON.stringify({
        model: 'claude-opus-4-8',
        max_tokens: 512,
        messages: [{
          role: 'user',
          content: [
            { type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: b64 } },
            { type: 'text', text: `Extraia os seguintes campos da NFS-e e retorne SOMENTE um JSON válido sem markdown:
{
  "nf_numero": "número da NFS-e",
  "nf_data": "data de emissão no formato YYYY-MM-DD",
  "tomador_nome": "nome/razão social do tomador do serviço",
  "tomador_cnpj": "CNPJ do tomador sem formatação",
  "valor_servico": valor numérico do serviço,
  "valor_liquido": valor líquido numérico,
  "descricao": "descrição do serviço (campo completo)",
  "vencimento": "data de vencimento no formato YYYY-MM-DD se encontrada na descrição, caso contrário null"
}` }
          ]
        }]
      })
    });
    const json = await resposta.json();
    const texto = json.content?.[0]?.text || '';
    const dados = JSON.parse(texto.replace(/```json\n?|\n?```/g, '').trim());
    ok(res, { dados, arquivo: `/nfs/${path.basename(req.file.path)}` });
  } catch (e) {
    console.error('[extrair-nf]', e.message);
    res.json({ ok: false, error: 'Erro ao extrair dados da NF: ' + e.message });
  }
});

// Extração de NF específica para pagamento avulso — retorna campos financeiros completos
app.post('/api/financeiro/avulso/extrair-nf', autenticar, uploadNF.single('arquivo'), async (req, res) => {
  if (!req.file) return res.json({ ok: false, error: 'Arquivo não enviado' });
  if (!process.env.ANTHROPIC_API_KEY) return res.json({ ok: false, error: 'ANTHROPIC_API_KEY não configurada' });
  try {
    const b64 = req.file.buffer
      ? req.file.buffer.toString('base64')
      : require('fs').readFileSync(req.file.path).toString('base64');
    const resposta = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-api-key': process.env.ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01',
        'anthropic-beta': 'pdfs-2024-09-25'
      },
      body: JSON.stringify({
        model: 'claude-haiku-4-5-20251001',
        max_tokens: 512,
        messages: [{
          role: 'user',
          content: [
            { type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: b64 } },
            { type: 'text', text: `Extraia os campos financeiros desta NFS-e e retorne SOMENTE um JSON válido sem markdown:
{
  "nf_numero": "número da NFS-e",
  "nf_data": "data de emissão no formato YYYY-MM-DD",
  "tomador_nome": "nome ou razão social do tomador",
  "valor_servico": valor numérico bruto do serviço (campo Valor do Serviço),
  "retencoes_federais": valor numérico do campo Total das Retenções Federais (0 se não houver),
  "issqn_retido": valor numérico do ISSQN Retido (0 se não houver),
  "valor_liquido": valor numérico líquido da NFS-e (campo Valor Líquido da NFS-e),
  "descricao": "discriminação do serviço (resumida em até 80 chars)"
}` }
          ]
        }]
      })
    });
    const json = await resposta.json();
    const texto = json.content?.[0]?.text || '';
    const dados = JSON.parse(texto.replace(/```json\n?|\n?```/g, '').trim());
    res.json({ ok: true, dados });
  } catch (e) {
    console.error('[avulso/extrair-nf]', e.message);
    res.json({ ok: false, error: 'Erro ao ler NF: ' + e.message });
  }
});

// Vincula NF (importada do contador) a entradas + salva caminho do arquivo
app.post('/api/financeiro/entradas/importar-nf-arquivo', autenticar, (req, res) => {
  const { ids, nf_numero, nf_data, nf_arquivo } = req.body;
  if (!Array.isArray(ids) || ids.length === 0) return res.json({ ok: false, error: 'Nenhuma parcela selecionada' });
  if (!nf_numero) return res.json({ ok: false, error: 'Número da NF obrigatório' });
  const placeholders = ids.map(() => '?').join(',');
  const info = db.prepare(
    `UPDATE financeiro_entradas SET nf_numero=?, nf_data=?, tem_nf_propria=1, nf_arquivo=? WHERE id IN (${placeholders})`
  ).run(nf_numero, nf_data || null, nf_arquivo || null, ...ids);
  ok(res, { updated: info.changes });
});

// Vincula NF a entradas sem marcar como recebido
app.post("/api/financeiro/entradas/emitir-nf", autenticar, (req, res) => {
  const { ids, nf_numero, nf_data } = req.body;
  if (!Array.isArray(ids) || ids.length === 0) return res.json({ ok: false, error: 'Nenhuma entrada selecionada' });
  if (!nf_numero) return res.json({ ok: false, error: 'Número da NF obrigatório' });
  const placeholders = ids.map(() => '?').join(',');
  const info = db.prepare(
    `UPDATE financeiro_entradas SET nf_numero=?, nf_data=?, tem_nf_propria=1 WHERE id IN (${placeholders})`
  ).run(nf_numero, nf_data||null, ...ids);
  ok(res, { updated: info.changes });
});

// Dá baixa em todas as entradas de uma NF (ou lote de ids) como recebidas
app.post("/api/financeiro/entradas/confirmar-lote", autenticar, (req, res) => {
  const { ids, nf_numero_baixa, data_recebimento } = req.body;
  if (!data_recebimento) return res.json({ ok: false, error: 'Data de recebimento obrigatória' });
  let info;
  if (nf_numero_baixa) {
    // Baixa por número de NF
    info = db.prepare(
      `UPDATE financeiro_entradas SET status='recebido', data_recebimento=? WHERE nf_numero=? AND status='pendente'`
    ).run(data_recebimento, nf_numero_baixa);
  } else {
    if (!Array.isArray(ids) || ids.length === 0) return res.json({ ok: false, error: 'Nenhuma entrada selecionada' });
    const placeholders = ids.map(() => '?').join(',');
    info = db.prepare(
      `UPDATE financeiro_entradas SET status='recebido', data_recebimento=? WHERE id IN (${placeholders}) AND status='pendente'`
    ).run(data_recebimento, ...ids);
  }
  ok(res, { updated: info.changes });
});

app.delete("/api/financeiro/entradas/:id", (req, res) => {
  db.prepare("DELETE FROM financeiro_entradas WHERE id=?").run(req.params.id);
  ok(res, {});
});

// Reverte TODAS as entradas recebidas de um empreendimento (por nome ou id)
app.post("/api/financeiro/entradas/reverter-empreendimento", autenticar, (req, res) => {
  const { empreendimento_id, nome } = req.body;
  let empId = empreendimento_id ? parseInt(empreendimento_id) : null;
  if (!empId && nome) {
    const emp = db.prepare("SELECT id FROM empreendimentos WHERE nome LIKE ?").get(`%${nome}%`);
    if (!emp) return err(res, `Empreendimento "${nome}" não encontrado`);
    empId = emp.id;
  }
  if (!empId) return err(res, 'Informe empreendimento_id ou nome');

  const rev = db.transaction(() => {
    const entradas = db.prepare(`SELECT * FROM financeiro_entradas WHERE empreendimento_id=? AND status='recebido'`).all(empId);
    let revertidas = 0;
    for (const e of entradas) {
      // Se tem saldo split pendente, reconstitui o valor
      const split = db.prepare(`SELECT * FROM financeiro_entradas WHERE split_origem_id=?`).get(e.id);
      if (split) {
        const valorOriginal = parseFloat((e.valor + split.valor).toFixed(2));
        db.prepare(`UPDATE financeiro_entradas SET status='pendente', data_recebimento=NULL, valor=?, baixa_avulso_id=NULL WHERE id=?`).run(valorOriginal, e.id);
        db.prepare(`DELETE FROM financeiro_entradas WHERE id=?`).run(split.id);
      } else {
        db.prepare(`UPDATE financeiro_entradas SET status='pendente', data_recebimento=NULL, baixa_avulso_id=NULL WHERE id=?`).run(e.id);
      }
      revertidas++;
    }
    return revertidas;
  });

  const total = rev();
  ok(res, { revertidas: total, empreendimento_id: empId });
});

// Reverte uma entrada recebida para pendente (manual, para casos sem vínculo de avulso)
app.post("/api/financeiro/entradas/:id/reverter", autenticar, (req, res) => {
  const id = parseInt(req.params.id);
  const rev = db.transaction(() => {
    const e = db.prepare('SELECT * FROM financeiro_entradas WHERE id=?').get(id);
    if (!e) return { ok: false, error: 'Entrada não encontrada' };
    if (e.status !== 'recebido') return { ok: false, error: 'Entrada não está como recebida' };
    // Verifica se foi dividida — reconstitui o valor original
    const split = db.prepare('SELECT * FROM financeiro_entradas WHERE split_origem_id=?').get(id);
    if (split) {
      const valorOriginal = parseFloat((e.valor + split.valor).toFixed(2));
      db.prepare('UPDATE financeiro_entradas SET status=\'pendente\', data_recebimento=NULL, valor=?, baixa_avulso_id=NULL WHERE id=?').run(valorOriginal, id);
      db.prepare('DELETE FROM financeiro_entradas WHERE id=?').run(split.id);
    } else {
      db.prepare('UPDATE financeiro_entradas SET status=\'pendente\', data_recebimento=NULL, baixa_avulso_id=NULL WHERE id=?').run(id);
    }
    return { ok: true };
  });
  const r = rev();
  if (!r.ok) return err(res, r.error);
  ok(res, {});
});

// ─── FINANCEIRO SAÍDAS ────────────────────────────────────────────────────────

app.get("/api/financeiro/saidas", (req, res) => {
  const rows = db.prepare(`
    SELECT f.*, e.nome as empreendimento_nome
    FROM financeiro_saidas f
    LEFT JOIN empreendimentos e ON e.id = f.empreendimento_id
    ORDER BY f.data_pagamento DESC
  `).all();
  ok(res, rows);
});

app.post("/api/financeiro/saidas", (req, res) => {
  const { empreendimento_id, descricao, categoria, valor, data_pagamento, status, recorrente, observacoes, conta_id } = req.body;
  if (!descricao || !valor) return err(res, "Descrição e valor obrigatórios");
  const r = db.prepare(`INSERT INTO financeiro_saidas (empreendimento_id,descricao,categoria,valor,data_pagamento,status,recorrente,observacoes,conta_id) VALUES (?,?,?,?,?,?,?,?,?)`).run(empreendimento_id, descricao, categoria, valor, data_pagamento, status || 'pendente', recorrente ? 1 : 0, observacoes, conta_id||null);
  ok(res, { id: r.lastInsertRowid });
});

app.put("/api/financeiro/saidas/:id", (req, res) => {
  const { empreendimento_id, descricao, categoria, valor, data_pagamento, status, recorrente, observacoes, conta_id } = req.body;
  db.prepare(`UPDATE financeiro_saidas SET empreendimento_id=?,descricao=?,categoria=?,valor=?,data_pagamento=?,status=?,recorrente=?,observacoes=?,conta_id=? WHERE id=?`).run(empreendimento_id, descricao, categoria, valor, data_pagamento, status, recorrente ? 1 : 0, observacoes, conta_id||null, req.params.id);
  ok(res, {});
});

app.delete("/api/financeiro/saidas/:id", (req, res) => {
  db.prepare("DELETE FROM financeiro_saidas WHERE id=?").run(req.params.id);
  ok(res, {});
});

// ─── IMPORTAÇÃO DE FATURA DE CARTÃO ──────────────────────────────────────────

const uploadFatura = multer({ storage: multer.memoryStorage(), limits: { fileSize: 30 * 1024 * 1024 } });

app.post('/api/financeiro/extrair-fatura', uploadFatura.single('fatura'), async (req, res) => {
  if (!req.file) return err(res, 'Arquivo não enviado');
  if (!openai) return err(res, 'Chave OpenAI não configurada no servidor');

  try {
    let texto = '';
    const mime = req.file.mimetype;
    const nome = req.file.originalname.toLowerCase();

    if (mime === 'application/pdf' || nome.endsWith('.pdf')) {
      const parsed = await pdfParse(req.file.buffer);
      texto = parsed.text;
    } else if (nome.endsWith('.docx') || mime.includes('wordprocessingml')) {
      texto = await extrairTextoDocx(req.file.buffer);
    } else {
      return err(res, 'Formato não suportado. Envie PDF ou DOCX.');
    }

    if (!texto || texto.length < 30) return err(res, 'Não foi possível extrair texto do arquivo');

    const textoLimitado = texto.slice(0, 15000);

    const prompt = `Você é um assistente especializado em extrair lançamentos de faturas de cartão de crédito brasileiras.
Leia a fatura abaixo e extraia TODOS os lançamentos (compras, créditos, tarifas, etc).

Retorne APENAS um objeto JSON válido com este formato:
{
  "vencimento": "YYYY-MM-DD ou null",
  "mes_referencia": "YYYY-MM (mês de referência/fechamento desta fatura, ex: 2026-04)",
  "total": número sem formatação ou null,
  "lancamentos": [
    {
      "data": "YYYY-MM-DD",
      "descricao": "descrição exatamente como aparece na fatura",
      "descricao_base": "nome do estabelecimento SEM a parte de parcela (ex: se 'AMAZON 03/12', retorne 'AMAZON')",
      "valor": número positivo (ex: 150.00),
      "tipo": "debito" ou "credito",
      "parcela_atual": número inteiro ou null (ex: 3 se for a 3ª parcela),
      "total_parcelas": número inteiro ou null (ex: 12 se for de 12 parcelas)
    }
  ]
}

Regras:
- Inclua TODOS os lançamentos, inclusive tarifas, IOF, juros, pagamentos e créditos
- Para créditos/estornos, use tipo "credito" e valor positivo
- Para compras/débitos, use tipo "debito" e valor positivo
- Se a data aparecer apenas como dia/mês, use o ano do vencimento ou o ano atual
- Detecte parcelas: padrões como "LOJA 03/12", "LOJA PARC 3/12", "LOJA 3 DE 12" indicam parcela 3 de 12
- Para lançamentos parcelados, preencha parcela_atual e total_parcelas; caso contrário deixe null
- descricao_base: remova apenas a parte numérica de parcela (03/12), mantenha o restante do nome
- Não invente lançamentos — extraia somente o que estiver explicitamente na fatura

FATURA:
${textoLimitado}`;

    const completion = await openai.chat.completions.create({
      model: 'gpt-4.1-mini',
      max_tokens: 4000,
      temperature: 0,
      messages: [{ role: 'user', content: prompt }],
    });

    const resposta = completion.choices[0].message.content.trim();
    const jsonMatch = resposta.match(/\{[\s\S]*\}/);
    if (!jsonMatch) return err(res, 'IA não retornou dados estruturados');

    const dados = JSON.parse(jsonMatch[0]);
    ok(res, dados);
  } catch(e) {
    console.error('[extrair-fatura]', e.message);
    err(res, 'Erro ao processar fatura: ' + e.message);
  }
});

// Importação em lote de lançamentos classificados
app.post('/api/financeiro/importar-fatura', (req, res) => {
  const { lancamentos } = req.body;
  if (!Array.isArray(lancamentos) || lancamentos.length === 0) return err(res, 'Nenhum lançamento enviado');

  const stmt = db.prepare(`INSERT INTO financeiro_saidas
    (empreendimento_id, descricao, categoria, valor, data_pagamento, status, observacoes)
    VALUES (?,?,?,?,?,?,?)`);

  let importados = 0;
  for (const l of lancamentos) {
    if (!l.incluir) continue;
    stmt.run(
      l.empreendimento_id || null,
      l.descricao,
      l.categoria || 'outro',
      Math.abs(parseFloat(l.valor) || 0),
      l.data || null,
      'pago',
      l.observacoes || null
    );
    importados++;
  }
  ok(res, { importados });
});

// Retorna saídas importadas recentemente (últimas 72h, status=pago, sem empreendimento)
app.get('/api/financeiro/saidas/recentes', (req, res) => {
  const horas = parseInt(req.query.horas) || 72;
  const rows = db.prepare(`
    SELECT id, descricao, categoria, valor, data_pagamento, criado_em
    FROM financeiro_saidas
    WHERE datetime(criado_em) >= datetime('now', '-${horas} hours')
    ORDER BY criado_em DESC
  `).all();
  ok(res, rows);
});

// Corrige data_pagamento em lote por lista de ids
app.post('/api/financeiro/saidas/corrigir-data', (req, res) => {
  const { ids, data_pagamento } = req.body;
  if (!Array.isArray(ids) || !ids.length) return err(res, 'IDs obrigatórios');
  if (!data_pagamento) return err(res, 'Data obrigatória');
  const placeholders = ids.map(() => '?').join(',');
  const info = db.prepare(`UPDATE financeiro_saidas SET data_pagamento=? WHERE id IN (${placeholders})`).run(data_pagamento, ...ids.map(Number));
  ok(res, { atualizados: info.changes });
});

// ─── PARCELAS DO CARTÃO ────────────────────────────────────────────────────────

// Salvar/atualizar parcelas detectadas numa fatura (deduplicação automática)
app.post('/api/financeiro/salvar-parcelas', (req, res) => {
  const { parcelas, fatura_mes } = req.body;
  if (!Array.isArray(parcelas) || !parcelas.length) return ok(res, { salvos: 0, atualizados: 0 });

  let salvos = 0, atualizados = 0;

  for (const p of parcelas) {
    if (!p.descricao_base || !p.total_parcelas || !p.parcela_atual || !p.valor_parcela) continue;

    const base = String(p.descricao_base).trim().toUpperCase();
    const total = parseInt(p.total_parcelas);
    const atual = parseInt(p.parcela_atual);
    const valor = Math.abs(parseFloat(p.valor_parcela));
    const mes = fatura_mes || null;

    // Busca por chave: descricao_base + total_parcelas + valor próximo (±5%)
    const existente = db.prepare(`
      SELECT * FROM parcelas_cartao
      WHERE descricao_base=? AND total_parcelas=? AND ativo=1
        AND ABS(valor_parcela - ?) / MAX(valor_parcela, 0.01) < 0.05
      ORDER BY parcela_atual DESC LIMIT 1
    `).get(base, total, valor);

    if (existente) {
      // Só atualiza se a nova parcela for mais recente (maior parcela_atual)
      if (atual > existente.parcela_atual) {
        db.prepare(`
          UPDATE parcelas_cartao SET parcela_atual=?, descricao_original=?, fatura_mes=?,
          atualizado_em=CURRENT_TIMESTAMP WHERE id=?
        `).run(atual, p.descricao_original || base, mes, existente.id);
        atualizados++;
      }
    } else {
      db.prepare(`
        INSERT INTO parcelas_cartao (descricao_base, descricao_original, parcela_atual, total_parcelas, valor_parcela, fatura_mes)
        VALUES (?,?,?,?,?,?)
      `).run(base, p.descricao_original || base, atual, total, valor, mes);
      salvos++;
    }
  }

  ok(res, { salvos, atualizados });
});

// Listar parcelas ativas
app.get('/api/financeiro/parcelas', (req, res) => {
  const rows = db.prepare(`SELECT * FROM parcelas_cartao WHERE ativo=1 ORDER BY fatura_mes DESC, descricao_base`).all();
  ok(res, rows);
});

// Desativar parcela manualmente
app.delete('/api/financeiro/parcelas/:id', (req, res) => {
  db.prepare(`UPDATE parcelas_cartao SET ativo=0, atualizado_em=CURRENT_TIMESTAMP WHERE id=?`).run(req.params.id);
  ok(res, {});
});

// Projeção mensal de parcelas para os próximos N meses
app.get('/api/financeiro/projecao-parcelas', (req, res) => {
  const meses = parseInt(req.query.meses) || 12;
  const parcelas = db.prepare(`SELECT * FROM parcelas_cartao WHERE ativo=1`).all();

  // Meses futuros a partir do mês atual
  const hoje = new Date();
  const projecao = {};
  for (let i = 1; i <= meses; i++) {
    const d = new Date(hoje.getFullYear(), hoje.getMonth() + i, 1);
    const key = `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}`;
    projecao[key] = { mes: key, total: 0, itens: [] };
  }

  for (const p of parcelas) {
    const restantes = p.total_parcelas - p.parcela_atual;
    if (restantes <= 0) continue;

    // Mês base: fatura_mes da última importação (próximo mês após essa fatura)
    let baseDate;
    if (p.fatura_mes) {
      const [fy, fm] = p.fatura_mes.split('-').map(Number);
      baseDate = new Date(fy, fm, 1); // mês seguinte ao da fatura
    } else {
      baseDate = new Date(hoje.getFullYear(), hoje.getMonth() + 1, 1);
    }

    for (let k = 1; k <= restantes; k++) {
      const d = new Date(baseDate.getFullYear(), baseDate.getMonth() + k, 1);
      const key = `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}`;
      if (projecao[key]) {
        projecao[key].total += p.valor_parcela;
        projecao[key].itens.push({
          id: p.id,
          descricao: p.descricao_base,
          valor: p.valor_parcela,
          parcela: p.parcela_atual + k,
          total_parcelas: p.total_parcelas,
        });
      }
    }
  }

  ok(res, { meses: Object.values(projecao), parcelas_ativas: parcelas.length });
});

// ─── IMPOSTOS (módulo desativado — lançar imposto manualmente como saída) ────
// Endpoints mantidos apenas para não quebrar chamadas antigas; retornam vazio.

app.get('/api/impostos/config', (req, res) => { ok(res, {}); });
app.put('/api/impostos/config', autenticar, (req, res) => { ok(res, {}); });
app.get('/api/impostos/apuracoes', autenticar, (req, res) => { ok(res, []); });
app.post('/api/impostos/apurar', autenticar, (req, res) => { ok(res, { impostos: [] }); });
app.post('/api/impostos/apuracoes/:id/pagar', autenticar, (req, res) => { ok(res, {}); });
app.delete('/api/impostos/apuracoes/:id', autenticar, (req, res) => { ok(res, {}); });
// ─── DISTRIBUIÇÕES ────────────────────────────────────────────────────────────

app.get("/api/financeiro/distribuicoes", (req, res) => {
  ok(res, db.prepare("SELECT * FROM distribuicoes ORDER BY data DESC").all());
});

app.post("/api/financeiro/distribuicoes", (req, res) => {
  const { descricao, valor, data, observacoes, conta_id } = req.body;
  if (!valor || !data) return err(res, "Valor e data obrigatórios");
  if (!conta_id) return err(res, "Selecione a conta de saída");
  const r = db.prepare("INSERT INTO distribuicoes (descricao,valor,data,observacoes,conta_id) VALUES (?,?,?,?,?)").run(descricao, valor, data, observacoes, conta_id);
  ok(res, { id: r.lastInsertRowid });
});

app.delete("/api/financeiro/distribuicoes/:id", (req, res) => {
  db.prepare("DELETE FROM distribuicoes WHERE id=?").run(req.params.id);
  ok(res, {});
});

// ─── CALENDÁRIO ───────────────────────────────────────────────────────────────

app.get("/api/calendario", (req, res) => {
  const rows = db.prepare(`
    SELECT l.*, e.nome as empreendimento_nome
    FROM lancamentos_calendario l
    LEFT JOIN empreendimentos e ON e.id = l.empreendimento_id
    ORDER BY l.data
  `).all();
  ok(res, rows);
});

app.post("/api/calendario", (req, res) => {
  const { empreendimento_id, titulo, data, tipo, descricao } = req.body;
  if (!titulo || !data) return err(res, "Título e data obrigatórios");
  const r = db.prepare("INSERT INTO lancamentos_calendario (empreendimento_id,titulo,data,tipo,descricao) VALUES (?,?,?,?,?)").run(empreendimento_id, titulo, data, tipo || 'lancamento', descricao);
  ok(res, { id: r.lastInsertRowid });
});

app.delete("/api/calendario/:id", (req, res) => {
  db.prepare("DELETE FROM lancamentos_calendario WHERE id=?").run(req.params.id);
  ok(res, {});
});

// ─── RESUMO FINANCEIRO POR EMPREENDIMENTO ─────────────────────────────────────

app.get("/api/financeiro/resumo", (req, res) => {
  const resumo = db.prepare(`
    SELECT e.id, e.nome,
      COALESCE((SELECT SUM(valor) FROM financeiro_entradas WHERE empreendimento_id=e.id AND status='recebido'),0) as entradas_recebidas,
      COALESCE((SELECT SUM(valor) FROM financeiro_entradas WHERE empreendimento_id=e.id AND status='pendente'),0) as entradas_pendentes,
      COALESCE((SELECT SUM(valor) FROM financeiro_saidas WHERE empreendimento_id=e.id AND status='pago'),0) as saidas_pagas,
      COALESCE((SELECT SUM(valor) FROM financeiro_saidas WHERE empreendimento_id=e.id AND status='pendente'),0) as saidas_pendentes,
      COALESCE((SELECT SUM(valor) FROM vendas WHERE empreendimento_id=e.id AND status='ativo'),0) as vgv_vendido
    FROM empreendimentos e ORDER BY e.nome
  `).all();
  const total_distribuicoes = db.prepare("SELECT COALESCE(SUM(valor),0) as total FROM distribuicoes").get().total;
  ok(res, { empreendimentos: resumo, total_distribuicoes });
});

// ─── DRE GERENCIAL ───────────────────────────────────────────────────────────

app.get('/api/financeiro/dre', (req, res) => {
  try {
    const { mes } = req.query; // formato: 'YYYY-MM' ou vazio (acumulado do ano corrente)
    const anoAtual = new Date().getFullYear().toString();

    // Helper de filtro de data
    const filtroMes   = mes ? `strftime('%Y-%m', ?)` : null;
    const filtroCampo = (campo) => mes
      ? `strftime('%Y-%m', ${campo}) = '${mes}'`
      : `strftime('%Y', ${campo}) = '${anoAtual}'`;

    // ── 1. RECEITAS por empreendimento e tipo ──────────────────────────────────
    const receitas = db.prepare(`
      SELECT
        COALESCE(e.nome, '(sem projeto)') as empreendimento,
        fe.tipo,
        COALESCE(SUM(CASE WHEN fe.status='recebido' THEN fe.valor ELSE 0 END), 0) as recebido,
        COALESCE(SUM(CASE WHEN fe.status='pendente' THEN fe.valor ELSE 0 END), 0) as pendente
      FROM financeiro_entradas fe
      LEFT JOIN empreendimentos e ON e.id = fe.empreendimento_id
      WHERE ${filtroCampo('COALESCE(fe.data_recebimento, fe.data_prevista)')}
      GROUP BY COALESCE(e.nome,'(sem projeto)'), fe.tipo
      ORDER BY empreendimento, fe.tipo
    `).all();

    // ── 2. DESPESAS por categoria ──────────────────────────────────────────────
    const despesas = db.prepare(`
      SELECT
        fs.categoria,
        fs.recorrente,
        COALESCE(SUM(CASE WHEN fs.status='pago' THEN fs.valor ELSE 0 END), 0) as pago,
        COALESCE(SUM(CASE WHEN fs.status='pendente' THEN fs.valor ELSE 0 END), 0) as pendente
      FROM financeiro_saidas fs
      WHERE ${filtroCampo('COALESCE(fs.data_pagamento, fs.criado_em)')}
      GROUP BY fs.categoria, fs.recorrente
      ORDER BY fs.categoria
    `).all();

    // ── 3. DISTRIBUIÇÕES (pró-labore / retiradas) ─────────────────────────────
    const distribuicoes = db.prepare(`
      SELECT COALESCE(SUM(valor), 0) as total
      FROM distribuicoes
      WHERE ${filtroCampo('data')}
    `).get();

    // ── 4. IMPOSTOS apurados no período ───────────────────────────────────────
    const impostos = db.prepare(`
      SELECT COALESCE(SUM(valor + COALESCE(adicional_irpj,0)), 0) as total
      FROM imposto_apuracao
      WHERE ${filtroCampo('periodo')}
    `).get();

    // ── 5. Meses disponíveis para o seletor ───────────────────────────────────
    const mesesDisp = db.prepare(`
      SELECT DISTINCT strftime('%Y-%m', COALESCE(data_recebimento, data_prevista)) as mes
      FROM financeiro_entradas
      WHERE COALESCE(data_recebimento, data_prevista) IS NOT NULL
      ORDER BY mes DESC
    `).all().map(r => r.mes);

    ok(res, {
      periodo: mes || `${anoAtual} (acumulado)`,
      receitas,
      despesas,
      total_distribuicoes: distribuicoes?.total || 0,
      total_impostos: impostos?.total || 0,
      meses_disponiveis: mesesDisp,
    });
  } catch(e) { err(res, e.message); }
});

// ─── COMISSÕES DE CORRETORES ─────────────────────────────────────────────────

app.get("/api/corretores/comissoes", (req, res) => {
  const rows = db.prepare(`
    SELECT c.id as corretor_id, c.nome, c.telefone, c.imobiliaria,
      v.id as venda_id, v.data_venda, v.valor as valor_venda, v.imovel,
      e.nome as empreendimento,
      v.comissao_corretor_pct, v.comissao_corretor_valor, v.comissao_corretor_status
    FROM vendas v
    JOIN corretores c ON c.id = v.corretor_id
    LEFT JOIN empreendimentos e ON e.id = v.empreendimento_id
    WHERE v.status = 'ativo'
    AND v.corretor_id IS NOT NULL
    AND v.comissao_corretor_pct IS NOT NULL
    ORDER BY c.nome, v.data_venda DESC
  `).all();
  ok(res, rows);
});

app.put("/api/vendas/:id/comissao-corretor", (req, res) => {
  const { status } = req.body;
  if (!['pendente','pago'].includes(status)) return err(res, "Status inválido");
  db.prepare("UPDATE vendas SET comissao_corretor_status=? WHERE id=?").run(status, req.params.id);
  ok(res, {});
});

// ─── METAS DE CORRETORES ─────────────────────────────────────────────────────

app.get("/api/metas", (req, res) => {
  const now = new Date();
  const m = parseInt(req.query.mes) || (now.getMonth() + 1);
  const a = parseInt(req.query.ano) || now.getFullYear();
  const rows = db.prepare(`
    SELECT mt.*, c.nome as corretor_nome, e.nome as empreendimento_nome,
      COALESCE((SELECT COUNT(*) FROM vendas v WHERE v.corretor_id=mt.corretor_id AND v.status='ativo'
        AND CAST(strftime('%m',v.data_venda) AS INTEGER)=mt.mes AND CAST(strftime('%Y',v.data_venda) AS INTEGER)=mt.ano
        AND (mt.empreendimento_id IS NULL OR v.empreendimento_id=mt.empreendimento_id)),0) as vendas_realizadas,
      COALESCE((SELECT SUM(v.valor) FROM vendas v WHERE v.corretor_id=mt.corretor_id AND v.status='ativo'
        AND CAST(strftime('%m',v.data_venda) AS INTEGER)=mt.mes AND CAST(strftime('%Y',v.data_venda) AS INTEGER)=mt.ano
        AND (mt.empreendimento_id IS NULL OR v.empreendimento_id=mt.empreendimento_id)),0) as vgv_realizado
    FROM metas_corretores mt
    JOIN corretores c ON c.id=mt.corretor_id
    LEFT JOIN empreendimentos e ON e.id=mt.empreendimento_id
    WHERE mt.mes=? AND mt.ano=?
    ORDER BY c.nome
  `).all(m, a);
  ok(res, rows);
});

app.post("/api/metas", (req, res) => {
  const { corretor_id, empreendimento_id, mes, ano, meta_qtd, meta_vgv } = req.body;
  if (!corretor_id || !mes || !ano) return err(res, "Corretor, mês e ano obrigatórios");
  const r = db.prepare(`INSERT OR REPLACE INTO metas_corretores (corretor_id,empreendimento_id,mes,ano,meta_qtd,meta_vgv) VALUES (?,?,?,?,?,?)`)
    .run(corretor_id, empreendimento_id||null, mes, ano, meta_qtd||0, meta_vgv||0);
  ok(res, { id: r.lastInsertRowid });
});

app.delete("/api/metas/:id", (req, res) => {
  db.prepare("DELETE FROM metas_corretores WHERE id=?").run(req.params.id);
  ok(res, {});
});

// ─── RANKING IMOBILIÁRIAS ─────────────────────────────────────────────────────

app.get("/api/vendas/ranking/imobiliarias", (req, res) => {
  const rows = db.prepare(`
    SELECT c.imobiliaria,
      COUNT(DISTINCT c.id) as corretores,
      COUNT(v.id) as vendas,
      COALESCE(SUM(v.valor),0) as vgv,
      COUNT(DISTINCT v.empreendimento_id) as empreendimentos
    FROM vendas v
    JOIN corretores c ON c.id=v.corretor_id
    WHERE v.status IN ('pre_reserva','reserva','proposta','aprovado','ativo')
    AND c.imobiliaria IS NOT NULL AND c.imobiliaria != ''
    GROUP BY c.imobiliaria
    ORDER BY vgv DESC LIMIT 20
  `).all();
  ok(res, rows);
});

// ─── TAXA DE CONVERSÃO ───────────────────────────────────────────────────────

app.get("/api/corretores/conversao", (req, res) => {
  const rows = db.prepare(`
    SELECT c.id, c.nome, c.imobiliaria,
      COUNT(DISTINCT l.id) as leads_recebidos,
      COUNT(DISTINCT CASE WHEN l.status='vendido' THEN l.id END) as leads_convertidos,
      COUNT(DISTINCT v.id) as total_vendas,
      COALESCE(SUM(v.valor),0) as vgv
    FROM corretores c
    LEFT JOIN leads l ON l.corretor_id=c.id
    LEFT JOIN vendas v ON v.corretor_id=c.id AND v.status='ativo'
    WHERE c.ativo=1
    GROUP BY c.id
    HAVING leads_recebidos > 0 OR total_vendas > 0
    ORDER BY leads_convertidos DESC, vgv DESC
  `).all();
  const result = rows.map(r => ({
    ...r,
    taxa_conversao: r.leads_recebidos > 0 ? parseFloat(((r.leads_convertidos / r.leads_recebidos) * 100).toFixed(1)) : 0
  }));
  ok(res, result);
});

// ─── MAPA DE VENDAS (IMAGEM JPEG/PNG + POSIÇÕES MANUAIS) ─────────────────────

// Migration: posições manuais dos marcadores no mapa
try { db.exec('ALTER TABLE unidades ADD COLUMN mapa_x REAL'); } catch(_) {}
try { db.exec('ALTER TABLE unidades ADD COLUMN mapa_y REAL'); } catch(_) {}

// Migration: slug público para espelho de vendas
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN espelho_slug TEXT"); } catch(_) {}
// Migration: parâmetros da última tabela gerada (para simulação pública)
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN espelho_params TEXT"); } catch(_) {}
// Migration: tamanho dos marcadores no mapa público
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN espelho_marker_size INTEGER DEFAULT 20"); } catch(_) {}
// Migration: link do Google Maps para o espelho público
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN maps_url TEXT"); } catch(_) {}
// Migration: link do Google Drive com materiais de marketing
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN drive_url TEXT"); } catch(_) {}
// Migration: link de rede social do empreendimento ou incorporador
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN social_url TEXT"); } catch(_) {}
// Migration: investimento em tráfego pago e marketing total por empreendimento
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN inv_trafego_pago REAL DEFAULT 0"); } catch(_) {}
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN inv_marketing_total REAL DEFAULT 0"); } catch(_) {}

// ─── ESPELHO DE VENDAS PÚBLICO ───────────────────────────────────────────────

// Adiciona /api/espelho-publico/ às rotas públicas (sem auth)
if (!APIs_PUBLICAS.includes('/api/espelho-publico/')) {
  APIs_PUBLICAS.push('/api/espelho-publico/');
}

// Salvar tamanho dos marcadores do mapa público
app.put('/api/empreendimentos/:id/espelho-marker-size', autenticar, (req, res) => {
  const sz = parseInt(req.body.size);
  if (!sz || sz < 8 || sz > 60) return err(res, 'Tamanho inválido', 400);
  db.prepare("UPDATE empreendimentos SET espelho_marker_size=? WHERE id=?").run(sz, req.params.id);
  ok(res, {});
});

// Salvar parâmetros da última tabela gerada (para simulação pública)
app.put('/api/empreendimentos/:id/espelho-params', autenticar, (req, res) => {
  const { params } = req.body;
  if (!params) return err(res, 'Params obrigatório', 400);
  db.prepare("UPDATE empreendimentos SET espelho_params=? WHERE id=?").run(JSON.stringify(params), req.params.id);
  ok(res, {});
});

// Gerenciar slug
app.put('/api/empreendimentos/:id/espelho-slug', autenticar, (req, res) => {
  const { slug } = req.body;
  if (!slug) return err(res, 'Slug obrigatório', 400);
  const limpo = slug.toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
  if (!limpo) return err(res, 'Slug inválido', 400);
  const existing = db.prepare("SELECT id FROM empreendimentos WHERE espelho_slug=? AND id!=?").get(limpo, req.params.id);
  if (existing) return err(res, 'Esse slug já está em uso por outro empreendimento', 409);
  db.prepare("UPDATE empreendimentos SET espelho_slug=? WHERE id=?").run(limpo, req.params.id);
  ok(res, { slug: limpo });
});

// API pública — retorna dados do espelho sem autenticação
app.get('/api/espelho-publico/:slug', (req, res) => {
  const emp = db.prepare("SELECT id, nome, cidade, estado, tipo, espelho_params, espelho_marker_size, maps_url, drive_url, social_url, logo_base64, condicao_pagamento_padrao, COALESCE(config_ver_tabela,1) AS config_ver_tabela, COALESCE(config_reservar,1) AS config_reservar, COALESCE(modo_reserva,'pre_reserva_pix') AS modo_reserva FROM empreendimentos WHERE espelho_slug=?").get(req.params.slug);
  if (!emp) return res.status(404).json({ ok: false, error: 'Espelho não encontrado' });
  const mapa = db.prepare("SELECT svg_data FROM mapas WHERE empreendimento_id=?").get(emp.id);
  const units = db.prepare(`
    SELECT u.id, u.quadra, u.lote, u.area_m2, u.preco, u.status, u.mapa_x, u.mapa_y,
      u.fila_prioridade_ate, u.fila_prioridade_corretor_id,
      (SELECT COUNT(*) FROM vendas v WHERE v.unidade_id=u.id AND v.status NOT IN ('distrato','cancelado','perdida')) as tem_venda,
      (SELECT v2.id FROM vendas v2 WHERE v2.unidade_id=u.id AND v2.status IN ('pre_reserva','reserva','proposta') LIMIT 1) as venda_id,
      (SELECT v2.corretor_id FROM vendas v2 WHERE v2.unidade_id=u.id AND v2.status IN ('pre_reserva','reserva','proposta') LIMIT 1) as venda_corretor_id,
      (SELECT CASE WHEN v2.comprovante_pix IS NOT NULL THEN 1 ELSE 0 END FROM vendas v2 WHERE v2.unidade_id=u.id AND v2.status IN ('pre_reserva','reserva','proposta') LIMIT 1) as tem_comprovante,
      (SELECT v2.comprovante_prazo_expira_em FROM vendas v2 WHERE v2.unidade_id=u.id AND v2.status IN ('pre_reserva','reserva','proposta') LIMIT 1) as comprovante_prazo_expira_em,
      (SELECT l.nome FROM vendas v2 JOIN leads l ON l.id=v2.lead_id WHERE v2.unidade_id=u.id AND v2.status IN ('pre_reserva','reserva','proposta') LIMIT 1) as venda_lead_nome,
      (SELECT COUNT(*) FROM reserva_fila rf WHERE rf.unidade_id=u.id AND rf.status IN ('aguardando','notificado')) as fila_qtd
    FROM unidades u WHERE u.empreendimento_id=? ORDER BY CAST(u.quadra AS REAL), CAST(REPLACE(u.lote,'-',' ') AS REAL), u.lote
  `).all(emp.id);
  const resumo = units.reduce((acc, u) => {
    acc[u.status] = (acc[u.status] || 0) + 1;
    return acc;
  }, {});
  const espelhoParams = emp.espelho_params ? JSON.parse(emp.espelho_params) : null;
  let condicaoPadrao = null;
  try { condicaoPadrao = emp.condicao_pagamento_padrao ? JSON.parse(emp.condicao_pagamento_padrao) : null; } catch(_) {}

  // Permissões globais do empreendimento (base)
  let configVerTabela = emp.config_ver_tabela;
  let configReservar  = emp.config_reservar;

  // Se há token de corretor no header, verifica acesso e aplica permissões individuais
  const token = req.headers['x-crm-token'];
  if (token) {
    try {
      const usuario = db.prepare("SELECT u.id, u.perfil, u.corretor_id FROM sessoes s JOIN usuarios u ON u.id=s.usuario_id WHERE s.token=? AND s.expira_em > datetime('now') AND u.ativo=1").get(token);
      if (usuario && usuario.corretor_id && usuario.perfil === 'corretor') {
        // Bloqueia acesso se o empreendimento não está liberado para este corretor
        if (!corretorTemAcesso(usuario, emp.id)) {
          return res.status(403).json({ ok: false, error: 'Acesso negado a este empreendimento' });
        }
        const acesso = db.prepare(
          "SELECT pode_ver_tabela, pode_reservar FROM corretor_empreendimento_acesso WHERE corretor_id=? AND empreendimento_id=? AND liberado=1"
        ).get(usuario.corretor_id, emp.id);
        if (acesso) {
          // Permissão efetiva = mínimo entre global e individual (mais restritivo vence)
          configVerTabela = Math.min(configVerTabela, acesso.pode_ver_tabela);
          configReservar  = Math.min(configReservar,  acesso.pode_reservar);
        }
      }
    } catch(_) {}
  }

  const lancAtivo = _getLancAtivo(emp.id);
  // Lançamento ativo libera automaticamente preços e reservas, independente dos checkboxes do painel
  if (lancAtivo?.status === 'ativo') { configVerTabela = 1; configReservar = 1; }
  ok(res, { empreendimento: emp, imagem: mapa?.svg_data || null, units, resumo, espelhoParams, condicaoPadrao, markerSize: emp.espelho_marker_size || 20, mapsUrl: emp.maps_url || null, driveUrl: emp.drive_url || null, socialUrl: emp.social_url || null, configVerTabela, configReservar, modoReserva: emp.modo_reserva || 'pre_reserva_pix', atualizado_em: new Date().toISOString(), lancamento: lancAtivo || null, server_time: new Date().toISOString() });
});

// Rota pública da página de espelho — injeta meta tags OG para preview no WhatsApp/redes sociais
app.get('/espelho/:slug', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const slug = req.params.slug;
    const emp = db.prepare("SELECT id, nome, cidade, estado FROM empreendimentos WHERE espelho_slug=?").get(slug);

    let titleTag = '<title>Espelho de Vendas — R2X</title>';
    let ogTags = '';
    if (emp) {
      const disp  = db.prepare("SELECT COUNT(*) as n FROM unidades WHERE empreendimento_id=? AND status='disponivel'").get(emp.id);
      const total = db.prepare("SELECT COUNT(*) as n FROM unidades WHERE empreendimento_id=?").get(emp.id);
      const local = [emp.cidade, emp.estado].filter(Boolean).join('/');
      const desc  = [
        disp.n  > 0 ? `${disp.n} lote${disp.n !== 1 ? 's' : ''} disponível${disp.n !== 1 ? 'is' : ''}` : null,
        total.n > 0 ? `${total.n} no total` : null,
        local || null
      ].filter(Boolean).join(' · ');
      const url = `${req.protocol}://${req.get('host')}/espelho/${slug}`;
      titleTag = `<title>Espelho de Vendas — ${emp.nome}</title>`;
      ogTags = `
  <meta property="og:type" content="website">
  <meta property="og:url" content="${url}">
  <meta property="og:title" content="Espelho de Vendas — ${emp.nome}">
  <meta property="og:description" content="${desc}">
  <meta property="og:site_name" content="R2X Inteligência Comercial">
  <meta name="twitter:card" content="summary">
  <meta name="twitter:title" content="Espelho de Vendas — ${emp.nome}">
  <meta name="twitter:description" content="${desc}">`;
    }

    const html = fs.readFileSync(path.join(__dirname, 'public', 'espelho-publico.html'), 'utf8')
      .replace('<title>Espelho de Vendas</title>', titleTag + ogTags);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(html);
  } catch(e) {
    res.sendFile(path.join(__dirname, 'public', 'espelho-publico.html'));
  }
});

// SSE: stream de eventos para corretores conectados ao espelho
app.get('/api/espelho-publico/:slug/eventos', (req, res) => {
  const emp = db.prepare("SELECT id FROM empreendimentos WHERE espelho_slug=?").get(req.params.slug);
  if (!emp) return res.status(404).end();
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  if (!sseClients.has(emp.id)) sseClients.set(emp.id, new Set());
  sseClients.get(emp.id).add(res);
  const keepAlive = setInterval(() => { try { res.write(': ping\n\n'); } catch(_) {} }, 25000);
  req.on('close', () => { clearInterval(keepAlive); sseClients.get(emp.id)?.delete(res); });
});

// SSE para o painel admin — autenticado, usa empId direto
app.get('/api/empreendimentos/:id/eventos', autenticar, (req, res) => {
  const empId = parseInt(req.params.id);
  if (!empId) return res.status(400).end();
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  if (!sseClients.has(empId)) sseClients.set(empId, new Set());
  sseClients.get(empId).add(res);
  const keepAlive = setInterval(() => { try { res.write(': ping\n\n'); } catch(_) {} }, 25000);
  req.on('close', () => { clearInterval(keepAlive); sseClients.get(empId)?.delete(res); });
});

// Diagnóstico público: verifica se o slug existe (sem expor dados sensíveis)
app.get('/api/espelho-publico/:slug/ping', (req, res) => {
  try {
    const emp = db.prepare("SELECT id, nome, maps_url, drive_url FROM empreendimentos WHERE espelho_slug=?").get(req.params.slug);
    if (!emp) return res.json({ ok: false, found: false, slug: req.params.slug });
    const cnt = db.prepare("SELECT COUNT(*) as n FROM unidades WHERE empreendimento_id=?").get(emp.id);
    res.json({ ok: true, found: true, nome: emp.nome, unidades: cnt.n, maps_url: emp.maps_url, drive_url: emp.drive_url });
  } catch(e) {
    res.json({ ok: false, error: e.message });
  }
});


// GET /api/espelho-publico/:slug/leads — retorna leads do corretor autenticado para este empreendimento
// Obs: rota sob /api/espelho-publico/ é pública no middleware, então validamos o token manualmente aqui
app.get('/api/espelho-publico/:slug/leads', (req, res) => {
  const token = req.headers['x-crm-token'] || req.query.token;
  if (!token) return err(res, 'Não autorizado', 401);
  let sessao;
  try {
    sessao = db.prepare(`SELECT u.id, u.perfil, u.corretor_id FROM sessoes s JOIN usuarios u ON u.id=s.usuario_id WHERE s.token=? AND s.expira_em > datetime('now') AND u.ativo=1`).get(token);
  } catch(e) { return err(res, 'Erro de autenticação', 500); }
  if (!sessao) return err(res, 'Sessão inválida ou expirada', 401);
  const emp = db.prepare("SELECT id FROM empreendimentos WHERE espelho_slug=?").get(req.params.slug);
  if (!emp) return err(res, 'Empreendimento não encontrado', 404);
  // Filtra pelo próprio corretor; admin sem corretor_id vê leads sem corretor atribuído
  const cid = sessao.corretor_id || null;
  let leadsEmp;
  if (cid) {
    // Apenas clientes da pasta do corretor (tipo_cadastro='pasta') — não exibe leads distribuídos pelo admin
    leadsEmp = db.prepare(`
      SELECT id, nome, cpf, telefone, email, CASE WHEN pessoa_juridica=1 THEN 'pj' ELSE 'pf' END AS tipo_pessoa, 'lead' AS _src
      FROM leads WHERE corretor_id=? AND tipo_cadastro='pasta' ORDER BY nome ASC
    `).all(cid);
  } else {
    leadsEmp = db.prepare(`
      SELECT id, nome, cpf, telefone, email, CASE WHEN pessoa_juridica=1 THEN 'pj' ELSE 'pf' END AS tipo_pessoa, 'lead' AS _src
      FROM leads WHERE empreendimento_id=? AND (corretor_id IS NULL OR corretor_id=0) AND tipo_cadastro='pasta' ORDER BY nome ASC
    `).all(emp.id);
  }
  // Clientes próprios cadastrados sem empreendimento (corretor_clientes) — só para quem tem corretor_id
  const proprios = cid ? db.prepare(`
    SELECT id, nome, cpf, telefone, email, 'pf' AS tipo_pessoa, 'proprio' AS _src
    FROM corretor_clientes WHERE corretor_id=? ORDER BY nome ASC
  `).all(cid) : [];
  // Unifica evitando duplicatas por CPF
  const cpfsSeen = new Set(leadsEmp.filter(l => l.cpf).map(l => l.cpf));
  const propriosFiltrados = proprios.filter(p => !p.cpf || !cpfsSeen.has(p.cpf));
  const rows = [...leadsEmp, ...propriosFiltrados].sort((a, b) => (a.nome || '').localeCompare(b.nome || ''));
  ok(res, rows);
});

// POST /api/espelho-publico/:slug/expirar-pix — expira pré-reserva imediatamente quando timer chega a zero no cliente
app.post('/api/espelho-publico/:slug/expirar-pix', (req, res) => {
  const token = req.headers['x-crm-token'] || req.body?.token;
  if (!token) return err(res, 'Não autorizado', 401);
  let sessao;
  try {
    sessao = db.prepare(`SELECT u.id, u.perfil, u.corretor_id FROM sessoes s JOIN usuarios u ON u.id=s.usuario_id WHERE s.token=? AND s.expira_em > datetime('now') AND u.ativo=1`).get(token);
  } catch(e) { return err(res, 'Erro de autenticação', 500); }
  if (!sessao) return err(res, 'Sessão inválida ou expirada', 401);
  const emp = db.prepare("SELECT id FROM empreendimentos WHERE espelho_slug=?").get(req.params.slug);
  if (!emp) return err(res, 'Empreendimento não encontrado', 404);
  const { venda_id } = req.body;
  if (!venda_id) return err(res, 'venda_id obrigatório');
  const v = db.prepare(`
    SELECT v.id, v.unidade_id, v.corretor_id, v.empreendimento_id, v.comprovante_pix, v.comprovante_prazo_expira_em
    FROM vendas v WHERE v.id=? AND v.status='pre_reserva' AND v.empreendimento_id=?
  `).get(parseInt(venda_id), emp.id);
  if (!v) return ok(res, { msg: 'Venda não encontrada ou já processada' });
  if (v.comprovante_pix) return ok(res, { msg: 'Comprovante já enviado' });
  // Só expira se o prazo realmente passou (segurança)
  if (v.comprovante_prazo_expira_em) {
    const prazo = new Date(v.comprovante_prazo_expira_em.replace(' ', 'T') + 'Z');
    if (prazo > new Date()) return ok(res, { msg: 'Prazo ainda não venceu' });
  }
  try {
    db.transaction(() => {
      db.prepare("UPDATE vendas SET status='perdida', observacoes=COALESCE(observacoes||' | ','')|| 'Cancelado: comprovante Pix não enviado no prazo', comprovante_prazo_expira_em=NULL WHERE id=?").run(v.id);
      db.prepare("UPDATE leads SET status='lead' WHERE id=(SELECT lead_id FROM vendas WHERE id=?)").run(v.id);
    })();
    const temFila = _avancarFila(v.unidade_id);
    if (!temFila) {
      db.prepare("UPDATE unidades SET status='disponivel' WHERE id=? AND status='pre_reserva'").run(v.unidade_id);
      _logUnidade(v.unidade_id, 'pre_reserva', 'disponivel', null, v.id, 'Pré-reserva cancelada via timer cliente: comprovante não enviado');
    }
    _broadcastRefresh(emp.id);
    ok(res, { expirado: true });
  } catch(e) { err(res, 'Erro ao expirar', 500); }
});

// Endpoint: corretor cadastra lead a partir do espelho público
app.post('/api/espelho-lead', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['corretor','gestor','admin'].includes(u.perfil)) return err(res, 'Acesso restrito a corretores', 403);
  const corretor_id = u.corretor_id || null;
  const { nome, telefone, email, observacoes, empreendimento_id, unidade_interesse, slug } = req.body;
  if (!nome || !telefone) return err(res, 'Nome e telefone obrigatórios');

  // Resolver empreendimento pelo slug se empreendimento_id não vier
  let empId = empreendimento_id ? parseInt(empreendimento_id) : null;
  if (!empId && slug) {
    const emp = db.prepare("SELECT id FROM empreendimentos WHERE espelho_slug=?").get(slug);
    if (emp) empId = emp.id;
  }

  const telLimpoEspelho = telefone.replace(/\D/g,'');
  const existente = db.prepare("SELECT id, status, corretor_id FROM leads WHERE REPLACE(REPLACE(REPLACE(REPLACE(telefone,' ',''),'-',''),'(',''),')','')=? LIMIT 1").get(telLimpoEspelho);
  if (existente) {
    return err(res, 'Cliente já cadastrado, favor entrar em contato com a R2X.', 409);
  }

  const r = db.prepare(`INSERT INTO leads (nome,telefone,email,corretor_id,empreendimento_id,empreendimento_interesse,status,origem,observacoes)
    VALUES (?,?,?,?,?,?,?,?,?)`).run(
    nome.trim(),
    telefone.replace(/\D/g,''),
    email||null,
    corretor_id,
    empId,
    unidade_interesse||null,
    'novo',
    'espelho_publico',
    observacoes||null
  );
  ok(res, { id: r.lastInsertRowid, existente: false });
});

// Migration: campos extras de vagas + vínculo com unidade
try { db.exec('ALTER TABLE vagas_garagem ADD COLUMN box TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vagas_garagem ADD COLUMN tamanho REAL'); } catch(_) {}
try { db.exec('ALTER TABLE vagas_garagem ADD COLUMN pavimento TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vagas_garagem ADD COLUMN unidade_id INTEGER REFERENCES unidades(id)'); } catch(_) {}

// Migration: múltiplas unidades por venda
db.exec(`CREATE TABLE IF NOT EXISTS venda_unidades (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  venda_id INTEGER NOT NULL REFERENCES vendas(id) ON DELETE CASCADE,
  unidade_id INTEGER NOT NULL REFERENCES unidades(id)
)`);
// Migra unidade_id existentes para a junction table (ignora se já existir)
db.exec(`INSERT OR IGNORE INTO venda_unidades (venda_id, unidade_id)
  SELECT id, unidade_id FROM vendas WHERE unidade_id IS NOT NULL`);
// Remove duplicatas e garante unicidade (venda_id, unidade_id)
db.exec(`DELETE FROM venda_unidades WHERE id NOT IN (
  SELECT MIN(id) FROM venda_unidades GROUP BY venda_id, unidade_id
)`);
try { db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_vu_unique ON venda_unidades(venda_id, unidade_id)`); } catch(_) {}

// Sincroniza leads com vendas ativas: score=100, corretor e empreendimento quando ausentes
db.exec(`UPDATE leads SET score=100, status='vendido'
  WHERE id IN (SELECT lead_id FROM vendas WHERE status='ativo' AND lead_id IS NOT NULL)`);
db.exec(`UPDATE leads SET corretor_id=(
    SELECT v.corretor_id FROM vendas v WHERE v.lead_id=leads.id AND v.status='ativo' AND v.corretor_id IS NOT NULL LIMIT 1)
  WHERE corretor_id IS NULL
  AND id IN (SELECT lead_id FROM vendas WHERE status='ativo' AND corretor_id IS NOT NULL AND lead_id IS NOT NULL)`);
db.exec(`UPDATE leads SET empreendimento_id=(
    SELECT v.empreendimento_id FROM vendas v WHERE v.lead_id=leads.id AND v.status='ativo' AND v.empreendimento_id IS NOT NULL LIMIT 1)
  WHERE empreendimento_id IS NULL
  AND id IN (SELECT lead_id FROM vendas WHERE status='ativo' AND empreendimento_id IS NOT NULL AND lead_id IS NOT NULL)`);

// Sincroniza unidades.status com vendas ativas (corrige dados históricos)
db.exec(`UPDATE unidades SET status='vendido'
  WHERE status='disponivel'
  AND id IN (
    SELECT vu.unidade_id FROM venda_unidades vu
    JOIN vendas v ON v.id = vu.venda_id
    WHERE v.status='ativo'
  )`);
db.exec(`UPDATE unidades SET status='reservado'
  WHERE status='disponivel'
  AND id IN (
    SELECT vu.unidade_id FROM venda_unidades vu
    JOIN vendas v ON v.id = vu.venda_id
    WHERE v.status='reserva'
  )`);

// Migration: dados pessoais do lead para geração de contrato
try { db.exec('ALTER TABLE leads ADD COLUMN cpf TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN estado_civil TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN profissao TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN nome_pai TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN nome_mae TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN rg TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN endereco TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN numero TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN complemento TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN bairro TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN cep TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN estado TEXT'); } catch(_) {}
// Migration: pessoa jurídica
try { db.exec('ALTER TABLE leads ADD COLUMN pessoa_juridica INTEGER DEFAULT 0'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN cnpj TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN razao_social TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN nome_fantasia TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN inscricao_estadual TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN inscricao_municipal TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN representante_nome TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN representante_cpf TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN representante_rg TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN representante_cargo TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vendas ADD COLUMN saldo_parcelas TEXT'); } catch(_) {}

// Campos adicionais empreendimentos para contrato vertical (Oslo)
try { db.exec('ALTER TABLE empreendimentos ADD COLUMN matricula_registro TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE empreendimentos ADD COLUMN incorporacao_protocolo TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE empreendimentos ADD COLUMN prazo_entrega_meses INTEGER'); } catch(_) {}
try { db.exec('ALTER TABLE empreendimentos ADD COLUMN inicio_obra_previsto TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE empreendimentos ADD COLUMN comarca TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE empreendimentos ADD COLUMN vendedora_nome TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE empreendimentos ADD COLUMN vendedora_qualificacao TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE empreendimentos ADD COLUMN valor_cub REAL'); } catch(_) {}
try { db.exec('ALTER TABLE empreendimentos ADD COLUMN patrimonio_afetacao INTEGER DEFAULT 0'); } catch(_) {}
try { db.exec('ALTER TABLE empreendimentos ADD COLUMN condicao_pagamento_padrao TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE empreendimentos ADD COLUMN logo_base64 TEXT'); } catch(_) {}
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN fase_lancamento TEXT DEFAULT 'aquecimento'"); } catch(_) {}
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN config_ver_tabela INTEGER NOT NULL DEFAULT 1"); } catch(_) {}
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN config_reservar INTEGER NOT NULL DEFAULT 1"); } catch(_) {}
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN config_visivel INTEGER NOT NULL DEFAULT 1"); } catch(_) {}
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN modo_reserva TEXT NOT NULL DEFAULT 'pre_reserva_pix'"); } catch(_) {}
try { db.exec("ALTER TABLE empreendimentos ADD COLUMN comissao_corretor_pct REAL DEFAULT NULL"); } catch(_) {}
try { db.exec(`CREATE TABLE IF NOT EXISTS org_nodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  parent_id INTEGER,
  nome TEXT NOT NULL,
  cargo TEXT DEFAULT '',
  missao TEXT DEFAULT '',
  responsabilidades TEXT DEFAULT '[]',
  foco TEXT DEFAULT '',
  tipo TEXT DEFAULT 'interno',
  cor TEXT DEFAULT '#1E3A5F',
  ordem INTEGER DEFAULT 0
)`); } catch(_) {}
// Seed organograma inicial se tabela vazia
(function seedOrg() {
  const count = db.prepare('SELECT COUNT(*) as n FROM org_nodes').get().n;
  if (count > 0) return;
  const ins = db.prepare(`INSERT INTO org_nodes (parent_id,nome,cargo,missao,responsabilidades,foco,tipo,cor,ordem) VALUES (?,?,?,?,?,?,?,?,?)`);
  const root = ins.run(null,'R2X','Direção Societária','Aceleradora de Vendas Imobiliárias','[]','','diretoria','#0F2A4A',0);
  const ramon = ins.run(root.lastInsertRowid,'Ramon','Sócio | Diretor Comercial e de Negócios',
    'Gerar novos negócios, desenvolver relacionamentos estratégicos, construir a estratégia comercial dos empreendimentos e liderar os lançamentos da R2X.',
    JSON.stringify(['Prospecção de novas incorporadoras e empreendimentos','Desenvolvimento de novos negócios e relacionamento com incorporadoras','Reuniões comerciais e apresentações','Análise de mercado, produto e VGV','Negociação das condições comerciais da R2X','Estratégia comercial dos empreendimentos e estratégia de lançamento','Posicionamento comercial e estratégia de precificação','Aprovação de tabelas e condições comerciais','Definição do formato dos lançamentos e condução comercial dos Meetings','Apoio em negociações complexas e relacionamentos estratégicos']),
    'negócios · estratégia · relacionamento · lançamentos · crescimento','interno','#1E3A5F',0);
  const silvia = ins.run(root.lastInsertRowid,'Silvia','Sócia | Diretora Administrativa Geral',
    'Garantir o funcionamento administrativo, operacional e financeiro da R2X, mantendo controle sobre vendas, disponibilidade, recebimentos, pagamentos e informações gerenciais.',
    JSON.stringify(['Receber informações, propostas e documentação dos compradores','Controlar reservas e encaminhar documentação às incorporadoras','Acompanhar contratos, assinaturas e pagamentos iniciais','Cadastrar clientes e lançar vendas no CRM','Atualizar status das unidades e disponibilidade','Acompanhar comissões e conferir com incorporadoras','Validar valores para faturamento e emissão de notas fiscais','Lançar contas a pagar e acompanhar fluxo de caixa','Organização administrativa e controles internos']),
    'administração · vendas · CRM · financeiro · fiscal · controle · gestão','interno','#1E3A5F',1);
  ins.run(root.lastInsertRowid,'Analista de Marketing e Operações Comerciais','Gestor Operacional',
    'Apoiar Ramon e Silvia na execução do marketing, operações de eventos, lançamentos e gestão de leads no CRM.',
    JSON.stringify(['Acompanhar Ramon e registrar reuniões, visitas, bastidores e lançamentos','Produzir conteúdo para posicionamento da R2X e de Ramon','Apoiar redes sociais, tráfego pago e campanhas','Organização operacional dos Meetings e lançamentos','Preparação dos eventos, materiais e apoio audiovisual','Receber leads no CRM e distribuir aos corretores (rodízio)','Acompanhar leads operacionalmente e cobrar retorno']),
    'marketing · operações · leads · formação em lançamentos','interno','#B8860B',2);
  // Externos
  const ext = ins.run(null,'Ecossistema Externo','Parceiros Especializados','Estrutura externa de parceiros que apoiam a operação da R2X sem integrar a hierarquia interna.','[]','','externo','#2D4A6B',10);
  ins.run(ext.lastInsertRowid,'Incorporadoras','Parceiro de Empreendimento','Origem dos projetos, viabilidade comercial e vínculo contratual.',JSON.stringify(['Origem dos projetos','Viabilidade técnica e financeira','Negociação e relacionamento','Vínculo comercial e contratual']),'','externo','#2D4A6B',0);
  ins.run(ext.lastInsertRowid,'HAUS / Marketing','Parceiro de Marketing','Campanhas, materiais e apoio à comunicação dos lançamentos.',JSON.stringify(['Campanhas e materiais','Apoio à comunicação dos lançamentos']),'','externo','#2D4A6B',1);
  ins.run(ext.lastInsertRowid,'Contador','Parceiro Fiscal/Contábil','Informações contábeis e acompanhamento fiscal.',JSON.stringify(['Informações contábeis','Acompanhamento fiscal']),'','externo','#2D4A6B',2);
  ins.run(ext.lastInsertRowid,'Corretores Terceiros','100% Terceiros','Corretores externos parceiros. Não integram a hierarquia da R2X.',JSON.stringify(['Atendimento e negociação com compradores','Prospecção de clientes para os empreendimentos']),'','externo','#2D4A6B',3);
})();
try { db.exec('ALTER TABLE org_nodes ADD COLUMN responsabilidade_chave TEXT DEFAULT ""'); } catch(_) {}
// Preenche responsabilidade_chave nos nós existentes que ainda não têm
(function seedRespChave() {
  const upd = db.prepare(`UPDATE org_nodes SET responsabilidade_chave=? WHERE nome=? AND (responsabilidade_chave IS NULL OR responsabilidade_chave='')`);
  upd.run('Direção Societária · Crescimento e expansão da R2X · Decisões estratégicas', 'R2X');
  upd.run('Desenvolvimento de Negócios · Estratégia Comercial e de Lançamento · Relacionamento com Incorporadoras', 'Ramon');
  upd.run('Operações Comerciais · Gestão de Vendas e Disponibilidade · Financeiro e Administrativo', 'Silvia');
  upd.run('Marketing e Conteúdo · Operações de Meetings e Lançamentos · Gestão de Leads no CRM', 'Analista de Marketing e Operações Comerciais');
  upd.run('Parceiros externos especializados que apoiam a R2X sem integrar a hierarquia interna', 'Ecossistema Externo');
  upd.run('Origem dos projetos · Viabilidade comercial · Vínculo contratual', 'Incorporadoras');
  upd.run('Campanhas e materiais de marketing · Comunicação dos lançamentos', 'HAUS / Marketing');
  upd.run('Informações contábeis · Acompanhamento fiscal e tributário', 'Contador');
  upd.run('Atendimento e negociação com compradores · Prospecção de clientes', 'Corretores Terceiros');
})();
try { db.exec('ALTER TABLE financeiro_entradas ADD COLUMN pluggy_transaction_id TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE usuarios ADD COLUMN cliente_id INTEGER'); } catch(_) {}
try { db.exec('ALTER TABLE corretores ADD COLUMN tipo_vinculo TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE financeiro_entradas ADD COLUMN nf_arquivo TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN motivo_perda TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN motivo_perda_outro TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN atribuido_em DATETIME'); } catch(_) {}
try { db.exec('ALTER TABLE leads ADD COLUMN conversa_whatsapp TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vendas ADD COLUMN permuta TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vendas ADD COLUMN comissao_corretor_detalhes TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vendas ADD COLUMN distrato_data TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vendas ADD COLUMN distrato_motivo TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vendas ADD COLUMN distrato_comissao_r2x TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vendas ADD COLUMN valor_total REAL'); } catch(_) {}
try { db.exec('ALTER TABLE vendas ADD COLUMN condicao_proposta TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vendas ADD COLUMN comprovante_pix TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vendas ADD COLUMN comprovante_pix_nome TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vendas ADD COLUMN comprovante_pix_tipo TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE vendas ADD COLUMN comprovante_prazo_expira_em TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE unidades ADD COLUMN fila_prioridade_ate TEXT'); } catch(_) {}
try { db.exec('ALTER TABLE unidades ADD COLUMN fila_prioridade_corretor_id INTEGER'); } catch(_) {}

try {
  db.exec(`CREATE TABLE IF NOT EXISTS reserva_fila (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    unidade_id INTEGER NOT NULL,
    empreendimento_id INTEGER NOT NULL,
    corretor_id INTEGER NOT NULL,
    lead_id INTEGER,
    posicao INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'aguardando',
    criado_em TEXT DEFAULT (datetime('now','localtime')),
    notificado_em TEXT,
    janela_expira_em TEXT
  )`);
} catch(_) {}

// Tabela de compradores adicionais (cônjuge, sócio, condomínio)
db.exec(`CREATE TABLE IF NOT EXISTS lead_compradores (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  lead_id INTEGER NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
  tipo TEXT NOT NULL DEFAULT 'conjuge',
  nome TEXT,
  cpf TEXT,
  rg TEXT,
  estado_civil TEXT,
  profissao TEXT,
  endereco TEXT,
  numero TEXT,
  complemento TEXT,
  bairro TEXT,
  cep TEXT,
  cidade TEXT,
  estado TEXT,
  email TEXT,
  telefone TEXT,
  nome_pai TEXT,
  nome_mae TEXT,
  criado_em DATETIME DEFAULT CURRENT_TIMESTAMP
)`);

// Upload JPEG/PNG do mapa de vendas — armazenado como data URL base64
app.post('/api/empreendimentos/:id/mapa', upload.single('arquivo'), (req, res) => {
  const empId = parseInt(req.params.id);
  if (!req.file) return err(res, 'Arquivo não enviado');
  const mime = req.file.mimetype;
  if (!['image/jpeg','image/png','image/jpg'].includes(mime)) {
    return err(res, 'Formato não suportado. Envie apenas JPEG ou PNG.');
  }
  const dataUrl = `data:${mime};base64,${req.file.buffer.toString('base64')}`;
  db.prepare('INSERT INTO mapas(empreendimento_id,svg_data) VALUES(?,?) ON CONFLICT(empreendimento_id) DO UPDATE SET svg_data=excluded.svg_data, criado_em=CURRENT_TIMESTAMP').run(empId, dataUrl);
  ok(res, { mensagem: 'Imagem do mapa salva com sucesso!' });
});

// Retorna imagem + unidades com posições para o frontend renderizar
app.get('/api/empreendimentos/:id/mapa', (req, res) => {
  const empId = parseInt(req.params.id);
  const mapa  = db.prepare('SELECT svg_data FROM mapas WHERE empreendimento_id=?').get(empId);
  if (!mapa) return res.status(404).json({ ok: false, error: 'Nenhum mapa importado para este empreendimento' });
  const units = db.prepare('SELECT id, quadra, lote, status, area_m2, preco, mapa_x, mapa_y FROM unidades WHERE empreendimento_id=?').all(empId);
  ok(res, { imagem: mapa.svg_data, units });
});

// Salva posições dos marcadores (batch) — [{id, x, y}]
app.put('/api/empreendimentos/:id/unidades/posicoes', (req, res) => {
  const posicoes = req.body.posicoes || [];
  const update = db.prepare('UPDATE unidades SET mapa_x=?, mapa_y=? WHERE id=?');
  const batch = db.transaction(() => {
    for (const p of posicoes) update.run(p.x ?? null, p.y ?? null, p.id);
  });
  batch();
  ok(res, { atualizadas: posicoes.length });
});

// Remove mapa e limpa posições
app.delete('/api/empreendimentos/:id/mapa', (req, res) => {
  const empId = parseInt(req.params.id);
  db.prepare('DELETE FROM mapas WHERE empreendimento_id=?').run(empId);
  db.prepare('UPDATE unidades SET mapa_x=NULL, mapa_y=NULL WHERE empreendimento_id=?').run(empId);
  ok(res, {});
});

// ─── IMPORTAÇÃO DE LEADS VIA EXCEL ───────────────────────────────────────────

app.post('/api/leads/importar', upload.single('arquivo'), (req, res) => {
  if (!req.file) return err(res, 'Arquivo não enviado');
  try {
    const wb = XLSX.read(req.file.buffer, { type: 'buffer' });
    const ws = wb.Sheets[wb.SheetNames[0]];
    const aoa = XLSX.utils.sheet_to_json(ws, { header: 1, defval: null });
    const norm = s => String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');

    // Detecta linha de cabeçalho
    let headerRow = -1;
    for (let i = 0; i < Math.min(aoa.length, 8); i++) {
      const row = (aoa[i] || []).map(norm);
      if (row.some(c => c === 'nome') && row.some(c => c === 'telefone' || c === 'tel')) {
        headerRow = i; break;
      }
    }
    if (headerRow === -1) return err(res, 'Cabeçalho não encontrado. Use colunas: Nome, Telefone, Email, Cidade, Objetivo, Empreendimento, Corretor');

    const headers = aoa[headerRow].map(norm);
    const idx = (...names) => {
      for (const n of names) { const i = headers.indexOf(norm(n)); if (i !== -1) return i; }
      for (const n of names) { const i = headers.findIndex(h => h && h.includes(norm(n))); if (i !== -1) return i; }
      return -1;
    };

    const iNome     = idx('nome');
    const iTel      = idx('telefone','tel','fone','whatsapp','celular');
    const iEmail    = idx('email','e-mail');
    const iCidade   = idx('cidade');
    const iObjetivo = idx('objetivo','interesse');
    const iFaixa    = idx('faixa','investimento','valor','preco');
    const iPrazo    = idx('prazo');
    const iObs      = idx('observacao','observacoes','obs','nota');
    const iStatus   = idx('status');
    const iOrigem   = idx('origem','source','fonte');

    const insert = db.prepare(`INSERT INTO leads (nome,telefone,email,cidade,objetivo,faixa_investimento,prazo,observacoes,status,origem) VALUES (?,?,?,?,?,?,?,?,?,?)`);
    let importados = 0, ignorados = 0;

    const importAll = db.transaction(() => {
      for (let i = headerRow + 1; i < aoa.length; i++) {
        const row = aoa[i] || [];
        const nome = iNome >= 0 ? String(row[iNome] || '').trim() : '';
        const tel  = iTel  >= 0 ? String(row[iTel]  || '').replace(/\D/g, '') : '';
        if (!nome && !tel) { ignorados++; continue; }
        // Ignora duplicatas por telefone
        if (tel && db.prepare('SELECT id FROM leads WHERE telefone=?').get(tel)) { ignorados++; continue; }
        const status = iStatus >= 0 && row[iStatus] ? String(row[iStatus]).trim() : 'novo';
        const origem = iOrigem >= 0 && row[iOrigem] ? String(row[iOrigem]).trim() : 'excel';
        insert.run(
          nome || null,
          tel  || (iNome >= 0 ? String(row[iNome] || '').trim() : null),
          iEmail    >= 0 ? String(row[iEmail]    || '').trim() || null : null,
          iCidade   >= 0 ? String(row[iCidade]   || '').trim() || null : null,
          iObjetivo >= 0 ? String(row[iObjetivo] || '').trim() || null : null,
          iFaixa    >= 0 ? String(row[iFaixa]    || '').trim() || null : null,
          iPrazo    >= 0 ? String(row[iPrazo]    || '').trim() || null : null,
          iObs      >= 0 ? String(row[iObs]      || '').trim() || null : null,
          status, origem
        );
        importados++;
      }
    });
    importAll();
    ok(res, { importados, ignorados });
  } catch (e) {
    err(res, 'Erro ao processar arquivo: ' + e.message);
  }
});

// ─── PAINEL DE LANÇAMENTO ─────────────────────────────────────────────────────

// ─── PAINEL GERAL — TODOS OS LANÇAMENTOS ─────────────────────────────────────

app.get('/api/painel/todos', (req, res) => {
  const emps = db.prepare(`
    SELECT e.*, c.razao_social as cliente_nome
    FROM empreendimentos e
    LEFT JOIN clientes c ON c.id = e.cliente_id
    WHERE e.num_unidades > 0
    ORDER BY e.data_lancamento DESC
  `).all();
  const result = emps.map(emp => {
    const stats = db.prepare('SELECT status, COUNT(*) as n FROM unidades WHERE empreendimento_id=? GROUP BY status').all(emp.id);
    const total     = stats.reduce((s, u) => s + u.n, 0);
    const vendidas  = stats.find(u => u.status === 'vendido')?.n   || 0;
    const reservadas= stats.find(u => u.status === 'reservado')?.n || 0;
    const vgv_total = db.prepare("SELECT COALESCE(SUM(valor),0) as v FROM vendas WHERE empreendimento_id=? AND status='ativo'").get(emp.id).v;
    const hoje      = db.prepare("SELECT COUNT(*) as n, COALESCE(SUM(valor),0) as v FROM vendas WHERE empreendimento_id=? AND status='ativo' AND date(data_venda)=date('now')").get(emp.id);
    const top = db.prepare(`
      SELECT c.nome, COUNT(v.id) as vendas, COALESCE(SUM(v.valor),0) as vgv
      FROM vendas v JOIN corretores c ON c.id=v.corretor_id
      WHERE v.empreendimento_id=? AND v.status='ativo'
      GROUP BY c.id ORDER BY vendas DESC LIMIT 3
    `).all(emp.id);
    return {
      ...emp,
      unidades_total: total, unidades_vendidas: vendidas,
      unidades_reservadas: reservadas, unidades_disponiveis: total - vendidas - reservadas,
      vso: total > 0 ? parseFloat(((vendidas / total) * 100).toFixed(1)) : 0,
      vgv_total, vendas_hoje: hoje.n, vgv_hoje: hoje.v,
      top_corretores: top,
    };
  });
  ok(res, result);
});

app.put('/api/empreendimentos/:id/fase', (req, res) => {
  const { fase } = req.body;
  const validas = ['aquecimento','ancoragem','treinamento','represamento','lancamento','pos_lancamento'];
  if (!validas.includes(fase)) return err(res, 'Fase inválida');
  db.prepare('UPDATE empreendimentos SET fase_lancamento=? WHERE id=?').run(fase, parseInt(req.params.id));
  ok(res, {});
});

app.get('/api/painel/:id', (req, res) => {
  const empId = parseInt(req.params.id);
  const emp = db.prepare('SELECT * FROM empreendimentos WHERE id=?').get(empId);
  if (!emp) return err(res, 'Empreendimento não encontrado', 404);

  const unidadeStats = db.prepare(`
    SELECT status, COUNT(*) as n FROM unidades WHERE empreendimento_id=? GROUP BY status
  `).all(empId);
  const totalUnidades = unidadeStats.reduce((s, u) => s + u.n, 0);
  const vendidas   = unidadeStats.find(u => u.status === 'vendido')?.n   || 0;
  const reservadas = unidadeStats.find(u => u.status === 'reservado')?.n || 0;

  const vgv_total = db.prepare("SELECT COALESCE(SUM(valor),0) as v FROM vendas WHERE empreendimento_id=? AND status='ativo'").get(empId).v;
  const vgv_mes   = db.prepare("SELECT COALESCE(SUM(valor),0) as v FROM vendas WHERE empreendimento_id=? AND status='ativo' AND strftime('%Y-%m',data_venda)=strftime('%Y-%m','now')").get(empId).v;
  const hoje      = db.prepare("SELECT COUNT(*) as n, COALESCE(SUM(valor),0) as v FROM vendas WHERE empreendimento_id=? AND status='ativo' AND date(data_venda)=date('now')").get(empId);

  const top_corretores = db.prepare(`
    SELECT c.nome, c.imobiliaria, COUNT(v.id) as vendas, COALESCE(SUM(v.valor),0) as vgv
    FROM vendas v JOIN corretores c ON c.id=v.corretor_id
    WHERE v.empreendimento_id=? AND v.status='ativo'
    GROUP BY c.id ORDER BY vendas DESC LIMIT 10
  `).all(empId);

  const ultimas_vendas = db.prepare(`
    SELECT v.data_venda, v.valor, v.imovel,
           l.nome as lead_nome, c.nome as corretor_nome
    FROM vendas v
    LEFT JOIN leads l ON l.id=v.lead_id
    LEFT JOIN corretores c ON c.id=v.corretor_id
    WHERE v.empreendimento_id=? AND v.status='ativo'
    ORDER BY v.id DESC LIMIT 15
  `).all(empId);

  const vso = totalUnidades > 0 ? parseFloat(((vendidas / totalUnidades) * 100).toFixed(1)) : 0;

  ok(res, {
    empreendimento: emp,
    unidades: { total: totalUnidades, vendidas, reservadas, disponiveis: totalUnidades - vendidas - reservadas },
    vso,
    vgv_total, vgv_mes,
    vendas_hoje: hoje.n, vgv_hoje: hoje.v,
    top_corretores,
    ultimas_vendas,
  });
});

// ─── CHECKLIST DE MARKETING ──────────────────────────────────────────────────

const MATERIAIS_PADRAO = [
  'Naming e Slogan','Identidade Visual (logo, paleta de cores, tipografia)',
  'Mapa de Vendas','Playbook Corretores','Teaser (campanha de pré-lançamento)',
  'Tabela de Preços','Vídeo aéreo (drone)','Fotos da região e entorno',
  'Landing Page','Renders 3D externos','Renders 3D internos (decorados)',
  'Tour Virtual 360°','Vídeo institucional','Apresentação Meeting',
  'Outdoor','Folder impresso','Planta Humanizada','Apresentação comercial (PPT)',
  'Camisetas de uniforme','Catálogo/Book','Memorial Descritivo',
  'Pack para redes sociais (posts e stories)','Criativos para Google Ads',
  'Banners para portais imobiliários','E-mail marketing','Placa de obra/Tapume',
  'Estande de vendas (projeto e ambientação)','Material POP (flyers, cartões, brindes)',
  'Régua de relacionamento (CRM)','Releases para imprensa',
];

// Retorna checklist — cria itens padrão automaticamente se estiver vazio
app.get('/api/empreendimentos/:id/checklist', (req, res) => {
  const empId = parseInt(req.params.id);
  let items = db.prepare('SELECT * FROM checklist_marketing WHERE empreendimento_id=? ORDER BY ordem,id').all(empId);
  if (!items.length) {
    const ins = db.prepare('INSERT INTO checklist_marketing(empreendimento_id,material,ordem) VALUES(?,?,?)');
    const batch = db.transaction(() => MATERIAIS_PADRAO.forEach((m, i) => ins.run(empId, m, i + 1)));
    batch();
    items = db.prepare('SELECT * FROM checklist_marketing WHERE empreendimento_id=? ORDER BY ordem,id').all(empId);
  }
  ok(res, items);
});

// Atualiza item do checklist
app.put('/api/checklist/:id', (req, res) => {
  const { status, responsavel, data_entrega } = req.body;
  db.prepare('UPDATE checklist_marketing SET status=COALESCE(?,status), responsavel=?, data_entrega=? WHERE id=?')
    .run(status ?? null, responsavel ?? null, data_entrega ?? null, parseInt(req.params.id));
  ok(res, {});
});

// Adiciona item personalizado
app.post('/api/empreendimentos/:id/checklist', (req, res) => {
  const empId = parseInt(req.params.id);
  const { material } = req.body;
  if (!material) return err(res, 'Material obrigatório');
  const maxOrdem = db.prepare('SELECT MAX(ordem) as m FROM checklist_marketing WHERE empreendimento_id=?').get(empId)?.m || 0;
  const r = db.prepare('INSERT INTO checklist_marketing(empreendimento_id,material,ordem) VALUES(?,?,?)').run(empId, material, maxOrdem + 1);
  ok(res, { id: r.lastInsertRowid });
});

// Remove item do checklist
app.delete('/api/checklist/:id', (req, res) => {
  db.prepare('DELETE FROM checklist_marketing WHERE id=?').run(parseInt(req.params.id));
  ok(res, {});
});

// ─── PROPOSTA COMERCIAL ───────────────────────────────────────────────────────

app.get('/api/leads/:id/proposta', (req, res) => {
  const lead = db.prepare('SELECT l.*, c.nome as corretor_nome, e.nome as emp_nome, e.cidade as emp_cidade, e.estado as emp_estado, e.num_unidades, e.vgv_estimado, e.percentual_r2x FROM leads l LEFT JOIN corretores c ON c.id=l.corretor_id LEFT JOIN empreendimentos e ON e.id=l.empreendimento_id WHERE l.id=?').get(parseInt(req.params.id));
  if (!lead) return err(res, 'Lead não encontrado', 404);

  const html = `<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<title>Proposta Comercial — ${lead.nome}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;900&display=swap');
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Inter', system-ui, sans-serif; background: #fff; color: #1a1a2e; padding: 40px; max-width: 800px; margin: 0 auto; }
  .header { display: flex; justify-content: space-between; align-items: center; padding-bottom: 24px; border-bottom: 3px solid #00C4B4; margin-bottom: 32px; }
  .logo { font-size: 28px; font-weight: 900; color: #0D1B2E; }
  .logo span { color: #00C4B4; }
  .tag { background: #00C4B4; color: #0D1B2E; padding: 4px 12px; border-radius: 20px; font-size: 12px; font-weight: 700; }
  h1 { font-size: 26px; font-weight: 900; margin-bottom: 6px; }
  .subtitle { color: #64748b; font-size: 14px; margin-bottom: 32px; }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 28px; }
  .card { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 16px 20px; }
  .card-title { font-size: 11px; font-weight: 600; text-transform: uppercase; color: #94a3b8; letter-spacing: 0.5px; margin-bottom: 6px; }
  .card-value { font-size: 18px; font-weight: 700; color: #0D1B2E; }
  .section-title { font-size: 16px; font-weight: 700; color: #0D1B2E; margin: 24px 0 12px; padding-bottom: 8px; border-bottom: 2px solid #e2e8f0; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { background: #0D1B2E; color: #fff; padding: 10px 14px; text-align: left; font-weight: 600; }
  td { padding: 10px 14px; border-bottom: 1px solid #e2e8f0; }
  tr:hover td { background: #f8fafc; }
  .footer { margin-top: 40px; padding-top: 20px; border-top: 1px solid #e2e8f0; text-align: center; color: #94a3b8; font-size: 12px; }
  .accent { color: #00C4B4; }
  @media print { body { padding: 20px; } }
</style>
</head>
<body>
  <div class="header">
    <div class="logo">R2X <span>Comercial</span></div>
    <div class="tag">PROPOSTA COMERCIAL</div>
  </div>
  <h1>Olá, ${lead.nome}!</h1>
  <p class="subtitle">Preparamos esta proposta especialmente para você com base no seu perfil de investimento.</p>
  <div class="grid">
    <div class="card"><div class="card-title">Empreendimento de Interesse</div><div class="card-value">${lead.emp_nome || lead.empreendimento_interesse || '—'}</div></div>
    <div class="card"><div class="card-title">Localização</div><div class="card-value">${[lead.emp_cidade, lead.emp_estado].filter(Boolean).join(' / ') || '—'}</div></div>
    <div class="card"><div class="card-title">Faixa de Investimento</div><div class="card-value accent">${lead.faixa_investimento || '—'}</div></div>
    <div class="card"><div class="card-title">Prazo de Compra</div><div class="card-value">${lead.prazo || '—'}</div></div>
  </div>
  <div class="section-title">Perfil do Cliente</div>
  <table>
    <tr><th>Campo</th><th>Informação</th></tr>
    <tr><td>Nome</td><td><strong>${lead.nome || '—'}</strong></td></tr>
    <tr><td>Contato</td><td>${lead.telefone || '—'}${lead.email ? ' · ' + lead.email : ''}</td></tr>
    <tr><td>Cidade</td><td>${lead.cidade || '—'}</td></tr>
    <tr><td>Objetivo</td><td>${lead.objetivo || '—'}</td></tr>
    <tr><td>Corretor Responsável</td><td>${lead.corretor_nome || '—'}</td></tr>
  </table>
  ${lead.num_unidades ? `
  <div class="section-title">Sobre o Empreendimento</div>
  <table>
    <tr><th>Informação</th><th>Detalhe</th></tr>
    <tr><td>Total de Unidades</td><td>${lead.num_unidades}</td></tr>
    ${lead.vgv_estimado ? `<tr><td>VGV Estimado</td><td>R$ ${Number(lead.vgv_estimado).toLocaleString('pt-BR', {minimumFractionDigits:2})}</td></tr>` : ''}
  </table>` : ''}
  <div class="footer">
    <p><strong>R2X Aceleradora de Vendas</strong> · Braço do Norte, SC</p>
    <p style="margin-top:4px">Proposta gerada em ${new Date().toLocaleDateString('pt-BR')} — Documento confidencial</p>
  </div>
  <script>window.onload=()=>window.print()<\/script>
</body>
</html>`;

  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(html);
});

// ─── RELATÓRIO DE COMISSÕES ───────────────────────────────────────────────────

app.get('/api/relatorios/comissoes', (req, res) => {
  const { emp, mes, incorporador } = req.query;
  const vendaConds = ["v.status='ativo'"];
  if (emp)          vendaConds.push(`v.empreendimento_id=${parseInt(emp)}`);
  if (mes)          vendaConds.push(`strftime('%Y-%m', v.data_venda)='${mes.replace(/'/g,"")}'`);
  if (incorporador) vendaConds.push(`v.cliente_id=${parseInt(incorporador)}`);
  const joinCond = vendaConds.join(' AND ');
  const rows = db.prepare(`
    SELECT c.nome as corretor_nome, c.telefone,
      COUNT(v.id) as total_vendas,
      COALESCE(SUM(v.valor), 0) as vgv_total,
      COALESCE(SUM(v.comissao_corretor_valor), 0) as comissao_total,
      COALESCE(SUM(CASE WHEN v.comissao_corretor_status='pago' THEN v.comissao_corretor_valor ELSE 0 END), 0) as comissao_paga,
      COALESCE(SUM(CASE WHEN v.comissao_corretor_status='pendente' THEN v.comissao_corretor_valor ELSE 0 END), 0) as comissao_pendente
    FROM corretores c
    LEFT JOIN vendas v ON v.corretor_id=c.id AND ${joinCond}
    WHERE c.ativo=1
    GROUP BY c.id ORDER BY comissao_total DESC
  `).all();
  ok(res, rows);
});

// ─── EXPORTAÇÃO EXCEL ─────────────────────────────────────────────────────────

app.get('/api/exportar/leads', (req, res) => {
  const rows = db.prepare(`SELECT l.nome, l.telefone, l.email, l.cidade, l.status, l.origem, l.objetivo, l.faixa_investimento, l.prazo, l.empreendimento_interesse, c.nome as corretor, e.nome as empreendimento, l.criado_em FROM leads l LEFT JOIN corretores c ON c.id=l.corretor_id LEFT JOIN empreendimentos e ON e.id=l.empreendimento_id ORDER BY l.criado_em DESC`).all();
  const ws = XLSX.utils.json_to_sheet(rows);
  const wb = XLSX.utils.book_new();
  XLSX.utils.book_append_sheet(wb, ws, 'Leads');
  const buf = XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' });
  res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.setHeader('Content-Disposition', `attachment; filename="leads-${new Date().toISOString().slice(0,10)}.xlsx"`);
  res.send(buf);
});

app.get('/api/exportar/contatos', autenticar, (req, res) => {
  const leads = db.prepare(`
    SELECT
      l.nome          AS "Nome",
      l.telefone      AS "Telefone",
      l.email         AS "E-mail",
      l.cpf           AS "CPF",
      l.cidade        AS "Cidade",
      l.estado        AS "Estado",
      l.status        AS "Status",
      l.origem        AS "Origem",
      l.objetivo      AS "Objetivo",
      l.faixa_investimento AS "Faixa de Investimento",
      l.estado_civil  AS "Estado Civil",
      l.profissao     AS "Profissão",
      l.aniversario   AS "Aniversário",
      l.observacoes   AS "Observações",
      c.nome          AS "Corretor",
      e.nome          AS "Empreendimento",
      l.criado_em     AS "Cadastrado em"
    FROM leads l
    LEFT JOIN corretores c ON c.id = l.corretor_id
    LEFT JOIN empreendimentos e ON e.id = l.empreendimento_id
    ORDER BY l.criado_em DESC
  `).all();

  const corretores = db.prepare(`
    SELECT
      c.nome          AS "Nome",
      c.telefone      AS "Telefone",
      c.email         AS "E-mail",
      c.cpf           AS "CPF",
      c.creci         AS "CRECI",
      c.imobiliaria   AS "Imobiliária",
      c.cidade        AS "Cidade",
      c.estado        AS "Estado",
      CASE WHEN c.ativo=1 THEN 'Ativo' ELSE 'Inativo' END AS "Status",
      c.criado_em     AS "Cadastrado em"
    FROM corretores c
    ORDER BY c.nome ASC
  `).all();

  const wb = XLSX.utils.book_new();
  XLSX.utils.book_append_sheet(wb, XLSX.utils.json_to_sheet(leads),     'Leads');
  XLSX.utils.book_append_sheet(wb, XLSX.utils.json_to_sheet(corretores),'Corretores');
  const buf = XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' });
  res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.setHeader('Content-Disposition', `attachment; filename="contatos-${new Date().toISOString().slice(0,10)}.xlsx"`);
  res.send(buf);
});

app.get('/api/exportar/vendas', (req, res) => {
  const { emp, mes, incorporador } = req.query;
  const conditions = ['1=1'];
  const params = [];
  if (emp)          { conditions.push('v.empreendimento_id=?'); params.push(Number(emp)); }
  if (mes)          { conditions.push("strftime('%Y-%m', v.data_venda)=?"); params.push(mes); }
  if (incorporador) { conditions.push('v.cliente_id=?'); params.push(Number(incorporador)); }
  const rows = db.prepare(`
    SELECT
      v.data_venda        AS "Data",
      l.nome              AS "Cliente",
      e.nome              AS "Empreendimento",
      c.nome              AS "Corretor",
      v.imovel            AS "Imóvel/Unidade",
      v.valor             AS "Valor (R$)",
      v.comissao_corretor_pct    AS "% Comissão Corretor",
      v.comissao_corretor_valor  AS "Comissão Corretor (R$)",
      v.comissao_corretor_status AS "Status Comissão Corretor",
      v.percentual_r2x           AS "% R2X",
      v.comissao_r2x             AS "Comissão R2X (R$)",
      v.status            AS "Status Venda",
      v.observacoes       AS "Observações"
    FROM vendas v
    LEFT JOIN leads l ON l.id=v.lead_id
    LEFT JOIN empreendimentos e ON e.id=v.empreendimento_id
    LEFT JOIN corretores c ON c.id=v.corretor_id
    WHERE ${conditions.join(' AND ')}
    ORDER BY v.data_venda DESC
  `).all(...params);
  const ws = XLSX.utils.json_to_sheet(rows);
  const wb = XLSX.utils.book_new();
  XLSX.utils.book_append_sheet(wb, ws, 'Vendas');
  const buf = XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' });
  res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.setHeader('Content-Disposition', `attachment; filename="vendas-${new Date().toISOString().slice(0,10)}.xlsx"`);
  res.send(buf);
});

// ─── EXPORTAR A RECEBER ──────────────────────────────────────────────────────
app.get('/api/exportar/a-receber', autenticar, soAdmin, (req, res) => {
  const rows = db.prepare(`
    SELECT
      v.data_venda                AS "Data Venda",
      l.nome                      AS "Cliente",
      e.nome                      AS "Empreendimento",
      c.nome                      AS "Corretor",
      v.imovel                    AS "Imóvel/Unidade",
      v.valor                     AS "VGV (R$)",
      v.comissao_r2x              AS "Comissão Total (R$)",
      COALESCE((SELECT SUM(f.valor) FROM financeiro_entradas f WHERE f.venda_id=v.id AND f.status='recebido'),0) AS "Recebido (R$)",
      COALESCE((SELECT SUM(f.valor) FROM financeiro_entradas f WHERE f.venda_id=v.id AND f.status!='recebido'),0) AS "A Receber (R$)",
      (SELECT MIN(f.data_prevista) FROM financeiro_entradas f WHERE f.venda_id=v.id AND f.status!='recebido') AS "Próxima Data",
      (SELECT f.valor FROM financeiro_entradas f WHERE f.venda_id=v.id AND f.status!='recebido' ORDER BY f.data_prevista ASC LIMIT 1) AS "Próximo Valor (R$)"
    FROM vendas v
    LEFT JOIN leads l ON l.id=v.lead_id
    LEFT JOIN corretores c ON c.id=v.corretor_id
    LEFT JOIN empreendimentos e ON e.id=v.empreendimento_id
    WHERE v.status IN ('ativo','reserva')
    ORDER BY v.data_venda DESC
  `).all();
  const ws = XLSX.utils.json_to_sheet(rows);
  const wb = XLSX.utils.book_new();
  XLSX.utils.book_append_sheet(wb, ws, 'A Receber por Venda');
  const buf = XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' });
  res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.setHeader('Content-Disposition', `attachment; filename="a-receber-${new Date().toISOString().slice(0,10)}.xlsx"`);
  res.send(buf);
});

app.get('/api/exportar/a-receber-emp', autenticar, soAdmin, (req, res) => {
  const rows = db.prepare(`
    SELECT
      e.nome                      AS "Empreendimento",
      COUNT(DISTINCT v.id)        AS "Vendas Ativas",
      COALESCE(SUM(v.valor),0)    AS "VGV Total (R$)",
      COALESCE(SUM(v.comissao_r2x),0) AS "Comissão Total (R$)",
      COALESCE(SUM(CASE WHEN f.status='recebido' THEN f.valor ELSE 0 END),0) AS "Recebido (R$)",
      COALESCE(SUM(CASE WHEN f.status!='recebido' THEN f.valor ELSE 0 END),0) AS "A Receber (R$)"
    FROM empreendimentos e
    JOIN vendas v ON v.empreendimento_id=e.id AND v.status IN ('ativo','reserva')
    LEFT JOIN financeiro_entradas f ON f.venda_id=v.id
    GROUP BY e.id ORDER BY 6 DESC
  `).all();
  const ws = XLSX.utils.json_to_sheet(rows);
  const wb = XLSX.utils.book_new();
  XLSX.utils.book_append_sheet(wb, ws, 'A Receber por Empreendimento');
  const buf = XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' });
  res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.setHeader('Content-Disposition', `attachment; filename="a-receber-emp-${new Date().toISOString().slice(0,10)}.xlsx"`);
  res.send(buf);
});

// ─── AUDITORIA FINANCEIRA (TEMPORÁRIO) ────────────────────────────────────────
app.get('/api/admin/auditoria-financeiro', autenticar, soAdmin, (req, res) => {
  try {
    // Status distintos de vendas
    const statusVendas = db.prepare(`
      SELECT status, COUNT(*) as n, COALESCE(SUM(valor),0) as vgv
      FROM vendas GROUP BY status ORDER BY n DESC
    `).all();

    // Vendas canceladas/distrato com entradas PENDENTES
    const canceladasComPendente = db.prepare(`
      SELECT v.id, v.status as venda_status, e.nome as empreendimento,
        l.nome as cliente, v.valor as vgv, v.data_venda,
        COUNT(f.id) as parcelas_pendentes,
        COALESCE(SUM(f.valor),0) as valor_pendente,
        COALESCE(SUM(CASE WHEN f.status='recebido' THEN f.valor ELSE 0 END),0) as valor_recebido
      FROM vendas v
      JOIN financeiro_entradas f ON f.venda_id=v.id AND f.status!='recebido'
      LEFT JOIN leads l ON l.id=v.lead_id
      LEFT JOIN empreendimentos e ON e.id=v.empreendimento_id
      WHERE v.status NOT IN ('ativo','reserva')
      GROUP BY v.id ORDER BY valor_pendente DESC
    `).all();

    // Entradas comissão sem venda vinculada
    const semVendaVinculada = db.prepare(`
      SELECT f.id, f.descricao, f.valor, f.status, f.data_prevista,
        e.nome as empreendimento, f.tipo
      FROM financeiro_entradas f
      LEFT JOIN empreendimentos e ON e.id=f.empreendimento_id
      WHERE f.tipo='comissao_venda' AND f.venda_id IS NULL
      ORDER BY f.valor DESC
    `).all();

    // Cruzamento status venda x financeiro
    const cruzamento = db.prepare(`
      SELECT v.status,
        COUNT(DISTINCT v.id) as vendas,
        COALESCE(SUM(DISTINCT v.valor),0) as vgv_venda,
        COALESCE(SUM(CASE WHEN f.status='recebido' THEN f.valor ELSE 0 END),0) as financ_recebido,
        COALESCE(SUM(CASE WHEN f.status!='recebido' THEN f.valor ELSE 0 END),0) as financ_pendente
      FROM vendas v
      LEFT JOIN financeiro_entradas f ON f.venda_id=v.id
      GROUP BY v.status ORDER BY vendas DESC
    `).all();

    // VGV do dashboard atual
    const vgvAtivo = db.prepare(`SELECT COUNT(*) as n, COALESCE(SUM(valor),0) as vgv FROM vendas WHERE status IN ('ativo','reserva')`).get();
    const vgvTotal = db.prepare(`SELECT COUNT(*) as n, COALESCE(SUM(valor),0) as vgv FROM vendas`).get();

    // Total pendente só de vendas ativas
    const pendenteAtivo = db.prepare(`
      SELECT COALESCE(SUM(f.valor),0) as total
      FROM financeiro_entradas f
      JOIN vendas v ON v.id=f.venda_id AND v.status IN ('ativo','reserva')
      WHERE f.status!='recebido'
    `).get();

    // Total pendente de TODAS as vendas (incluindo canceladas)
    const pendenteTudo = db.prepare(`
      SELECT COALESCE(SUM(valor),0) as total FROM financeiro_entradas WHERE status!='recebido'
    `).get();

    ok(res, {
      statusVendas,
      canceladasComPendente,
      semVendaVinculada,
      cruzamento,
      resumo: {
        vgvAtivo: vgvAtivo.vgv, vendasAtivas: vgvAtivo.n,
        vgvTudo: vgvTotal.vgv, totalVendas: vgvTotal.n,
        pendenteCorreto: pendenteAtivo.total,
        pendenteBruto: pendenteTudo.total,
        distorcao: pendenteTudo.total - pendenteAtivo.total
      }
    });
  } catch(e) {
    err(res, 'Erro: ' + e.message);
  }
});

// ─── PORTAL DO INCORPORADOR ───────────────────────────────────────────────────

app.post('/api/empreendimentos/:id/portal/token', (req, res) => {
  const empId = parseInt(req.params.id);
  const token = crypto.randomBytes(16).toString('hex');
  try {
    db.exec("CREATE TABLE IF NOT EXISTS portal_tokens (token TEXT PRIMARY KEY, empreendimento_id INTEGER, criado_em DATETIME DEFAULT CURRENT_TIMESTAMP)");
  } catch(_) {}
  db.prepare("INSERT OR REPLACE INTO portal_tokens(token, empreendimento_id) VALUES(?,?)").run(token, empId);
  ok(res, { token, url: `/portal/${token}` });
});

app.get('/api/portal/:token', (req, res) => {
  try {
    db.exec("CREATE TABLE IF NOT EXISTS portal_tokens (token TEXT PRIMARY KEY, empreendimento_id INTEGER, criado_em DATETIME DEFAULT CURRENT_TIMESTAMP)");
  } catch(_) {}
  const pt = db.prepare('SELECT * FROM portal_tokens WHERE token=?').get(req.params.token);
  if (!pt) return err(res, 'Link inválido ou expirado', 404);
  const empId = pt.empreendimento_id;
  const emp = db.prepare('SELECT * FROM empreendimentos WHERE id=?').get(empId);
  if (!emp) return err(res, 'Empreendimento não encontrado', 404);
  const unidadesGrupo = db.prepare('SELECT status, COUNT(*) as n FROM unidades WHERE empreendimento_id=? GROUP BY status').all(empId);
  const vendas = db.prepare(`
    SELECT v.data_venda, v.imovel, v.valor, c.nome as corretor_nome
    FROM vendas v
    LEFT JOIN corretores c ON c.id = v.corretor_id
    WHERE v.empreendimento_id=? AND v.status='ativo'
    ORDER BY v.data_venda DESC
  `).all(empId);
  const checklist = db.prepare('SELECT material, responsavel, status, data_entrega FROM checklist_marketing WHERE empreendimento_id=? ORDER BY ordem').all(empId);
  const ranking = db.prepare(`
    SELECT c.id, c.nome, c.telefone,
      COUNT(CASE WHEN v.status='ativo' THEN 1 END) as total_vendas,
      COALESCE(SUM(CASE WHEN v.status='ativo' THEN v.valor ELSE 0 END), 0) as vgv_total,
      COALESCE(SUM(CASE WHEN v.status='ativo' THEN v.comissao_corretor_valor ELSE 0 END), 0) as comissao_total,
      (SELECT COUNT(*) FROM leads l WHERE l.corretor_id=c.id AND l.empreendimento_id=?) as total_leads
    FROM corretores c
    JOIN vendas v ON v.corretor_id=c.id AND v.empreendimento_id=?
    GROUP BY c.id
    ORDER BY total_vendas DESC, vgv_total DESC
  `).all(empId, empId);
  const totalUnidades = unidadesGrupo.reduce((s, u) => s + u.n, 0);
  const vendidas   = unidadesGrupo.find(u => u.status === 'vendido')?.n   || 0;
  const reservadas = unidadesGrupo.find(u => u.status === 'reservado')?.n || 0;
  const disponiveis= unidadesGrupo.find(u => u.status === 'disponivel')?.n|| 0;
  ok(res, { emp, totalUnidades, vendidas, reservadas, disponiveis, vendas, checklist, ranking });
});

// ─── EVENTOS ──────────────────────────────────────────────────────────────────

// Template padrão de checklist de lançamento
const CHECKLIST_TEMPLATE = [
  // Pré-evento — Logística
  { fase:'pre', categoria:'Logística e estrutura', ordem:1,  texto:'Confirmar contrato e reserva do espaço de eventos', sub_texto:'Verificar capacidade, horário de entrada e saída' },
  { fase:'pre', categoria:'Logística e estrutura', ordem:2,  texto:'Contratar buffet para jantar por consumê', sub_texto:'Definir cardápio, número de convidados e serviço de garçons' },
  { fase:'pre', categoria:'Logística e estrutura', ordem:3,  texto:'Definir bebidas — bar e sommelier', sub_texto:'Vinhos, espumante para brinde, drinks e opções sem álcool' },
  { fase:'pre', categoria:'Logística e estrutura', ordem:4,  texto:'Contratar estrutura audiovisual', sub_texto:'Projetor ou LED, sistema de som, microfone e iluminação cênica' },
  { fase:'pre', categoria:'Logística e estrutura', ordem:5,  texto:'Planejar layout do espaço', sub_texto:'Disposição das mesas, palco/púlpito, área de coquetel de entrada' },
  { fase:'pre', categoria:'Logística e estrutura', ordem:6,  texto:'Contratar fotógrafo e/ou videomaker', sub_texto:'Cobertura do evento para uso em marketing pós-evento' },
  { fase:'pre', categoria:'Logística e estrutura', ordem:7,  texto:'Definir decoração com identidade visual do empreendimento', sub_texto:'Totem, backdrop, centros de mesa, sinalização' },
  { fase:'pre', categoria:'Logística e estrutura', ordem:8,  texto:'Produzir material impresso', sub_texto:'Pasta/brochura do empreendimento, tabela de preços, book de plantas' },
  { fase:'pre', categoria:'Logística e estrutura', ordem:9,  texto:'Preparar kit brinde / lembrança para convidados', sub_texto:'Item personalizado com a marca do empreendimento' },
  { fase:'pre', categoria:'Logística e estrutura', ordem:10, texto:'Montar lista de convidados com RSVP', sub_texto:'Corretores parceiros, investidores, imprensa, clientes VIP' },
  { fase:'pre', categoria:'Logística e estrutura', ordem:11, texto:'Credenciar recepcionistas para entrada', sub_texto:'Check-in com crachá/nome na lista e entrega do material' },
  { fase:'pre', categoria:'Logística e estrutura', ordem:12, texto:'Preparar apresentação (slides) do empreendimento', sub_texto:'História, diferenciais, plantas, acabamentos, localização, condições' },
  { fase:'pre', categoria:'Logística e estrutura', ordem:13, texto:'Ensaio/passagem de áudio e apresentação no espaço', sub_texto:'Testar equipamentos e definir ordem da programação' },
  // Pré-evento — Marketing
  { fase:'pre', categoria:'Marketing pré-evento', ordem:14, texto:'Criar identidade visual do evento', sub_texto:'Artes para convite, stories, feed e WhatsApp' },
  { fase:'pre', categoria:'Marketing pré-evento', ordem:15, texto:'Enviar convite formal — e-mail e WhatsApp', sub_texto:'Texto profissional com data, horário, local e RSVP (3 semanas antes)' },
  { fase:'pre', categoria:'Marketing pré-evento', ordem:16, texto:'Publicar teaser nas redes sociais', sub_texto:'"Algo está chegando..." — gerar expectativa sem revelar tudo' },
  { fase:'pre', categoria:'Marketing pré-evento', ordem:17, texto:'Criar contagem regressiva nos stories', sub_texto:'Posts diários na semana do evento' },
  { fase:'pre', categoria:'Marketing pré-evento', ordem:18, texto:'Disparar lembrete 1 semana antes', sub_texto:'WhatsApp individual para corretores confirmados' },
  { fase:'pre', categoria:'Marketing pré-evento', ordem:19, texto:'Disparar lembrete 48h antes', sub_texto:'Confirmar presença + informar endereço e estacionamento' },
  { fase:'pre', categoria:'Marketing pré-evento', ordem:20, texto:'Preparar conteúdo de bastidores para stories no dia', sub_texto:'Montagem do espaço, decoração, equipe — humaniza a marca' },
  // No evento — Recepção
  { fase:'evento', categoria:'Chegada e recepção', ordem:1, texto:'Equipe presente no espaço 2h antes para montagem final', sub_texto:'' },
  { fase:'evento', categoria:'Chegada e recepção', ordem:2, texto:'Check-in funcionando — lista de convidados e crachás prontos', sub_texto:'' },
  { fase:'evento', categoria:'Chegada e recepção', ordem:3, texto:'Coquetel de boas-vindas disponível na chegada', sub_texto:'Espumante, drinks e canapés enquanto aguardam o jantar' },
  { fase:'evento', categoria:'Chegada e recepção', ordem:4, texto:'Música ambiente ativa (playlist preparada)', sub_texto:'' },
  { fase:'evento', categoria:'Chegada e recepção', ordem:5, texto:'Material impresso disponível nas mesas ou na entrada', sub_texto:'' },
  { fase:'evento', categoria:'Chegada e recepção', ordem:6, texto:'Fotógrafo registrando chegada e ambiente', sub_texto:'' },
  // No evento — Programação
  { fase:'evento', categoria:'Programação', ordem:7,  texto:'Abertura e boas-vindas pelo apresentador/diretor', sub_texto:'Agradecimento aos presentes, apresentação da incorporadora' },
  { fase:'evento', categoria:'Programação', ordem:8,  texto:'Apresentação do empreendimento', sub_texto:'Conceito, localização, plantas, acabamentos, condições comerciais' },
  { fase:'evento', categoria:'Programação', ordem:9,  texto:'Jantar por consumê servido durante ou após a apresentação', sub_texto:'' },
  { fase:'evento', categoria:'Programação', ordem:10, texto:'Brinde oficial com espumante', sub_texto:'Momento simbólico de lançamento — ótimo para foto' },
  { fase:'evento', categoria:'Programação', ordem:11, texto:'Espaço para dúvidas e networking', sub_texto:'Corretores com acesso à equipe comercial e materiais' },
  // No evento — Conteúdo
  { fase:'evento', categoria:'Conteúdo em tempo real', ordem:12, texto:'Publicar stories ao vivo do evento', sub_texto:'Ambiente, apresentação, brinde, bastidores' },
  { fase:'evento', categoria:'Conteúdo em tempo real', ordem:13, texto:'Coletar depoimentos rápidos em vídeo no evento', sub_texto:'Corretores e convidados falando sobre o empreendimento' },
  { fase:'evento', categoria:'Conteúdo em tempo real', ordem:14, texto:'Entregar kit brinde / lembrança na saída', sub_texto:'' },
  // Pós-evento — Follow-up
  { fase:'pos', categoria:'Follow-up comercial', ordem:1, texto:'Enviar agradecimento a todos os presentes', sub_texto:'Mensagem personalizada por WhatsApp ou e-mail (até 24h depois)' },
  { fase:'pos', categoria:'Follow-up comercial', ordem:2, texto:'Enviar tabela de preços e book digital para corretores', sub_texto:'PDF ou link de acesso — facilitar o processo de venda' },
  { fase:'pos', categoria:'Follow-up comercial', ordem:3, texto:'Contatar convidados que confirmaram mas não compareceram', sub_texto:'Enviar o material e agendar visita ou reunião individual' },
  { fase:'pos', categoria:'Follow-up comercial', ordem:4, texto:'Agendar reuniões de follow-up com corretores de interesse', sub_texto:'' },
  { fase:'pos', categoria:'Follow-up comercial', ordem:5, texto:'Registrar leads e intenções de compra captados no evento', sub_texto:'' },
  // Pós-evento — Marketing
  { fase:'pos', categoria:'Marketing pós-evento', ordem:6,  texto:'Editar e publicar fotos do evento nas redes sociais', sub_texto:'Feed e stories — gerar prova social e ampliar alcance' },
  { fase:'pos', categoria:'Marketing pós-evento', ordem:7,  texto:'Editar e publicar vídeo/reels do lançamento', sub_texto:'Destaque para o ambiente, apresentação e brinde' },
  { fase:'pos', categoria:'Marketing pós-evento', ordem:8,  texto:'Publicar depoimentos coletados no evento', sub_texto:'Stories, reels e feed — voz dos corretores/convidados' },
  { fase:'pos', categoria:'Marketing pós-evento', ordem:9,  texto:'Disparar e-mail marketing de pós-lançamento', sub_texto:'"Empreendimento lançado. Unidades disponíveis." + CTA para contato' },
  { fase:'pos', categoria:'Marketing pós-evento', ordem:10, texto:'Criar campanha de anúncios pós-evento', sub_texto:'Usar fotos/vídeos reais do lançamento como criativo' },
  { fase:'pos', categoria:'Marketing pós-evento', ordem:11, texto:'Publicar Press Release / nota à imprensa local', sub_texto:'Divulgação nos portais de notícias e grupos do setor' },
  // Pós-evento — Avaliação
  { fase:'pos', categoria:'Avaliação interna', ordem:12, texto:'Reunião de debriefing com a equipe', sub_texto:'O que funcionou, o que melhorar para o próximo lançamento' },
  { fase:'pos', categoria:'Avaliação interna', ordem:13, texto:'Contabilizar leads, propostas e reservas geradas', sub_texto:'' },
  { fase:'pos', categoria:'Avaliação interna', ordem:14, texto:'Enviar pesquisa de satisfação aos corretores presentes', sub_texto:'' },
];

app.get('/api/eventos', (req, res) => {
  const rows = db.prepare(`
    SELECT e.*,
      emp.nome as empreendimento_nome,
      (SELECT COUNT(*) FROM evento_checklist WHERE evento_id=e.id) as total_itens,
      (SELECT COUNT(*) FROM evento_checklist WHERE evento_id=e.id AND concluido=1) as itens_concluidos
    FROM eventos e
    LEFT JOIN empreendimentos emp ON emp.id = e.empreendimento_id
    ORDER BY e.data ASC
  `).all();
  ok(res, rows);
});

app.post('/api/eventos', (req, res) => {
  const { titulo, data, hora, local, empreendimento_id, descricao, usar_template } = req.body;
  if (!titulo || !data) return err(res, 'Título e data obrigatórios');
  const r = db.prepare('INSERT INTO eventos(titulo,data,hora,local,empreendimento_id,descricao) VALUES(?,?,?,?,?,?)')
    .run(titulo, data, hora||null, local||null, empreendimento_id||null, descricao||null);
  const eventoId = r.lastInsertRowid;
  if (usar_template) {
    const ins = db.prepare('INSERT INTO evento_checklist(evento_id,fase,categoria,texto,sub_texto,ordem) VALUES(?,?,?,?,?,?)');
    for (const item of CHECKLIST_TEMPLATE) ins.run(eventoId, item.fase, item.categoria, item.texto, item.sub_texto||null, item.ordem);
  }
  ok(res, { id: eventoId });
});

app.get('/api/eventos/:id', (req, res) => {
  const ev = db.prepare('SELECT e.*, emp.nome as empreendimento_nome FROM eventos e LEFT JOIN empreendimentos emp ON emp.id=e.empreendimento_id WHERE e.id=?').get(parseInt(req.params.id));
  if (!ev) return err(res, 'Evento não encontrado', 404);
  const checklist = db.prepare('SELECT * FROM evento_checklist WHERE evento_id=? ORDER BY fase, ordem').all(ev.id);
  ok(res, { ...ev, checklist });
});

app.put('/api/eventos/:id', (req, res) => {
  const { titulo, data, hora, local, empreendimento_id, descricao } = req.body;
  const id = parseInt(req.params.id);
  const ev = db.prepare('SELECT id FROM eventos WHERE id=?').get(id);
  if (!ev) return err(res, 'Evento não encontrado', 404);
  db.prepare('UPDATE eventos SET titulo=?,data=?,hora=?,local=?,empreendimento_id=?,descricao=? WHERE id=?')
    .run(titulo, data, hora||null, local||null, empreendimento_id||null, descricao||null, id);
  ok(res, {});
});

app.delete('/api/eventos/:id', (req, res) => {
  db.prepare('DELETE FROM eventos WHERE id=?').run(parseInt(req.params.id));
  ok(res, {});
});

app.post('/api/eventos/:id/checklist', (req, res) => {
  const { fase, categoria, texto, sub_texto, ordem } = req.body;
  if (!texto) return err(res, 'Texto obrigatório');
  const maxOrdem = db.prepare('SELECT COALESCE(MAX(ordem),0) as m FROM evento_checklist WHERE evento_id=? AND fase=?').get(parseInt(req.params.id), fase||'pre').m;
  const r = db.prepare('INSERT INTO evento_checklist(evento_id,fase,categoria,texto,sub_texto,ordem) VALUES(?,?,?,?,?,?)')
    .run(parseInt(req.params.id), fase||'pre', categoria||null, texto, sub_texto||null, ordem||maxOrdem+1);
  ok(res, { id: r.lastInsertRowid });
});

app.put('/api/evento-checklist/:id', (req, res) => {
  const { concluido, responsavel, observacoes, texto, sub_texto, categoria } = req.body;
  const id = parseInt(req.params.id);
  const item = db.prepare('SELECT * FROM evento_checklist WHERE id=?').get(id);
  if (!item) return err(res, 'Item não encontrado', 404);
  db.prepare('UPDATE evento_checklist SET concluido=?,responsavel=?,observacoes=?,texto=?,sub_texto=?,categoria=? WHERE id=?')
    .run(concluido??item.concluido, responsavel??item.responsavel, observacoes??item.observacoes, texto||item.texto, sub_texto??item.sub_texto, categoria??item.categoria, id);
  ok(res, {});
});

app.delete('/api/evento-checklist/:id', (req, res) => {
  db.prepare('DELETE FROM evento_checklist WHERE id=?').run(parseInt(req.params.id));
  ok(res, {});
});

// ─── INCORPORADOR ─────────────────────────────────────────────────────────────

function guardaIncorporador(req, res) {
  const id = req.usuario?.cliente_id;
  if (!id) { err(res, 'Usuário não vinculado a um incorporador'); return null; }
  return id;
}

app.get('/api/incorporador/painel', (req, res) => {
  const clienteId = guardaIncorporador(req, res);
  if (!clienteId) return;

  const cliente = db.prepare('SELECT * FROM clientes WHERE id=?').get(clienteId);
  if (!cliente) return err(res, 'Incorporador não encontrado', 404);

  const empreendimentos = db.prepare(`
    SELECT e.*,
      (SELECT COUNT(*) FROM unidades WHERE empreendimento_id=e.id) as total_unidades,
      (SELECT COUNT(*) FROM unidades WHERE empreendimento_id=e.id AND status='vendido') as unidades_vendidas,
      (SELECT COUNT(*) FROM unidades WHERE empreendimento_id=e.id AND status='reservado') as unidades_reservadas,
      (SELECT COUNT(*) FROM unidades WHERE empreendimento_id=e.id AND status='disponivel') as unidades_disponiveis,
      (SELECT COALESCE(SUM(valor),0) FROM vendas WHERE empreendimento_id=e.id AND status='ativo') as vgv_vendido,
      (SELECT COUNT(*) FROM vendas WHERE empreendimento_id=e.id AND status='ativo') as total_vendas,
      (SELECT COUNT(*) FROM vendas WHERE empreendimento_id=e.id AND status='ativo'
        AND strftime('%Y-%m', data_venda) = strftime('%Y-%m', 'now')) as vendas_mes_atual
    FROM empreendimentos e
    WHERE e.cliente_id=?
    ORDER BY e.criado_em DESC
  `).all(clienteId);

  // Detalhes por empreendimento
  const detalhes = empreendimentos.map(emp => {
    const vendas = db.prepare(`
      SELECT v.id, v.status, v.lead_id, v.unidade_id, v.empreendimento_id, v.data_venda, v.imovel, v.valor,
             v.comissao_corretor_pct, v.comissao_corretor_valor, v.comissao_corretor_status,
             v.comissao_corretor_data_pagamento, v.comissao_corretor_valor_pago,
             v.percentual_r2x, v.comissao_r2x,
             l.nome as lead_nome,
             c.nome as corretor_nome, c.imobiliaria,
             (SELECT CASE
                WHEN COUNT(fe.id) = 0 THEN 'pendente'
                WHEN SUM(CASE WHEN fe.status='recebido' THEN 1 ELSE 0 END) = COUNT(fe.id) THEN 'recebido'
                WHEN SUM(CASE WHEN fe.status='recebido' THEN 1 ELSE 0 END) > 0 THEN 'parcial'
                ELSE 'pendente' END
              FROM financeiro_entradas fe WHERE fe.venda_id=v.id AND fe.tipo='comissao_venda'
             ) as comissao_r2x_status,
             (SELECT COALESCE(SUM(CASE WHEN fe.status='recebido' THEN fe.valor ELSE 0 END),0)
              FROM financeiro_entradas fe WHERE fe.venda_id=v.id AND fe.tipo='comissao_venda'
             ) as comissao_r2x_recebido,
             (SELECT MAX(fe.data_recebimento)
              FROM financeiro_entradas fe WHERE fe.venda_id=v.id AND fe.tipo='comissao_venda' AND fe.status='recebido'
             ) as comissao_r2x_data_recebimento
      FROM vendas v
      LEFT JOIN corretores c ON c.id = v.corretor_id
      LEFT JOIN leads l ON l.id = v.lead_id
      WHERE v.empreendimento_id=? AND v.status IN ('pre_reserva','reserva','proposta','ativo')
      ORDER BY v.data_venda DESC
    `).all(emp.id);

    const checklist = db.prepare(`
      SELECT material, responsavel, data_entrega, status
      FROM checklist_marketing
      WHERE empreendimento_id=?
      ORDER BY ordem
    `).all(emp.id);

    // Leads e pastas do empreendimento
    const totalLeads  = db.prepare("SELECT COUNT(*) as n FROM leads WHERE empreendimento_id=? AND tipo_cadastro='lead'").get(emp.id)?.n || 0;
    const totalPastas = db.prepare("SELECT COUNT(*) as n FROM leads WHERE empreendimento_id=? AND tipo_cadastro='pasta'").get(emp.id)?.n || 0;
    const leadsLista  = db.prepare(`
      SELECT l.id, l.nome, l.telefone, l.email, l.status, l.origem, l.tipo_cadastro,
             l.empreendimento_id, l.cidade, l.estado, l.criado_em, l.atualizado_em,
             l.cpf, l.rg, l.estado_civil, l.profissao, l.endereco, l.numero,
             l.complemento, l.bairro, l.cep, l.pessoa_juridica, l.cnpj, l.razao_social,
             l.observacoes, l.motivo_perda,
             c.nome as corretor_nome, COALESCE(c.imobiliaria, l.imobiliaria) as imobiliaria
      FROM leads l
      LEFT JOIN corretores c ON c.id = l.corretor_id
      WHERE l.empreendimento_id=?
      ORDER BY l.criado_em DESC
      LIMIT 500
    `).all(emp.id);

    return { ...emp, vendas, checklist, totalLeads, totalPastas, leads: leadsLista };
  });

  // Ranking de corretores (todas as vendas dos empreendimentos do incorporador)
  const allEmpIds = empreendimentos.map(e => e.id);
  const rankingRows = allEmpIds.length ? db.prepare(`
    SELECT c.nome as corretor_nome, c.imobiliaria,
           COUNT(*) as total_vendas,
           SUM(v.valor) as total_vgv,
           SUM(COALESCE(v.comissao_corretor_valor,0)) as total_comissao_corretor,
           SUM(CASE WHEN v.comissao_corretor_status='pago' THEN COALESCE(v.comissao_corretor_valor,0) ELSE 0 END) as comissao_paga,
           SUM(CASE WHEN v.comissao_corretor_status!='pago' THEN COALESCE(v.comissao_corretor_valor,0) ELSE 0 END) as comissao_pendente
    FROM vendas v
    LEFT JOIN corretores c ON c.id = v.corretor_id
    WHERE v.empreendimento_id IN (${allEmpIds.map(()=>'?').join(',')}) AND v.status='ativo'
    GROUP BY v.corretor_id
    ORDER BY total_vendas DESC, total_vgv DESC
  `).all(...allEmpIds) : [];

  // KPIs globais — usa num_unidades (campo do cadastro) como total oficial
  const totalUnidades = empreendimentos.reduce((s, e) => s + (e.num_unidades||e.total_unidades||0), 0);
  const totalVendidas = empreendimentos.reduce((s, e) => s + (e.unidades_vendidas||0), 0);
  const totalReservadas = empreendimentos.reduce((s, e) => s + (e.unidades_reservadas||0), 0);
  const vgvTotal = empreendimentos.reduce((s, e) => s + (e.vgv_estimado||0), 0);
  const vgvVendido = empreendimentos.reduce((s, e) => s + (e.vgv_vendido||0), 0);

  ok(res, {
    cliente,
    empreendimentos: detalhes,
    ranking: rankingRows,
    kpis: { totalUnidades, totalVendidas, totalReservadas, vgvTotal, vgvVendido,
            totalEmpreendimentos: empreendimentos.length }
  });
});

// Incorporador pode marcar comissão do corretor como paga (total ou parcial)
app.put('/api/incorporador/vendas/:id/comissao-corretor', (req, res) => {
  const clienteId = guardaIncorporador(req, res);
  if (!clienteId) return;
  const vendaId = parseInt(req.params.id);
  const { status, data_pagamento, valor_pago } = req.body;
  if (!['pendente','parcial','pago'].includes(status)) return err(res, 'Status inválido');
  // Verifica que a venda pertence a um empreendimento deste incorporador
  const venda = db.prepare(`
    SELECT v.id, v.comissao_corretor_valor FROM vendas v
    JOIN empreendimentos e ON e.id = v.empreendimento_id
    WHERE v.id=? AND e.cliente_id=?
  `).get(vendaId, clienteId);
  if (!venda) return err(res, 'Venda não encontrada ou sem permissão', 403);

  const valorPago = parseFloat(valor_pago) || 0;
  // Auto-determina status se não enviado explicitamente
  let statusFinal = status;
  if (status === 'pago' && valorPago > 0 && valorPago < (venda.comissao_corretor_valor || 0)) {
    statusFinal = 'parcial';
  }

  db.prepare(`UPDATE vendas SET comissao_corretor_status=?, comissao_corretor_data_pagamento=?,
              comissao_corretor_valor_pago=? WHERE id=?`)
    .run(statusFinal, data_pagamento || null, valorPago || null, vendaId);
  ok(res, {});
});

// Incorporador salva investimento em tráfego/marketing por empreendimento
app.put('/api/incorporador/empreendimentos/:id/investimento', (req, res) => {
  const clienteId = guardaIncorporador(req, res);
  if (!clienteId) return;
  const empId = parseInt(req.params.id);
  const emp = db.prepare('SELECT id FROM empreendimentos WHERE id=? AND cliente_id=?').get(empId, clienteId);
  if (!emp) return err(res, 'Empreendimento não encontrado ou sem permissão', 403);
  const trafego  = parseFloat(req.body.inv_trafego_pago)    ?? null;
  const marketing = parseFloat(req.body.inv_marketing_total) ?? null;
  db.prepare('UPDATE empreendimentos SET inv_trafego_pago=COALESCE(?,inv_trafego_pago), inv_marketing_total=COALESCE(?,inv_marketing_total) WHERE id=?')
    .run(isNaN(trafego) ? null : trafego, isNaN(marketing) ? null : marketing, empId);
  ok(res, {});
});

// ─── EXTRAÇÃO DE CONTRATO COM IA ─────────────────────────────────────────────

const IMAGENS_ACEITAS = ['image/jpeg','image/jpg','image/png','image/webp','image/heic','image/heif','image/gif'];
const uploadContrato = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 20 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ok = ['application/pdf','application/vnd.openxmlformats-officedocument.wordprocessingml.document']
      .concat(IMAGENS_ACEITAS)
      .includes(file.mimetype) ||
      file.originalname.toLowerCase().endsWith('.pdf') ||
      file.originalname.toLowerCase().endsWith('.docx');
    cb(null, ok);
  }
});

async function extrairTextoDocx(buffer) {
  const zip = new PizZip(buffer);
  const xml = zip.file('word/document.xml')?.asText() || '';
  // Remove tags XML e preserva quebras de parágrafo
  return xml
    .replace(/<w:p[ >]/g, '\n<w:p>')
    .replace(/<[^>]+>/g, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

app.post('/api/vendas/extrair-contrato', uploadContrato.single('contrato'), async (req, res) => {
  if (!req.file) return err(res, 'Arquivo não enviado');
  if (!process.env.ANTHROPIC_API_KEY && !openai) return err(res, 'Nenhuma chave de IA configurada (ANTHROPIC_API_KEY ou OPENAI_API_KEY)');

  try {
    const mime = req.file.mimetype;
    const nome = req.file.originalname.toLowerCase();
    const ehImagem = IMAGENS_ACEITAS.includes(mime) ||
      ['.jpg','.jpeg','.png','.webp','.heic','.heif','.gif'].some(ext => nome.endsWith(ext));
    const ehPdf = mime === 'application/pdf' || nome.endsWith('.pdf');
    const ehDocx = nome.endsWith('.docx') || mime.includes('wordprocessingml');

    const promptSistema = `Você é um assistente especializado em contratos imobiliários brasileiros.
Leia o documento e extraia todas as informações no formato JSON.

Retorne APENAS um objeto JSON válido com estes campos (use null se não encontrar):
{
  "comprador_nome": "nome completo do comprador/cliente",
  "comprador_cpf": "CPF do comprador (apenas números ou formatado)",
  "comprador_telefone": "telefone do comprador (apenas números, com DDD)",
  "comprador_email": "email do comprador",
  "comprador_cidade": "cidade do comprador",
  "comprador_estado": "UF do comprador (2 letras)",
  "imovel": "identificação APENAS do imóvel principal: ex 'Apartamento nº 603', 'Lote 42 Quadra 5'. NÃO inclua área, vaga ou hobby box.",
  "valor": número sem formatação (ex: 185000.00),
  "data_venda": "data de assinatura/venda no formato YYYY-MM-DD — se não houver data preenchida no contrato, retorne null",
  "empreendimento": "nome do empreendimento/loteamento/condomínio",
  "corretor": "nome do corretor/intermediário se mencionado",
  "valor_entrada": número sem formatação — valor total da entrada/ato/sinal (ex: 30000.00). Se não houver, null,
  "entrada_parcelas": array de objetos com as parcelas da entrada. Cada objeto: {"data": "YYYY-MM-DD", "valor": número}. Se a entrada for à vista, array com um único objeto. Se parcelada, um objeto por parcela. Se não houver entrada, null,
  "observacoes": "outras informações relevantes em até 2 linhas (ex: área do imóvel, vagas, indexação)"
}

IMPORTANTE sobre entrada_parcelas:
- Procure por termos como: entrada, ato, sinal, parcelas de entrada, pagamento inicial, 1ª parcela, 2ª parcela etc.
- Se encontrar datas de pagamento da entrada, inclua todas no array.
- Se encontrar apenas o valor total sem datas, use a data da assinatura como data da parcela, ou null se não houver data.`;

    let respostaTexto;

    if (ehPdf) {
      // PDFs: usa Claude nativo com suporte a PDF (sem corte de texto)
      if (!process.env.ANTHROPIC_API_KEY) return err(res, 'ANTHROPIC_API_KEY não configurada — necessária para leitura de PDF');
      const b64 = req.file.buffer.toString('base64');
      const claudeResp = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': process.env.ANTHROPIC_API_KEY,
          'anthropic-version': '2023-06-01',
          'anthropic-beta': 'pdfs-2024-09-25'
        },
        body: JSON.stringify({
          model: 'claude-haiku-4-5-20251001',
          max_tokens: 1200,
          messages: [{
            role: 'user',
            content: [
              { type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: b64 } },
              { type: 'text', text: promptSistema }
            ]
          }]
        })
      });
      const claudeJson = await claudeResp.json();
      if (!claudeResp.ok) return err(res, claudeJson.error?.message || 'Erro na API Claude');
      respostaTexto = claudeJson.content?.[0]?.text || '{}';

    } else if (ehImagem) {
      // Imagens: usa GPT-4o se disponível, senão Claude vision
      const b64 = req.file.buffer.toString('base64');
      if (openai) {
        const mimeReal = mime.startsWith('image/') ? mime : 'image/jpeg';
        const completion = await openai.chat.completions.create({
          model: 'gpt-4o',
          max_tokens: 1200,
          temperature: 0,
          messages: [{
            role: 'user',
            content: [
              { type: 'text', text: promptSistema },
              { type: 'image_url', image_url: { url: `data:${mimeReal};base64,${b64}`, detail: 'high' } }
            ]
          }],
        });
        respostaTexto = completion.choices[0].message.content.trim();
      } else {
        const mimeImg = mime.startsWith('image/') ? mime : 'image/jpeg';
        const claudeResp = await fetch('https://api.anthropic.com/v1/messages', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
          body: JSON.stringify({
            model: 'claude-haiku-4-5-20251001',
            max_tokens: 1200,
            messages: [{ role: 'user', content: [
              { type: 'image', source: { type: 'base64', media_type: mimeImg, data: b64 } },
              { type: 'text', text: promptSistema }
            ]}]
          })
        });
        const claudeJson = await claudeResp.json();
        if (!claudeResp.ok) return err(res, claudeJson.error?.message || 'Erro na API Claude');
        respostaTexto = claudeJson.content?.[0]?.text || '{}';
      }

    } else if (ehDocx) {
      // DOCX: extrai texto completo e envia ao Claude
      if (!process.env.ANTHROPIC_API_KEY) return err(res, 'ANTHROPIC_API_KEY não configurada');
      const texto = await extrairTextoDocx(req.file.buffer);
      if (!texto || texto.length < 50) return err(res, 'Não foi possível extrair texto do arquivo DOCX');
      const claudeResp = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
        body: JSON.stringify({
          model: 'claude-haiku-4-5-20251001',
          max_tokens: 1200,
          messages: [{ role: 'user', content: `${promptSistema}\n\nCONTRATO:\n${texto.slice(0, 40000)}` }]
        })
      });
      const claudeJson = await claudeResp.json();
      if (!claudeResp.ok) return err(res, claudeJson.error?.message || 'Erro na API Claude');
      respostaTexto = claudeJson.content?.[0]?.text || '{}';

    } else {
      return err(res, 'Formato não suportado. Envie PDF, DOCX ou imagem (JPG, PNG, WEBP, HEIC).');
    }

    const resposta = respostaTexto.trim();

    // Extrai o JSON da resposta
    const jsonMatch = resposta.match(/\{[\s\S]*\}/);
    if (!jsonMatch) return err(res, 'IA não retornou dados estruturados');

    const dados = JSON.parse(jsonMatch[0]);

    // Tenta criar/atualizar lead automaticamente
    let lead_id = null;
    let lead_criado = false;
    if (dados.comprador_nome || dados.comprador_telefone) {
      const tel = dados.comprador_telefone ? dados.comprador_telefone.replace(/\D/g,'') : null;

      // Busca lead existente pelo telefone ou nome
      let leadExistente = null;
      if (tel) leadExistente = db.prepare('SELECT id FROM leads WHERE telefone=?').get(tel);
      if (!leadExistente && dados.comprador_nome) {
        leadExistente = db.prepare('SELECT id FROM leads WHERE nome=? LIMIT 1').get(dados.comprador_nome);
      }

      if (leadExistente) {
        lead_id = leadExistente.id;
        // Atualiza campos vazios do lead existente
        db.prepare(`UPDATE leads SET
          nome = COALESCE(NULLIF(nome,''), ?),
          telefone = COALESCE(NULLIF(telefone,''), ?),
          email = COALESCE(NULLIF(email,''), ?),
          cidade = COALESCE(NULLIF(cidade,''), ?),
          cpf = COALESCE(NULLIF(cpf,''), ?),
          status = CASE WHEN status='novo' THEN 'vendido' ELSE status END,
          atualizado_em = datetime('now')
          WHERE id=?`)
          .run(dados.comprador_nome||null, tel, dados.comprador_email||null,
               dados.comprador_cidade||null, dados.comprador_cpf||null, lead_id);
      } else {
        // Cria novo lead
        const r2 = db.prepare(`INSERT INTO leads
          (nome, telefone, email, cidade, cpf, status, origem, empreendimento_interesse, observacoes)
          VALUES (?,?,?,?,?,'vendido','contrato',?,?)`)
          .run(dados.comprador_nome||null, tel, dados.comprador_email||null,
               dados.comprador_cidade||null, dados.comprador_cpf||null,
               dados.empreendimento||null,
               `Lead criado automaticamente via importação de contrato${dados.observacoes ? ': ' + dados.observacoes : ''}`);
        lead_id = r2.lastInsertRowid;
        lead_criado = true;
      }
    }

    ok(res, { ...dados, lead_id, lead_criado });

  } catch(e) {
    console.error('[extrair-contrato]', e.message);
    err(res, 'Erro ao processar contrato: ' + e.message);
  }
});

// ─── LEITURA DE PLANTA URBANÍSTICA COM IA ────────────────────────────────────

const uploadPlanta = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 30 * 1024 * 1024 }, // 30 MB
  fileFilter: (req, file, cb) => {
    const aceito = ['application/pdf'].concat(IMAGENS_ACEITAS).includes(file.mimetype) ||
      file.originalname.toLowerCase().endsWith('.pdf') ||
      ['.jpg','.jpeg','.png','.webp','.heic','.heif'].some(e => file.originalname.toLowerCase().endsWith(e));
    cb(null, aceito);
  }
});

app.post('/api/empreendimentos/:id/analisar-planta', uploadPlanta.single('planta'), async (req, res) => {
  if (!req.file) return err(res, 'Arquivo não enviado');
  if (!openai)   return err(res, 'Chave OpenAI não configurada no servidor');

  try {
    const mime = req.file.mimetype;
    const nome = req.file.originalname.toLowerCase();
    const ehImagem = IMAGENS_ACEITAS.includes(mime) ||
      ['.jpg','.jpeg','.png','.webp','.heic','.heif'].some(e => nome.endsWith(e));

    const prompt = `Você é um especialista em análise de plantas urbanísticas e loteamentos brasileiros.

Analise este documento e extraia TODOS os lotes/unidades encontrados.

Retorne APENAS um objeto JSON válido com esta estrutura:
{
  "empreendimento": "nome do loteamento/empreendimento se visível, senão null",
  "tipo": "loteamento" ou "predio" — identifique pelo conteúdo,
  "unidades": [
    { "quadra": "número ou letra da quadra (string), null se não houver", "lote": "número ou identificação do lote/apto/unidade (string)", "area_m2": número da área em m² (sem formatação, ex: 300.00), null se não encontrada },
    ...
  ]
}

REGRAS IMPORTANTES:
- Extraia TODOS os lotes, não apenas alguns exemplos
- Se houver uma tabela de áreas/lotes, priorize ela
- Quadra pode ser número (1, 2, 3) ou letra (A, B, C)
- Lote é o identificador da unidade (número, letra ou combinação)
- area_m2 deve ser número decimal (ex: 300.00, não "300,00 m²")
- Se o documento tiver múltiplas páginas/seções, combine todos os lotes
- Para plantas de prédio: quadra = andar, lote = número do apartamento
- Ignore lotes de uso comum, praças, vias (foque em lotes vendáveis)`;

    let completion;
    let fonte = 'visao';

    if (ehImagem) {
      const mimeReal = mime.startsWith('image/') ? mime : 'image/jpeg';
      const b64 = req.file.buffer.toString('base64');
      completion = await openai.chat.completions.create({
        model: 'gpt-4o',
        max_tokens: 4000,
        temperature: 0,
        messages: [{ role: 'user', content: [
          { type: 'text', text: prompt },
          { type: 'image_url', image_url: { url: `data:${mimeReal};base64,${b64}`, detail: 'high' } }
        ]}],
      });
    } else {
      // PDF: tenta extração de texto primeiro
      let texto = '';
      let erroExtracao = null;
      try {
        const parsed = await pdfParse(req.file.buffer);
        texto = parsed.text || '';
      } catch(e) {
        erroExtracao = e.message;
        console.error('[analisar-planta] pdf-parse erro:', e.message);
      }

      const charsUteis = (texto || '').replace(/\s/g, '').length;
      console.log(`[analisar-planta] PDF chars úteis: ${charsUteis}`);

      if (charsUteis >= 20) {
        // Tem texto suficiente — usa GPT-4o com o texto extraído
        fonte = 'texto';
        completion = await openai.chat.completions.create({
          model: 'gpt-4o',
          max_tokens: 16000,   // plantas grandes podem ter centenas de lotes
          temperature: 0,
          messages: [{ role: 'user', content: `${prompt}\n\nCONTEÚDO DO DOCUMENTO:\n${texto.slice(0, 40000)}` }],
        });
      } else {
        // PDF sem texto legível (digitalizado ou vetorial puro) —
        // usa a Files API da OpenAI que aceita PDF nativamente
        try {
          const { toFile } = require('openai');
          const arquivoPdf = await toFile(req.file.buffer, 'planta.pdf', { type: 'application/pdf' });
          const fileUpload = await openai.files.create({ file: arquivoPdf, purpose: 'user_data' });
          fonte = 'visao_pdf';
          completion = await openai.chat.completions.create({
            model: 'gpt-4o',
            max_tokens: 16000,
            temperature: 0,
            messages: [{ role: 'user', content: [
              { type: 'text', text: prompt },
              { type: 'file', file: { file_id: fileUpload.id } }
            ]}],
          });
          // Remove o arquivo após uso para não acumular na conta
          openai.files.del(fileUpload.id).catch(() => {});
        } catch(fileErr) {
          console.error('[analisar-planta] Files API erro:', fileErr.message);
          const motivo = erroExtracao ? ` (erro pdf-parse: ${erroExtracao})` : ` (${charsUteis} chars extraídos)`;
          return err(res, `PDF sem texto legível${motivo}. Exporte uma página da planta como JPG ou PNG e envie a imagem — o sistema usa IA Vision para ler visualmente.`);
        }
      }
    }

    const resposta = completion.choices[0].message.content.trim();

    // Extrai o JSON da resposta (pode vir com markdown ```json ... ```)
    const jsonMatch = resposta.match(/\{[\s\S]*\}/);
    if (!jsonMatch) return err(res, 'IA não retornou dados estruturados. Tente com uma imagem (JPG/PNG) da planta.');

    // Tenta parsear; se truncado, tenta recuperar os itens completos que já vieram
    let dados;
    try {
      dados = JSON.parse(jsonMatch[0]);
    } catch(parseErr) {
      // JSON truncado (max_tokens atingido) — recupera os objetos completos do array
      console.warn('[analisar-planta] JSON truncado, tentando recuperar parcialmente...');
      const parcial = jsonMatch[0];
      // Extrai todos os objetos completos do array "unidades" já recebidos
      const itemsMatch = parcial.match(/\{\s*"quadra"\s*:[\s\S]*?\}/g) ||
                         parcial.match(/\{\s*"lote"\s*:[\s\S]*?\}/g);
      if (!itemsMatch || !itemsMatch.length) {
        return err(res, `Resposta da IA foi cortada e não foi possível recuperar os lotes. A planta tem muitos lotes — tente enviar em partes (ex: só as páginas com a tabela de áreas).`);
      }
      const unidadesRecuperadas = [];
      for (const item of itemsMatch) {
        try { unidadesRecuperadas.push(JSON.parse(item)); } catch(_) {}
      }
      dados = { unidades: unidadesRecuperadas, empreendimento: null, tipo: 'loteamento' };
      console.log(`[analisar-planta] Recuperados ${unidadesRecuperadas.length} lotes do JSON truncado`);
    }

    const unidades = (dados.unidades || []).filter(u => u.lote);

    if (!unidades.length) return err(res, 'Nenhum lote identificado no arquivo. Tente enviar como imagem JPG de melhor qualidade.');

    ok(res, { unidades, empreendimento: dados.empreendimento, tipo: dados.tipo, fonte, total: unidades.length });
  } catch(e) {
    console.error('[analisar-planta]', e.message);
    err(res, 'Erro ao analisar planta: ' + e.message);
  }
});

// Importação em lote de unidades (sem limpar existentes vendidas/reservadas)
app.post('/api/empreendimentos/:id/unidades/importar-lote', (req, res) => {
  const empId = parseInt(req.params.id);
  const { unidades } = req.body;
  if (!Array.isArray(unidades) || !unidades.length) return err(res, 'Lista de unidades vazia');

  const insert = db.prepare(`INSERT INTO unidades (empreendimento_id,quadra,lote,area_m2,preco,status) VALUES (?,?,?,?,?,'disponivel')`);
  let importadas = 0;

  const run = db.transaction(() => {
    for (const u of unidades) {
      if (!u.lote) continue;
      // Verifica se já existe lote+quadra (evita duplicatas)
      const existe = db.prepare(
        'SELECT id FROM unidades WHERE empreendimento_id=? AND lote=? AND (quadra=? OR (quadra IS NULL AND ? IS NULL))'
      ).get(empId, String(u.lote), u.quadra||null, u.quadra||null);
      if (existe) continue;
      insert.run(empId, u.quadra||null, String(u.lote), u.area_m2||null, u.preco||null);
      importadas++;
    }
  });
  run();

  const stats = db.prepare('SELECT COUNT(*) as total, COALESCE(SUM(preco),0) as vgv FROM unidades WHERE empreendimento_id=?').get(empId);
  db.prepare('UPDATE empreendimentos SET num_unidades=?, vgv_estimado=? WHERE id=?').run(stats.total, stats.vgv, empId);

  ok(res, { importadas, total: stats.total });
});

// ─── SETUP TEMPORÁRIO GERMANIA ────────────────────────────────────────────────
app.post('/api/setup-germania-r2x9k3m', autenticar, soAdmin, (req, res) => {
  const { logo_base64, config_reservar, config_ver_tabela, config_visivel, unidades, condicoes_padrao, maps_url, social_url } = req.body;
  const empId = 19;
  const updates = [];
  const params = [];
  if (logo_base64 !== undefined) { updates.push('logo_base64=?'); params.push(logo_base64); }
  if (config_reservar !== undefined) { updates.push('config_reservar=?'); params.push(config_reservar ? 1 : 0); }
  if (config_ver_tabela !== undefined) { updates.push('config_ver_tabela=?'); params.push(config_ver_tabela ? 1 : 0); }
  if (config_visivel !== undefined) { updates.push('config_visivel=?'); params.push(config_visivel ? 1 : 0); }
  if (maps_url !== undefined) { updates.push('maps_url=?'); params.push(maps_url); }
  if (social_url !== undefined) { updates.push('social_url=?'); params.push(social_url); }
  if (condicoes_padrao !== undefined) { updates.push('condicao_pagamento_padrao=?'); params.push(JSON.stringify(condicoes_padrao)); }
  if (updates.length) { params.push(empId); db.prepare(`UPDATE empreendimentos SET ${updates.join(',')} WHERE id=?`).run(...params); }
  let importadas = 0;
  if (Array.isArray(unidades) && unidades.length) {
    const insert = db.prepare(`INSERT INTO unidades (empreendimento_id,quadra,lote,area_m2,preco,status) VALUES (?,?,?,?,?,'disponivel')`);
    db.transaction(() => {
      for (const u of unidades) {
        if (!u.lote) continue;
        const existe = db.prepare('SELECT id FROM unidades WHERE empreendimento_id=? AND lote=? AND (quadra=? OR (quadra IS NULL AND ? IS NULL))').get(empId, String(u.lote), u.quadra||null, u.quadra||null);
        if (existe) continue;
        insert.run(empId, u.quadra||null, String(u.lote), u.area_m2||null, u.preco||null);
        importadas++;
      }
    })();
    const stats = db.prepare('SELECT COUNT(*) as total, COALESCE(SUM(preco),0) as vgv FROM unidades WHERE empreendimento_id=?').get(empId);
    db.prepare('UPDATE empreendimentos SET num_unidades=?, vgv_estimado=? WHERE id=?').run(stats.total, stats.vgv, empId);
  }
  ok(res, { ok: true, updates: updates.length, importadas });
});

// ─── WEBHOOK — CAPTURA DE LEADS DE PORTAIS ────────────────────────────────────

const WEBHOOK_KEY = process.env.WEBHOOK_KEY || process.env.CHAVE_DO_WEBHOOK;
if (!WEBHOOK_KEY) console.warn('[SEGURANÇA] WEBHOOK_KEY não definida — webhook de leads desativado até ser configurada');

app.post('/api/webhook/lead', (req, res) => {
  const key = req.headers['x-webhook-key'] || req.query.key;
  if (!WEBHOOK_KEY || key !== WEBHOOK_KEY) return res.status(401).json({ ok: false, error: 'Chave inválida' });
  const { nome, telefone, email, cidade, mensagem, empreendimento, origem } = req.body;
  if (!nome && !telefone) return err(res, 'Nome ou telefone obrigatório');
  const existe = telefone ? db.prepare('SELECT id FROM leads WHERE telefone=?').get(telefone) : null;
  if (existe) return res.json({ ok: true, data: { id: existe.id, duplicado: true } });
  const r = db.prepare('INSERT INTO leads(nome,telefone,email,cidade,empreendimento_interesse,origem,status,observacoes) VALUES(?,?,?,?,?,?,?,?)').run(
    nome||null, telefone||null, email||null, cidade||null,
    empreendimento||null, origem||'portal', 'novo',
    mensagem ? `Mensagem do portal: ${mensagem}` : null
  );
  ok(res, { id: r.lastInsertRowid });
});

// ─── BACKUP / RESTAURAÇÃO DO BANCO DE DADOS ──────────────────────────────────

const uploadBackup = multer({ storage: multer.memoryStorage(), limits: { fileSize: 200 * 1024 * 1024 } }); // 200 MB para backup

app.get('/api/admin/backup', autenticar, soAdmin, (req, res) => {
  try {
    db.pragma('wal_checkpoint(TRUNCATE)');
    const dbPath = process.env.RAILWAY_VOLUME_MOUNT_PATH
      ? path.join(process.env.RAILWAY_VOLUME_MOUNT_PATH, 'crm.db')
      : path.join(__dirname, 'crm.db');
    const data = fs.readFileSync(dbPath);
    const date = new Date().toISOString().slice(0, 10);
    console.log(`[backup] Download por ${req.usuario.email} | IP: ${req.ip}`);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="crm-backup-${date}.db"`);
    res.send(data);
  } catch (e) {
    console.error('[backup]', e);
    err(res, 'Erro ao gerar backup: ' + e.message);
  }
});

app.post('/api/admin/restaurar', autenticar, soAdmin, uploadBackup.single('backup'), (req, res) => {
  try {
    if (!req.file) return err(res, 'Arquivo não enviado');
    // Valida magic bytes do SQLite
    const magic = req.file.buffer.slice(0, 15).toString('utf8');
    if (!magic.startsWith('SQLite format 3')) {
      return err(res, 'Arquivo inválido — envie apenas um backup .db gerado pelo CRM');
    }
    const dbPath = process.env.RAILWAY_VOLUME_MOUNT_PATH
      ? path.join(process.env.RAILWAY_VOLUME_MOUNT_PATH, 'crm.db')
      : path.join(__dirname, 'crm.db');
    // Salva backup do banco atual antes de substituir
    const bkpPath = dbPath.replace('.db', `-antes-restauracao-${Date.now()}.db`);
    try { fs.copyFileSync(dbPath, bkpPath); } catch(_) {}
    // Substitui o banco e reinicia o processo (Railway reinicia automaticamente)
    fs.writeFileSync(dbPath, req.file.buffer);
    res.json({ ok: true, data: { mensagem: 'Banco restaurado com sucesso! O servidor vai reiniciar em 2 segundos.' } });
    setTimeout(() => process.exit(0), 2000);
  } catch (e) {
    console.error('[restaurar]', e);
    err(res, 'Erro ao restaurar: ' + e.message);
  }
});

// ─── MIGRAÇÃO TIPO_CADASTRO: leads de corretor → pasta ────────────────────────
// GET: preview dos registros que seriam afetados (sem alterar nada)
app.get('/api/admin/migrar-leads-pasta', autenticar, soAdmin, (req, res) => {
  try {
    const afetados = db.prepare(`
      SELECT l.id, l.nome, l.telefone, l.email, l.cpf, l.aniversario,
             l.empreendimento_id, l.empreendimento_interesse,
             l.cidade, l.estado, l.criado_em, l.status, l.pessoa_juridica,
             c.nome AS corretor_nome, e.nome AS emp_nome
      FROM leads l
      LEFT JOIN corretores c ON c.id = l.corretor_id
      LEFT JOIN empreendimentos e ON e.id = l.empreendimento_id
      WHERE l.corretor_id IS NOT NULL
        AND l.tipo_cadastro = 'lead'
        AND l.criado_por_perfil = 'admin'
      ORDER BY e.nome, l.criado_em
    `).all();

    const registros = afetados.map(l => {
      const faltando = [];
      if (!l.email)                           faltando.push('email');
      if (!l.aniversario)                     faltando.push('data_nascimento');
      if (!l.empreendimento_id && !l.empreendimento_interesse) faltando.push('empreendimento');
      if (!l.pessoa_juridica && !l.cpf)       faltando.push('cpf');
      if (!l.cidade)                          faltando.push('cidade');
      if (!l.estado)                          faltando.push('estado');
      return {
        id: l.id,
        nome: l.nome,
        corretor: l.corretor_nome,
        empreendimento: l.emp_nome || l.empreendimento_interesse || '—',
        status: l.status,
        criado_em: l.criado_em,
        campos_faltando: faltando.length ? faltando : 'completo',
      };
    });

    const incompletos = registros.filter(r => Array.isArray(r.campos_faltando));
    ok(res, {
      total: registros.length,
      completos: registros.length - incompletos.length,
      incompletos: incompletos.length,
      registros,
    });
  } catch (e) {
    console.error('[migrar-leads-pasta GET]', e);
    err(res, e.message);
  }
});

// POST: executa a migração (faz backup automático antes)
// POST /api/admin/backfill-comissao-corretor — preenche comissao_corretor nas vendas que estão nulas
app.post('/api/admin/backfill-comissao-corretor', autenticar, soAdmin, (req, res) => {
  const { empreendimento_id } = req.body;
  const empFilter = empreendimento_id ? 'AND v.empreendimento_id=?' : '';
  const params = empreendimento_id ? [empreendimento_id] : [];

  const vendas = db.prepare(`
    SELECT v.id, v.valor_total, v.valor, v.empreendimento_id, e.comissao_corretor_pct
    FROM vendas v
    JOIN empreendimentos e ON e.id = v.empreendimento_id
    WHERE v.status IN ('aprovado','ativo')
      AND v.comissao_corretor_pct IS NULL
      AND e.comissao_corretor_pct IS NOT NULL
      ${empFilter}
  `).all(...params);

  let atualizadas = 0;
  const stmt = db.prepare("UPDATE vendas SET comissao_corretor_pct=?, comissao_corretor_valor=?, comissao_corretor_status=COALESCE(comissao_corretor_status,'pendente') WHERE id=?");
  db.transaction(() => {
    for (const v of vendas) {
      const base = v.valor_total || v.valor || 0;
      const pct = parseFloat(v.comissao_corretor_pct);
      stmt.run(pct, base * pct / 100, v.id);
      atualizadas++;
    }
  })();

  ok(res, { atualizadas, detalhes: vendas.map(v => v.id) });
});

app.post('/api/admin/migrar-leads-pasta', autenticar, soAdmin, (req, res) => {
  try {
    // Backup antes de qualquer alteração
    const dbPath = process.env.RAILWAY_VOLUME_MOUNT_PATH
      ? path.join(process.env.RAILWAY_VOLUME_MOUNT_PATH, 'crm.db')
      : path.join(__dirname, 'crm.db');
    const bkpPath = dbPath.replace('.db', `-antes-migracao-pasta-${Date.now()}.db`);
    db.pragma('wal_checkpoint(TRUNCATE)');
    try { fs.copyFileSync(dbPath, bkpPath); } catch(_) {}

    const r = db.prepare(`
      UPDATE leads
      SET tipo_cadastro = 'pasta', criado_por_perfil = 'corretor'
      WHERE corretor_id IS NOT NULL
        AND tipo_cadastro = 'lead'
        AND criado_por_perfil = 'admin'
    `).run();
    console.log(`[migrar-leads-pasta] ${r.changes} registros convertidos. Backup em ${bkpPath}`);
    ok(res, { convertidos: r.changes, backup: bkpPath });
  } catch (e) {
    console.error('[migrar-leads-pasta POST]', e);
    err(res, e.message);
  }
});

// GET: diagnóstico completo — pastas corrompidas pelo bug (criado por admin/debora, sem venda no kanban)
app.get('/api/admin/diagnostico-pastas-corrompidas', autenticar, soAdmin, (req, res) => {
  try {
    // Corrompidas = tipo_cadastro='pasta' MAS criadas por admin ou debora E sem venda registrada
    // (registros criados por corretor ou com venda legítima no kanban devem permanecer como pasta)
    const corrompidas = db.prepare(`
      SELECT l.id, l.nome, l.telefone, l.origem, l.criado_por_perfil, l.status,
             l.corretor_id, c.nome AS corretor_nome,
             l.empreendimento_id, e.nome AS emp_nome,
             l.atualizado_em, l.criado_em
      FROM leads l
      LEFT JOIN corretores c ON c.id = l.corretor_id
      LEFT JOIN empreendimentos e ON e.id = l.empreendimento_id
      WHERE l.tipo_cadastro = 'pasta'
        AND l.criado_por_perfil IN ('admin','debora')
        AND NOT EXISTS (
          SELECT 1 FROM vendas v WHERE v.lead_id = l.id
        )
      ORDER BY l.atualizado_em DESC
    `).all();

    const legit = db.prepare(`
      SELECT count(*) as qtd FROM leads
      WHERE tipo_cadastro = 'pasta'
        AND criado_por_perfil = 'corretor'
    `).get();

    const comVenda = db.prepare(`
      SELECT count(*) as qtd FROM leads
      WHERE tipo_cadastro = 'pasta'
        AND criado_por_perfil IN ('admin','debora')
        AND EXISTS (SELECT 1 FROM vendas v WHERE v.lead_id = leads.id)
    `).get();

    ok(res, {
      corrompidas: corrompidas.length,
      pastas_legitimas_corretor: legit.qtd,
      pastas_admin_com_venda: comVenda.qtd,
      registros: corrompidas
    });
  } catch (e) {
    console.error('[diagnostico-pastas-corrompidas]', e);
    err(res, e.message);
  }
});

// POST: reverte pastas corrompidas para lead (criado por admin/debora, sem venda)
app.post('/api/admin/corrigir-pastas-corrompidas', autenticar, soAdmin, (req, res) => {
  try {
    const dbPath = process.env.RAILWAY_VOLUME_MOUNT_PATH
      ? path.join(process.env.RAILWAY_VOLUME_MOUNT_PATH, 'crm.db')
      : path.join(__dirname, 'crm.db');
    const bkpPath = dbPath.replace('.db', `-antes-correcao-corrompidas-${Date.now()}.db`);
    db.pragma('wal_checkpoint(TRUNCATE)');
    try { fs.copyFileSync(dbPath, bkpPath); } catch (_) {}

    const r = db.prepare(`
      UPDATE leads
      SET tipo_cadastro = 'lead'
      WHERE tipo_cadastro = 'pasta'
        AND criado_por_perfil IN ('admin','debora')
        AND NOT EXISTS (
          SELECT 1 FROM vendas v WHERE v.lead_id = leads.id
        )
    `).run();
    console.log(`[corrigir-pastas-corrompidas] ${r.changes} registros revertidos para lead. Backup: ${bkpPath}`);
    ok(res, { corrigidos: r.changes, backup: bkpPath });
  } catch (e) {
    console.error('[corrigir-pastas-corrompidas POST]', e);
    err(res, e.message);
  }
});

// GET: diagnóstico — pastas que deveriam ser leads (origem digital / Débora) [legado]
app.get('/api/admin/diagnostico-pastas-debora', autenticar, soAdmin, (req, res) => {
  res.redirect('/api/admin/diagnostico-pastas-corrompidas');
});

// POST: corrige pastas com origem digital — reverte para lead [legado, redireciona para novo]
app.post('/api/admin/corrigir-pastas-debora', autenticar, soAdmin, (req, res) => {
  res.redirect(307, '/api/admin/corrigir-pastas-corrompidas');
});

// Diagnóstico: leads por empreendimento (útil para auditar leads sem empreendimento_id ou com id errado)
app.get('/api/admin/diagnostico-leads-emp', autenticar, soAdmin, (req, res) => {
  const empNome = req.query.nome || '';

  // Empreendimentos cujo nome contém o filtro
  const emps = db.prepare("SELECT id, nome, cliente_id FROM empreendimentos WHERE nome LIKE ?").all(`%${empNome}%`);

  const resultado = emps.map(e => {
    const total      = db.prepare("SELECT COUNT(*) as n FROM leads WHERE empreendimento_id=?").get(e.id).n;
    const semEmp     = db.prepare("SELECT COUNT(*) as n FROM leads WHERE empreendimento_id IS NULL").get().n;
    const porStatus  = db.prepare("SELECT status, COUNT(*) as n FROM leads WHERE empreendimento_id=? GROUP BY status").all(e.id);
    const porTipo    = db.prepare("SELECT tipo_cadastro, COUNT(*) as n FROM leads WHERE empreendimento_id=? GROUP BY tipo_cadastro").all(e.id);
    const porOrigem  = db.prepare("SELECT origem, COUNT(*) as n FROM leads WHERE empreendimento_id=? GROUP BY origem ORDER BY n DESC LIMIT 10").all(e.id);
    return { empreendimento_id: e.id, nome: e.nome, cliente_id: e.cliente_id, total_leads: total, por_status: porStatus, por_tipo: porTipo, por_origem: porOrigem };
  });

  // Leads sem empreendimento_id — agrupados por empreendimento_interesse
  const semEmpTotal = db.prepare("SELECT COUNT(*) as n FROM leads WHERE empreendimento_id IS NULL").get().n;
  const semEmpPorInteresse = db.prepare(`
    SELECT COALESCE(empreendimento_interesse,'(sem interesse)') as interesse, COUNT(*) as n
    FROM leads WHERE empreendimento_id IS NULL
    GROUP BY empreendimento_interesse ORDER BY n DESC LIMIT 30
  `).all();
  const semEmpAmostra = db.prepare("SELECT id, nome, telefone, origem, empreendimento_interesse, criado_em FROM leads WHERE empreendimento_id IS NULL ORDER BY criado_em DESC LIMIT 20").all();

  // Total geral de leads
  const totalGeral = db.prepare("SELECT COUNT(*) as n FROM leads").get().n;

  ok(res, { total_leads_banco: totalGeral, empreendimentos: resultado, leads_sem_empreendimento: { total: semEmpTotal, por_interesse: semEmpPorInteresse, amostra: semEmpAmostra } });
});

// Correção: vincula leads sem empreendimento_id usando empreendimento_interesse como correspondência
// POST /api/admin/corrigir-leads-sem-emp
// Body: { regras: [{ interesse: "Germania", empreendimento_id: 19 }, ...], dry_run: true }
app.post('/api/admin/corrigir-leads-sem-emp', autenticar, soAdmin, (req, res) => {
  const { regras, dry_run } = req.body;
  if (!Array.isArray(regras) || !regras.length) return err(res, 'Forneça regras: [{interesse, empreendimento_id}]');

  const resultados = regras.map(({ interesse, empreendimento_id }) => {
    if (!interesse || !empreendimento_id) return { interesse, erro: 'interesse e empreendimento_id obrigatórios' };
    const emp = db.prepare("SELECT id, nome FROM empreendimentos WHERE id=?").get(parseInt(empreendimento_id));
    if (!emp) return { interesse, erro: `Empreendimento ${empreendimento_id} não encontrado` };

    const afetados = db.prepare(`
      SELECT COUNT(*) as n FROM leads
      WHERE empreendimento_id IS NULL AND empreendimento_interesse LIKE ?
    `).get(`%${interesse}%`).n;

    if (!dry_run) {
      db.prepare(`
        UPDATE leads SET empreendimento_id=?
        WHERE empreendimento_id IS NULL AND empreendimento_interesse LIKE ?
      `).run(emp.id, `%${interesse}%`);
    }

    return { interesse, empreendimento_id: emp.id, empreendimento_nome: emp.nome, leads_afetados: afetados, dry_run: !!dry_run };
  });

  ok(res, { correcoes: resultados });
});

// ─── PLUGGY OPEN FINANCE ──────────────────────────────────────────────────────

const PLUGGY_BASE = 'https://api.pluggy.ai';
let _pluggyApiKey = null;
let _pluggyApiKeyExpiry = 0;

async function getPluggyApiKey() {
  if (_pluggyApiKey && Date.now() < _pluggyApiKeyExpiry) return _pluggyApiKey;
  const clientId     = process.env.PLUGGY_CLIENT_ID;
  const clientSecret = process.env.PLUGGY_CLIENT_SECRET;
  if (!clientId || !clientSecret) throw new Error('PLUGGY_CLIENT_ID e PLUGGY_CLIENT_SECRET não configurados');
  const res  = await fetch(`${PLUGGY_BASE}/auth`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ clientId, clientSecret })
  });
  if (!res.ok) throw new Error(`Pluggy auth falhou: ${res.status}`);
  const data = await res.json();
  _pluggyApiKey = data.apiKey;
  _pluggyApiKeyExpiry = Date.now() + 100 * 60 * 1000; // 100 min (token expira em 2h)
  return _pluggyApiKey;
}

async function pluggyFetch(path, options = {}) {
  const apiKey = await getPluggyApiKey();
  const res = await fetch(`${PLUGGY_BASE}${path}`, {
    ...options,
    headers: { 'X-API-KEY': apiKey, 'Content-Type': 'application/json', ...(options.headers||{}) }
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`Pluggy ${path}: ${res.status} ${text}`);
  }
  return res.json();
}

// Diagnóstico: testa se credenciais estão ok
app.get('/api/pluggy/test', async (req, res) => {
  try {
    const clientId     = process.env.PLUGGY_CLIENT_ID;
    const clientSecret = process.env.PLUGGY_CLIENT_SECRET;
    if (!clientId || !clientSecret) {
      return res.json({ ok: false, error: 'Variáveis PLUGGY_CLIENT_ID e PLUGGY_CLIENT_SECRET não configuradas no Railway' });
    }
    // Força nova autenticação
    _pluggyApiKey = null; _pluggyApiKeyExpiry = 0;
    const apiKey = await getPluggyApiKey();
    res.json({ ok: true, data: { msg: 'Credenciais OK', apiKey: apiKey.slice(0,8) + '...' } });
  } catch(e) {
    res.json({ ok: false, error: e.message });
  }
});

// Debug: verifica transações raw do Pluggy (remover depois)
app.get('/api/pluggy/debug-tx', async (req, res) => {
  try {
    const { accountId } = req.query;
    if (!accountId) return err(res, 'accountId obrigatório');
    // Sem filtro de data — traz tudo
    const raw = await pluggyFetch(`/v2/transactions?accountId=${accountId}&pageSize=20`);
    res.json({ ok: true, data: raw });
  } catch(e) { err(res, e.message); }
});

// Gera token de conexão para o widget
app.get('/api/pluggy/connect-token', async (req, res) => {
  try {
    const { itemId } = req.query;
    const body = itemId ? { itemId } : {};
    const data = await pluggyFetch('/connect_token', {
      method: 'POST',
      body: JSON.stringify(body)
    });
    // Pluggy pode retornar accessToken ou connectToken dependendo da versão
    const token = data.accessToken || data.connectToken || data.token;
    if (!token) throw new Error('Pluggy não retornou token: ' + JSON.stringify(data));
    res.json({ ok: true, data: { accessToken: token } });
  } catch(e) {
    console.error('[pluggy connect-token]', e.message);
    err(res, e.message);
  }
});

// Status de um item específico (para polling após conexão)
app.get('/api/pluggy/items/:itemId/status', async (req, res) => {
  try {
    const { itemId } = req.params;
    // Busca status na Pluggy (fonte da verdade)
    const item = await pluggyFetch(`/items/${itemId}`);
    const status = item.status || 'UNKNOWN';
    // Atualiza status local
    db.prepare(`UPDATE pluggy_items SET status=? WHERE item_id=?`).run(status, itemId);
    res.json({ ok: true, data: { status, itemId, executionStatus: item.executionStatus } });
  } catch(e) {
    // Se falhar na Pluggy, retorna status local
    const local = db.prepare(`SELECT status FROM pluggy_items WHERE item_id=?`).get(itemId);
    res.json({ ok: true, data: { status: local?.status || 'UNKNOWN', source: 'cache' } });
  }
});

// Lista items (conexões bancárias) salvos
app.get('/api/pluggy/items', (req, res) => {
  try {
    const items = db.prepare('SELECT * FROM pluggy_items ORDER BY criado_em DESC').all();
    // Para cada item, busca contas associadas
    const result = items.map(item => {
      const contas = db.prepare('SELECT * FROM pluggy_contas WHERE item_id=?').all(item.item_id);
      return { ...item, contas };
    });
    res.json({ ok: true, data: result });
  } catch(e) { err(res, e.message); }
});

// Salva item após conexão bem-sucedida no widget
app.post('/api/pluggy/items', async (req, res) => {
  try {
    const { itemId } = req.body;
    if (!itemId) return err(res, 'itemId obrigatório');

    // Busca detalhes do item
    const item = await pluggyFetch(`/items/${itemId}`);
    const nomeBanco = item.connector?.name || item.connector?.institutionUrl || `Banco #${itemId.slice(0,8)}`;
    const status = item.status || 'UPDATING';

    // Salva imediatamente (sem esperar sync)
    db.prepare(`INSERT OR REPLACE INTO pluggy_items (item_id, nome_banco, connector_id, status, ultimo_sync)
      VALUES (?,?,?,?,CURRENT_TIMESTAMP)`)
      .run(itemId, nomeBanco, item.connector?.id || null, status);

    // Se já está UPDATED, sincroniza em background (não bloqueia resposta)
    if (status === 'UPDATED') {
      _pluggySyncItem(itemId).catch(e => console.error('[pluggy bg sync]', e.message));
    }
    // Se UPDATING, o frontend vai fazer polling via /items/:id/status e chamar /sync quando pronto

    res.json({ ok: true, data: { itemId, nomeBanco, status } });
  } catch(e) {
    console.error('[pluggy items POST]', e.message);
    err(res, e.message);
  }
});

// Remove uma conexão bancária
app.delete('/api/pluggy/items/:itemId', async (req, res) => {
  try {
    const { itemId } = req.params;
    // Tenta deletar na Pluggy (best-effort)
    try { await pluggyFetch(`/items/${itemId}`, { method: 'DELETE' }); } catch(_) {}
    db.prepare('DELETE FROM pluggy_transacoes WHERE account_id IN (SELECT account_id FROM pluggy_contas WHERE item_id=?)').run(itemId);
    db.prepare('DELETE FROM pluggy_contas WHERE item_id=?').run(itemId);
    db.prepare('DELETE FROM pluggy_items WHERE item_id=?').run(itemId);
    res.json({ ok: true });
  } catch(e) { err(res, e.message); }
});

// Sincroniza saldos e transações de todos os items (ou de um específico)
app.post('/api/pluggy/sync', async (req, res) => {
  try {
    const { itemId } = req.body;
    const items = itemId
      ? [{ item_id: itemId }]
      : db.prepare('SELECT item_id FROM pluggy_items').all();
    const resultados = [];
    for (const item of items) {
      try {
        const r = await _pluggySyncItem(item.item_id);
        resultados.push({ itemId: item.item_id, ok: true, ...r });
      } catch(e) {
        resultados.push({ itemId: item.item_id, ok: false, error: e.message });
      }
    }
    res.json({ ok: true, data: resultados });
  } catch(e) { err(res, e.message); }
});

// Extrai dados de parcelamento da descrição quando não vem na API
function _extrairParcela(desc) {
  if (!desc) return null;
  // Formatos: "3/12", "03 DE 12", "PARC 3/12", "PARCELA 3 DE 12"
  const m = desc.match(/\b0?(\d{1,2})\s*(?:\/|DE)\s*0?(\d{1,2})\b/i);
  if (m) {
    const atual = parseInt(m[1]);
    const total = parseInt(m[2]);
    if (atual >= 1 && total >= 2 && atual <= total && total <= 72) {
      return { atual, total };
    }
  }
  return null;
}

async function _pluggySyncItem(itemId) {
  const hoje = new Date().toISOString().slice(0,10);
  const de90  = new Date(Date.now() - 90*24*3600*1000).toISOString().slice(0,10);
  const de365 = new Date(Date.now() - 365*24*3600*1000).toISOString().slice(0,10);

  const accountsResp = await pluggyFetch(`/accounts?itemId=${itemId}`);
  const accounts = accountsResp.results || accountsResp.accounts || [];
  let totalTxs = 0;

  for (const acc of accounts) {
    const isCartao = acc.type === 'CREDIT';
    const creditData = acc.creditData || {};

    db.prepare(`INSERT OR REPLACE INTO pluggy_contas
      (item_id, account_id, nome, tipo, subtipo, numero, saldo, saldo_bloqueado, moeda,
       limite_credito, fatura_atual, vencimento_fatura, fechamento_fatura, atualizado_em)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)`)
      .run(itemId, acc.id, acc.name, acc.type, acc.subtype || null, acc.number || null,
        acc.balance || 0,
        (acc.balances?.blocked) || 0,
        acc.currencyCode || 'BRL',
        creditData.creditLimit || acc.creditLimit || 0,
        creditData.balanceCloseDate ? (acc.balance || 0) : 0,
        creditData.balanceCloseDate || null,
        creditData.balanceDueDate || null);

    try {
      // Busca transações via API v2 com cursor pagination
      const from = isCartao ? de365 : de90;
      let txs = [];
      let cursor = null;
      do {
        const qs = new URLSearchParams({ accountId: acc.id, pageSize: '500', from, to: hoje });
        if (cursor) qs.set('cursor', cursor);
        const txResp = await pluggyFetch(`/v2/transactions?${qs}`);
        txs = txs.concat(txResp.results || []);
        cursor = txResp.nextCursor || null;
      } while (cursor);
      totalTxs += txs.length;

      const insert = db.prepare(`
        INSERT OR IGNORE INTO pluggy_transacoes
          (transaction_id, account_id, descricao, descricao_raw, valor, data, tipo, categoria,
           parcela_atual, parcela_total, parcela_valor, merchant)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`);

      const updateParcela = db.prepare(`
        UPDATE pluggy_transacoes SET parcela_atual=?, parcela_total=?, parcela_valor=?
        WHERE transaction_id=? AND parcela_atual IS NULL`);

      const txBatch = db.transaction(list => {
        for (const t of list) {
          const desc = t.description || t.descriptionRaw || '';
          const rawDesc = t.descriptionRaw || null;
          const valor = Math.abs(t.amount || 0);
          const tipo = t.type || (t.amount < 0 ? 'DEBIT' : 'CREDIT');
          const data = (t.date || t.transactionDate || '').slice(0, 10);
          const cat = t.category || null;
          const merchant = t.merchant?.name || t.merchantName || null;

          // Metadados de parcelamento da API (mais preciso que regex)
          const ccMeta = t.creditCardMetadata || {};
          let parcAtual = ccMeta.installmentNumber || null;
          let parcTotal = ccMeta.totalInstallments || null;
          let parcValor = ccMeta.installmentValue || (parcTotal ? valor : null);

          // Fallback: extrai da descrição
          if (!parcAtual || !parcTotal) {
            const ext = _extrairParcela(desc);
            if (ext) { parcAtual = ext.atual; parcTotal = ext.total; parcValor = valor; }
          }

          insert.run(t.id, acc.id, desc, rawDesc, valor, data, tipo, cat,
            parcAtual, parcTotal, parcValor, merchant);

          // Atualiza parcelas se já existia sem esse dado
          if (parcAtual && parcTotal) {
            updateParcela.run(parcAtual, parcTotal, parcValor, t.id);
          }
        }
      });
      txBatch(txs);
    } catch(e) {
      console.error(`[pluggy sync tx] account ${acc.id}:`, e.message);
    }
  }

  db.prepare(`UPDATE pluggy_items SET status='UPDATED', ultimo_sync=CURRENT_TIMESTAMP WHERE item_id=?`).run(itemId);
  return { contas: accounts.length, transacoes: totalTxs };
}

// Lista contas com saldo
app.get('/api/pluggy/contas', (req, res) => {
  try {
    const contas = db.prepare(`
      SELECT c.*, i.nome_banco, i.status as item_status
      FROM pluggy_contas c JOIN pluggy_items i ON c.item_id=i.item_id
      ORDER BY i.nome_banco, c.nome`).all();
    res.json({ ok: true, data: contas });
  } catch(e) { err(res, e.message); }
});

// Transações de uma conta
app.get('/api/pluggy/transacoes', (req, res) => {
  try {
    const { accountId, mes } = req.query;
    let rows;
    if (accountId && mes) {
      rows = db.prepare(`SELECT * FROM pluggy_transacoes WHERE account_id=? AND strftime('%Y-%m',data)=? ORDER BY data DESC`).all(accountId, mes);
    } else if (accountId) {
      rows = db.prepare(`SELECT * FROM pluggy_transacoes WHERE account_id=? ORDER BY data DESC LIMIT 150`).all(accountId);
    } else if (mes) {
      rows = db.prepare(`SELECT t.*, c.nome as conta_nome, i.nome_banco FROM pluggy_transacoes t
        JOIN pluggy_contas c ON t.account_id=c.account_id
        JOIN pluggy_items i ON c.item_id=i.item_id
        WHERE strftime('%Y-%m',t.data)=? ORDER BY t.data DESC`).all(mes);
    } else {
      rows = db.prepare(`SELECT t.*, c.nome as conta_nome, i.nome_banco FROM pluggy_transacoes t
        JOIN pluggy_contas c ON t.account_id=c.account_id
        JOIN pluggy_items i ON c.item_id=i.item_id
        ORDER BY t.data DESC LIMIT 200`).all();
    }
    res.json({ ok: true, data: rows });
  } catch(e) { err(res, e.message); }
});

// Importa transações selecionadas para Gestão Pessoal
app.post('/api/pluggy/importar', (req, res) => {
  try {
    const { transacoes } = req.body; // [{ transaction_id, tipo, categoria, descricao, valor, data }]
    if (!Array.isArray(transacoes) || !transacoes.length) return err(res, 'Nenhuma transação enviada');
    let importadas = 0, erros = 0;
    const insertRec = db.prepare(`INSERT OR IGNORE INTO pessoal_receitas (descricao,categoria,valor,data,observacoes) VALUES (?,?,?,?,?)`);
    const insertDesp = db.prepare(`INSERT OR IGNORE INTO pessoal_despesas (descricao,categoria,valor,data,observacoes) VALUES (?,?,?,?,?)`);
    const markImportada = db.prepare(`UPDATE pluggy_transacoes SET importada=1 WHERE transaction_id=?`);
    const importAll = db.transaction(list => {
      for (const t of list) {
        try {
          if (t.tipo === 'CREDIT') {
            insertRec.run(t.descricao, t.categoria||'outros', t.valor, t.data, 'Importado do Pluggy');
          } else {
            insertDesp.run(t.descricao, _mapPluggyCategoria(t.categoria), t.valor, t.data, 'Importado do Pluggy');
          }
          markImportada.run(t.transaction_id);
          importadas++;
        } catch(_) { erros++; }
      }
    });
    importAll(transacoes);
    res.json({ ok: true, data: { importadas, erros } });
  } catch(e) { err(res, e.message); }
});

function _mapPluggyCategoria(cat) {
  if (!cat) return 'outros';
  const c = cat.toLowerCase();
  if (c.includes('alimenta') || c.includes('restaur') || c.includes('mercado')) return 'alimentacao';
  if (c.includes('transporte') || c.includes('uber') || c.includes('combustiv') || c.includes('posto')) return 'transporte';
  if (c.includes('moradia') || c.includes('aluguel') || c.includes('condominio') || c.includes('agua') || c.includes('luz') || c.includes('energia')) return 'moradia';
  if (c.includes('saude') || c.includes('farmac') || c.includes('medico') || c.includes('hospital')) return 'saude';
  if (c.includes('educa') || c.includes('escola') || c.includes('curso') || c.includes('livro')) return 'educacao';
  if (c.includes('lazer') || c.includes('entret') || c.includes('cinema') || c.includes('viagem') || c.includes('hotel')) return 'lazer';
  if (c.includes('invest') || c.includes('poupan') || c.includes('cdb') || c.includes('fundo')) return 'investimentos';
  if (c.includes('imposto') || c.includes('tributo') || c.includes('taxa')) return 'imposto';
  return 'outros';
}

// ── Importação de CSV bancário ────────────────────────────────────────────────
const CSV_VIRTUAL_ITEM_ID    = 'csv-import';
const CSV_VIRTUAL_ACCOUNT_ID = 'csv-cartao';

function _garantirContaCSV() {
  db.prepare(`INSERT OR IGNORE INTO pluggy_items(item_id, nome_banco, connector_id, status)
    VALUES(?,?,?,?)`).run(CSV_VIRTUAL_ITEM_ID, 'Importação CSV', 0, 'UPDATED');
  db.prepare(`INSERT OR IGNORE INTO pluggy_contas
    (item_id, account_id, nome, tipo, subtipo, saldo, moeda, atualizado_em)
    VALUES(?,?,?,?,?,?,?,CURRENT_TIMESTAMP)`)
    .run(CSV_VIRTUAL_ITEM_ID, CSV_VIRTUAL_ACCOUNT_ID, 'Cartão (CSV)', 'CREDIT', 'CREDIT_CARD', 0, 'BRL');
}

function _parseCsvLinhas(texto) {
  // Detecta separador: ponto-e-vírgula ou vírgula
  const sep = texto.split('\n')[0].includes(';') ? ';' : ',';
  return texto.trim().split('\n').map(l => {
    // Trata campos entre aspas com separadores dentro
    const cols = [];
    let cur = '', inQ = false;
    for (let i = 0; i < l.length; i++) {
      const c = l[i];
      if (c === '"') { inQ = !inQ; continue; }
      if (c === sep && !inQ) { cols.push(cur.trim()); cur = ''; continue; }
      cur += c;
    }
    cols.push(cur.trim());
    return cols;
  });
}

function _parseDateBR(s) {
  // DD/MM/YYYY → YYYY-MM-DD
  if (!s) return null;
  const m = s.match(/^(\d{2})\/(\d{2})\/(\d{4})/);
  if (m) return `${m[3]}-${m[2]}-${m[1]}`;
  // YYYY-MM-DD já está certo
  if (/^\d{4}-\d{2}-\d{2}/.test(s)) return s.slice(0,10);
  return null;
}

function _detectarFormato(header) {
  const h = header.toLowerCase();
  if (h.includes('date') && h.includes('title') && h.includes('amount'))    return 'nubank-credito';
  if (h.includes('data') && h.includes('valor') && h.includes('descri'))    return 'nubank-debito';
  if (h.includes('historico') || h.includes('histórico'))                    return 'itau';
  return 'generico';
}

app.post('/api/pluggy/importar-csv', upload.single('arquivo'), async (req, res) => {
  try {
    const csvText = req.file
      ? req.file.buffer.toString('utf8').replace(/\r/g,'')
      : (req.body.csvContent||'').replace(/\r/g,'');
    if (!csvText || csvText.trim().length < 10) return err(res, 'CSV vazio ou não enviado');

    const linhas = _parseCsvLinhas(csvText);
    if (linhas.length < 2) return err(res, 'CSV sem dados (mínimo cabeçalho + 1 linha)');

    const header = linhas[0].map(h => h.toLowerCase().trim());
    const formato = req.body.formato || _detectarFormato(linhas[0].join(','));

    _garantirContaCSV();

    const accountId = req.body.accountId || CSV_VIRTUAL_ACCOUNT_ID;
    const insert = db.prepare(`
      INSERT OR IGNORE INTO pluggy_transacoes
        (transaction_id, account_id, descricao, descricao_raw, valor, data, tipo, categoria, merchant)
      VALUES (?,?,?,?,?,?,?,?,?)`);

    let importadas = 0, ignoradas = 0;
    const txs = [];

    for (let i = 1; i < linhas.length; i++) {
      const cols = linhas[i];
      if (!cols || cols.every(c => !c)) continue;
      try {
        let data, desc, valor, tipo, cat, merchant;

        if (formato === 'nubank-credito') {
          // date,category,title,amount
          const iDate   = header.indexOf('date');
          const iCat    = header.indexOf('category');
          const iTitle  = header.indexOf('title');
          const iAmt    = header.indexOf('amount');
          if (iDate<0||iAmt<0) { ignoradas++; continue; }
          data  = cols[iDate]?.slice(0,10);
          cat   = cols[iCat] || 'Outros';
          desc  = cols[iTitle] || cat;
          valor = parseFloat((cols[iAmt]||'0').replace(',','.'));
          if (isNaN(valor)||valor===0) { ignoradas++; continue; }
          tipo  = valor < 0 ? 'CREDIT' : 'DEBIT'; // crédito no extrato = pagamento
          valor = Math.abs(valor);
          merchant = desc;

        } else if (formato === 'nubank-debito') {
          // Data,Valor,Identificador,Descrição
          const iData  = header.findIndex(h=>h.includes('data'));
          const iValor = header.findIndex(h=>h.includes('valor'));
          const iDesc  = header.findIndex(h=>h.includes('descri'));
          if (iData<0||iValor<0) { ignoradas++; continue; }
          data  = _parseDateBR(cols[iData]);
          desc  = cols[iDesc] || 'Lançamento';
          valor = parseFloat((cols[iValor]||'0').replace(',','.'));
          if (isNaN(valor)||valor===0) { ignoradas++; continue; }
          tipo  = valor < 0 ? 'DEBIT' : 'CREDIT';
          valor = Math.abs(valor);
          cat   = _mapPluggyCategoria(desc);
          merchant = desc;

        } else if (formato === 'itau') {
          // Data;Histórico;Docto.;Crédito;Débito;Saldo
          const iData  = header.findIndex(h=>h.includes('data'));
          const iHist  = header.findIndex(h=>h.includes('hist'));
          const iCred  = header.findIndex(h=>h.includes('cr'));
          const iDeb   = header.findIndex(h=>h.includes('d'));
          if (iData<0) { ignoradas++; continue; }
          data  = _parseDateBR(cols[iData]);
          desc  = cols[iHist] || 'Lançamento';
          const cred = parseFloat((cols[iCred]||'0').replace('.','').replace(',','.')) || 0;
          const deb  = parseFloat((cols[iDeb] ||'0').replace('.','').replace(',','.')) || 0;
          if (cred===0&&deb===0) { ignoradas++; continue; }
          tipo  = deb > 0 ? 'DEBIT' : 'CREDIT';
          valor = deb > 0 ? deb : cred;
          cat   = _mapPluggyCategoria(desc);
          merchant = desc;

        } else {
          // Genérico: tenta achar colunas por nome
          const iData  = header.findIndex(h=>h.includes('data')||h.includes('date'));
          const iValor = header.findIndex(h=>h.includes('valor')||h.includes('amount')||h.includes('vl'));
          const iDesc  = header.findIndex(h=>h.includes('descri')||h.includes('hist')||h.includes('title')||h.includes('memo'));
          if (iData<0||iValor<0) { ignoradas++; continue; }
          data  = _parseDateBR(cols[iData]) || cols[iData]?.slice(0,10);
          desc  = cols[iDesc] || 'Lançamento';
          valor = parseFloat((cols[iValor]||'0').replace(/\./g,'').replace(',','.'));
          if (isNaN(valor)||valor===0) { ignoradas++; continue; }
          tipo  = valor < 0 ? 'DEBIT' : 'CREDIT';
          valor = Math.abs(valor);
          cat   = _mapPluggyCategoria(desc);
          merchant = desc;
        }

        if (!data||!valor) { ignoradas++; continue; }
        // ID estável: hash da linha
        const txId = `csv-${accountId}-${data}-${desc.slice(0,20)}-${valor}`.replace(/\s/g,'-');
        txs.push([txId, accountId, desc, desc, valor, data, tipo, _mapPluggyCategoria(cat||desc), merchant]);
      } catch(_) { ignoradas++; }
    }

    const batch = db.transaction(list => {
      for (const t of list) {
        const r = insert.run(...t);
        if (r.changes > 0) importadas++;
        else ignoradas++;
      }
    });
    batch(txs);

    res.json({ ok: true, data: { importadas, ignoradas, formato, total: linhas.length - 1 } });
  } catch(e) { err(res, e.message); }
});

// ── Análise IA da fatura do cartão ───────────────────────────────────────────
app.post('/api/pluggy/analisar-fatura', async (req, res) => {
  try {
    if (!openai) return err(res, 'OpenAI não configurado');
    const { accountId, mes } = req.body;
    if (!accountId || !mes) return err(res, 'accountId e mes obrigatórios');

    // Verifica cache (validade: 6h)
    const cached = db.prepare(`SELECT analise_json, atualizado_em FROM pluggy_analise_cache WHERE mes=? AND account_id=?`).get(mes, accountId);
    if (cached) {
      const ageMs = Date.now() - new Date(cached.atualizado_em).getTime();
      if (ageMs < 6 * 3600 * 1000) {
        return res.json({ ok: true, data: JSON.parse(cached.analise_json), cache: true });
      }
    }

    const txs = db.prepare(`
      SELECT descricao, valor, data, tipo, categoria, merchant, parcela_atual, parcela_total
      FROM pluggy_transacoes
      WHERE account_id=? AND strftime('%Y-%m',data)=? AND tipo='DEBIT'
      ORDER BY valor DESC LIMIT 200`).all(accountId, mes);

    if (!txs.length) return err(res, 'Nenhuma transação neste mês para analisar');

    const conta = db.prepare(`SELECT nome, nome_banco FROM pluggy_contas c JOIN pluggy_items i ON c.item_id=i.item_id WHERE account_id=?`).get(accountId);

    const prompt = `Você é um consultor financeiro pessoal. Analise as despesas do cartão de crédito "${conta?.nome || 'Cartão'}" (${conta?.nome_banco || ''}) referentes ao mês ${mes}.

TRANSAÇÕES (débitos):
${txs.map(t => `- ${t.data} | ${t.descricao}${t.merchant&&t.merchant!==t.descricao?` (${t.merchant})`:''}${t.parcela_atual?` [${t.parcela_atual}/${t.parcela_total}]`:''} | R$ ${t.valor.toFixed(2)} | Cat: ${t.categoria||'?'}`).join('\n')}

Responda em JSON válido com exatamente esta estrutura:
{
  "total_mes": <número>,
  "categorias": [{"nome":"<categoria>","total":<número>,"percentual":<número>,"transacoes":<count>,"cor":"<hex>"}],
  "insights": ["<frase curta de insight>"],
  "alertas": ["<frase de alerta se houver gastos excessivos>"],
  "recomendacoes": ["<recomendação prática>"],
  "resumo": "<parágrafo resumindo o perfil de gastos do mês>",
  "score_financeiro": <0-100>,
  "score_comentario": "<explicação do score>"
}

Use categorias em português: Alimentação, Transporte, Moradia, Saúde, Educação, Lazer & Entretenimento, Compras, Assinaturas, Viagem, Parcelas, Outros.
Cores sugeridas: use tons vibrantes distintos. Seja direto e útil. Identifique padrões, gastos recorrentes, parcelas.`;

    const completion = await openai.chat.completions.create({
      model: 'gpt-4o', max_tokens: 2000, temperature: 0.3,
      response_format: { type: 'json_object' },
      messages: [{ role: 'user', content: prompt }]
    });

    const analise = JSON.parse(completion.choices[0].message.content);
    db.prepare(`INSERT OR REPLACE INTO pluggy_analise_cache (mes, account_id, analise_json, atualizado_em) VALUES (?,?,?,CURRENT_TIMESTAMP)`)
      .run(mes, accountId, JSON.stringify(analise));
    res.json({ ok: true, data: analise });
  } catch(e) {
    console.error('[analisar-fatura]', e.message);
    err(res, e.message);
  }
});

// ── Parcelas em aberto e projeção futura ─────────────────────────────────────
app.get('/api/pluggy/parcelas', (req, res) => {
  try {
    const { accountId } = req.query;
    // Busca transações parceladas mais recentes de cada grupo (mesma descrição base)
    // Agrupa por "prefixo da descrição sem o número da parcela"
    const cond = accountId ? `AND account_id=?` : '';
    const args = accountId ? [accountId] : [];

    const txs = db.prepare(`
      SELECT transaction_id, account_id, descricao, merchant, valor, data,
             parcela_atual, parcela_total, parcela_valor
      FROM pluggy_transacoes
      WHERE parcela_total IS NOT NULL AND parcela_atual IS NOT NULL
      ${cond}
      ORDER BY data DESC`).all(...args);

    // Para cada série de parcelas, identifica o estado mais atual
    const series = {};
    for (const t of txs) {
      // Chave: remove número de parcela da descrição para agrupar
      const base = (t.descricao || '').replace(/\b\d{1,2}\/\d{2}\b/g, '').replace(/\s+/g, ' ').trim();
      const key = `${t.account_id}::${base}::${t.parcela_total}`;
      if (!series[key] || t.parcela_atual > series[key].parcela_atual) {
        series[key] = t;
      }
    }

    const hoje = new Date();
    const parcelas = Object.values(series).map(t => {
      const restantes = t.parcela_total - t.parcela_atual;
      const valorRestante = restantes * (t.parcela_valor || t.valor);
      // Estima próximas datas (mensalmente a partir da data da última parcela registrada)
      const proximasDatas = [];
      for (let i = 1; i <= Math.min(restantes, 12); i++) {
        const d = new Date(t.data);
        d.setMonth(d.getMonth() + i);
        proximasDatas.push(d.toISOString().slice(0, 7)); // YYYY-MM
      }
      return {
        descricao: t.merchant || t.descricao,
        parcela_atual: t.parcela_atual,
        parcela_total: t.parcela_total,
        parcela_valor: t.parcela_valor || t.valor,
        restantes,
        valor_restante: valorRestante,
        ultima_data: t.data,
        proximas_faturas: proximasDatas,
        account_id: t.account_id
      };
    }).filter(p => p.restantes > 0).sort((a, b) => b.valor_restante - a.valor_restante);

    res.json({ ok: true, data: parcelas });
  } catch(e) { err(res, e.message); }
});

// ── Fluxo de caixa futuro (6 meses) ─────────────────────────────────────────
app.get('/api/pluggy/fluxo-futuro', (req, res) => {
  try {
    const hoje = new Date();

    // Monta 6 meses futuros (mês atual + 5)
    const meses = Array.from({ length: 6 }, (_, i) => {
      const d = new Date(hoje.getFullYear(), hoje.getMonth() + i, 1);
      return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
    });

    // Receitas recorrentes (pessoal_receitas)
    const receitasRec = db.prepare(`SELECT SUM(valor) as total FROM pessoal_receitas WHERE recorrente=1`).get()?.total || 0;

    // Despesas recorrentes (pessoal_despesas)
    const despesasRec = db.prepare(`SELECT SUM(valor) as total FROM pessoal_despesas WHERE recorrente=1`).get()?.total || 0;

    // Média mensal de gastos no cartão de crédito (últimos 3 meses, excluindo parcelas)
    const mediaCartao = (() => {
      const result = db.prepare(`
        SELECT AVG(total) as media FROM (
          SELECT strftime('%Y-%m',data) as mes, SUM(valor) as total
          FROM pluggy_transacoes
          WHERE tipo='DEBIT' AND parcela_atual IS NULL
            AND strftime('%Y-%m',data) < ?
          GROUP BY mes ORDER BY mes DESC LIMIT 3
        )`).get(meses[0]);
      return result?.media || 0;
    })();

    // Parcelas projetadas por mês
    const parcelasQuery = db.prepare(`
      SELECT t.account_id, t.descricao, t.parcela_atual, t.parcela_total, t.parcela_valor, t.valor, t.data
      FROM pluggy_transacoes t
      WHERE t.parcela_total IS NOT NULL AND t.parcela_atual IS NOT NULL
      ORDER BY t.data DESC`).all();

    // Agrega parcelas mais recentes por série
    const series = {};
    for (const t of parcelasQuery) {
      const base = (t.descricao || '').replace(/\b\d{1,2}\/\d{2}\b/g, '').trim();
      const key = `${t.account_id}::${base}::${t.parcela_total}`;
      if (!series[key] || t.parcela_atual > series[key].parcela_atual) series[key] = t;
    }

    // Projeta parcelas para cada mês futuro
    const parcelasPorMes = {};
    for (const mes of meses) parcelasPorMes[mes] = 0;
    for (const t of Object.values(series)) {
      const restantes = t.parcela_total - t.parcela_atual;
      const valorParc = t.parcela_valor || t.valor;
      for (let i = 1; i <= Math.min(restantes, 6); i++) {
        const d = new Date(t.data);
        d.setMonth(d.getMonth() + i);
        const m = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
        if (parcelasPorMes[m] !== undefined) parcelasPorMes[m] += valorParc;
      }
    }

    // Receitas previstas (financeiro_entradas com data_prevista nos próximos 6 meses)
    const entradasPrevistas = db.prepare(`
      SELECT strftime('%Y-%m',data_prevista) as mes, SUM(valor) as total
      FROM financeiro_entradas
      WHERE status='pendente' AND data_prevista BETWEEN ? AND ?
      GROUP BY mes`).all(meses[0] + '-01', meses[5] + '-31');
    const entradasMap = {};
    entradasPrevistas.forEach(e => { entradasMap[e.mes] = (entradasMap[e.mes] || 0) + e.total; });

    // Monta fluxo mês a mês
    let saldoAcumulado = 0;
    const fluxo = meses.map((mes, idx) => {
      const receita = receitasRec + (entradasMap[mes] || 0);
      const despesaFixa = despesasRec;
      const parcelamento = parcelasPorMes[mes] || 0;
      const cartaoVariavel = idx === 0 ? mediaCartao * 0.8 : mediaCartao; // mês atual já parcialmente executado
      const totalSaida = despesaFixa + parcelamento + cartaoVariavel;
      const saldo = receita - totalSaida;
      saldoAcumulado += saldo;
      return {
        mes,
        receita: Math.round(receita * 100) / 100,
        despesa_fixa: Math.round(despesaFixa * 100) / 100,
        parcelamento: Math.round(parcelamento * 100) / 100,
        cartao_variavel: Math.round(cartaoVariavel * 100) / 100,
        total_saida: Math.round(totalSaida * 100) / 100,
        saldo_mes: Math.round(saldo * 100) / 100,
        saldo_acumulado: Math.round(saldoAcumulado * 100) / 100
      };
    });

    res.json({ ok: true, data: { fluxo, mediaCartao: Math.round(mediaCartao * 100) / 100, receitasRec, despesasRec } });
  } catch(e) {
    console.error('[fluxo-futuro]', e.message);
    err(res, e.message);
  }
});

// Resumo por categoria do cartão (para gráficos)
app.get('/api/pluggy/categorias', (req, res) => {
  try {
    const { accountId, mes } = req.query;
    if (!accountId || !mes) return err(res, 'accountId e mes obrigatórios');
    const cats = db.prepare(`
      SELECT COALESCE(categoria,'Outros') as categoria, SUM(valor) as total, COUNT(*) as qtd
      FROM pluggy_transacoes
      WHERE account_id=? AND strftime('%Y-%m',data)=? AND tipo='DEBIT'
      GROUP BY categoria ORDER BY total DESC`).all(accountId, mes);
    const tendencia = db.prepare(`
      SELECT strftime('%Y-%m',data) as mes, SUM(valor) as total
      FROM pluggy_transacoes
      WHERE account_id=? AND tipo='DEBIT'
      GROUP BY mes ORDER BY mes DESC LIMIT 6`).all(accountId);
    res.json({ ok: true, data: { categorias: cats, tendencia: tendencia.reverse() } });
  } catch(e) { err(res, e.message); }
});

// Webhook Pluggy — notificações automáticas de sincronização
app.post('/api/pluggy/webhook', async (req, res) => {
  try {
    const { event, itemId } = req.body || {};
    console.log('[Pluggy Webhook]', event, itemId, JSON.stringify(req.body).slice(0, 200));

    // Eventos que indicam que o item terminou de sincronizar
    const syncEvents = ['item/updated', 'transactions/created', 'transactions/updated'];
    if (syncEvents.includes(event) && itemId) {
      // Verificar se temos esse item na base
      const item = db.prepare('SELECT * FROM pluggy_items WHERE item_id=?').get(itemId);
      if (item) {
        // Atualizar status para UPDATED e disparar sync em background
        db.prepare('UPDATE pluggy_items SET status=? WHERE item_id=?').run('UPDATED', itemId);
        // Sync assíncrono (não bloqueia resposta ao Pluggy)
        _pluggySyncItem(itemId).then(() => {
          console.log('[Pluggy Webhook] Sync concluído para item', itemId);
        }).catch(e => {
          console.error('[Pluggy Webhook] Erro no sync:', e.message);
        });
      }
    }
    // Pluggy espera 200 rápido
    res.json({ ok: true });
  } catch(e) {
    console.error('[Pluggy Webhook]', e.message);
    res.json({ ok: true }); // sempre 200 pro Pluggy
  }
});

// ─── RECONCILIAÇÃO PLUGGY ↔ FINANCEIRO ───────────────────────────────────────

// Retorna sugestões de match entre transações bancárias e entradas pendentes
app.get('/api/pluggy/sugestoes-reconciliacao', (req, res) => {
  try {
    const entradas = db.prepare(`
      SELECT fe.*, e.nome as empreendimento_nome
      FROM financeiro_entradas fe
      LEFT JOIN empreendimentos e ON e.id=fe.empreendimento_id
      WHERE fe.status='pendente' AND fe.pluggy_transaction_id IS NULL
      ORDER BY fe.data_prevista ASC
    `).all();

    const transacoes = db.prepare(`
      SELECT t.*, c.nome as conta_nome, i.nome_banco
      FROM pluggy_transacoes t
      JOIN pluggy_contas c ON c.account_id=t.account_id
      JOIN pluggy_items i ON i.item_id=c.item_id
      WHERE t.tipo='CREDIT'
      ORDER BY t.data DESC
    `).all();

    const sugestoes = [];
    const txUsadas = new Set();

    for (const entrada of entradas) {
      if (!entrada.valor || entrada.valor <= 0) continue;
      const dataPrevista = entrada.data_prevista ? new Date(entrada.data_prevista) : null;
      let melhor = null;
      let melhorScore = 0;

      for (const tx of transacoes) {
        if (txUsadas.has(tx.transaction_id)) continue;
        const diffValor = Math.abs(tx.valor - entrada.valor) / entrada.valor;
        if (diffValor > 0.1) continue; // descarta se diferença > 10%

        let score = 100 - Math.round(diffValor * 100); // 0-100 baseado em valor
        if (dataPrevista && tx.data) {
          const diffDias = Math.abs((new Date(tx.data) - dataPrevista) / 86400000);
          if (diffDias > 60) continue; // ignora se data muito distante
          score -= Math.round(diffDias * 0.5); // penaliza por dias de diferença
        }
        if (score > melhorScore) { melhorScore = score; melhor = tx; }
      }

      if (melhor && melhorScore >= 50) {
        sugestoes.push({ entrada, transacao: melhor, score: melhorScore });
        txUsadas.add(melhor.transaction_id);
      }
    }

    ok(res, sugestoes);
  } catch(e) { err(res, e.message); }
});

// Confirma um match: marca entrada como recebida e transação como importada
app.post('/api/pluggy/confirmar-reconciliacao', (req, res) => {
  try {
    const { entrada_id, transaction_id, data_recebimento } = req.body;
    if (!entrada_id || !transaction_id) return err(res, 'entrada_id e transaction_id obrigatórios');
    const dataRec = data_recebimento || new Date().toISOString().slice(0,10);
    db.transaction(() => {
      db.prepare(`UPDATE financeiro_entradas SET status='recebido', data_recebimento=?, pluggy_transaction_id=? WHERE id=?`)
        .run(dataRec, transaction_id, entrada_id);
    })();
    ok(res, { confirmado: true });
  } catch(e) { err(res, e.message); }
});

// Rejeita uma sugestão: vincula transaction_id à entrada como "rejeitado" para não sugerir novamente
app.post('/api/pluggy/rejeitar-reconciliacao', (req, res) => {
  try {
    const { entrada_id, transaction_id } = req.body;
    if (!entrada_id || !transaction_id) return err(res, 'entrada_id e transaction_id obrigatórios');
    db.prepare(`UPDATE financeiro_entradas SET pluggy_transaction_id='rejeitado:'||? WHERE id=?`)
      .run(transaction_id, entrada_id);
    ok(res, { rejeitado: true });
  } catch(e) { err(res, e.message); }
});

// ─── GESTÃO PESSOAL ───────────────────────────────────────────────────────────

// Dashboard pessoal
app.get('/api/pessoal/dashboard', (req, res) => {
  try {
    const hoje = new Date();
    const mesAtual = `${hoje.getFullYear()}-${String(hoje.getMonth()+1).padStart(2,'0')}`;

    const receitaMes = db.prepare(`
      SELECT COALESCE(SUM(valor),0) as total FROM pessoal_receitas
      WHERE strftime('%Y-%m', data) = ?`).get(mesAtual)?.total || 0;
    const despesaMes = db.prepare(`
      SELECT COALESCE(SUM(valor),0) as total FROM pessoal_despesas
      WHERE strftime('%Y-%m', data) = ?`).get(mesAtual)?.total || 0;
    const receitaAno = db.prepare(`
      SELECT COALESCE(SUM(valor),0) as total FROM pessoal_receitas
      WHERE strftime('%Y', data) = ?`).get(String(hoje.getFullYear()))?.total || 0;
    const despesaAno = db.prepare(`
      SELECT COALESCE(SUM(valor),0) as total FROM pessoal_despesas
      WHERE strftime('%Y', data) = ?`).get(String(hoje.getFullYear()))?.total || 0;

    const metasAtivas = db.prepare(`SELECT COUNT(*) as n FROM pessoal_metas WHERE status='em_andamento'`).get()?.n || 0;
    const metasConc  = db.prepare(`SELECT COUNT(*) as n FROM pessoal_metas WHERE status='concluida'`).get()?.n || 0;
    const tarefasPend = db.prepare(`SELECT COUNT(*) as n FROM pessoal_tarefas WHERE concluida=0`).get()?.n || 0;
    const tarefasHoje = db.prepare(`SELECT COUNT(*) as n FROM pessoal_tarefas WHERE concluida=0 AND prazo=?`).get(hoje.toISOString().slice(0,10))?.n || 0;
    const tarefasAtrasadas = db.prepare(`SELECT COUNT(*) as n FROM pessoal_tarefas WHERE concluida=0 AND prazo < ?`).get(hoje.toISOString().slice(0,10))?.n || 0;

    // Receitas por categoria no mês
    const receitasCat = db.prepare(`
      SELECT categoria, SUM(valor) as total FROM pessoal_receitas
      WHERE strftime('%Y-%m', data) = ? GROUP BY categoria`).all(mesAtual);
    const despesasCat = db.prepare(`
      SELECT categoria, SUM(valor) as total FROM pessoal_despesas
      WHERE strftime('%Y-%m', data) = ? GROUP BY categoria`).all(mesAtual);

    // Evolução mensal dos últimos 6 meses
    const evolucao = [];
    for (let i = 5; i >= 0; i--) {
      const d = new Date(hoje.getFullYear(), hoje.getMonth() - i, 1);
      const m = `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}`;
      const r = db.prepare(`SELECT COALESCE(SUM(valor),0) as t FROM pessoal_receitas WHERE strftime('%Y-%m',data)=?`).get(m)?.t || 0;
      const s = db.prepare(`SELECT COALESCE(SUM(valor),0) as t FROM pessoal_despesas WHERE strftime('%Y-%m',data)=?`).get(m)?.t || 0;
      evolucao.push({ mes: m, receita: r, despesa: s, saldo: r - s });
    }

    res.json({ ok: true, data: {
      receitaMes, despesaMes, saldoMes: receitaMes - despesaMes,
      receitaAno, despesaAno, saldoAno: receitaAno - despesaAno,
      metasAtivas, metasConc, tarefasPend, tarefasHoje, tarefasAtrasadas,
      receitasCat, despesasCat, evolucao
    }});
  } catch(e) { err(res, e.message); }
});

// Receitas pessoais
app.get('/api/pessoal/receitas', (req, res) => {
  try {
    const { mes } = req.query;
    let rows;
    if (mes) {
      rows = db.prepare(`SELECT * FROM pessoal_receitas WHERE strftime('%Y-%m',data)=? ORDER BY data DESC`).all(mes);
    } else {
      rows = db.prepare(`SELECT * FROM pessoal_receitas ORDER BY data DESC LIMIT 200`).all();
    }
    res.json({ ok: true, data: rows });
  } catch(e) { err(res, e.message); }
});

app.post('/api/pessoal/receitas', (req, res) => {
  try {
    const { descricao, categoria, valor, data, recorrente, observacoes } = req.body;
    const r = db.prepare(`INSERT INTO pessoal_receitas (descricao,categoria,valor,data,recorrente,observacoes)
      VALUES (?,?,?,?,?,?)`).run(descricao, categoria||'outros', valor, data, recorrente?1:0, observacoes||null);
    res.json({ ok: true, data: { id: r.lastInsertRowid } });
  } catch(e) { err(res, e.message); }
});

app.put('/api/pessoal/receitas/:id', (req, res) => {
  try {
    const { descricao, categoria, valor, data, recorrente, observacoes } = req.body;
    db.prepare(`UPDATE pessoal_receitas SET descricao=?,categoria=?,valor=?,data=?,recorrente=?,observacoes=? WHERE id=?`)
      .run(descricao, categoria||'outros', valor, data, recorrente?1:0, observacoes||null, req.params.id);
    res.json({ ok: true });
  } catch(e) { err(res, e.message); }
});

app.delete('/api/pessoal/receitas/:id', (req, res) => {
  try {
    db.prepare(`DELETE FROM pessoal_receitas WHERE id=?`).run(req.params.id);
    res.json({ ok: true });
  } catch(e) { err(res, e.message); }
});

// Despesas pessoais
app.get('/api/pessoal/despesas', (req, res) => {
  try {
    const { mes } = req.query;
    let rows;
    if (mes) {
      rows = db.prepare(`SELECT * FROM pessoal_despesas WHERE strftime('%Y-%m',data)=? ORDER BY data DESC`).all(mes);
    } else {
      rows = db.prepare(`SELECT * FROM pessoal_despesas ORDER BY data DESC LIMIT 200`).all();
    }
    res.json({ ok: true, data: rows });
  } catch(e) { err(res, e.message); }
});

app.post('/api/pessoal/despesas', (req, res) => {
  try {
    const { descricao, categoria, valor, data, recorrente, observacoes } = req.body;
    const r = db.prepare(`INSERT INTO pessoal_despesas (descricao,categoria,valor,data,recorrente,observacoes)
      VALUES (?,?,?,?,?,?)`).run(descricao, categoria||'outros', valor, data, recorrente?1:0, observacoes||null);
    res.json({ ok: true, data: { id: r.lastInsertRowid } });
  } catch(e) { err(res, e.message); }
});

app.put('/api/pessoal/despesas/:id', (req, res) => {
  try {
    const { descricao, categoria, valor, data, recorrente, observacoes } = req.body;
    db.prepare(`UPDATE pessoal_despesas SET descricao=?,categoria=?,valor=?,data=?,recorrente=?,observacoes=? WHERE id=?`)
      .run(descricao, categoria||'outros', valor, data, recorrente?1:0, observacoes||null, req.params.id);
    res.json({ ok: true });
  } catch(e) { err(res, e.message); }
});

app.delete('/api/pessoal/despesas/:id', (req, res) => {
  try {
    db.prepare(`DELETE FROM pessoal_despesas WHERE id=?`).run(req.params.id);
    res.json({ ok: true });
  } catch(e) { err(res, e.message); }
});

// Metas pessoais
app.get('/api/pessoal/metas', (req, res) => {
  try {
    const rows = db.prepare(`SELECT * FROM pessoal_metas ORDER BY status ASC, prazo ASC`).all();
    res.json({ ok: true, data: rows });
  } catch(e) { err(res, e.message); }
});

app.post('/api/pessoal/metas', (req, res) => {
  try {
    const { titulo, categoria, valor_meta, valor_atual, prazo, status, descricao } = req.body;
    const r = db.prepare(`INSERT INTO pessoal_metas (titulo,categoria,valor_meta,valor_atual,prazo,status,descricao)
      VALUES (?,?,?,?,?,?,?)`).run(titulo, categoria||'financeira', valor_meta||0, valor_atual||0, prazo||null, status||'em_andamento', descricao||null);
    res.json({ ok: true, data: { id: r.lastInsertRowid } });
  } catch(e) { err(res, e.message); }
});

app.put('/api/pessoal/metas/:id', (req, res) => {
  try {
    const { titulo, categoria, valor_meta, valor_atual, prazo, status, descricao } = req.body;
    db.prepare(`UPDATE pessoal_metas SET titulo=?,categoria=?,valor_meta=?,valor_atual=?,prazo=?,status=?,descricao=? WHERE id=?`)
      .run(titulo, categoria||'financeira', valor_meta||0, valor_atual||0, prazo||null, status||'em_andamento', descricao||null, req.params.id);
    res.json({ ok: true });
  } catch(e) { err(res, e.message); }
});

app.delete('/api/pessoal/metas/:id', (req, res) => {
  try {
    db.prepare(`DELETE FROM pessoal_metas WHERE id=?`).run(req.params.id);
    res.json({ ok: true });
  } catch(e) { err(res, e.message); }
});

// Tarefas pessoais
app.get('/api/pessoal/tarefas', (req, res) => {
  try {
    const { concluida } = req.query;
    let rows;
    if (concluida !== undefined) {
      rows = db.prepare(`SELECT * FROM pessoal_tarefas WHERE concluida=? ORDER BY
        CASE prioridade WHEN 'alta' THEN 0 WHEN 'media' THEN 1 ELSE 2 END, prazo ASC`).all(concluida==='1'?1:0);
    } else {
      rows = db.prepare(`SELECT * FROM pessoal_tarefas ORDER BY concluida ASC,
        CASE prioridade WHEN 'alta' THEN 0 WHEN 'media' THEN 1 ELSE 2 END, prazo ASC`).all();
    }
    res.json({ ok: true, data: rows });
  } catch(e) { err(res, e.message); }
});

app.post('/api/pessoal/tarefas', (req, res) => {
  try {
    const { titulo, categoria, prioridade, prazo, descricao } = req.body;
    const r = db.prepare(`INSERT INTO pessoal_tarefas (titulo,categoria,prioridade,prazo,descricao)
      VALUES (?,?,?,?,?)`).run(titulo, categoria||'pessoal', prioridade||'media', prazo||null, descricao||null);
    res.json({ ok: true, data: { id: r.lastInsertRowid } });
  } catch(e) { err(res, e.message); }
});

app.put('/api/pessoal/tarefas/:id', (req, res) => {
  try {
    const { titulo, categoria, prioridade, prazo, concluida, descricao } = req.body;
    db.prepare(`UPDATE pessoal_tarefas SET titulo=?,categoria=?,prioridade=?,prazo=?,concluida=?,descricao=? WHERE id=?`)
      .run(titulo, categoria||'pessoal', prioridade||'media', prazo||null, concluida?1:0, descricao||null, req.params.id);
    res.json({ ok: true });
  } catch(e) { err(res, e.message); }
});

app.delete('/api/pessoal/tarefas/:id', (req, res) => {
  try {
    db.prepare(`DELETE FROM pessoal_tarefas WHERE id=?`).run(req.params.id);
    res.json({ ok: true });
  } catch(e) { err(res, e.message); }
});

// Hábitos pessoais
app.get('/api/pessoal/habitos', (req, res) => {
  try {
    const hoje = new Date().toISOString().slice(0,10);
    const habitos = db.prepare(`SELECT * FROM pessoal_habitos WHERE ativo=1 ORDER BY nome`).all();
    const logs7 = db.prepare(`SELECT habito_id, data FROM pessoal_habitos_log
      WHERE data >= date('now','-6 days') ORDER BY data DESC`).all();
    const logMap = {};
    logs7.forEach(l => {
      if (!logMap[l.habito_id]) logMap[l.habito_id] = new Set();
      logMap[l.habito_id].add(l.data);
    });
    const result = habitos.map(h => ({
      ...h,
      feito_hoje: !!(logMap[h.id]?.has(hoje)),
      dias_semana: [...(logMap[h.id] || [])]
    }));
    res.json({ ok: true, data: result });
  } catch(e) { err(res, e.message); }
});

app.post('/api/pessoal/habitos', (req, res) => {
  try {
    const { nome, icone, frequencia } = req.body;
    const r = db.prepare(`INSERT INTO pessoal_habitos (nome,icone,frequencia) VALUES (?,?,?)`)
      .run(nome, icone||'✅', frequencia||'diario');
    res.json({ ok: true, data: { id: r.lastInsertRowid } });
  } catch(e) { err(res, e.message); }
});

app.put('/api/pessoal/habitos/:id', (req, res) => {
  try {
    const { nome, icone, frequencia, ativo } = req.body;
    db.prepare(`UPDATE pessoal_habitos SET nome=?,icone=?,frequencia=?,ativo=? WHERE id=?`)
      .run(nome, icone||'✅', frequencia||'diario', ativo!==undefined?ativo:1, req.params.id);
    res.json({ ok: true });
  } catch(e) { err(res, e.message); }
});

app.delete('/api/pessoal/habitos/:id', (req, res) => {
  try {
    db.prepare(`DELETE FROM pessoal_habitos WHERE id=?`).run(req.params.id);
    res.json({ ok: true });
  } catch(e) { err(res, e.message); }
});

app.post('/api/pessoal/habitos/:id/toggle', (req, res) => {
  try {
    const hoje = new Date().toISOString().slice(0,10);
    const existing = db.prepare(`SELECT id FROM pessoal_habitos_log WHERE habito_id=? AND data=?`).get(req.params.id, hoje);
    if (existing) {
      db.prepare(`DELETE FROM pessoal_habitos_log WHERE habito_id=? AND data=?`).run(req.params.id, hoje);
      res.json({ ok: true, data: { feito: false } });
    } else {
      db.prepare(`INSERT OR IGNORE INTO pessoal_habitos_log (habito_id,data) VALUES (?,?)`).run(req.params.id, hoje);
      res.json({ ok: true, data: { feito: true } });
    }
  } catch(e) { err(res, e.message); }
});

// ─── GLOBAL ERROR HANDLER ─────────────────────────────────────────────────────

// Captura erros do multer (ex: arquivo muito grande) e outros erros de middleware
app.use((error, req, res, next) => {
  if (error?.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ ok: false, error: 'Arquivo muito grande. Máximo 8 MB após compressão.' });
  }
  console.error('[error]', error?.message || error);
  if (!res.headersSent) res.status(500).json({ ok: false, error: 'Erro interno do servidor' });
});

// Evita que erros não capturados derrubem o processo
process.on('uncaughtException', e => console.error('[uncaughtException]', e));
process.on('unhandledRejection', e => console.error('[unhandledRejection]', e));

// Corrige score de todos os leads vendidos para 100 e garante não-vendidos <= 90
app.post('/api/leads/corrigir-score-vendidos', autenticar, (req, res) => {
  const r1 = db.prepare(`UPDATE leads SET score=100 WHERE status='vendido' AND (score IS NULL OR score < 100)`).run();
  const r2 = db.prepare(`UPDATE leads SET score=90 WHERE status!='vendido' AND score >= 100`).run();
  ok(res, { vendidos_atualizados: r1.changes, excesso_corrigido: r2.changes });
});

// Limpa empreendimento_interesse (texto livre) de leads que já têm empreendimento_id vinculado
app.post('/api/leads/limpar-emp-interesse', autenticar, (req, res) => {
  const r = db.prepare(`UPDATE leads SET empreendimento_interesse=NULL WHERE empreendimento_id IS NOT NULL AND empreendimento_interesse IS NOT NULL`).run();
  ok(res, { atualizados: r.changes });
});

// Re-sincroniza descrições de todas as entradas de comissão existentes
app.post('/api/financeiro/ressincronizar-descricoes', autenticar, (req, res) => {
  const vendas = db.prepare("SELECT DISTINCT venda_id FROM financeiro_entradas WHERE tipo='comissao_venda' AND venda_id IS NOT NULL").all();
  let atualizadas = 0;
  for (const { venda_id } of vendas) {
    const v = db.prepare("SELECT * FROM vendas WHERE id=?").get(venda_id);
    if (!v) continue;
    const emp = db.prepare("SELECT percentual_r2x, nome FROM empreendimentos WHERE id=?").get(v.empreendimento_id);
    if (!emp) continue;
    const imovelPart = v.imovel ? `${v.imovel} — ` : '';
    const descBase = `${imovelPart}${emp.nome}`;
    // Atualiza entradas existentes mantendo número de parcela se existir
    const entradas = db.prepare("SELECT * FROM financeiro_entradas WHERE venda_id=? AND tipo='comissao_venda' ORDER BY parcela_num").all(venda_id);
    const n = entradas.length;
    const pad = x => String(x).padStart(2,'0');
    entradas.forEach((e, i) => {
      const desc = n > 1 ? `${descBase} ${pad(e.parcela_num||i+1)}/${pad(e.parcela_total||n)}` : descBase;
      db.prepare("UPDATE financeiro_entradas SET descricao=? WHERE id=?").run(desc, e.id);
      atualizadas++;
    });
  }
  ok(res, { atualizadas });
});

// ─── PAGAMENTOS AVULSOS POR INCORPORADORA ────────────────────────────────────

db.exec(`CREATE TABLE IF NOT EXISTS pagamentos_avulsos_incorporadora (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cliente_id INTEGER NOT NULL REFERENCES clientes(id),
  empreendimento_id INTEGER REFERENCES empreendimentos(id),
  valor REAL NOT NULL,
  data_recebimento TEXT NOT NULL,
  descricao TEXT,
  observacoes TEXT,
  valor_bruto_nf REAL,
  imposto_retido REAL,
  nf_numero TEXT,
  nf_data TEXT,
  saida_imposto_id INTEGER REFERENCES financeiro_saidas(id),
  criado_em DATETIME DEFAULT CURRENT_TIMESTAMP
)`);
// Migração: adiciona colunas NF se não existirem
try { db.exec('ALTER TABLE pagamentos_avulsos_incorporadora ADD COLUMN valor_bruto_nf REAL'); } catch(e) {}
try { db.exec('ALTER TABLE pagamentos_avulsos_incorporadora ADD COLUMN imposto_retido REAL'); } catch(e) {}
try { db.exec('ALTER TABLE pagamentos_avulsos_incorporadora ADD COLUMN nf_numero TEXT'); } catch(e) {}
try { db.exec('ALTER TABLE pagamentos_avulsos_incorporadora ADD COLUMN nf_data TEXT'); } catch(e) {}
try { db.exec('ALTER TABLE pagamentos_avulsos_incorporadora ADD COLUMN saida_imposto_id INTEGER'); } catch(e) {}
// Rastreamento de vínculo: qual avulso fez a baixa de cada entrada
try { db.exec('ALTER TABLE financeiro_entradas ADD COLUMN baixa_avulso_id INTEGER'); } catch(e) {}
// Para entradas criadas como saldo após baixa parcial: qual entrada original foi dividida
try { db.exec('ALTER TABLE financeiro_entradas ADD COLUMN split_origem_id INTEGER'); } catch(e) {}

app.get('/api/financeiro/pagamentos-avulsos', autenticar, (req, res) => {
  const rows = db.prepare(`
    SELECT p.*, c.razao_social as incorporadora_nome, e.nome as empreendimento_nome
    FROM pagamentos_avulsos_incorporadora p
    LEFT JOIN clientes c ON c.id = p.cliente_id
    LEFT JOIN empreendimentos e ON e.id = p.empreendimento_id
    ORDER BY p.data_recebimento DESC
  `).all();
  ok(res, rows);
});

app.post('/api/financeiro/pagamentos-avulsos', autenticar, (req, res) => {
  const { cliente_id, empreendimento_id, valor, data_recebimento, descricao, observacoes,
          valor_bruto_nf, imposto_retido, nf_numero, nf_data, conta_id } = req.body;
  if (!cliente_id || !valor || !data_recebimento) return err(res, 'Incorporadora, valor e data obrigatórios');

  const bruto = valor_bruto_nf ? parseFloat(valor_bruto_nf) : null;
  const retido = imposto_retido ? parseFloat(imposto_retido) : null;
  // valor = líquido (o que a R2X efetivamente recebe)
  const valorLiquido = parseFloat(valor);

  const valorParaBaixa = bruto || valorLiquido; // usa bruto para abater a dívida
  const nfRef = nf_numero ? ` - NF ${nf_numero}` : '';
  const obsNfBaixa = nf_numero
    ? `NF ${nf_numero}${nf_data ? ' (' + nf_data + ')' : ''}`
    : (descricao || null);

  const insert = db.transaction(() => {
    // 1. Saída de imposto retido
    let saida_id = null;
    if (retido && retido > 0) {
      const empId = empreendimento_id ? parseInt(empreendimento_id) : null;
      const sr = db.prepare(`INSERT INTO financeiro_saidas
        (empreendimento_id, descricao, categoria, valor, data_pagamento, status, recorrente, observacoes)
        VALUES (?,?,?,?,?,?,?,?)`).run(
        empId, `RETENÇÕES FEDERAIS${nfRef}`, 'imposto', retido,
        data_recebimento, 'pago', 0,
        `Imposto retido pelo incorporador na NF${nfRef}. Pago por conta da R2X.`
      );
      saida_id = sr.lastInsertRowid;
    }

    // 2. Registra o pagamento avulso
    const r = db.prepare(`INSERT INTO pagamentos_avulsos_incorporadora
      (cliente_id, empreendimento_id, valor, data_recebimento, descricao, observacoes,
       valor_bruto_nf, imposto_retido, nf_numero, nf_data, saida_imposto_id)
      VALUES (?,?,?,?,?,?,?,?,?,?,?)`).run(
      parseInt(cliente_id), empreendimento_id ? parseInt(empreendimento_id) : null,
      valorLiquido, data_recebimento, descricao || null, observacoes || null,
      bruto, retido || null, nf_numero || null, nf_data || null, saida_id
    );

    // 3. Aplica baixa automática nos lançamentos mais antigos usando o valor bruto
    const baixaResult = _aplicarBaixaIncorporadora(
      cliente_id, valorParaBaixa, data_recebimento, obsNfBaixa, r.lastInsertRowid,
      conta_id ? parseInt(conta_id) : null
    );

    return { id: r.lastInsertRowid, ...baixaResult };
  });

  const result = insert();
  ok(res, result);
});

app.put('/api/financeiro/pagamentos-avulsos/:id', autenticar, (req, res) => {
  const { cliente_id, empreendimento_id, valor, data_recebimento, descricao, observacoes,
          valor_bruto_nf, imposto_retido, nf_numero, nf_data } = req.body;

  const bruto = valor_bruto_nf ? parseFloat(valor_bruto_nf) : null;
  const retido = imposto_retido ? parseFloat(imposto_retido) : null;
  const valorLiquido = parseFloat(valor);
  const empId = empreendimento_id ? parseInt(empreendimento_id) : null;

  const update = db.transaction(() => {
    const existing = db.prepare('SELECT * FROM pagamentos_avulsos_incorporadora WHERE id=?').get(req.params.id);
    if (!existing) return;

    // Atualiza ou cria/deleta saída de imposto
    if (retido && retido > 0) {
      const nfRef = nf_numero ? ` - NF ${nf_numero}` : '';
      if (existing.saida_imposto_id) {
        db.prepare(`UPDATE financeiro_saidas SET empreendimento_id=?,descricao=?,valor=?,data_pagamento=?,observacoes=? WHERE id=?`).run(
          empId, `RETENÇÕES FEDERAIS${nfRef}`, retido, data_recebimento,
          `Imposto retido pelo incorporador na NF${nfRef}. Pago por conta da R2X.`,
          existing.saida_imposto_id
        );
      } else {
        const nfRef2 = nf_numero ? ` - NF ${nf_numero}` : '';
        const sr = db.prepare(`INSERT INTO financeiro_saidas
          (empreendimento_id, descricao, categoria, valor, data_pagamento, status, recorrente, observacoes)
          VALUES (?,?,?,?,?,?,?,?)`).run(
          empId, `RETENÇÕES FEDERAIS${nfRef2}`, 'imposto', retido, data_recebimento, 'pago', 0,
          `Imposto retido pelo incorporador na NF${nfRef2}. Pago por conta da R2X.`
        );
        db.prepare('UPDATE pagamentos_avulsos_incorporadora SET saida_imposto_id=? WHERE id=?').run(sr.lastInsertRowid, req.params.id);
      }
    } else if (existing.saida_imposto_id) {
      // Imposto removido na edição — apaga a saída vinculada
      db.prepare('DELETE FROM financeiro_saidas WHERE id=?').run(existing.saida_imposto_id);
      db.prepare('UPDATE pagamentos_avulsos_incorporadora SET saida_imposto_id=NULL WHERE id=?').run(req.params.id);
    }

    db.prepare(`UPDATE pagamentos_avulsos_incorporadora
      SET cliente_id=?, empreendimento_id=?, valor=?, data_recebimento=?, descricao=?, observacoes=?,
          valor_bruto_nf=?, imposto_retido=?, nf_numero=?, nf_data=?
      WHERE id=?`).run(
      parseInt(cliente_id), empId, valorLiquido, data_recebimento, descricao || null, observacoes || null,
      bruto, retido || null, nf_numero || null, nf_data || null, req.params.id
    );
  });

  update();
  ok(res, {});
});

app.delete('/api/financeiro/pagamentos-avulsos/:id', autenticar, (req, res) => {
  const avulsoId = parseInt(req.params.id);
  const del = db.transaction(() => {
    const existing = db.prepare('SELECT * FROM pagamentos_avulsos_incorporadora WHERE id=?').get(avulsoId);
    if (!existing) return;

    // 1. Exclui saída de imposto vinculada
    if (existing.saida_imposto_id) {
      db.prepare('DELETE FROM financeiro_saidas WHERE id=?').run(existing.saida_imposto_id);
    }

    // 2. Reverte entradas baixadas por este avulso
    const baixadas = db.prepare(`SELECT * FROM financeiro_entradas WHERE baixa_avulso_id=?`).all(avulsoId);
    for (const e of baixadas) {
      // Verifica se foi uma entrada dividida (tem um saldo pendente criado)
      const split = db.prepare(`SELECT * FROM financeiro_entradas WHERE split_origem_id=?`).get(e.id);
      if (split) {
        // Restaura valor original = baixa + saldo pendente, apaga o split
        const valorOriginal = parseFloat((e.valor + split.valor).toFixed(2));
        db.prepare(`UPDATE financeiro_entradas SET status='pendente', data_recebimento=NULL, valor=?, baixa_avulso_id=NULL WHERE id=?`)
          .run(valorOriginal, e.id);
        db.prepare(`DELETE FROM financeiro_entradas WHERE id=?`).run(split.id);
      } else {
        db.prepare(`UPDATE financeiro_entradas SET status='pendente', data_recebimento=NULL, baixa_avulso_id=NULL WHERE id=?`)
          .run(e.id);
      }
    }

    // 3. Exclui o pagamento avulso
    db.prepare('DELETE FROM pagamentos_avulsos_incorporadora WHERE id=?').run(avulsoId);
  });
  del();
  ok(res, {});
});

// Saldo consolidado por incorporadora
app.get('/api/financeiro/saldo-incorporadoras', autenticar, (req, res) => {
  // Entradas pendentes agrupadas por incorporadora
  const pendentes = db.prepare(`
    SELECT c.id as cliente_id, c.razao_social,
      COALESCE(SUM(fe.valor), 0) as total_pendente
    FROM clientes c
    JOIN empreendimentos e ON e.cliente_id = c.id
    JOIN financeiro_entradas fe ON fe.empreendimento_id = e.id AND fe.status = 'pendente'
    GROUP BY c.id, c.razao_social
  `).all();

  // Pagamentos avulsos — usa valor bruto da NF (quando existe) para abater a dívida
  const pagos = db.prepare(`
    SELECT cliente_id, SUM(COALESCE(valor_bruto_nf, valor)) as total_avulso
    FROM pagamentos_avulsos_incorporadora
    GROUP BY cliente_id
  `).all();

  // Entradas já recebidas por incorporadora (para calcular avulso disponível)
  const recebidos = db.prepare(`
    SELECT c.id as cliente_id, COALESCE(SUM(fe.valor), 0) as total_recebido
    FROM clientes c
    JOIN empreendimentos e ON e.cliente_id = c.id
    JOIN financeiro_entradas fe ON fe.empreendimento_id = e.id AND fe.status = 'recebido'
    GROUP BY c.id
  `).all();

  // Histórico de pagamentos avulsos
  const historico = db.prepare(`
    SELECT p.*, c.razao_social as incorporadora_nome, e.nome as empreendimento_nome
    FROM pagamentos_avulsos_incorporadora p
    LEFT JOIN clientes c ON c.id = p.cliente_id
    LEFT JOIN empreendimentos e ON e.id = p.empreendimento_id
    ORDER BY p.data_recebimento DESC
  `).all();

  const pagoMap = {};
  pagos.forEach(p => { pagoMap[p.cliente_id] = p.total_avulso; });
  const recebidoMap = {};
  recebidos.forEach(r => { recebidoMap[r.cliente_id] = r.total_recebido; });

  // Incorporadoras que têm pagamentos avulsos mas podem não ter entradas pendentes
  const comAvulso = db.prepare(`
    SELECT DISTINCT p.cliente_id, c.razao_social
    FROM pagamentos_avulsos_incorporadora p
    JOIN clientes c ON c.id = p.cliente_id
  `).all();

  const result = [];
  const seen = new Set();

  for (const row of pendentes) {
    const total_avulso = pagoMap[row.cliente_id] || 0;
    const total_recebido = recebidoMap[row.cliente_id] || 0;
    const avulso_disponivel = Math.max(0, total_avulso - total_recebido);
    result.push({
      cliente_id: row.cliente_id,
      razao_social: row.razao_social,
      total_pendente: row.total_pendente,
      total_avulso,
      total_recebido,
      avulso_disponivel,
      saldo_devedor: row.total_pendente,
    });
    seen.add(row.cliente_id);
  }

  for (const row of comAvulso) {
    if (!seen.has(row.cliente_id)) {
      const total_avulso = pagoMap[row.cliente_id] || 0;
      const total_recebido = recebidoMap[row.cliente_id] || 0;
      const avulso_disponivel = Math.max(0, total_avulso - total_recebido);
      result.push({
        cliente_id: row.cliente_id,
        razao_social: row.razao_social,
        total_pendente: 0,
        total_avulso,
        total_recebido,
        avulso_disponivel,
        saldo_devedor: 0,
      });
      seen.add(row.cliente_id);
    }
  }

  result.sort((a, b) => b.saldo_devedor - a.saldo_devedor);
  ok(res, { incorporadoras: result, historico });
});

// Preview + execução de baixa automática pelos mais antigos
app.get('/api/financeiro/preview-baixa/:clienteId', autenticar, (req, res) => {
  const valor = parseFloat(req.query.valor || 0);
  const entries = db.prepare(`
    SELECT fe.*, e.nome as empreendimento_nome
    FROM financeiro_entradas fe
    JOIN empreendimentos e ON e.id = fe.empreendimento_id
    WHERE e.cliente_id = ? AND fe.status = 'pendente' AND fe.valor > 0
    ORDER BY COALESCE(fe.data_prevista, fe.criado_em) ASC, fe.id ASC
  `).all(req.params.clienteId);

  let restante = valor;
  const aBaixar = [];
  const manter = [];

  for (const e of entries) {
    if (restante <= 0) { manter.push(e); continue; }
    if (e.valor <= restante + 0.005) {
      aBaixar.push({ ...e, valor_baixa: e.valor, split: false });
      restante -= e.valor;
    } else {
      // Divide: valor_baixa = restante, novo_pendente = e.valor - restante
      aBaixar.push({ ...e, valor_baixa: parseFloat(restante.toFixed(2)), split: true, valor_restante: parseFloat((e.valor - restante).toFixed(2)) });
      restante = 0;
      manter.push({ ...e, valor: parseFloat((e.valor - restante).toFixed(2)) });
    }
  }

  ok(res, { a_baixar: aBaixar, pendentes_restantes: entries.length - aBaixar.length, total_baixa: valor - Math.max(0, restante) });
});

// Função reutilizável de baixa — usada pelo endpoint manual e pelo registro automático de NF
function _aplicarBaixaIncorporadora(clienteId, valor, dataRec, obsNf, avulsoId = null, contaId = null) {
  const entries = db.prepare(`
    SELECT fe.*
    FROM financeiro_entradas fe
    JOIN empreendimentos e ON e.id = fe.empreendimento_id
    WHERE e.cliente_id = ? AND fe.status = 'pendente' AND fe.valor > 0
    ORDER BY COALESCE(fe.data_prevista, fe.criado_em) ASC, fe.id ASC
  `).all(parseInt(clienteId));

  let restante = parseFloat(valor);
  let baixados = 0;
  let divididos = 0;

  const _obs = (obs, sufixo) => {
    const p = [];
    if (obs) p.push(obs);
    if (obsNf) p.push(obsNf);
    if (sufixo) p.push(sufixo);
    return p.join(' | ') || null;
  };

  for (const e of entries) {
    if (restante <= 0.005) break;
    if (e.valor <= restante + 0.005) {
      db.prepare(`UPDATE financeiro_entradas SET status='recebido', data_recebimento=?, observacoes=?, baixa_avulso_id=?, conta_id=COALESCE(?,conta_id) WHERE id=?`)
        .run(dataRec, _obs(e.observacoes, null), avulsoId, contaId, e.id);
      restante -= e.valor;
      baixados++;
    } else {
      const valorBaixa = parseFloat(restante.toFixed(2));
      const valorSobra = parseFloat((e.valor - valorBaixa).toFixed(2));
      // Guarda o valor original para poder reverter depois
      db.prepare(`UPDATE financeiro_entradas SET valor=?, status='recebido', data_recebimento=?, observacoes=?, baixa_avulso_id=?, conta_id=COALESCE(?,conta_id) WHERE id=?`)
        .run(valorBaixa, dataRec, _obs(e.observacoes, null), avulsoId, contaId, e.id);
      // Entrada de saldo — marcada com split_origem_id para reversão
      db.prepare(`INSERT INTO financeiro_entradas
        (empreendimento_id, venda_id, descricao, tipo, valor, data_prevista, status, observacoes, parcela_num, parcela_total, tem_nf_propria, split_origem_id)
        VALUES (?,?,?,?,?,?,'pendente',?,?,?,?,?)`).run(
        e.empreendimento_id, e.venda_id, e.descricao, e.tipo, valorSobra, e.data_prevista,
        _obs(e.observacoes, '[saldo após baixa parcial]'),
        e.parcela_num || null, e.parcela_total || null, e.tem_nf_propria || 1, e.id
      );
      restante = 0;
      divididos++;
    }
  }

  return { baixados, divididos, aplicado: parseFloat((parseFloat(valor) - Math.max(0, restante)).toFixed(2)) };
}

app.post('/api/financeiro/aplicar-baixa-incorporadora', autenticar, (req, res) => {
  const { cliente_id, valor, data_recebimento, observacao_nf } = req.body;
  if (!cliente_id || !valor || valor <= 0) return err(res, 'Parâmetros inválidos');
  const dataRec = data_recebimento || new Date().toISOString().slice(0, 10);
  const result = db.transaction(() => _aplicarBaixaIncorporadora(cliente_id, valor, dataRec, observacao_nf?.trim() || null))();
  ok(res, result);
});

// ─── RELATÓRIOS ──────────────────────────────────────────────────────────────

app.get('/api/relatorios/geral', autenticar, (req, res) => {
  const { data_inicio, data_fim, empreendimento_id, corretor_id } = req.query;
  const dtIni = data_inicio || '2020-01-01';
  const dtFim = data_fim   || '2099-12-31';
  const empId  = empreendimento_id ? Number(empreendimento_id) : null;
  const corId  = corretor_id ? Number(corretor_id) : null;

  // ── FINANCEIRO ──
  const entParams = [dtIni, dtFim];
  let entWhere = `fe.status='recebido' AND fe.data_recebimento BETWEEN ? AND ?`;
  if (empId) { entWhere += ' AND fe.empreendimento_id=?'; entParams.push(empId); }

  const entradas = db.prepare(`
    SELECT fe.id, fe.data_recebimento as data, fe.valor, fe.descricao, fe.tipo,
           e.nome as empreendimento_nome, c.nome as corretor_nome
    FROM financeiro_entradas fe
    LEFT JOIN empreendimentos e ON e.id=fe.empreendimento_id
    LEFT JOIN vendas v ON v.id=fe.venda_id
    LEFT JOIN corretores c ON c.id=v.corretor_id
    WHERE ${entWhere}
    ORDER BY fe.data_recebimento DESC
  `).all(...entParams);

  const saiParams = [dtIni, dtFim];
  let saiWhere = `fs.data_pagamento BETWEEN ? AND ?`;
  if (empId) { saiWhere += ' AND fs.empreendimento_id=?'; saiParams.push(empId); }

  const saidas = db.prepare(`
    SELECT fs.id, fs.data_pagamento as data, fs.valor, fs.descricao, fs.categoria,
           e.nome as empreendimento_nome
    FROM financeiro_saidas fs
    LEFT JOIN empreendimentos e ON e.id=fs.empreendimento_id
    WHERE ${saiWhere}
    ORDER BY fs.data_pagamento DESC
  `).all(...saiParams);

  // ── VENDAS ──
  const vndParams = [dtIni, dtFim];
  let vndWhere = `v.data_venda BETWEEN ? AND ?`;
  if (empId) { vndWhere += ' AND v.empreendimento_id=?'; vndParams.push(empId); }
  if (corId) { vndWhere += ' AND v.corretor_id=?';       vndParams.push(corId); }

  const vendas = db.prepare(`
    SELECT v.id, v.data_venda as data, v.valor, v.status, v.imovel,
           v.comissao_r2x, v.comissao_corretor_valor as comissao_corretor,
           l.nome as cliente_nome, c.nome as corretor_nome, c.id as corretor_id,
           e.nome as empreendimento_nome, e.id as empreendimento_id
    FROM vendas v
    LEFT JOIN leads l ON l.id=v.lead_id
    LEFT JOIN corretores c ON c.id=v.corretor_id
    LEFT JOIN empreendimentos e ON e.id=v.empreendimento_id
    WHERE ${vndWhere}
    ORDER BY v.data_venda DESC
  `).all(...vndParams);

  // ── LEADS ──
  const ldParams = [dtIni, dtFim];
  let ldWhere = `l.criado_em BETWEEN ? AND ?`;
  if (empId) { ldWhere += ' AND l.empreendimento_id=?'; ldParams.push(empId); }
  if (corId) { ldWhere += ' AND l.corretor_id=?';       ldParams.push(corId); }

  const leads = db.prepare(`
    SELECT l.id, l.nome, l.status, l.criado_em as data,
           c.nome as corretor_nome, e.nome as empreendimento_nome
    FROM leads l
    LEFT JOIN corretores c ON c.id=l.corretor_id
    LEFT JOIN empreendimentos e ON e.id=l.empreendimento_id
    WHERE ${ldWhere}
    ORDER BY l.criado_em DESC
  `).all(...ldParams);

  // ── CORRETORES (ranking no período) ──
  const corrParams = [dtIni, dtFim, dtIni, dtFim];
  if (empId) corrParams.push(empId, empId);
  const corretores = db.prepare(`
    SELECT c.id, c.nome,
      (SELECT COUNT(*) FROM vendas v WHERE v.corretor_id=c.id AND v.status='ativo'
       AND v.data_venda BETWEEN ? AND ?
       ${empId ? 'AND v.empreendimento_id=?' : ''}) as total_vendas,
      (SELECT COALESCE(SUM(v.valor),0) FROM vendas v WHERE v.corretor_id=c.id AND v.status='ativo'
       AND v.data_venda BETWEEN ? AND ?
       ${empId ? 'AND v.empreendimento_id=?' : ''}) as vgv_total,
      (SELECT COUNT(*) FROM leads l WHERE l.corretor_id=c.id
       AND l.criado_em BETWEEN ? AND ?
       ${empId ? 'AND l.empreendimento_id=?' : ''}) as total_leads
    FROM corretores c
    ORDER BY total_vendas DESC, vgv_total DESC
  `).all(...[dtIni, dtFim, ...(empId?[empId]:[]), dtIni, dtFim, ...(empId?[empId]:[]), dtIni, dtFim, ...(empId?[empId]:[])]);
  const corretoresFiltrados = corretores.filter(c => c.total_vendas > 0 || c.total_leads > 0);

  ok(res, { entradas, saidas, vendas, leads, corretores: corretoresFiltrados });
});

// ─── REAJUSTE DE TABELA DE PREÇOS ────────────────────────────────────────────

db.exec(`CREATE TABLE IF NOT EXISTS reajustes_tabela (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  empreendimento_id INTEGER NOT NULL REFERENCES empreendimentos(id),
  indice TEXT NOT NULL,
  percentual REAL NOT NULL,
  data_referencia TEXT,
  observacao TEXT,
  total_unidades INTEGER,
  criado_em DATETIME DEFAULT CURRENT_TIMESTAMP
)`);
// Migração: adiciona colunas de autoria se não existirem
try { db.exec(`ALTER TABLE reajustes_tabela ADD COLUMN usuario_id INTEGER`); } catch {}
try { db.exec(`ALTER TABLE reajustes_tabela ADD COLUMN usuario_nome TEXT`); } catch {}

// Aplica reajuste percentual em todas as unidades (tabela de referência)
// NÃO altera vendas.valor nem nenhuma tabela financeira
app.post('/api/empreendimentos/:id/reajustar-tabela', autenticar, (req, res) => {
  const empId = parseInt(req.params.id);
  const { indice, percentual, data_referencia, observacao } = req.body;
  if (!percentual || isNaN(parseFloat(percentual))) return err(res, 'Percentual inválido', 400);

  const pct = parseFloat(percentual) / 100;
  const fator = 1 + pct;

  // Aplica em TODAS as unidades do empreendimento (disponível, reservado e vendido)
  const result = db.prepare(`
    UPDATE unidades SET preco = ROUND(preco * ?, 2)
    WHERE empreendimento_id = ?
  `).run(fator, empId);

  // Registra histórico
  db.prepare(`
    INSERT INTO reajustes_tabela (empreendimento_id, indice, percentual, data_referencia, observacao, total_unidades, usuario_id, usuario_nome)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(empId, indice || 'Percentual Livre', parseFloat(percentual), data_referencia || null, observacao || null, result.changes, req.usuario.id, req.usuario.nome);

  // Recalcula VGV no empreendimento (baseado apenas em disponíveis)
  const stats = db.prepare("SELECT COUNT(*) as total, COALESCE(SUM(preco),0) as vgv FROM unidades WHERE empreendimento_id=?").get(empId);

  ok(res, { unidades_atualizadas: result.changes, novo_vgv: stats.vgv });
});

app.get('/api/empreendimentos/:id/historico-reajustes', autenticar, soAdmin, (req, res) => {
  const rows = db.prepare(`SELECT * FROM reajustes_tabela WHERE empreendimento_id=? ORDER BY criado_em DESC LIMIT 100`).all(parseInt(req.params.id));
  ok(res, rows);
});

// Prévia de reajuste (sem aplicar) — retorna min/max/médio antes e depois
app.get('/api/empreendimentos/:id/preview-reajuste', autenticar, (req, res) => {
  const empId = parseInt(req.params.id);
  const pct   = parseFloat(req.query.percentual);
  if (isNaN(pct)) return err(res, 'Percentual inválido', 400);
  const fator = 1 + (pct / 100);
  const stats = db.prepare(`
    SELECT
      COUNT(*) as total,
      COUNT(CASE WHEN status='disponivel' THEN 1 END) as disponivel,
      COUNT(CASE WHEN status='reservado'  THEN 1 END) as reservado,
      COUNT(CASE WHEN status='vendido'    THEN 1 END) as vendido,
      ROUND(MIN(preco),2) as preco_min,
      ROUND(MAX(preco),2) as preco_max,
      ROUND(AVG(preco),2) as preco_medio
    FROM unidades WHERE empreendimento_id=?
  `).get(empId);
  ok(res, {
    ...stats,
    novo_min:    Math.round(stats.preco_min   * fator * 100) / 100,
    novo_max:    Math.round(stats.preco_max   * fator * 100) / 100,
    novo_medio:  Math.round(stats.preco_medio * fator * 100) / 100,
  });
});

// ─── CAIXA / CONCILIAÇÃO BANCÁRIA ────────────────────────────────────────────

db.exec(`CREATE TABLE IF NOT EXISTS contas_bancarias (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nome TEXT NOT NULL,
  banco TEXT,
  agencia TEXT,
  conta_numero TEXT,
  tipo TEXT DEFAULT 'corrente',
  ativo INTEGER DEFAULT 1,
  saldo_inicial REAL DEFAULT 0,
  criado_em DATETIME DEFAULT CURRENT_TIMESTAMP
)`);
try { db.exec("ALTER TABLE contas_bancarias ADD COLUMN saldo_inicial REAL DEFAULT 0"); } catch(_) {}

db.exec(`CREATE TABLE IF NOT EXISTS caixa_saldo_banco (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  conta_id INTEGER REFERENCES contas_bancarias(id),
  data TEXT NOT NULL,
  saldo REAL NOT NULL,
  observacao TEXT,
  criado_em DATETIME DEFAULT CURRENT_TIMESTAMP
)`);

// Migrations R1/R2/R3/R5: conta_id, empresa_id, historico
try { db.exec("ALTER TABLE financeiro_entradas ADD COLUMN conta_id INTEGER REFERENCES contas_bancarias(id)"); } catch(_) {}
try { db.exec("ALTER TABLE financeiro_entradas ADD COLUMN empresa_id INTEGER DEFAULT 1"); } catch(_) {}
try { db.exec("ALTER TABLE financeiro_entradas ADD COLUMN historico INTEGER DEFAULT 0"); } catch(_) {}
try { db.exec("ALTER TABLE financeiro_saidas ADD COLUMN conta_id INTEGER REFERENCES contas_bancarias(id)"); } catch(_) {}
try { db.exec("ALTER TABLE financeiro_saidas ADD COLUMN empresa_id INTEGER DEFAULT 1"); } catch(_) {}
try { db.exec("ALTER TABLE financeiro_saidas ADD COLUMN historico INTEGER DEFAULT 0"); } catch(_) {}
try { db.exec("ALTER TABLE distribuicoes ADD COLUMN empresa_id INTEGER DEFAULT 1"); } catch(_) {}
try { db.exec("ALTER TABLE distribuicoes ADD COLUMN conta_id INTEGER REFERENCES contas_bancarias(id)"); } catch(_) {}
try { db.exec("ALTER TABLE distribuicoes ADD COLUMN historico INTEGER DEFAULT 0"); } catch(_) {}

const DATA_CORTE_CAIXA = '2026-07-20';

function _calcSaldoConta(contaId, saldoInicial) {
  const ent = db.prepare("SELECT COALESCE(SUM(valor),0) as t FROM financeiro_entradas WHERE conta_id=? AND status='recebido' AND COALESCE(historico,0)=0").get(contaId).t;
  const sai = db.prepare("SELECT COALESCE(SUM(valor),0) as t FROM financeiro_saidas WHERE conta_id=? AND status='pago' AND COALESCE(historico,0)=0").get(contaId).t;
  const dis = db.prepare("SELECT COALESCE(SUM(valor),0) as t FROM distribuicoes WHERE conta_id=? AND COALESCE(historico,0)=0").get(contaId).t;
  return Math.round(((saldoInicial||0) + ent - sai - dis) * 100) / 100;
}

app.get('/api/caixa/contas', autenticar, (req, res) => {
  const contas = db.prepare(`
    SELECT cb.*,
      (SELECT saldo FROM caixa_saldo_banco WHERE conta_id=cb.id ORDER BY data DESC, id DESC LIMIT 1) as saldo_real,
      (SELECT data FROM caixa_saldo_banco WHERE conta_id=cb.id ORDER BY data DESC, id DESC LIMIT 1) as saldo_real_data
    FROM contas_bancarias cb WHERE cb.ativo=1 ORDER BY cb.nome
  `).all();
  for (const c of contas) {
    c.saldo_sistema = _calcSaldoConta(c.id, c.saldo_inicial);
    c.diferenca = c.saldo_real !== null && c.saldo_real !== undefined
      ? Math.round((c.saldo_sistema - c.saldo_real) * 100) / 100 : null;
  }
  ok(res, contas);
});

app.post('/api/caixa/contas', autenticar, (req, res) => {
  const { nome, banco, agencia, conta_numero, tipo, saldo_inicial } = req.body;
  if (!nome) return err(res, 'Nome obrigatório', 400);
  const r = db.prepare(`INSERT INTO contas_bancarias (nome,banco,agencia,conta_numero,tipo,saldo_inicial) VALUES (?,?,?,?,?,?)`)
    .run(nome, banco||null, agencia||null, conta_numero||null, tipo||'corrente', parseFloat(saldo_inicial)||0);
  ok(res, { id: r.lastInsertRowid });
});

app.put('/api/caixa/contas/:id', autenticar, (req, res) => {
  const { nome, banco, agencia, conta_numero, tipo, ativo, saldo_inicial } = req.body;
  db.prepare(`UPDATE contas_bancarias SET nome=?,banco=?,agencia=?,conta_numero=?,tipo=?,ativo=?,saldo_inicial=? WHERE id=?`)
    .run(nome, banco||null, agencia||null, conta_numero||null, tipo||'corrente', ativo!==undefined?ativo:1, saldo_inicial!==undefined?parseFloat(saldo_inicial):0, req.params.id);
  ok(res, {});
});

app.delete('/api/caixa/contas/:id', autenticar, (req, res) => {
  db.prepare(`UPDATE contas_bancarias SET ativo=0 WHERE id=?`).run(req.params.id);
  ok(res, {});
});

app.get('/api/caixa/saldos', autenticar, (req, res) => {
  const { conta_id } = req.query;
  const where = conta_id ? 'WHERE s.conta_id=?' : '';
  const params = conta_id ? [conta_id] : [];
  const saldos = db.prepare(`SELECT s.*, cb.nome as conta_nome, cb.banco FROM caixa_saldo_banco s LEFT JOIN contas_bancarias cb ON cb.id=s.conta_id ${where} ORDER BY s.data DESC, s.id DESC LIMIT 200`).all(...params);
  ok(res, saldos);
});

app.post('/api/caixa/saldos', autenticar, (req, res) => {
  const { conta_id, data, saldo, observacao } = req.body;
  if (!data || saldo === undefined) return err(res, 'Data e saldo obrigatórios', 400);
  const r = db.prepare(`INSERT INTO caixa_saldo_banco (conta_id,data,saldo,observacao) VALUES (?,?,?,?)`).run(conta_id||null, data, parseFloat(saldo), observacao||null);
  ok(res, { id: r.lastInsertRowid });
});

app.delete('/api/caixa/saldos/:id', autenticar, (req, res) => {
  db.prepare(`DELETE FROM caixa_saldo_banco WHERE id=?`).run(req.params.id);
  ok(res, {});
});

// Marca transações anteriores à data de corte como históricas (não entram no saldo)
app.post('/api/caixa/marcar-historico', autenticar, (req, res) => {
  const e = db.prepare("UPDATE financeiro_entradas SET historico=1 WHERE date(data_recebimento) < ? AND status='recebido' AND COALESCE(historico,0)=0").run(DATA_CORTE_CAIXA);
  const s = db.prepare("UPDATE financeiro_saidas SET historico=1 WHERE date(data_pagamento) < ? AND status='pago' AND COALESCE(historico,0)=0").run(DATA_CORTE_CAIXA);
  const d = db.prepare("UPDATE distribuicoes SET historico=1 WHERE date(data) < ? AND COALESCE(historico,0)=0").run(DATA_CORTE_CAIXA);
  ok(res, { entradas: e.changes, saidas: s.changes, distribuicoes: d.changes, data_corte: DATA_CORTE_CAIXA });
});

// Vincula uma entrada a uma conta na baixa
app.post('/api/financeiro/entradas/:id/baixar', autenticar, (req, res) => {
  const { conta_id, data_recebimento, tem_nf_propria, nf_numero, nf_data } = req.body;
  if (!data_recebimento) return err(res, 'Data de recebimento obrigatória', 400);
  const e = db.prepare("SELECT * FROM financeiro_entradas WHERE id=?").get(req.params.id);
  if (!e) return err(res, 'Entrada não encontrada', 404);
  if (e.historico) return err(res, 'Registro histórico não pode ser alterado', 400);
  const nfFlag = tem_nf_propria === false || tem_nf_propria === 0 || tem_nf_propria === '0' ? 0 : (tem_nf_propria === 1 || tem_nf_propria === '1' || tem_nf_propria === true ? 1 : e.tem_nf_propria);
  db.prepare("UPDATE financeiro_entradas SET status='recebido', data_recebimento=?, conta_id=?, tem_nf_propria=?, nf_numero=COALESCE(?,nf_numero), nf_data=COALESCE(?,nf_data) WHERE id=?")
    .run(data_recebimento, conta_id||null, nfFlag, nf_numero||null, nf_data||null, req.params.id);
  ok(res, {});
});

// Vincula uma saída a uma conta na baixa
app.post('/api/financeiro/saidas/:id/baixar', autenticar, (req, res) => {
  const { conta_id, data_pagamento } = req.body;
  if (!data_pagamento) return err(res, 'Data de pagamento obrigatória', 400);
  const s = db.prepare("SELECT * FROM financeiro_saidas WHERE id=?").get(req.params.id);
  if (!s) return err(res, 'Saída não encontrada', 404);
  if (s.historico) return err(res, 'Registro histórico não pode ser alterado', 400);
  db.prepare("UPDATE financeiro_saidas SET status='pago', data_pagamento=?, conta_id=? WHERE id=?")
    .run(data_pagamento, conta_id||null, req.params.id);
  ok(res, {});
});

app.get('/api/caixa/dashboard', autenticar, (req, res) => {
  const contas = db.prepare("SELECT * FROM contas_bancarias WHERE ativo=1 ORDER BY nome").all();
  let saldoSistema = 0;
  const saldosPorConta = [];

  for (const c of contas) {
    const sistema = _calcSaldoConta(c.id, c.saldo_inicial);
    saldoSistema += sistema;
    const ultsaldo = db.prepare("SELECT saldo, data FROM caixa_saldo_banco WHERE conta_id=? ORDER BY data DESC, id DESC LIMIT 1").get(c.id);
    saldosPorConta.push({
      id: c.id, nome: c.nome, banco: c.banco, tipo: c.tipo,
      saldo_inicial: c.saldo_inicial||0,
      saldo_sistema: sistema,
      saldo_real: ultsaldo?.saldo ?? null,
      saldo_real_data: ultsaldo?.data ?? null,
      diferenca: ultsaldo !== undefined && ultsaldo !== null
        ? Math.round((sistema - ultsaldo.saldo) * 100) / 100 : null,
    });
  }

  // Entradas/saídas sem conta_id (ainda não atribuídas)
  const entSemConta = db.prepare("SELECT COALESCE(SUM(valor),0) as t FROM financeiro_entradas WHERE conta_id IS NULL AND status='recebido' AND COALESCE(historico,0)=0").get().t;
  const saiSemConta = db.prepare("SELECT COALESCE(SUM(valor),0) as t FROM financeiro_saidas WHERE conta_id IS NULL AND status='pago' AND COALESCE(historico,0)=0").get().t;
  saldoSistema = Math.round((saldoSistema + entSemConta - saiSemConta) * 100) / 100;

  const saldoReal = saldosPorConta.reduce((acc, c) => acc + (c.saldo_real ?? 0), 0);
  const entradasPendentes = db.prepare("SELECT COALESCE(SUM(valor),0) as total FROM financeiro_entradas WHERE status='pendente'").get().total;
  const saidasPendentes   = db.prepare("SELECT COALESCE(SUM(valor),0) as total FROM financeiro_saidas WHERE status='pendente'").get().total;
  const totalEntradas     = db.prepare("SELECT COALESCE(SUM(valor),0) as total FROM financeiro_entradas WHERE status='recebido'").get().total;
  const totalSaidas       = db.prepare("SELECT COALESCE(SUM(valor),0) as total FROM financeiro_saidas WHERE status='pago'").get().total;

  const movimentacoes = db.prepare(`
    SELECT 'entrada' as tipo, data_recebimento as data, descricao, valor, status,
      empreendimento_id, conta_id, COALESCE(historico,0) as historico,
      (SELECT nome FROM empreendimentos WHERE id=empreendimento_id) as empreendimento,
      (SELECT nome FROM contas_bancarias WHERE id=conta_id) as conta_nome
    FROM financeiro_entradas WHERE status='recebido' AND data_recebimento IS NOT NULL
    UNION ALL
    SELECT 'saida' as tipo, data_pagamento as data, descricao, valor, status,
      empreendimento_id, conta_id, COALESCE(historico,0) as historico,
      (SELECT nome FROM empreendimentos WHERE id=empreendimento_id) as empreendimento,
      (SELECT nome FROM contas_bancarias WHERE id=conta_id) as conta_nome
    FROM financeiro_saidas WHERE status='pago' AND data_pagamento IS NOT NULL
    ORDER BY data DESC LIMIT 50
  `).all();

  ok(res, {
    saldoSistema, saldoReal, totalEntradas, totalSaidas,
    entradasPendentes, saidasPendentes, saldosPorConta, movimentacoes,
    semConta: { entradas: entSemConta, saidas: saiSemConta },
    data_corte: DATA_CORTE_CAIXA,
  });
});

// Conciliação detalhada por conta
app.get('/api/caixa/conciliar', autenticar, (req, res) => {
  const contas = db.prepare("SELECT * FROM contas_bancarias WHERE ativo=1 ORDER BY nome").all();
  const resultado = contas.map(c => {
    const entradas = db.prepare(`
      SELECT fe.id, fe.data_recebimento as data, fe.descricao, fe.valor, fe.tipo, fe.historico,
        (SELECT nome FROM empreendimentos WHERE id=fe.empreendimento_id) as empreendimento
      FROM financeiro_entradas fe
      WHERE fe.conta_id=? AND fe.status='recebido' AND COALESCE(fe.historico,0)=0
      ORDER BY fe.data_recebimento DESC LIMIT 100
    `).all(c.id);
    const saidas = db.prepare(`
      SELECT fs.id, fs.data_pagamento as data, fs.descricao, fs.valor, fs.categoria, fs.historico,
        (SELECT nome FROM empreendimentos WHERE id=fs.empreendimento_id) as empreendimento
      FROM financeiro_saidas fs
      WHERE fs.conta_id=? AND fs.status='pago' AND COALESCE(fs.historico,0)=0
      ORDER BY fs.data_pagamento DESC LIMIT 100
    `).all(c.id);
    const sistema = _calcSaldoConta(c.id, c.saldo_inicial);
    const ultsaldo = db.prepare("SELECT saldo, data FROM caixa_saldo_banco WHERE conta_id=? ORDER BY data DESC, id DESC LIMIT 1").get(c.id);
    return {
      conta: { id: c.id, nome: c.nome, banco: c.banco, tipo: c.tipo, saldo_inicial: c.saldo_inicial||0 },
      saldo_sistema: sistema,
      saldo_real: ultsaldo?.saldo ?? null,
      saldo_real_data: ultsaldo?.data ?? null,
      diferenca: ultsaldo ? Math.round((sistema - ultsaldo.saldo) * 100) / 100 : null,
      entradas, saidas,
    };
  });

  const semContaEnt = db.prepare("SELECT id, data_recebimento as data, descricao, valor FROM financeiro_entradas WHERE conta_id IS NULL AND status='recebido' AND COALESCE(historico,0)=0 ORDER BY data_recebimento DESC LIMIT 50").all();
  const semContaSai = db.prepare("SELECT id, data_pagamento as data, descricao, valor FROM financeiro_saidas WHERE conta_id IS NULL AND status='pago' AND COALESCE(historico,0)=0 ORDER BY data_pagamento DESC LIMIT 50").all();

  ok(res, { contas: resultado, semConta: { entradas: semContaEnt, saidas: semContaSai } });
});

// ─── START ────────────────────────────────────────────────────────────────────

// ─── DELETE EM LOTE DE UNIDADES ──────────────────────────────────────────────
app.delete('/api/empreendimentos/:id/unidades/bulk', autenticar, (req, res) => {
  const empId = parseInt(req.params.id);
  const ids = req.body.ids;
  if (!Array.isArray(ids) || ids.length === 0) return err(res, 'Informe ids[]', 400);
  // Garante que só deleta unidades desse empreendimento e sem vendas ativas
  const comVenda = db.prepare(`
    SELECT u.id FROM unidades u
    JOIN vendas v ON v.unidade_id = u.id AND v.status NOT IN ('distrato','cancelado')
    WHERE u.empreendimento_id = ? AND u.id IN (${ids.map(()=>'?').join(',')})
  `).all(empId, ...ids);
  if (comVenda.length > 0) {
    return err(res, `${comVenda.length} unidade(s) possuem vendas ativas e não podem ser excluídas`, 400);
  }
  const info = db.prepare(
    `DELETE FROM unidades WHERE empreendimento_id=? AND id IN (${ids.map(()=>'?').join(',')})`
  ).run(empId, ...ids);
  const stats = db.prepare('SELECT COUNT(*) as total, COALESCE(SUM(preco),0) as vgv FROM unidades WHERE empreendimento_id=?').get(empId);
  ok(res, { deletados: info.changes, total_restante: stats.total });
});

// ─── PROXY DÉBORA IA (evita CORS no browser) ──────────────────────────────────
const CHATBOT_BASE = 'https://chatbot-whatsapp-r2x-production.up.railway.app';
const CHATBOT_TOKEN = process.env.PAINEL_TOKEN;
if (!CHATBOT_TOKEN) console.warn('[SEGURANÇA] PAINEL_TOKEN não definida — proxy Débora desativado até ser configurado');

async function chatbotReq(path, opts = {}) {
  if (!CHATBOT_TOKEN) throw new Error('PAINEL_TOKEN não configurada');
  return fetch(`${CHATBOT_BASE}${path}`, {
    ...opts,
    headers: { 'Content-Type': 'application/json', 'X-Painel-Token': CHATBOT_TOKEN, ...(opts.headers || {}) },
  });
}

app.get('/api/debora/conversas', async (req, res) => {
  try {
    const r = await chatbotReq('/painel/conversas');
    res.status(r.status).json(await r.json());
  } catch(e) { res.status(502).json({ erro: 'Chatbot indisponível' }); }
});

app.get('/api/debora/stats', async (req, res) => {
  try {
    const r = await chatbotReq('/painel/stats');
    res.status(r.status).json(await r.json());
  } catch(e) { res.status(502).json({ erro: 'Chatbot indisponível' }); }
});

app.get('/api/debora/conversa/:numero', async (req, res) => {
  try {
    const r = await chatbotReq(`/painel/conversa/${req.params.numero}`);
    res.status(r.status).json(await r.json());
  } catch(e) { res.status(502).json({ erro: 'Chatbot indisponível' }); }
});

app.post('/api/debora/assumir/:numero', async (req, res) => {
  try {
    const r = await chatbotReq(`/painel/assumir/${req.params.numero}`, { method: 'POST' });
    res.status(r.status).json(await r.json());
  } catch(e) { res.status(502).json({ erro: 'Chatbot indisponível' }); }
});

app.post('/api/debora/enviar', async (req, res) => {
  try {
    const r = await chatbotReq('/painel/enviar', { method: 'POST', body: JSON.stringify(req.body) });
    res.status(r.status).json(await r.json());
  } catch(e) { res.status(502).json({ erro: 'Chatbot indisponível' }); }
});

app.get('/api/debora/broadcast', async (req, res) => {
  try {
    const r = await chatbotReq('/painel/broadcast', { method: 'POST', body: JSON.stringify(req.body) });
    res.status(r.status).json(await r.json());
  } catch(e) { res.status(502).json({ erro: 'Chatbot indisponível' }); }
});

app.post('/api/debora/broadcast', async (req, res) => {
  try {
    const r = await chatbotReq('/painel/broadcast', { method: 'POST', body: JSON.stringify(req.body) });
    res.status(r.status).json(await r.json());
  } catch(e) { res.status(502).json({ erro: 'Chatbot indisponível' }); }
});

// SSE proxy — mantém conexão viva e repassa eventos do chatbot ao browser
app.get('/api/debora/stream', async (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();

  let upstream;
  try {
    upstream = await chatbotReq('/painel/stream', { headers: { Accept: 'text/event-stream' } });
  } catch(e) {
    res.write(`data: ${JSON.stringify({ tipo: 'erro', mensagem: 'Chatbot indisponível' })}\n\n`);
    return res.end();
  }

  const reader = upstream.body.getReader();
  const decoder = new TextDecoder();

  const pump = async () => {
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        res.write(decoder.decode(value, { stream: true }));
      }
    } catch (_) {}
    res.end();
  };

  pump();
  req.on('close', () => reader.cancel().catch(() => {}));
});

// ─── ROLLBACK TEMPORÁRIO ──────────────────────────────────────────────────────
app.get('/api/admin/rollback-unidades/:empId', autenticar, soAdmin, (req, res) => {
  const empId = parseInt(req.params.empId);
  const n = parseInt(req.query.n) || 50;
  const emp = db.prepare('SELECT id, nome FROM empreendimentos WHERE id=?').get(empId);
  if (!emp) return err(res, 'Empreendimento não encontrado', 404);
  const units = db.prepare(`SELECT id, quadra, lote, status, preco FROM unidades WHERE empreendimento_id=? ORDER BY id DESC LIMIT ?`).all(empId, n);
  ok(res, { empreendimento: emp.nome, total_mostrado: units.length, aviso: 'Confirme os IDs e use DELETE /api/admin/rollback-unidades/:empId com body {ids:[...]}', units });
});
app.delete('/api/admin/rollback-unidades/:empId', autenticar, soAdmin, (req, res) => {
  const empId = parseInt(req.params.empId);
  const ids = req.body.ids;
  if (!Array.isArray(ids) || ids.length === 0) return err(res, 'Informe ids[]', 400);
  const placeholders = ids.map(() => '?').join(',');
  const info = db.prepare(`DELETE FROM unidades WHERE empreendimento_id=? AND id IN (${placeholders})`).run(empId, ...ids);
  ok(res, { deletados: info.changes });
});
// ─── ORGANOGRAMA ──────────────────────────────────────────────────────────────
app.get('/api/org', (req, res) => {
  const nodes = db.prepare('SELECT * FROM org_nodes ORDER BY tipo, ordem, id').all();
  ok(res, nodes);
});
app.post('/api/org', (req, res) => {
  const { parent_id, nome, cargo, missao, responsabilidades, responsabilidade_chave, foco, tipo, cor, ordem } = req.body;
  if (!nome) return err(res, 'Nome obrigatório');
  const r = db.prepare(`INSERT INTO org_nodes (parent_id,nome,cargo,missao,responsabilidades,responsabilidade_chave,foco,tipo,cor,ordem)
    VALUES (?,?,?,?,?,?,?,?,?,?)`).run(parent_id||null, nome, cargo||'', missao||'', JSON.stringify(responsabilidades||[]), responsabilidade_chave||'', foco||'', tipo||'interno', cor||'#1E3A5F', ordem||0);
  ok(res, { id: r.lastInsertRowid });
});
app.put('/api/org/:id', (req, res) => {
  const { nome, cargo, missao, responsabilidades, responsabilidade_chave, foco, tipo, cor, ordem, parent_id } = req.body;
  db.prepare(`UPDATE org_nodes SET nome=?,cargo=?,missao=?,responsabilidades=?,responsabilidade_chave=?,foco=?,tipo=?,cor=?,ordem=?,parent_id=? WHERE id=?`)
    .run(nome, cargo||'', missao||'', JSON.stringify(responsabilidades||[]), responsabilidade_chave||'', foco||'', tipo||'interno', cor||'#1E3A5F', ordem||0, parent_id||null, parseInt(req.params.id));
  ok(res, {});
});
app.delete('/api/org/:id', (req, res) => {
  const id = parseInt(req.params.id);
  const children = db.prepare('SELECT COUNT(*) as n FROM org_nodes WHERE parent_id=?').get(id).n;
  if (children > 0) return err(res, 'Remova os subordinados antes de excluir este nó');
  db.prepare('DELETE FROM org_nodes WHERE id=?').run(id);
  ok(res, {});
});
// ─── INTELIGÊNCIA DE EMPREENDIMENTOS ──────────────────────────────────────────

try { db.exec(`CREATE TABLE IF NOT EXISTS int_estudos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nome TEXT NOT NULL,
  descricao TEXT DEFAULT '',
  empreendimento_id INTEGER REFERENCES empreendimentos(id),
  usuario_id INTEGER,
  status TEXT DEFAULT 'rascunho',
  criado_em TEXT DEFAULT (datetime('now')),
  atualizado_em TEXT DEFAULT (datetime('now'))
)`); } catch(_) {}

try { db.exec(`CREATE TABLE IF NOT EXISTS int_cenarios (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  estudo_id INTEGER NOT NULL REFERENCES int_estudos(id) ON DELETE CASCADE,
  nome TEXT NOT NULL DEFAULT 'base',
  terreno REAL DEFAULT 14800000,
  itbi_pct REAL DEFAULT 2.5,
  area_vendavel REAL DEFAULT 143379,
  preco_medio REAL DEFAULT 263,
  urbanizacao REAL DEFAULT 15000000,
  projetos REAL DEFAULT 1500000,
  overhead REAL DEFAULT 1000000,
  corretagem_pct REAL DEFAULT 7,
  tributos_pct REAL DEFAULT 4,
  entrada_pct REAL DEFAULT 20,
  parcelamento_meses INTEGER DEFAULT 36,
  vendas_inicio INTEGER DEFAULT 6,
  vendas_prazo INTEGER DEFAULT 24,
  obras_inicio INTEGER DEFAULT 3,
  obras_prazo INTEGER DEFAULT 12,
  taxa_desconto REAL DEFAULT 12,
  kpis_json TEXT,
  criado_em TEXT DEFAULT (datetime('now')),
  atualizado_em TEXT DEFAULT (datetime('now'))
)`); } catch(_) {}

try { db.exec(`CREATE TABLE IF NOT EXISTS int_comparaveis (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  estudo_id INTEGER REFERENCES int_estudos(id) ON DELETE CASCADE,
  tipo TEXT,
  municipio TEXT,
  bairro TEXT,
  area_m2 REAL,
  preco_total REAL,
  preco_m2 REAL,
  fonte TEXT,
  url TEXT,
  data_coleta TEXT DEFAULT (date('now')),
  status TEXT DEFAULT 'bruto',
  observacoes TEXT,
  criado_em TEXT DEFAULT (datetime('now'))
)`); } catch(_) {}

try { db.exec(`ALTER TABLE int_estudos ADD COLUMN analise_ia_json TEXT`); } catch(_) {}
try { db.exec(`ALTER TABLE int_estudos ADD COLUMN custo_terreno_total REAL`); } catch(_) {}
try { db.exec(`ALTER TABLE int_estudos ADD COLUMN area_terreno_m2 REAL`); } catch(_) {}
try { db.exec(`ALTER TABLE int_estudos ADD COLUMN tipo_produto TEXT`); } catch(_) {}
try { db.exec(`ALTER TABLE int_estudos ADD COLUMN cidade TEXT DEFAULT ''`); } catch(_) {}
try { db.exec(`ALTER TABLE int_cenarios ADD COLUMN permuta_pct REAL DEFAULT 0`); } catch(_) {}
try { db.exec(`ALTER TABLE int_cenarios ADD COLUMN obras_curva TEXT DEFAULT 'linear'`); } catch(_) {}
try { db.exec(`ALTER TABLE int_cenarios ADD COLUMN vso_curva TEXT DEFAULT 'linear'`); } catch(_) {}
try { db.exec(`ALTER TABLE int_cenarios ADD COLUMN financ_pct REAL DEFAULT 0`); } catch(_) {}
try { db.exec(`ALTER TABLE int_cenarios ADD COLUMN financ_taxa_aa REAL DEFAULT 0`); } catch(_) {}
try { db.exec(`ALTER TABLE int_cenarios ADD COLUMN regime_tributario TEXT DEFAULT 'manual'`); } catch(_) {}

app.get('/api/inteligencia/estudos', autenticar, (req, res) => {
  const rows = db.prepare(`
    SELECT e.*, emp.nome as emp_nome,
      (SELECT COUNT(*) FROM int_cenarios WHERE estudo_id=e.id) as n_cenarios
    FROM int_estudos e
    LEFT JOIN empreendimentos emp ON emp.id=e.empreendimento_id
    ORDER BY e.atualizado_em DESC
  `).all();
  ok(res, rows);
});

app.post('/api/inteligencia/estudos', autenticar, (req, res) => {
  const { nome, descricao, empreendimento_id, analise_ia_json, custo_terreno_total, area_terreno_m2, tipo_produto, cidade, preco_medio_inicial, area_vendavel_inicial } = req.body;
  if (!nome) return err(res, 'Nome obrigatório');
  const r = db.prepare(`INSERT INTO int_estudos (nome,descricao,empreendimento_id,usuario_id,analise_ia_json,custo_terreno_total,area_terreno_m2,tipo_produto,cidade) VALUES (?,?,?,?,?,?,?,?,?)`)
    .run(nome, descricao||'', empreendimento_id||null, req.usuario.id,
      analise_ia_json ? JSON.stringify(analise_ia_json) : null,
      custo_terreno_total||null, area_terreno_m2||null, tipo_produto||null, cidade||null);
  const id = r.lastInsertRowid;
  const terr = parseFloat(custo_terreno_total)||0;
  const prec = parseFloat(preco_medio_inicial)||0;
  const areaV = parseFloat(area_vendavel_inicial)||0;
  for (const n of ['conservador','base','otimista'])
    db.prepare(`INSERT INTO int_cenarios (estudo_id,nome,terreno,itbi_pct,area_vendavel,preco_medio,urbanizacao,projetos,overhead,corretagem_pct,tributos_pct,entrada_pct,parcelamento_meses,vendas_inicio,vendas_prazo,obras_inicio,obras_prazo,taxa_desconto) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
      .run(id, n, terr, 2.5, areaV, prec, 0, 0, 0, 6, 4, 30, 36, 6, 18, 3, 12, 15);
  ok(res, { id });
});

app.get('/api/inteligencia/estudos/:id', autenticar, (req, res) => {
  const e = db.prepare(`SELECT e.*,emp.nome as emp_nome FROM int_estudos e LEFT JOIN empreendimentos emp ON emp.id=e.empreendimento_id WHERE e.id=?`).get(parseInt(req.params.id));
  if (!e) return err(res, 'Não encontrado', 404);
  const cenarios = db.prepare(`SELECT * FROM int_cenarios WHERE estudo_id=? ORDER BY CASE nome WHEN 'conservador' THEN 0 WHEN 'base' THEN 1 WHEN 'otimista' THEN 2 ELSE 3 END, id`).all(e.id);
  const comparaveis = db.prepare(`SELECT * FROM int_comparaveis WHERE estudo_id=? ORDER BY id DESC`).all(e.id);
  ok(res, { ...e, cenarios, comparaveis });
});

app.put('/api/inteligencia/estudos/:id', autenticar, (req, res) => {
  const { nome, descricao, empreendimento_id, status } = req.body;
  db.prepare(`UPDATE int_estudos SET nome=?,descricao=?,empreendimento_id=?,status=?,atualizado_em=datetime('now') WHERE id=?`)
    .run(nome, descricao||'', empreendimento_id||null, status||'rascunho', parseInt(req.params.id));
  ok(res, {});
});

app.delete('/api/inteligencia/estudos/:id', autenticar, (req, res) => {
  db.prepare('DELETE FROM int_estudos WHERE id=?').run(parseInt(req.params.id));
  ok(res, {});
});

app.put('/api/inteligencia/cenarios/:id', autenticar, (req, res) => {
  const f = req.body;
  db.prepare(`UPDATE int_cenarios SET
    nome=?,terreno=?,itbi_pct=?,area_vendavel=?,preco_medio=?,urbanizacao=?,projetos=?,overhead=?,
    corretagem_pct=?,tributos_pct=?,entrada_pct=?,parcelamento_meses=?,
    vendas_inicio=?,vendas_prazo=?,obras_inicio=?,obras_prazo=?,taxa_desconto=?,
    permuta_pct=?,obras_curva=?,vso_curva=?,financ_pct=?,financ_taxa_aa=?,regime_tributario=?,
    kpis_json=?,atualizado_em=datetime('now') WHERE id=?`).run(
    f.nome,f.terreno,f.itbi_pct,f.area_vendavel,f.preco_medio,f.urbanizacao,f.projetos,f.overhead,
    f.corretagem_pct,f.tributos_pct,f.entrada_pct,f.parcelamento_meses,
    f.vendas_inicio,f.vendas_prazo,f.obras_inicio,f.obras_prazo,f.taxa_desconto,
    f.permuta_pct||0, f.obras_curva||'linear', f.vso_curva||'linear',
    f.financ_pct||0, f.financ_taxa_aa||0, f.regime_tributario||'manual',
    f.kpis_json ? JSON.stringify(f.kpis_json) : null,
    parseInt(req.params.id)
  );
  db.prepare(`UPDATE int_estudos SET atualizado_em=datetime('now') WHERE id=(SELECT estudo_id FROM int_cenarios WHERE id=?)`).run(parseInt(req.params.id));
  ok(res, {});
});

app.post('/api/inteligencia/cenarios', autenticar, (req, res) => {
  const { estudo_id, nome } = req.body;
  if (!estudo_id) return err(res, 'estudo_id obrigatório');
  const r = db.prepare(`INSERT INTO int_cenarios (estudo_id,nome) VALUES (?,?)`).run(estudo_id, nome||'novo');
  ok(res, { id: r.lastInsertRowid });
});

app.delete('/api/inteligencia/cenarios/:id', autenticar, (req, res) => {
  db.prepare('DELETE FROM int_cenarios WHERE id=?').run(parseInt(req.params.id));
  ok(res, {});
});

app.post('/api/inteligencia/comparaveis', autenticar, (req, res) => {
  const { estudo_id, tipo, municipio, bairro, area_m2, preco_total, fonte, url, observacoes } = req.body;
  if (!estudo_id || !preco_total || !area_m2) return err(res, 'estudo_id, preco_total e area_m2 são obrigatórios');
  const preco_m2 = preco_total / area_m2;
  const r = db.prepare(`INSERT INTO int_comparaveis (estudo_id,tipo,municipio,bairro,area_m2,preco_total,preco_m2,fonte,url,observacoes) VALUES (?,?,?,?,?,?,?,?,?,?)`)
    .run(estudo_id, tipo||'', municipio||'', bairro||'', area_m2, preco_total, preco_m2, fonte||'manual', url||'', observacoes||'');
  ok(res, { id: r.lastInsertRowid, preco_m2 });
});

app.put('/api/inteligencia/comparaveis/:id', autenticar, (req, res) => {
  const { tipo, municipio, bairro, area_m2, preco_total, fonte, url, status, observacoes } = req.body;
  const preco_m2 = area_m2 ? preco_total / area_m2 : null;
  db.prepare(`UPDATE int_comparaveis SET tipo=?,municipio=?,bairro=?,area_m2=?,preco_total=?,preco_m2=?,fonte=?,url=?,status=?,observacoes=? WHERE id=?`)
    .run(tipo||'', municipio||'', bairro||'', area_m2, preco_total, preco_m2, fonte||'manual', url||'', status||'bruto', observacoes||'', parseInt(req.params.id));
  ok(res, {});
});

app.delete('/api/inteligencia/comparaveis/:id', autenticar, (req, res) => {
  db.prepare('DELETE FROM int_comparaveis WHERE id=?').run(parseInt(req.params.id));
  ok(res, {});
});

app.post('/api/inteligencia/analisar-planta', autenticar, uploadPlanta.single('planta'), async (req, res) => {
  if (!anthropic) return err(res, 'ANTHROPIC_API_KEY não configurado no servidor');
  if (!req.file) return err(res, 'Arquivo não enviado');

  const { cidade, tipo, estudo_id } = req.body;
  const mimeType = req.file.mimetype;
  const b64 = req.file.buffer.toString('base64');

  const allowedTypes = ['application/pdf','image/jpeg','image/jpg','image/png','image/webp'];
  if (!allowedTypes.includes(mimeType)) return err(res, `Formato não suportado: ${mimeType}. Use PDF, JPG ou PNG.`);

  const prompt = `Você é um especialista em leitura de plantas urbanísticas de loteamentos no Brasil (especialmente Santa Catarina).

Analise esta planta urbanística de parcelamento de solo e extraia TODAS as informações visíveis.
${cidade ? `Contexto: o empreendimento fica em ${cidade}.` : ''}
${tipo ? `Tipo de produto esperado: ${tipo}.` : ''}

Responda APENAS com JSON puro (sem markdown, sem explicação), neste formato exato:
{
  "nome_empreendimento": "nome do loteamento se visível no carimbo/título — null se não visível",
  "municipio": "município/cidade/estado se visível na planta",
  "total_lotes": número inteiro (conte os polígonos ou leia do quadro de áreas — null se impossível),
  "lote_testada_m": número da testada/frente típica dos lotes em metros (null se não identificável),
  "lote_profundidade_m": número da profundidade típica em metros (null se não identificável),
  "lote_area_minima_m2": menor área de lote visível em m² (null se não identificável),
  "lote_area_maxima_m2": maior área de lote visível em m² (null se não identificável),
  "lote_area_media_m2": área média estimada dos lotes em m² (calcule se dimensões visíveis),
  "area_total_m2": área total do loteamento em m² (do quadro de áreas ou carimbo — null se ausente),
  "area_vendavel_m2": área total dos lotes (sem vias, verde, institucional) em m² (null se ausente),
  "area_verde_m2": área verde total em m² (null se ausente),
  "area_institucional_m2": área institucional em m² (null se ausente),
  "area_vias_m2": área total de vias em m² (null se ausente),
  "pct_verde": percentual área verde do total (null se ausente),
  "pct_institucional": percentual área institucional do total (null se ausente),
  "pct_vias": percentual vias do total (null se ausente),
  "n_quadras": número de quadras identificadas (null se não identificável),
  "via_principal_nome": nome da via principal de acesso se visível,
  "vias_nomes": lista de nomes de ruas/avenidas visíveis (array de strings),
  "escala": escala da planta se visível (ex: "1:1000", "1:2000"),
  "data_projeto": data do projeto se visível no carimbo,
  "responsavel_tecnico": nome do engenheiro/arquiteto responsável se visível,
  "anotacoes_tecnicas": outras informações relevantes do carimbo ou da planta (string),
  "confianca_lote_count": "baixa|media|alta",
  "confianca_areas": "baixa|media|alta",
  "observacoes_leitura": "comentários sobre dificuldades de leitura, qualidade da imagem, o que foi/não foi possível identificar"
}`;

  try {
    let contentBlock;
    if (mimeType === 'application/pdf') {
      contentBlock = { type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: b64 } };
    } else {
      contentBlock = { type: 'image', source: { type: 'base64', media_type: mimeType, data: b64 } };
    }

    const msg = await anthropic.messages.create({
      model: 'claude-sonnet-4-5',
      max_tokens: 2000,
      messages: [{ role: 'user', content: [contentBlock, { type: 'text', text: prompt }] }]
    });

    let text = msg.content[0].text.trim();
    const data = _parseAIJson(text);

    // Se tiver estudo_id, salvar os dados da planta no estudo (opcional)
    if (estudo_id) {
      try {
        const colExists = db.prepare("PRAGMA table_info(int_estudos)").all().some(c => c.name === 'planta_json');
        if (!colExists) db.exec('ALTER TABLE int_estudos ADD COLUMN planta_json TEXT');
        db.prepare('UPDATE int_estudos SET planta_json=?, atualizado_em=datetime("now") WHERE id=?')
          .run(JSON.stringify(data), parseInt(estudo_id));
      } catch(_) {}
    }

    ok(res, { ...data, arquivo: req.file.originalname, tamanho_kb: Math.round(req.file.size/1024), analisado_em: new Date().toISOString() });
  } catch(e) {
    if (e instanceof SyntaxError) return err(res, 'A IA não conseguiu retornar JSON válido. Tente novamente ou use uma imagem mais clara.');
    err(res, 'Erro na análise: ' + e.message);
  }
});

app.post('/api/inteligencia/pesquisa-ai', autenticar, async (req, res) => {
  if (!anthropic) return err(res, 'ANTHROPIC_API_KEY não configurado no servidor');
  const { tipo, cidade, area_min, area_max, produto, dados_planta } = req.body;
  if (!tipo || !cidade) return err(res, 'tipo e cidade são obrigatórios');

  // Contexto extra da planta importada
  let contextPlanta = '';
  if (dados_planta) {
    const d = typeof dados_planta === 'string' ? JSON.parse(dados_planta) : dados_planta;
    const partes = [];
    if (d.total_lotes) partes.push(`Total de lotes: ${d.total_lotes}`);
    if (d.lote_area_media_m2) partes.push(`Área média dos lotes: ${d.lote_area_media_m2}m²`);
    if (d.lote_testada_m && d.lote_profundidade_m) partes.push(`Testada × Profundidade típica: ${d.lote_testada_m}m × ${d.lote_profundidade_m}m`);
    if (d.lote_area_minima_m2 && d.lote_area_maxima_m2) partes.push(`Faixa de área: ${d.lote_area_minima_m2}m² a ${d.lote_area_maxima_m2}m²`);
    if (d.area_vendavel_m2) partes.push(`Área vendável total: ${(d.area_vendavel_m2/1000).toFixed(1)} mil m²`);
    if (d.n_quadras) partes.push(`Número de quadras: ${d.n_quadras}`);
    if (d.nome_empreendimento) partes.push(`Nome do empreendimento: ${d.nome_empreendimento}`);
    if (partes.length) contextPlanta = `\n\nDados reais da planta importada:\n${partes.join('\n')}\n\nUse estes dados para calibrar as estimativas de preço e as recomendações de corretores ao produto real.`;
  }

  const prompt = `Você é um especialista em mercado imobiliário de Santa Catarina (Brasil), com foco em loteamentos e incorporações.

Farei uma pesquisa de mercado para: **${tipo}** em **${cidade} - SC**, unidades de ${area_min||50}m² a ${area_max||500}m². ${produto ? `Produto: ${produto}.` : ''}${contextPlanta}

Responda em JSON com EXATAMENTE este formato (sem markdown, apenas JSON puro):
{
  "preco_m2_min": (número - menor preço praticado R$/m²),
  "preco_m2_mediana": (número - mediana de mercado R$/m²),
  "preco_m2_max": (número - maior preço praticado R$/m²),
  "confianca": "baixa|media|alta",
  "fatores": ["fator1", "fator2", "fator3"] (até 5 fatores que afetam o preço),
  "resumo_mercado": "2-3 parágrafos sobre o mercado local, tendências, absorção, demanda",
  "corretores": [
    {
      "nome": "Nome da imobiliária ou corretor",
      "especialidade": "lotes residenciais / industrial / etc",
      "atuacao": "bairros ou regiões de atuação",
      "contato": "telefone ou site se conhecido, senão 'buscar no CRECI-SC'",
      "relevancia": "por que é relevante para este produto"
    }
  ] (5 a 10 corretores/imobiliárias mais relevantes, ordenados por importância),
  "fontes_sugeridas": ["lista de fontes públicas para verificar: portais imobiliários, prefeitura, CRECI, etc"],
  "aviso": "Dados baseados em conhecimento até ${new Date().getFullYear()}. Validar com pesquisa de campo antes de usar em laudo."
}`;

  try {
    const msg = await anthropic.messages.create({
      model: 'claude-sonnet-4-5',
      max_tokens: 2000,
      messages: [{ role: 'user', content: prompt }]
    });
    let text = msg.content[0].text.trim();
    const data = _parseAIJson(text);
    ok(res, { ...data, status: 'nao_verificado', gerado_em: new Date().toISOString() });
  } catch(e) {
    err(res, 'Erro na pesquisa AI: ' + e.message);
  }
});

// ─── Caminho 1: Analisar Nova Área (Google Earth + localização) ──────────────
app.post('/api/inteligencia/analisar-area', autenticar, uploadPlanta.single('imagem'), async (req, res) => {
  if (!anthropic) return err(res, 'ANTHROPIC_API_KEY não configurado');
  const { cidade, endereco, area_ha, notas, publico, coordenadas, tipo_produto } = req.body;
  if (!cidade || !endereco) return err(res, 'cidade e endereco são obrigatórios');

  const tipoCfg = _tipoProdutoConfig(tipo_produto);

  // Busca dados em paralelo: preços nos portais + IBGE + Plano Diretor
  const [precosReais, dadosMun] = await Promise.all([
    _buscarPrecosImobiliarias(cidade, tipo_produto).catch(() => []),
    _buscarDadosMunicipio(cidade).catch(() => ({ municipio: null, populacao: null, pib_pc: null, snippets_pd: [] }))
  ]);

  const contextDados = [
    `Tipo de empreendimento pretendido: ${tipoCfg.label}`,
    `Localização: ${endereco}`,
    `Cidade: ${cidade}`,
    coordenadas ? `Coordenadas GPS: ${coordenadas}` : null,
    area_ha ? `Área estimada: ${area_ha} ha` : null,
    publico ? `Público-alvo preferido: ${publico}` : null,
    notas ? `Informações adicionais: ${notas}` : null,
  ].filter(Boolean).join('\n');

  // Bloco IBGE
  const ibge = dadosMun.municipio;
  const contextIBGE = ibge ? `\n\n═══ DADOS IBGE — ${ibge.nome} (${ibge.sigla_uf}) ═══
- Mesorregião: ${ibge.mesorregiao || '–'} | Microrregião: ${ibge.microrregiao || '–'}
- Código IBGE: ${ibge.id}
${dadosMun.populacao ? `- População (Censo 2022): ${dadosMun.populacao.toLocaleString('pt-BR')} habitantes` : ''}
${dadosMun.pib_pc ? `- PIB per capita: R$ ${Number(dadosMun.pib_pc).toLocaleString('pt-BR')} (ano mais recente disponível)` : ''}
Use estes dados para calibrar o perfil socioeconômico do público-alvo e a demanda local.` : '';

  // Bloco Plano Diretor
  const contextPD = dadosMun.snippets_pd?.length ? `\n\n═══ PLANO DIRETOR / ZONEAMENTO — informações encontradas online ═══
${dadosMun.snippets_pd.map((s, i) => `${i+1}. ${s}`).join('\n')}

Interprete estes trechos para identificar zonas de uso permitidas, índices urbanísticos relevantes (CA, TO, gabarito), restrições ou incentivos aplicáveis ao tipo de empreendimento pretendido.` : '';

  // Bloco preços
  const contextPrecos = precosReais.length > 0
    ? `\n\n═══ PREÇOS REAIS DE MERCADO — ${precosReais.length} anúncios em ZAP Imóveis, Viva Real e Imovelweb (${new Date().toLocaleDateString('pt-BR')}) ═══
${precosReais.map(p => `• ${p.descricao} → R$ ${p.preco_m2.toLocaleString('pt-BR')}/m² [${p.fonte}]`).join('\n')}

INSTRUÇÕES: Use ESTES valores como fonte primária para "preco_m2_estimado". Calcule a mediana dos preços acima. NÃO use seus dados de treinamento para preço — eles estão desatualizados para mercados locais.`
    : `\n\nNota: Portais imobiliários não retornaram anúncios para esta cidade. Estime preços com cautela e sinalize baixa confiança.`;

  const prompt = `Você é um especialista em incorporação imobiliária, análise de viabilidade e legislação urbanística no Brasil (foco: ${cidade}).

Analise a área/terreno com os seguintes dados:
${contextDados}
${req.file ? 'Uma imagem do Google Earth/satélite da área foi anexada.' : ''}
${contextIBGE}${contextPD}${contextPrecos}

Com base em TODOS os dados acima${req.file ? ' e na imagem' : ''}, responda em JSON com EXATAMENTE este formato (sem markdown, apenas JSON puro):
{
  "tipo_recomendado": "Tipo de empreendimento principal recomendado — compatível com o Plano Diretor se houver dados",
  "score_viabilidade": (número 1–10),
  "justificativa": "2-3 parágrafos explicando a recomendação, incluindo compatibilidade com o zoneamento identificado e o perfil socioeconômico local",
  "alternativas": [
    {"tipo": "Tipo alternativo 1", "motivo": "por que também pode funcionar"},
    {"tipo": "Tipo alternativo 2", "motivo": "por que também pode funcionar"}
  ],
  "analise_terreno": "Topografia, vegetação, acessos, vizinhança, infraestrutura visível",
  "analise_zoneamento": "Interpretação dos dados do Plano Diretor encontrados: zonas permitidas, índices urbanísticos prováveis, restrições. Se não houver dados, diga 'Dados de zoneamento não encontrados — verificar diretamente na prefeitura de ${_cidadeBase(cidade)}.'",
  "potencial_mercado": "Demanda local, crescimento urbano, perfil de compradores com base na população e PIB per capita do IBGE",
  "preco_m2_estimado": "Faixa de preço/m² calculada com base nos anúncios reais coletados (ex: R$ 180 a R$ 250/m²)",
  "pontos_fortes": ["string", "string", "string"],
  "pontos_atencao": ["string", "string"],
  "proximos_passos": ["Passo 1: ...", "Passo 2: ...", "Passo 3: ...", "Passo 4: verificar zoneamento na prefeitura"],
  "aviso": "${precosReais.length > 0 ? `Preços baseados em ${precosReais.length} anúncios reais coletados hoje nos portais. Plano Diretor baseado em pesquisa online — validar na prefeitura.` : 'Preços estimados por falta de anúncios nos portais. Validar com corretores locais e na prefeitura.'}"
}`;

  try {
    const content = [];
    if (req.file) {
      const mime = req.file.mimetype;
      if (mime === 'application/pdf') {
        content.push({ type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: req.file.buffer.toString('base64') } });
      } else {
        const imgMime = ['image/jpeg','image/png','image/webp','image/gif'].includes(mime) ? mime : 'image/jpeg';
        content.push({ type: 'image', source: { type: 'base64', media_type: imgMime, data: req.file.buffer.toString('base64') } });
      }
    }
    content.push({ type: 'text', text: prompt });

    const msg = await anthropic.messages.create({
      model: 'claude-sonnet-4-5',
      max_tokens: 2500,
      messages: [{ role: 'user', content }]
    });
    let text = msg.content[0].text.trim();
    const data = _parseAIJson(text);
    ok(res, { ...data, comparaveis_online: precosReais, dados_municipio: dadosMun });
  } catch(e) {
    err(res, 'Erro na análise da área: ' + e.message);
  }
});

// ─── Caminho 2: Inteligência de Lançamento (completa) ───────────────────────
app.post('/api/inteligencia/inteligencia-lancamento', autenticar, async (req, res) => {
  if (!anthropic) return err(res, 'ANTHROPIC_API_KEY não configurado');
  const { cidade, tipo, dados_planta, area_m2, total_lotes, lote_area_media, nome_empreendimento, vgv_estimado } = req.body;
  if (!cidade) return err(res, 'cidade é obrigatória');

  // Busca dados em paralelo
  const [precosReais, dadosMun] = await Promise.all([
    _buscarPrecosImobiliarias(cidade, tipo).catch(() => []),
    _buscarDadosMunicipio(cidade).catch(() => ({ municipio: null, populacao: null, pib_pc: null, snippets_pd: [] }))
  ]);

  const contextPlanta = [];
  if (nome_empreendimento) contextPlanta.push(`Nome do empreendimento: ${nome_empreendimento}`);
  if (dados_planta) {
    const d = typeof dados_planta === 'string' ? JSON.parse(dados_planta) : dados_planta;
    if (d.total_lotes) contextPlanta.push(`Total de lotes: ${d.total_lotes}`);
    if (d.lote_area_media_m2) contextPlanta.push(`Área média dos lotes: ${d.lote_area_media_m2} m²`);
    if (d.lote_testada_m && d.lote_profundidade_m) contextPlanta.push(`Testada × Profundidade: ${d.lote_testada_m}m × ${d.lote_profundidade_m}m`);
    if (d.lote_area_minima_m2 && d.lote_area_maxima_m2) contextPlanta.push(`Faixa de área: ${d.lote_area_minima_m2}–${d.lote_area_maxima_m2} m²`);
    if (d.area_vendavel_m2) contextPlanta.push(`Área vendável: ${(d.area_vendavel_m2/10000).toFixed(2)} ha`);
  } else {
    if (total_lotes) contextPlanta.push(`Total de lotes / unidades: ${total_lotes}`);
    if (lote_area_media) contextPlanta.push(`Área média das unidades: ${lote_area_media} m²`);
    if (area_m2) contextPlanta.push(`Área vendável: ${(area_m2/10000).toFixed(2)} ha`);
  }
  if (vgv_estimado) contextPlanta.push(`VGV estimado: R$ ${Number(vgv_estimado).toLocaleString('pt-BR')}`);

  const ibge = dadosMun?.municipio;
  const contextIBGE = ibge ? `\n\n═══ DADOS IBGE — ${ibge.nome} ═══
${dadosMun.populacao ? `- População: ${dadosMun.populacao.toLocaleString('pt-BR')} habitantes` : ''}
${dadosMun.pib_pc ? `- PIB per capita: R$ ${Number(dadosMun.pib_pc).toLocaleString('pt-BR')}` : ''}
- Microrregião: ${ibge.microrregiao || '–'}
Use para calibrar número de corretores, demanda absorvida e perfil de compradores.` : '';

  const contextPrecos = precosReais.length > 0
    ? `\n\n═══ PREÇOS REAIS — ${precosReais.length} anúncios em ZAP, Viva Real e Imovelweb (${new Date().toLocaleDateString('pt-BR')}) ═══
${precosReais.map(p => `• ${p.descricao} → R$ ${p.preco_m2.toLocaleString('pt-BR')}/m² [${p.fonte}]`).join('\n')}

INSTRUÇÕES CRÍTICAS: Use ESTES dados como fonte primária para preco_m2_min, preco_m2_mediana e preco_m2_max. Calcule a mediana e percentis dos valores acima. Ajuste para lançamento (geralmente 5–15% acima do mercado secundário). Defina "confianca" como "alta" se houver 10+ anúncios, "media" se 3–9, "baixa" se menos de 3.`
    : `\n\nNota: Portais não retornaram dados para esta cidade hoje. Estime com dados de treinamento e defina confiança como "baixa".`;

  const prompt = `Você é um especialista em lançamentos imobiliários no Brasil, com expertise em ${cidade}.

Preciso de inteligência completa de mercado para o lançamento de um empreendimento:
- Tipo: ${tipo || 'loteamento residencial'}
- Localização: ${cidade}
${contextPlanta.length ? `- Dados do produto:\n${contextPlanta.map(p=>`  • ${p}`).join('\n')}` : ''}
${contextIBGE}${contextPrecos}

Responda em JSON com EXATAMENTE este formato (sem markdown, apenas JSON puro):
{
  "preco_m2_min": (número - menor preço praticado R$/m²),
  "preco_m2_mediana": (número - preço ideal de lançamento R$/m²),
  "preco_m2_max": (número - teto praticado no mercado R$/m²),
  "confianca": "baixa|media|alta",
  "resumo_mercado": "2-3 parágrafos sobre o mercado local, demanda atual, concorrência e tendências",
  "potencial_regiao": "Análise detalhada do potencial da região: crescimento urbano, infraestrutura, emprego, perfil de compradores, eventos macro que afetam a demanda",
  "fatores": ["fator1", "fator2", "fator3", "fator4", "fator5"] (fatores que afetam preço/absorção),
  "corretores": [
    {
      "nome": "Nome da imobiliária ou corretor",
      "especialidade": "tipo de imóvel que trabalha",
      "atuacao": "bairros/cidades de atuação",
      "contato": "telefone, site ou 'Buscar no CRECI-SC'",
      "relevancia": "por que é relevante para este lançamento"
    }
  ] (liste 8 a 12 corretores/imobiliárias mais relevantes e ativos na região, ordenados por importância),
  "condicoes_pagamento": [
    "Descrição de condição 1 (ex: 20% de entrada + 36x no boleto + 60% na entrega das escrituras)",
    "Descrição de condição 2",
    "Descrição de condição 3",
    "Descrição de condição 4"
  ] (4 a 6 condições de pagamento comuns e competitivas no mercado local),
  "recomendacoes_tabela": [
    "Recomendação 1 para a tabela de vendas",
    "Recomendação 2",
    "Recomendação 3",
    "Recomendação 4",
    "Recomendação 5"
  ] (5 a 8 recomendações práticas para montar a tabela: diferenciação por quadra/lote, escaladas de preço, bonificações, etc.),
  "aviso": "Dados estimados com base em conhecimento até ${new Date().getFullYear()}. Validar com pesquisa de campo e corretores locais antes de fixar tabela."
}`;

  try {
    const msg = await anthropic.messages.create({
      model: 'claude-sonnet-4-5',
      max_tokens: 8192,
      messages: [{ role: 'user', content: prompt }]
    });
    let text = msg.content[0].text.trim();
    const data = _parseAIJson(text);
    ok(res, { ...data, gerado_em: new Date().toISOString(), comparaveis_online: precosReais, dados_municipio: dadosMun });
  } catch(e) {
    err(res, 'Erro ao gerar inteligência: ' + e.message);
  }
});

// ─── Calibração de preço com comparáveis reais ───────────────────────────────
app.post('/api/inteligencia/calibrar-preco', autenticar, async (req, res) => {
  if (!anthropic) return err(res, 'ANTHROPIC_API_KEY não configurado');
  const { cidade, tipo, comparaveis, analise_original } = req.body;
  if (!cidade) return err(res, 'cidade é obrigatória');
  if (!comparaveis?.length) return err(res, 'informe ao menos um comparável');

  const listComp = comparaveis.map((c, i) =>
    `${i+1}. ${c.descricao || 'sem descrição'}: R$ ${c.preco_m2}/m²`
  ).join('\n');

  const resumoOriginal = analise_original
    ? `\n\nAnálise de IA anterior para a região:\n- Tipo recomendado: ${analise_original.tipo_recomendado || '–'}\n- Estimativa original: ${analise_original.preco_m2_estimado || '–'}\n- Potencial de mercado: ${analise_original.potencial_mercado || '–'}`
    : '';

  const prompt = `Você é um especialista em avaliação imobiliária no Brasil. Analise os comparáveis de mercado fornecidos pelo usuário para ${cidade}${tipo ? ` (produto: ${tipo})` : ''} e forneça uma estimativa calibrada de preço por m².${resumoOriginal}

Comparáveis reais informados pelo usuário:
${listComp}

Com base EXCLUSIVAMENTE nesses comparáveis locais (não use estimativas genéricas nacionais), forneça:

Responda APENAS com JSON válido, sem markdown, neste formato exato:
{
  "preco_m2_min": 120,
  "preco_m2_max": 180,
  "preco_m2_mediana": 150,
  "confianca": "alta|media|baixa",
  "num_comparaveis": 3,
  "analise": "Breve análise dos comparáveis e o que eles indicam sobre o mercado local.",
  "outliers": ["descrição de comparável discrepante se houver"],
  "recomendacao": "Recomendação de preço de lançamento com base nos dados locais.",
  "aviso": "Nota sobre limitações desta análise."
}`;

  try {
    const msg = await anthropic.messages.create({
      model: 'claude-sonnet-4-5',
      max_tokens: 2048,
      messages: [{ role: 'user', content: prompt }]
    });
    const data = _parseAIJson(msg.content[0].text.trim());
    ok(res, { ...data, calibrado_em: new Date().toISOString(), cidade, num_comparaveis: comparaveis.length });
  } catch(e) {
    err(res, 'Erro ao calibrar preço: ' + e.message);
  }
});

// ─── CORRETOR: CONTROLE DE ACESSO A EMPREENDIMENTOS ──────────────────────────

try { db.exec(`CREATE TABLE IF NOT EXISTS corretor_empreendimento_acesso (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  corretor_id INTEGER NOT NULL REFERENCES corretores(id) ON DELETE CASCADE,
  empreendimento_id INTEGER NOT NULL REFERENCES empreendimentos(id) ON DELETE CASCADE,
  liberado INTEGER NOT NULL DEFAULT 1,
  pode_ver_tabela INTEGER NOT NULL DEFAULT 1,
  pode_reservar INTEGER NOT NULL DEFAULT 1,
  criado_em TEXT DEFAULT (datetime('now')),
  UNIQUE(corretor_id, empreendimento_id)
)`); } catch(_) {}
try { db.exec(`ALTER TABLE corretor_empreendimento_acesso ADD COLUMN pode_ver_tabela INTEGER NOT NULL DEFAULT 1`); } catch(_) {}
try { db.exec(`ALTER TABLE corretor_empreendimento_acesso ADD COLUMN pode_reservar INTEGER NOT NULL DEFAULT 1`); } catch(_) {}

// Corrige leads migrados de corretor_clientes que ficaram sem tipo_cadastro='pasta'
try { db.prepare(`UPDATE leads SET tipo_cadastro='pasta' WHERE origem='corretor_crm' AND (tipo_cadastro IS NULL OR tipo_cadastro != 'pasta')`).run(); } catch(_) {}

// Empreendimentos acessíveis pelo corretor logado (com permissões granulares)
app.get('/api/corretor/empreendimentos', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['corretor','gestor','admin'].includes(u.perfil)) return err(res, 'Acesso restrito', 403);
  if (u.perfil === 'admin' || u.perfil === 'gestor') {
    return ok(res, db.prepare(`SELECT id, nome, cidade, estado, tipo, status, espelho_slug, 1 AS pode_ver_tabela, 1 AS pode_reservar FROM empreendimentos ORDER BY nome`).all());
  }
  const cid = u.corretor_id;
  if (!cid) return ok(res, []);
  const temRegistro = db.prepare('SELECT 1 FROM corretor_empreendimento_acesso WHERE corretor_id=? LIMIT 1').get(cid);
  if (!temRegistro) {
    return ok(res, db.prepare(`
      SELECT e.id, e.nome, e.cidade, e.estado, e.tipo, e.status, e.espelho_slug,
        CASE WHEN l.id IS NOT NULL THEN 1 ELSE COALESCE(e.config_ver_tabela,1) END AS pode_ver_tabela,
        CASE WHEN l.id IS NOT NULL THEN 1 ELSE COALESCE(e.config_reservar,1)   END AS pode_reservar
      FROM empreendimentos e
      LEFT JOIN lancamentos l ON l.empreendimento_id = e.id AND l.status = 'ativo'
      WHERE COALESCE(e.config_visivel,1)=1 ORDER BY e.nome
    `).all());
  }
  ok(res, db.prepare(`
    SELECT e.id, e.nome, e.cidade, e.estado, e.tipo, e.status, e.espelho_slug,
           CASE WHEN l.id IS NOT NULL THEN 1 ELSE COALESCE(a.pode_ver_tabela,1) * COALESCE(e.config_ver_tabela,1) END AS pode_ver_tabela,
           CASE WHEN l.id IS NOT NULL THEN 1 ELSE COALESCE(a.pode_reservar,1)   * COALESCE(e.config_reservar,1)   END AS pode_reservar
    FROM empreendimentos e
    JOIN corretor_empreendimento_acesso a ON a.empreendimento_id = e.id AND a.corretor_id = ?
    LEFT JOIN lancamentos l ON l.empreendimento_id = e.id AND l.status = 'ativo'
    WHERE a.liberado = 1 AND COALESCE(e.config_visivel,1) = 1
    ORDER BY e.nome
  `).all(cid));
});

// Admin: lista empreendimentos com permissões por corretor
app.get('/api/admin/corretor/:id/empreendimentos', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor'].includes(u.perfil)) return err(res, 'Acesso restrito', 403);
  const cid = parseInt(req.params.id);
  const emps = db.prepare(`SELECT id, nome, cidade, estado, tipo, status FROM empreendimentos ORDER BY nome`).all();
  const acessos = db.prepare('SELECT empreendimento_id, liberado, pode_ver_tabela, pode_reservar FROM corretor_empreendimento_acesso WHERE corretor_id=?').all(cid);
  const acessoMap = {};
  acessos.forEach(a => { acessoMap[a.empreendimento_id] = a; });
  const temRegistro = acessos.length > 0;
  ok(res, emps.map(e => {
    const a = acessoMap[e.id];
    return {
      ...e,
      liberado:        a ? a.liberado        : (temRegistro ? 1 : 1),
      pode_ver_tabela: a ? a.pode_ver_tabela : 1,
      pode_reservar:   a ? a.pode_reservar   : 1,
    };
  }));
});

// Admin: salva permissões de um corretor em um empreendimento
app.post('/api/admin/corretor/:id/empreendimento-acesso', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor'].includes(u.perfil)) return err(res, 'Acesso restrito', 403);
  const cid = parseInt(req.params.id);
  const { empreendimento_id, liberado, pode_ver_tabela, pode_reservar } = req.body;
  if (!empreendimento_id) return err(res, 'empreendimento_id obrigatório');
  const eid = parseInt(empreendimento_id);
  db.prepare(`
    INSERT INTO corretor_empreendimento_acesso (corretor_id, empreendimento_id, liberado, pode_ver_tabela, pode_reservar)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(corretor_id, empreendimento_id) DO UPDATE SET
      liberado=excluded.liberado,
      pode_ver_tabela=excluded.pode_ver_tabela,
      pode_reservar=excluded.pode_reservar
  `).run(cid, eid, liberado?1:0, pode_ver_tabela?1:0, pode_reservar?1:0);
  ok(res, { corretor_id: cid, empreendimento_id: eid, liberado: liberado?1:0, pode_ver_tabela: pode_ver_tabela?1:0, pode_reservar: pode_reservar?1:0 });
});

// Admin: configuração global de tabela/reservas por empreendimento
app.post('/api/admin/empreendimento/:id/config-corretores', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor'].includes(u.perfil)) return err(res, 'Acesso restrito', 403);
  const eid = parseInt(req.params.id);
  const { config_ver_tabela, config_reservar } = req.body;
  db.prepare(`UPDATE empreendimentos SET config_ver_tabela=?, config_reservar=? WHERE id=?`)
    .run(config_ver_tabela ? 1 : 0, config_reservar ? 1 : 0, eid);
  ok(res, { id: eid, config_ver_tabela: config_ver_tabela ? 1 : 0, config_reservar: config_reservar ? 1 : 0 });
});

// ─── HISTÓRICO DE ALTERAÇÕES DE UNIDADE ──────────────────────────────────────

try {
  db.exec(`CREATE TABLE IF NOT EXISTS unidade_historico (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    unidade_id INTEGER NOT NULL,
    status_anterior TEXT,
    status_novo TEXT NOT NULL,
    usuario_nome TEXT,
    usuario_perfil TEXT,
    venda_id INTEGER,
    observacao TEXT,
    criado_em TEXT DEFAULT (datetime('now','localtime'))
  )`);
} catch(_) {}

function _logUnidade(unidadeId, de, para, usuario, vendaId, obs) {
  try {
    db.prepare(`INSERT INTO unidade_historico
      (unidade_id, status_anterior, status_novo, usuario_nome, usuario_perfil, venda_id, observacao)
      VALUES (?,?,?,?,?,?,?)`)
    .run(
      unidadeId, de || null, para,
      usuario?.nome || usuario?.email || 'sistema',
      usuario?.perfil || 'sistema',
      vendaId || null,
      obs || null
    );
  } catch(_) {}
}

// ─── SISTEMA DE LANÇAMENTO IMOBILIÁRIO ────────────────────────────────────────

try {
  db.exec(`CREATE TABLE IF NOT EXISTS lancamentos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    empreendimento_id INTEGER NOT NULL,
    nome TEXT,
    data_hora_inicio TEXT NOT NULL,
    data_hora_fim TEXT,
    status TEXT DEFAULT 'agendado',
    criado_em TEXT DEFAULT (datetime('now','localtime'))
  )`);
} catch(_) {}

// Atualiza status do lançamento com base no tempo atual
function _syncLanc(lanc) {
  if (!lanc) return null;
  const now = new Date().toISOString();
  if (lanc.status === 'agendado' && now >= lanc.data_hora_inicio) {
    db.prepare("UPDATE lancamentos SET status='ativo' WHERE id=?").run(lanc.id);
    db.prepare("UPDATE empreendimentos SET config_reservar=1, config_ver_tabela=1 WHERE id=?").run(lanc.empreendimento_id);
    lanc = { ...lanc, status: 'ativo' };
  }
  if (lanc.status === 'ativo' && lanc.data_hora_fim && now >= lanc.data_hora_fim) {
    db.prepare("UPDATE lancamentos SET status='encerrado' WHERE id=?").run(lanc.id);
    lanc = { ...lanc, status: 'encerrado' };
  }
  return lanc;
}

function _getLancAtivo(empId) {
  const lanc = db.prepare("SELECT * FROM lancamentos WHERE empreendimento_id=? AND status IN ('agendado','ativo') ORDER BY data_hora_inicio DESC LIMIT 1").get(empId);
  return _syncLanc(lanc);
}

// GET /api/server-time — tempo do servidor (sem auth)
app.get('/api/server-time', (req, res) => ok(res, { iso: new Date().toISOString() }));

// GET /api/lancamento/:empId — status atual para o espelho (corretor e admin)
app.get('/api/lancamento/:empId', autenticar, (req, res) => {
  const empId = parseInt(req.params.empId);
  // Busca o mais recente por id (novo agendamento sempre sobrepõe encerrado)
  let lanc = db.prepare("SELECT * FROM lancamentos WHERE empreendimento_id=? ORDER BY id DESC LIMIT 1").get(empId);
  if (!lanc) return ok(res, null);
  lanc = _syncLanc(lanc);
  ok(res, { ...lanc, server_time: new Date().toISOString() });
});

// GET /api/lancamentos — lista todos (admin)
app.get('/api/lancamentos', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor'].includes(u.perfil)) return err(res, 'Acesso restrito', 403);
  const rows = db.prepare(`SELECT l.*, e.nome as emp_nome FROM lancamentos l LEFT JOIN empreendimentos e ON e.id=l.empreendimento_id ORDER BY l.data_hora_inicio DESC LIMIT 200`).all();
  ok(res, rows);
});

// POST /api/lancamentos — criar (admin)
app.post('/api/lancamentos', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor'].includes(u.perfil)) return err(res, 'Acesso restrito', 403);
  const { empreendimento_id, nome, data_hora_inicio, data_hora_fim } = req.body;
  if (!empreendimento_id || !data_hora_inicio) return err(res, 'empreendimento_id e data_hora_inicio obrigatórios');
  // Cancela agendamentos ativos do mesmo empreendimento
  db.prepare("UPDATE lancamentos SET status='cancelado' WHERE empreendimento_id=? AND status IN ('agendado','ativo')").run(empreendimento_id);
  const r = db.prepare("INSERT INTO lancamentos (empreendimento_id,nome,data_hora_inicio,data_hora_fim,status) VALUES (?,?,?,?,?)")
    .run(empreendimento_id, nome||null, data_hora_inicio, data_hora_fim||null, 'agendado');
  ok(res, { id: r.lastInsertRowid });
});

// PUT /api/lancamentos/:id — editar agendamento (admin)
app.put('/api/lancamentos/:id', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor'].includes(u.perfil)) return err(res, 'Acesso restrito', 403);
  const id = parseInt(req.params.id);
  const lanc = db.prepare("SELECT * FROM lancamentos WHERE id=?").get(id);
  if (!lanc) return err(res, 'Não encontrado', 404);
  if (lanc.status === 'cancelado') return err(res, 'Lançamento cancelado não pode ser editado');
  const { nome, data_hora_inicio, data_hora_fim } = req.body;
  // Se estava encerrado e recebe nova data de início futura, volta para agendado
  let novoStatus = lanc.status;
  if (lanc.status === 'encerrado' && data_hora_inicio) {
    const now = new Date().toISOString();
    novoStatus = data_hora_inicio > now ? 'agendado' : 'ativo';
  }
  db.prepare("UPDATE lancamentos SET nome=COALESCE(?,nome), data_hora_inicio=COALESCE(?,data_hora_inicio), data_hora_fim=?, status=? WHERE id=?")
    .run(nome||null, data_hora_inicio||null, data_hora_fim||null, novoStatus, id);
  ok(res, {});
});

// DELETE /api/lancamentos/:id — cancelar (admin)
app.delete('/api/lancamentos/:id', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor'].includes(u.perfil)) return err(res, 'Acesso restrito', 403);
  db.prepare("UPDATE lancamentos SET status='cancelado' WHERE id=? AND status NOT IN ('encerrado')").run(req.params.id);
  ok(res, {});
});

// POST /api/lancamentos/:id/abrir — ativar agora (admin)
app.post('/api/lancamentos/:id/abrir', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor'].includes(u.perfil)) return err(res, 'Acesso restrito', 403);
  const lanc = db.prepare("SELECT * FROM lancamentos WHERE id=?").get(req.params.id);
  if (!lanc) return err(res, 'Não encontrado', 404);
  db.prepare("UPDATE lancamentos SET status='ativo', data_hora_inicio=? WHERE id=?").run(new Date().toISOString(), req.params.id);
  db.prepare("UPDATE empreendimentos SET config_reservar=1, config_ver_tabela=1 WHERE id=?").run(lanc.empreendimento_id);
  ok(res, {});
});

// POST /api/lancamentos/:id/encerrar — encerrar agora (admin)
app.post('/api/lancamentos/:id/encerrar', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor'].includes(u.perfil)) return err(res, 'Acesso restrito', 403);
  db.prepare("UPDATE lancamentos SET status='encerrado', data_hora_fim=? WHERE id=?").run(new Date().toISOString(), req.params.id);
  ok(res, {});
});

// ─────────────────────────────────────────────────────────────────────────────

// GET /api/unidades/:id/historico — histórico de alterações (admin/gestor)
app.get('/api/unidades/:id/historico', autenticar, (req, res) => {
  const u = req.usuario;
  if (!['admin','gestor'].includes(u?.perfil)) return err(res, 'Sem permissão', 403);
  const unidadeId = parseInt(req.params.id);
  const rows = db.prepare(`
    SELECT h.*, v.id as venda_id,
      l.nome as lead_nome, c.nome as corretor_nome
    FROM unidade_historico h
    LEFT JOIN vendas v ON v.id = h.venda_id
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN corretores c ON c.id = v.corretor_id
    WHERE h.unidade_id = ?
    ORDER BY h.id DESC
    LIMIT 100
  `).all(unidadeId);
  ok(res, rows);
});

// ─── CARTEIRA DE RECEBÍVEIS ───────────────────────────────────────────────────

function _carteiraAdmin(req, res) {
  if (!['admin','gestor','incorporador'].includes(req.usuario?.perfil)) {
    err(res, 'Acesso negado', 403); return false;
  }
  return true;
}

function _gerarCronogramaParcelas(venda, cfg) {
  let cond;
  try { cond = JSON.parse(venda.condicao_proposta || 'null'); } catch(_) { cond = null; }
  if (!cond?.parcelas?.length) return [];
  const parcelas = [];
  let numero = 0, mesOffset = 0;
  const base = new Date(cfg.data_primeiro_vencimento + 'T12:00:00Z');
  for (const grupo of cond.parcelas) {
    const qtd = Math.max(1, parseInt(grupo.qtd) || 1);
    const titulo = (grupo.titulo || 'Parcela').trim();
    const tipo = /entrada/i.test(titulo) ? 'entrada' : /refor[cç]/i.test(titulo) ? 'reforco' : 'parcela';
    let valorUnit = 0;
    if (grupo.valor_rs != null) {
      valorUnit = grupo.tipo_valor === '%' ? grupo.valor_rs / qtd : grupo.valor_rs;
    } else {
      valorUnit = grupo.valor || 0;
    }
    valorUnit = Math.round(valorUnit * 100) / 100;
    for (let i = 0; i < qtd; i++) {
      numero++;
      const d = new Date(base);
      d.setUTCMonth(d.getUTCMonth() + mesOffset);
      parcelas.push({ numero, tipo, descricao: qtd > 1 ? `${titulo} ${i + 1}/${qtd}` : titulo, valor_original: valorUnit, data_vencimento: d.toISOString().slice(0, 10) });
      mesOffset++;
    }
  }
  return parcelas;
}

app.get('/api/carteira/contratos/:empId', autenticar, (req, res) => {
  if (!_carteiraAdmin(req, res)) return;
  const empId = parseInt(req.params.empId);
  const rows = db.prepare(`
    SELECT v.id, v.data_venda, v.condicao_proposta,
      l.nome as lead_nome, u.lote, u.quadra, u.preco
    FROM vendas v
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN unidades u ON u.id = v.unidade_id
    WHERE v.empreendimento_id = ? AND v.status IN ('pre_reserva','reserva','proposta','ativo')
    ORDER BY u.quadra, CAST(u.lote AS REAL), u.lote
  `).all(empId);
  ok(res, rows);
});

app.get('/api/carteira/resumo/:empId', autenticar, (req, res) => {
  if (!_carteiraAdmin(req, res)) return;
  const empId = parseInt(req.params.empId);
  const hoje = new Date().toISOString().slice(0, 10);
  const mesAtual = hoje.slice(0, 7);
  db.prepare(`UPDATE carteira_parcelas SET status='atrasado', atualizado_em=CURRENT_TIMESTAMP WHERE empreendimento_id=? AND status='pendente' AND data_vencimento<?`).run(empId, hoje);
  const total = db.prepare(`SELECT COALESCE(SUM(valor_original),0) as v, COUNT(*) as n FROM carteira_parcelas WHERE empreendimento_id=? AND status NOT IN ('cancelado')`).get(empId);
  const pagas = db.prepare(`SELECT COALESCE(SUM(COALESCE(valor_pago,valor_original)),0) as v, COUNT(*) as n FROM carteira_parcelas WHERE empreendimento_id=? AND status='pago'`).get(empId);
  const atrasadas = db.prepare(`SELECT COALESCE(SUM(valor_original),0) as v, COUNT(*) as n FROM carteira_parcelas WHERE empreendimento_id=? AND status='atrasado'`).get(empId);
  const doMes = db.prepare(`SELECT COALESCE(SUM(valor_original),0) as v, COUNT(*) as n FROM carteira_parcelas WHERE empreendimento_id=? AND data_vencimento LIKE ? AND status NOT IN ('pago','cancelado')`).get(empId, mesAtual + '%');
  const d30 = new Date(); d30.setDate(d30.getDate() - 30); const s30 = d30.toISOString().slice(0, 10);
  const d60 = new Date(); d60.setDate(d60.getDate() - 60); const s60 = d60.toISOString().slice(0, 10);
  const d90 = new Date(); d90.setDate(d90.getDate() - 90); const s90 = d90.toISOString().slice(0, 10);
  const ag30  = db.prepare(`SELECT COALESCE(SUM(valor_original),0) as v, COUNT(*) as n FROM carteira_parcelas WHERE empreendimento_id=? AND status='atrasado' AND data_vencimento>=?`).get(empId, s30);
  const ag60  = db.prepare(`SELECT COALESCE(SUM(valor_original),0) as v, COUNT(*) as n FROM carteira_parcelas WHERE empreendimento_id=? AND status='atrasado' AND data_vencimento>=? AND data_vencimento<?`).get(empId, s60, s30);
  const ag90  = db.prepare(`SELECT COALESCE(SUM(valor_original),0) as v, COUNT(*) as n FROM carteira_parcelas WHERE empreendimento_id=? AND status='atrasado' AND data_vencimento>=? AND data_vencimento<?`).get(empId, s90, s60);
  const agMais = db.prepare(`SELECT COALESCE(SUM(valor_original),0) as v, COUNT(*) as n FROM carteira_parcelas WHERE empreendimento_id=? AND status='atrasado' AND data_vencimento<?`).get(empId, s90);
  ok(res, { total, pagas, atrasadas, doMes, aging: { d30: ag30, d60: ag60, d90: ag90, mais: agMais } });
});

app.get('/api/carteira/parcelas/:empId', autenticar, (req, res) => {
  if (!_carteiraAdmin(req, res)) return;
  const empId = parseInt(req.params.empId);
  const hoje = new Date().toISOString().slice(0, 10);
  db.prepare(`UPDATE carteira_parcelas SET status='atrasado', atualizado_em=CURRENT_TIMESTAMP WHERE empreendimento_id=? AND status='pendente' AND data_vencimento<?`).run(empId, hoje);
  const { status, mes, venda_id } = req.query;
  let sql = `SELECT cp.*, l.nome as lead_nome, u.lote, u.quadra FROM carteira_parcelas cp LEFT JOIN vendas v ON v.id=cp.venda_id LEFT JOIN leads l ON l.id=v.lead_id LEFT JOIN unidades u ON u.id=v.unidade_id WHERE cp.empreendimento_id=?`;
  const params = [empId];
  if (status && status !== 'todos') { sql += ` AND cp.status=?`; params.push(status); }
  if (mes) { sql += ` AND cp.data_vencimento LIKE ?`; params.push(mes + '%'); }
  if (venda_id) { sql += ` AND cp.venda_id=?`; params.push(parseInt(venda_id)); }
  sql += ` ORDER BY cp.data_vencimento, cp.venda_id, cp.numero LIMIT 500`;
  ok(res, db.prepare(sql).all(...params));
});

app.post('/api/carteira/:vendaId/gerar', autenticar, (req, res) => {
  if (!_carteiraAdmin(req, res)) return;
  const vendaId = parseInt(req.params.vendaId);
  const { data_primeiro_vencimento, indice = 'nenhum', juros_mora_pct = 0, multa_atraso_pct = 2 } = req.body;
  if (!data_primeiro_vencimento) return err(res, 'Data do primeiro vencimento obrigatória');
  const venda = db.prepare(`SELECT v.*, e.id as emp_id FROM vendas v JOIN empreendimentos e ON e.id=v.empreendimento_id WHERE v.id=?`).get(vendaId);
  if (!venda) return err(res, 'Venda não encontrada', 404);
  const parcelas = _gerarCronogramaParcelas(venda, { data_primeiro_vencimento });
  if (!parcelas.length) return err(res, 'Sem condição de pagamento cadastrada nesta venda.');
  db.transaction(() => {
    db.prepare(`DELETE FROM carteira_parcelas WHERE venda_id=?`).run(vendaId);
    db.prepare(`INSERT OR REPLACE INTO carteira_config(venda_id,indice,periodicidade,juros_mora_pct,multa_atraso_pct,data_primeiro_vencimento) VALUES(?,?,?,?,?,?)`).run(vendaId, indice, 'mensal', parseFloat(juros_mora_pct), parseFloat(multa_atraso_pct), data_primeiro_vencimento);
    const stmt = db.prepare(`INSERT INTO carteira_parcelas(venda_id,empreendimento_id,numero,tipo,descricao,valor_original,data_vencimento) VALUES(?,?,?,?,?,?,?)`);
    for (const p of parcelas) stmt.run(vendaId, venda.emp_id, p.numero, p.tipo, p.descricao, p.valor_original, p.data_vencimento);
  })();
  ok(res, { geradas: parcelas.length, preview: parcelas.slice(0, 5) });
});

app.post('/api/carteira/parcela/:id/pagar', autenticar, (req, res) => {
  if (!_carteiraAdmin(req, res)) return;
  const { data_pagamento, valor_pago, observacoes } = req.body;
  const hoje = new Date().toISOString().slice(0, 10);
  db.prepare(`UPDATE carteira_parcelas SET status='pago', data_pagamento=?, valor_pago=?, observacoes=?, atualizado_em=CURRENT_TIMESTAMP WHERE id=?`).run(data_pagamento || hoje, valor_pago != null ? parseFloat(valor_pago) : null, observacoes || null, parseInt(req.params.id));
  ok(res, { ok: true });
});

app.post('/api/carteira/baixar-multiplas', autenticar, (req, res) => {
  if (!_carteiraAdmin(req, res)) return;
  const { ids, data_pagamento } = req.body;
  if (!Array.isArray(ids) || !ids.length) return err(res, 'Nenhuma parcela selecionada');
  const hoje = new Date().toISOString().slice(0, 10);
  const stmt = db.prepare(`UPDATE carteira_parcelas SET status='pago', data_pagamento=?, atualizado_em=CURRENT_TIMESTAMP WHERE id=? AND status!='pago'`);
  db.transaction(() => ids.forEach(id => stmt.run(data_pagamento || hoje, parseInt(id))))();
  ok(res, { baixadas: ids.length });
});

app.post('/api/carteira/parcela/:id/estornar', autenticar, (req, res) => {
  if (!_carteiraAdmin(req, res)) return;
  const p = db.prepare(`SELECT data_vencimento FROM carteira_parcelas WHERE id=?`).get(parseInt(req.params.id));
  const hoje = new Date().toISOString().slice(0, 10);
  const novoStatus = p && p.data_vencimento < hoje ? 'atrasado' : 'pendente';
  db.prepare(`UPDATE carteira_parcelas SET status=?, data_pagamento=NULL, valor_pago=NULL, observacoes=NULL, atualizado_em=CURRENT_TIMESTAMP WHERE id=?`).run(novoStatus, parseInt(req.params.id));
  ok(res, { ok: true });
});

app.post('/api/carteira/parcela/:id/renegociar', autenticar, (req, res) => {
  if (!_carteiraAdmin(req, res)) return;
  const { nova_data, novo_valor, observacoes } = req.body;
  db.prepare(`UPDATE carteira_parcelas SET status='renegociado', data_vencimento=COALESCE(?,data_vencimento), valor_original=COALESCE(?,valor_original), observacoes=?, atualizado_em=CURRENT_TIMESTAMP WHERE id=?`).run(nova_data || null, novo_valor != null ? parseFloat(novo_valor) : null, observacoes || null, parseInt(req.params.id));
  ok(res, { ok: true });
});

app.put('/api/carteira/parcela/:id', autenticar, (req, res) => {
  if (!_carteiraAdmin(req, res)) return;
  const { descricao, valor_original, data_vencimento, status, observacoes } = req.body;
  db.prepare(`UPDATE carteira_parcelas SET descricao=COALESCE(?,descricao), valor_original=COALESCE(?,valor_original), data_vencimento=COALESCE(?,data_vencimento), status=COALESCE(?,status), observacoes=COALESCE(?,observacoes), atualizado_em=CURRENT_TIMESTAMP WHERE id=?`).run(descricao || null, valor_original != null ? parseFloat(valor_original) : null, data_vencimento || null, status || null, observacoes !== undefined ? observacoes : null, parseInt(req.params.id));
  ok(res, { ok: true });
});

// ─── FICHAS DE RESERVA (HTML printável → PDF) ────────────────────────────────

function _fichaHtml(rows, empNome, titulo, baseUrl, token) {
  const fmt = v => v != null ? new Intl.NumberFormat('pt-BR', { style: 'currency', currency: 'BRL' }).format(v) : '—';
  const d = (v) => v ? new Date(v).toLocaleDateString('pt-BR') : '—';
  const s = (v) => v || '—';
  const statusLabel = { pre_reserva: 'Pré-reserva', reserva: 'Reserva', proposta: 'Proposta', aprovado: 'Aprovado', ativo: 'Ativo' };

  const fichas = rows.map((r, i) => {
    const docs = r._docs || [];
    const tkParam = token ? `?token=${encodeURIComponent(token)}` : '';
    const zipUrl = docs.length > 0 && r.venda_id ? `${baseUrl}/fichas/documentos-zip/${r.venda_id}${tkParam}` : null;
    const docsConteudo = docs.length ? docs.map(doc => {
          if (!doc.dados) return `<div class="doc-item doc-file"><div class="doc-icon">📄</div><div class="doc-label">${s(doc.tipo)}<br><span style="color:#999;font-size:11px">${s(doc.nome_original)}</span></div><span style="font-size:11px;color:#999">Indisponível</span></div>`;
          const buf = Buffer.isBuffer(doc.dados) ? doc.dados : Buffer.from(doc.dados, 'base64');
          const b64 = buf.toString('base64');
          const mime = doc.mime_type || 'application/octet-stream';
          const dataUri = `data:${mime};base64,${b64}`;
          const nome = s(doc.nome_original);
          if (mime.startsWith('image/')) {
            return `<div class="doc-item"><img src="${dataUri}" style="max-width:100%;max-height:280px;border-radius:4px;border:1px solid #ddd"/><div class="doc-label">${s(doc.tipo)} — ${nome} <a href="${dataUri}" download="${nome}" style="font-size:10px;color:#1a56db;margin-left:4px">⬇ baixar</a></div></div>`;
          }
          if (mime === 'application/pdf') {
            return `<div class="doc-item doc-file"><div class="doc-icon" style="font-size:36px">📄</div><div class="doc-label">${s(doc.tipo)}<br><span style="color:#555;font-size:11px">${nome}</span></div><a href="${dataUri}" download="${nome}" style="font-size:12px;color:#1a56db;font-weight:600">⬇ Baixar PDF</a></div>`;
          }
          return `<div class="doc-item doc-file"><div class="doc-icon">📄</div><div class="doc-label">${s(doc.tipo)}<br><span style="color:#555;font-size:11px">${nome}</span></div><a href="${dataUri}" download="${nome}" style="font-size:11px;color:#1a56db">⬇ Baixar</a></div>`;
        }).join('')
      : (r.lead_id
          ? `<p style="font-size:12px;color:#888;margin:0">Nenhum documento enviado para este cliente.</p>`
          : `<p style="font-size:12px;color:#c0392b;margin:0">⚠️ Nenhum cliente vinculado a esta reserva — vincule um cliente via <b>Editar Reserva</b> para os documentos aparecerem.</p>`);
    const docsHtml = `
      <div class="secao secao-docs">
        <div class="secao-titulo" style="display:flex;align-items:center;justify-content:space-between">
          <span>Documentos Anexados</span>
          ${zipUrl ? `<a href="${zipUrl}" download style="font-size:11px;font-weight:700;color:#1a56db;text-decoration:none;background:#e8f0fe;border:1px solid #c5d6f8;border-radius:6px;padding:4px 10px;white-space:nowrap">📥 BAIXAR TODOS (ZIP)</a>` : ''}
        </div>
        <div class="docs-grid">${docsConteudo}</div>
      </div>`;

    // Condicao de pagamento — parseia JSON completo com parcelas
    let condObj = null;
    try { condObj = JSON.parse(r.condicao_proposta || 'null'); } catch(_) {}
    const condNome = condObj ? (condObj.descricao || condObj.nome || null) : (r.condicao_proposta || null);
    const condParcelasHtml = (() => {
      if (!condObj?.parcelas?.length) return condNome ? `<div style="margin-top:8px"><b>Condição:</b> ${condNome}</div>` : '';
      const totalCond = condObj.parcelas.reduce((s, g) => {
        const qtd = parseInt(g.qtd) || 1;
        const v = g.valor_rs != null ? (g.tipo_valor === '%' ? g.valor_rs : g.valor_rs) : (g.valor || 0);
        return s + v;
      }, 0);
      const linhas = condObj.parcelas.map(g => {
        const qtd = parseInt(g.qtd) || 1;
        const titulo = g.titulo || 'Parcela';
        const valorUnit = g.valor_rs != null
          ? (g.tipo_valor === '%' ? g.valor_rs / qtd : g.valor_rs)
          : (g.valor || 0);
        const subtotal = valorUnit * qtd;
        return `<tr>
          <td style="padding:5px 8px;border-bottom:1px solid #eee">${titulo}</td>
          <td style="padding:5px 8px;border-bottom:1px solid #eee;text-align:center">${qtd}x</td>
          <td style="padding:5px 8px;border-bottom:1px solid #eee;text-align:right">${fmt(valorUnit)}</td>
          <td style="padding:5px 8px;border-bottom:1px solid #eee;text-align:right;font-weight:600">${fmt(subtotal)}</td>
        </tr>`;
      }).join('');
      return `<div style="margin-top:10px">
        ${condNome ? `<div style="font-size:12px;font-weight:700;margin-bottom:6px;color:#1e3a5f">${condNome}</div>` : ''}
        <table style="width:100%;border-collapse:collapse;font-size:12px">
          <thead><tr style="background:#f0f4fa">
            <th style="padding:5px 8px;text-align:left;font-size:10px;text-transform:uppercase;letter-spacing:.5px;color:#555">Tipo</th>
            <th style="padding:5px 8px;text-align:center;font-size:10px;text-transform:uppercase;letter-spacing:.5px;color:#555">Qtd</th>
            <th style="padding:5px 8px;text-align:right;font-size:10px;text-transform:uppercase;letter-spacing:.5px;color:#555">Valor Unit.</th>
            <th style="padding:5px 8px;text-align:right;font-size:10px;text-transform:uppercase;letter-spacing:.5px;color:#555">Subtotal</th>
          </tr></thead>
          <tbody>${linhas}</tbody>
          <tfoot><tr style="background:#f0f4fa;font-weight:700">
            <td colspan="3" style="padding:6px 8px;text-align:right">Total</td>
            <td style="padding:6px 8px;text-align:right;color:#1e3a5f">${fmt(r.valor_total || r.valor)}</td>
          </tfoot>
        </table>
      </div>`;
    })();

    return `<div class="ficha${i > 0 ? ' quebra' : ''}">
      <div class="ficha-header">
        <div>
          <div class="emp-nome">${s(empNome)}</div>
          <div class="ficha-titulo">Ficha de Reserva</div>
        </div>
        <div class="ficha-meta">
          <div><b>Lote:</b> ${r.quadra ? `Quadra ${r.quadra} — ` : ''}Lote ${s(r.lote)}</div>
          <div><b>Área:</b> ${r.area_m2 ? `${r.area_m2} m²` : '—'}</div>
          <div><b>Status:</b> ${statusLabel[r.status] || s(r.status)}</div>
          <div><b>Data:</b> ${d(r.data_venda)}</div>
          <div style="margin-top:4px"><b>Valor Total:</b> ${fmt(r.valor_total || r.valor)}</div>
        </div>
      </div>

      ${r.pessoa_juridica ? `
      <div class="secao">
        <div class="secao-titulo">Dados da Pessoa Jurídica</div>
        <div class="grid2">
          <div><b>Razão Social:</b> ${s(r.razao_social)}</div>
          <div><b>CNPJ:</b> ${s(r.cnpj)}</div>
          <div><b>Insc. Estadual:</b> ${s(r.inscricao_estadual)}</div>
          <div><b>Insc. Municipal:</b> ${s(r.inscricao_municipal)}</div>
        </div>
        ${(r.representante_nome || r.representante_cpf || r.representante_rg || r.representante_cargo) ? `
        <div style="margin-top:10px;padding-top:8px;border-top:1px solid #eee">
          <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:#555;margin-bottom:6px">Representante Legal</div>
          <div class="grid2">
            <div><b>Nome:</b> ${s(r.representante_nome)}</div>
            <div><b>CPF:</b> ${s(r.representante_cpf)}</div>
            <div><b>RG:</b> ${s(r.representante_rg)}</div>
            <div><b>Cargo:</b> ${s(r.representante_cargo)}</div>
          </div>
        </div>` : ''}
      </div>
      <div class="secao">
        <div class="secao-titulo">Dados do Contato / Sócio</div>
        <div class="grid2">
          <div><b>Nome:</b> ${s(r.lead_nome)}</div>
          <div><b>CPF:</b> ${s(r.cpf)}</div>
          <div><b>RG:</b> ${s(r.rg)}</div>
          <div><b>Estado Civil:</b> ${s(r.estado_civil)}</div>
          <div><b>Profissão:</b> ${s(r.profissao)}</div>
          <div><b>Telefone:</b> ${s(r.telefone)}</div>
          <div><b>E-mail:</b> ${s(r.email)}</div>
          <div><b>Aniversário:</b> ${d(r.aniversario)}</div>
        </div>
        ${r.endereco ? `<div style="margin-top:8px"><b>Endereço:</b> ${[r.endereco, r.numero, r.complemento, r.bairro, r.cidade_lead, r.estado_lead, r.cep].filter(Boolean).join(', ')}</div>` : ''}
      </div>` : `
      <div class="secao">
        <div class="secao-titulo">Dados do Cliente</div>
        <div class="grid2">
          <div><b>Nome:</b> ${s(r.lead_nome)}</div>
          <div><b>CPF:</b> ${s(r.cpf)}</div>
          <div><b>RG:</b> ${s(r.rg)}</div>
          <div><b>Estado Civil:</b> ${s(r.estado_civil)}</div>
          <div><b>Profissão:</b> ${s(r.profissao)}</div>
          <div><b>Telefone:</b> ${s(r.telefone)}</div>
          <div><b>E-mail:</b> ${s(r.email)}</div>
          <div><b>Aniversário:</b> ${d(r.aniversario)}</div>
        </div>
        ${r.endereco ? `<div style="margin-top:8px"><b>Endereço:</b> ${[r.endereco, r.numero, r.complemento, r.bairro, r.cidade_lead, r.estado_lead, r.cep].filter(Boolean).join(', ')}</div>` : ''}
        ${r.nome_pai ? `<div><b>Nome do Pai:</b> ${r.nome_pai}</div>` : ''}
        ${r.nome_mae ? `<div><b>Nome da Mãe:</b> ${r.nome_mae}</div>` : ''}
      </div>`}

      <div class="secao">
        <div class="secao-titulo">Condições de Pagamento</div>
        ${condParcelasHtml || '<div style="color:#888;font-size:12px">Não informado</div>'}
      </div>

      <div class="secao">
        <div class="secao-titulo">Corretor Responsável</div>
        ${r.cor_nome ? `<div class="grid2">
          <div><b>Nome:</b> ${s(r.cor_nome)}</div>
          <div><b>CRECI:</b> ${s(r.creci)}</div>
          <div><b>Telefone:</b> ${s(r.cor_tel)}</div>
          <div><b>Imobiliária:</b> ${s(r.imobiliaria)}</div>
          ${r.cor_cpf ? `<div><b>CPF:</b> ${s(r.cor_cpf)}</div>` : ''}
          ${r.cor_email ? `<div><b>E-mail:</b> ${s(r.cor_email)}</div>` : ''}
          ${r.cor_cidade ? `<div><b>Cidade/UF:</b> ${s(r.cor_cidade)}${r.cor_estado ? ' / '+r.cor_estado : ''}</div>` : ''}
          ${r.cor_aniversario ? `<div><b>Aniversário:</b> ${d(r.cor_aniversario)}</div>` : ''}
        </div>` : '<div style="color:#888;font-size:12px">Sem corretor vinculado</div>'}
      </div>

      ${r.observacoes ? `<div class="secao"><div class="secao-titulo">Observações</div><div>${r.observacoes}</div></div>` : ''}
      ${docsHtml}

      <div class="rodape">Emitido em ${new Date().toLocaleString('pt-BR')} — R2X Aceleradora de Vendas</div>
    </div>`;
  }).join('\n');

  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8">
<title>${titulo}</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: Arial, sans-serif; font-size: 13px; color: #1a1a1a; background: #f0f2f5; }
  .page-wrap { max-width: 900px; margin: 0 auto; padding: 24px; }
  .toolbar { background: #1e3a5f; color: #fff; padding: 14px 24px; display: flex; align-items: center; justify-content: space-between; border-radius: 10px; margin-bottom: 24px; }
  .toolbar h1 { font-size: 16px; font-weight: 700; }
  .toolbar-btns { display: flex; gap: 10px; }
  .btn { padding: 8px 18px; border-radius: 7px; border: none; font-size: 13px; font-weight: 700; cursor: pointer; }
  .btn-primary { background: #2563eb; color: #fff; }
  .btn-sec { background: rgba(255,255,255,.15); color: #fff; }
  .ficha { background: #fff; border-radius: 10px; box-shadow: 0 2px 12px rgba(0,0,0,.08); padding: 28px 32px; margin-bottom: 24px; }
  .ficha-header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #1e3a5f; padding-bottom: 14px; margin-bottom: 18px; }
  .emp-nome { font-size: 11px; color: #555; text-transform: uppercase; letter-spacing: 1px; }
  .ficha-titulo { font-size: 22px; font-weight: 900; color: #1e3a5f; margin-top: 2px; }
  .ficha-meta { text-align: right; font-size: 12px; line-height: 1.7; }
  .secao { margin-bottom: 16px; }
  .secao-titulo { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 1px; color: #1e3a5f; border-bottom: 1px solid #dde; padding-bottom: 4px; margin-bottom: 10px; }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 4px 20px; line-height: 1.7; }
  .docs-grid { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 8px; }
  .doc-item { display: flex; flex-direction: column; gap: 4px; max-width: 260px; }
  .doc-file { background: #f8f9fa; border: 1px solid #dde; border-radius: 6px; padding: 10px; align-items: center; text-align: center; }
  .doc-icon { font-size: 28px; }
  .doc-label { font-size: 11px; color: #333; }
  .rodape { margin-top: 20px; font-size: 10px; color: #999; text-align: center; border-top: 1px solid #eee; padding-top: 10px; }
  @media print {
    body { background: #fff; }
    .toolbar { display: none !important; }
    .page-wrap { padding: 0; max-width: 100%; }
    .ficha { box-shadow: none; border-radius: 0; margin-bottom: 0; padding: 20px 24px; border: none; }
    .quebra { page-break-before: always; }
    a { color: #1a1a1a; text-decoration: none; }
    .secao-docs { display: none !important; }
  }
  .doc-print-link { display: none; }
</style>
</head><body>
<div class="page-wrap">
  <div class="toolbar">
    <h1>📋 ${titulo}</h1>
    <div class="toolbar-btns">
      <button class="btn btn-sec" onclick="window.close()">✕ Fechar</button>
      <button class="btn btn-primary" onclick="window.print()">🖨️ Imprimir / Salvar PDF</button>
    </div>
  </div>
  ${fichas || '<div class="ficha"><p>Nenhuma reserva encontrada.</p></div>'}
</div>
</body></html>`;
}

// GET /fichas/:empId — lista de reservas com links por lote (admin/incorporador)
app.get('/fichas/:empId', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor','incorporador'].includes(u.perfil)) return res.status(403).send('Acesso restrito');
  const empId = parseInt(req.params.empId);
  const emp = db.prepare("SELECT nome FROM empreendimentos WHERE id=?").get(empId);
  if (!emp) return res.status(404).send('Empreendimento não encontrado');

  const reservas = db.prepare(`
    SELECT v.id as venda_id, v.status, v.data_venda, v.valor, v.valor_total,
      u.quadra, u.lote, u.area_m2,
      l.nome as lead_nome, l.id as lead_id, l.cpf, l.telefone,
      c.nome as cor_nome, c.creci
    FROM vendas v
    JOIN unidades u ON u.id = v.unidade_id
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN corretores c ON c.id = v.corretor_id
    WHERE v.empreendimento_id = ?
      AND v.status NOT IN ('distrato','cancelado','perdida')
    ORDER BY u.quadra ASC, CAST(u.lote AS INTEGER) ASC
  `).all(empId);

  const statusLabel = { pre_reserva: 'Pré-reserva', reserva: 'Reserva', proposta: 'Proposta', aprovado: 'Aprovado', ativo: 'Ativo' };
  const fmt = v => v != null ? new Intl.NumberFormat('pt-BR', { style: 'currency', currency: 'BRL' }).format(v) : '—';
  const tk = encodeURIComponent(req.query.token || '');

  const linhas = reservas.map(r => `
    <tr>
      <td>${r.quadra ? `Q${r.quadra} — ` : ''}L${r.lote}</td>
      <td>${r.area_m2 ? r.area_m2 + ' m²' : '—'}</td>
      <td>${r.lead_nome || '—'}</td>
      <td>${r.cor_nome || '—'} ${r.creci ? `(${r.creci})` : ''}</td>
      <td>${statusLabel[r.status] || r.status}</td>
      <td>${fmt(r.valor_total || r.valor)}</td>
      <td><a href="#" onclick="this.href='/ficha/venda/${r.venda_id}?token=${tk}&_='+Date.now();return true;" target="_blank" style="color:#2563eb;font-weight:700;text-decoration:none">📋 Abrir ficha →</a></td>
    </tr>`).join('');

  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.send(`<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><meta http-equiv="Cache-Control" content="no-store, no-cache, must-revalidate"><meta http-equiv="Pragma" content="no-cache"><meta http-equiv="Expires" content="0"><title>Fichas — ${emp.nome}</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: Arial, sans-serif; font-size: 13px; background: #f0f2f5; color: #1a1a1a; }
  .wrap { max-width: 1000px; margin: 0 auto; padding: 24px; }
  .header { background: #1e3a5f; color: #fff; padding: 16px 24px; border-radius: 10px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; }
  .header h1 { font-size: 18px; font-weight: 900; }
  .btn { padding: 9px 20px; border-radius: 7px; border: none; font-size: 13px; font-weight: 700; cursor: pointer; text-decoration: none; display: inline-block; }
  .btn-primary { background: #2563eb; color: #fff; }
  table { width: 100%; background: #fff; border-radius: 10px; border-collapse: collapse; box-shadow: 0 2px 10px rgba(0,0,0,.07); overflow: hidden; }
  th { background: #1e3a5f; color: #fff; padding: 11px 14px; text-align: left; font-size: 12px; text-transform: uppercase; letter-spacing: .5px; }
  td { padding: 11px 14px; border-bottom: 1px solid #eee; }
  tr:last-child td { border-bottom: none; }
  tr:hover td { background: #f5f7ff; }
  .empty { text-align: center; padding: 40px; color: #888; }
</style>
</head><body>
<div class="wrap">
  <div class="header">
    <h1>📋 Fichas de Reserva — ${emp.nome}</h1>
    <div style="display:flex;gap:10px;align-items:center">
      <span style="opacity:.7;font-size:12px">${reservas.length} lote(s) reservado(s)</span>
      <a href="#" onclick="this.href='/fichas/${empId}/todas?token=${tk}&_='+Date.now();return true;" target="_blank" class="btn btn-primary">🖨️ Exportar todas as fichas (PDF)</a>
    </div>
  </div>
  ${reservas.length ? `<table>
    <thead><tr><th>Lote</th><th>Área</th><th>Cliente</th><th>Corretor</th><th>Status</th><th>Valor</th><th>Ação</th></tr></thead>
    <tbody>${linhas}</tbody>
  </table>` : '<div class="empty">Nenhuma reserva encontrada.</div>'}
</div></body></html>`);
});

// GET /ficha/venda/:vendaId — ficha individual (admin)
app.get('/ficha/venda/:vendaId', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor','incorporador'].includes(u.perfil)) return res.status(403).send('Acesso restrito');
  const row = db.prepare(`
    SELECT v.id as venda_id, v.lead_id, v.status, v.data_venda, v.valor, v.valor_total, v.condicao_proposta, v.observacoes,
      v.comprovante_pix, v.comprovante_pix_nome, v.comprovante_pix_tipo,
      u.quadra, u.lote, u.area_m2,
      e.nome as emp_nome,
      l.nome as lead_nome, l.cpf, l.rg, l.estado_civil, l.profissao, l.telefone, l.email, l.aniversario,
      l.endereco, l.numero, l.complemento, l.bairro, l.cidade as cidade_lead, l.estado as estado_lead, l.cep,
      l.nome_pai, l.nome_mae, l.pessoa_juridica, l.cnpj, l.razao_social,
      l.inscricao_estadual, l.inscricao_municipal,
      l.representante_nome, l.representante_cpf, l.representante_rg, l.representante_cargo,
      c.nome as cor_nome, c.creci, c.telefone as cor_tel, c.imobiliaria,
      c.cpf as cor_cpf, c.email as cor_email, c.cidade as cor_cidade, c.estado as cor_estado, c.aniversario as cor_aniversario
    FROM vendas v
    JOIN unidades u ON u.id = v.unidade_id
    JOIN empreendimentos e ON e.id = v.empreendimento_id
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN corretores c ON c.id = v.corretor_id
    WHERE v.id = ?
  `).get(parseInt(req.params.vendaId));
  if (!row) return res.status(404).send('Reserva não encontrada');
  if (row.lead_id) row._docs = db.prepare("SELECT id, tipo, nome_original, mime_type, dados FROM documentos_lead WHERE lead_id=? ORDER BY criado_em ASC").all(row.lead_id);
  else row._docs = [];
  if (row.comprovante_pix) row._docs.push({ tipo: 'Comprovante Pix', nome_original: row.comprovante_pix_nome || 'comprovante_pix', mime_type: row.comprovante_pix_tipo || 'image/jpeg', dados: row.comprovante_pix });
  const base = `${req.protocol}://${req.get('host')}`;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.send(_fichaHtml([row], row.emp_nome, `Ficha — ${row.quadra ? `Q${row.quadra} ` : ''}L${row.lote} | ${row.lead_nome || 'Sem cliente'}`, base, req.query.token));
});

// GET /fichas/:empId/todas — todas as fichas em uma página (admin/incorporador, para impressão em lote)
app.get('/fichas/:empId/todas', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor','incorporador'].includes(u.perfil)) return res.status(403).send('Acesso restrito');
  const empId = parseInt(req.params.empId);
  const emp = db.prepare("SELECT nome FROM empreendimentos WHERE id=?").get(empId);
  if (!emp) return res.status(404).send('Empreendimento não encontrado');
  const rows = db.prepare(`
    SELECT v.id as venda_id, v.lead_id, v.status, v.data_venda, v.valor, v.valor_total, v.condicao_proposta, v.observacoes,
      v.comprovante_pix, v.comprovante_pix_nome, v.comprovante_pix_tipo,
      u.quadra, u.lote, u.area_m2,
      l.nome as lead_nome, l.cpf, l.rg, l.estado_civil, l.profissao, l.telefone, l.email, l.aniversario,
      l.endereco, l.numero, l.complemento, l.bairro, l.cidade as cidade_lead, l.estado as estado_lead, l.cep,
      l.nome_pai, l.nome_mae, l.pessoa_juridica, l.cnpj, l.razao_social,
      l.inscricao_estadual, l.inscricao_municipal,
      l.representante_nome, l.representante_cpf, l.representante_rg, l.representante_cargo,
      c.nome as cor_nome, c.creci, c.telefone as cor_tel, c.imobiliaria,
      c.cpf as cor_cpf, c.email as cor_email, c.cidade as cor_cidade, c.estado as cor_estado, c.aniversario as cor_aniversario
    FROM vendas v
    JOIN unidades u ON u.id = v.unidade_id
    LEFT JOIN leads l ON l.id = v.lead_id
    LEFT JOIN corretores c ON c.id = v.corretor_id
    WHERE v.empreendimento_id = ?
      AND v.status NOT IN ('distrato','cancelado','perdida')
    ORDER BY u.quadra ASC, CAST(u.lote AS INTEGER) ASC
  `).all(empId);
  rows.forEach(r => {
    r._docs = r.lead_id ? db.prepare("SELECT id, tipo, nome_original, mime_type, dados FROM documentos_lead WHERE lead_id=? ORDER BY criado_em ASC").all(r.lead_id) : [];
    if (r.comprovante_pix) r._docs.push({ tipo: 'Comprovante Pix', nome_original: r.comprovante_pix_nome || 'comprovante_pix', mime_type: r.comprovante_pix_tipo || 'image/jpeg', dados: r.comprovante_pix });
  });
  const base = `${req.protocol}://${req.get('host')}`;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.send(_fichaHtml(rows, emp.nome, `Fichas de Reserva — ${emp.nome}`, base, req.query.token));
});

// GET /fichas/documentos-zip/:vendaId — baixa ZIP com todos os documentos do lead
app.get('/fichas/documentos-zip/:vendaId', autenticar, (req, res) => {
  const u = req.usuario;
  if (!u || !['admin','gestor','incorporador'].includes(u.perfil)) return res.status(403).send('Acesso restrito');
  const vendaId = parseInt(req.params.vendaId);
  const row = db.prepare(`
    SELECT v.lead_id, u.quadra, u.lote, l.nome as lead_nome
    FROM vendas v
    LEFT JOIN unidades u ON u.id = v.unidade_id
    LEFT JOIN leads l ON l.id = v.lead_id
    WHERE v.id = ?
  `).get(vendaId);
  if (!row) return res.status(404).send('Reserva não encontrada');
  if (!row.lead_id) return res.status(400).send('Sem cliente vinculado');
  const docs = db.prepare("SELECT tipo, nome_original, mime_type, dados FROM documentos_lead WHERE lead_id=? ORDER BY criado_em ASC").all(row.lead_id);
  if (!docs.length) return res.status(404).send('Nenhum documento encontrado');
  const PizZip = require('pizzip');
  const zip = new PizZip();
  const usedNames = {};
  docs.forEach(doc => {
    if (!doc.dados) return;
    const buf = Buffer.isBuffer(doc.dados) ? doc.dados : Buffer.from(doc.dados, 'base64');
    const tipo = (doc.tipo || 'documento').replace(/[/\\:*?"<>|]/g, '_');
    const nomOrig = doc.nome_original || `${tipo}.bin`;
    let fname = `${tipo}_${nomOrig}`.replace(/[/\\:*?"<>|]/g, '_');
    if (usedNames[fname]) {
      const ext = fname.lastIndexOf('.') > 0 ? fname.slice(fname.lastIndexOf('.')) : '';
      const base2 = fname.slice(0, fname.lastIndexOf('.') > 0 ? fname.lastIndexOf('.') : fname.length);
      usedNames[fname]++;
      fname = `${base2}_${usedNames[fname]}${ext}`;
    } else { usedNames[fname] = 1; }
    zip.file(fname, buf);
  });
  const content = zip.generate({ type: 'nodebuffer', compression: 'DEFLATE' });
  const nomeLead = (row.lead_nome || 'cliente').replace(/[^\w\sÀ-ÿ]/g, '').replace(/\s+/g, '_');
  const loteRef = `${row.quadra ? 'Q' + row.quadra + '_' : ''}L${row.lote}`;
  const zipName = `Documentos_${loteRef}_${nomeLead}.zip`;
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', `attachment; filename="${zipName}"`);
  res.send(content);
});

// ─── BACKUP AUTOMÁTICO PARA GOOGLE DRIVE ─────────────────────────────────────

async function fazerBackupGDrive() {
  const credJson  = process.env.GDRIVE_CREDENTIALS;
  const folderId  = process.env.GDRIVE_FOLDER_ID;
  if (!credJson || !folderId) {
    console.warn('[backup-gdrive] GDRIVE_CREDENTIALS ou GDRIVE_FOLDER_ID não configurados — backup ignorado');
    return;
  }

  try {
    const creds = JSON.parse(credJson);
    const auth = new google.auth.JWT({
      email: creds.client_email,
      key: creds.private_key,
      scopes: ['https://www.googleapis.com/auth/drive.file'],
    });

    const drive = google.drive({ version: 'v3', auth });

    // Checkpoint WAL para garantir consistência do arquivo
    db.pragma('wal_checkpoint(TRUNCATE)');

    const dbPath = process.env.RAILWAY_VOLUME_MOUNT_PATH
      ? path.join(process.env.RAILWAY_VOLUME_MOUNT_PATH, 'crm.db')
      : path.join(__dirname, 'crm.db');

    const dataBr = new Date().toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' })
      .replace(/\//g, '-').replace(', ', '_').replace(/:/g, '-');
    const nomeArquivo = `crm-r2x-backup-${dataBr}.db`;

    // Upload para o Google Drive
    const resposta = await drive.files.create({
      requestBody: {
        name: nomeArquivo,
        parents: [folderId],
      },
      media: {
        mimeType: 'application/octet-stream',
        body: fs.createReadStream(dbPath),
      },
      fields: 'id,name,size',
    });

    console.log(`[backup-gdrive] OK — ${resposta.data.name} (${Math.round(resposta.data.size/1024)} KB) | id: ${resposta.data.id}`);

    // Manter apenas os últimos 7 backups na pasta
    const lista = await drive.files.list({
      q: `'${folderId}' in parents and name contains 'crm-r2x-backup' and trashed=false`,
      orderBy: 'createdTime desc',
      fields: 'files(id,name,createdTime)',
      pageSize: 50,
    });

    const arquivos = lista.data.files || [];
    const aExcluir = arquivos.slice(7);
    for (const arq of aExcluir) {
      await drive.files.delete({ fileId: arq.id });
      console.log(`[backup-gdrive] Removido backup antigo: ${arq.name}`);
    }
  } catch (e) {
    console.error('[backup-gdrive] Erro:', e.message);
  }
}

// Rota manual para admin forçar um backup imediato
app.post('/api/admin/backup-gdrive', autenticar, soAdmin, async (req, res) => {
  await fazerBackupGDrive();
  ok(res, { mensagem: 'Backup enviado para o Google Drive.' });
});

// Agendamento diário às 03:00 (horário de Brasília = 06:00 UTC)
cron.schedule('0 6 * * *', () => {
  console.log('[backup-gdrive] Iniciando backup agendado...');
  fazerBackupGDrive();
}, { timezone: 'UTC' });

// ─── INICIALIZAÇÃO ────────────────────────────────────────────────────────────

app.listen(PORT, () => {
  console.log(`CRM R2X rodando em http://localhost:${PORT}`);
  try {
    const emps = db.prepare("SELECT id, nome, COALESCE(modo_reserva,'pre_reserva_pix') as modo_reserva FROM empreendimentos ORDER BY id").all();
    emps.forEach(e => console.log(`[modo_reserva] #${e.id} ${e.nome}: ${e.modo_reserva}`));
  } catch(_) {}
});
