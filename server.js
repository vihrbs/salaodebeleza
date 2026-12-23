const express  = require('express');
const cors     = require('cors');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const crypto   = require('crypto');
const fs       = require('fs');
const path     = require('path');
const { OAuth2Client } = require('google-auth-library'); // verificar login com Google
const jwksClient = require('jwks-rsa'); // verificar login com Apple (busca a chave pública deles)

// ── LOGS EM TEMPO REAL (buffer em memória, só pra super admin ver) ──
// Guarda os últimos erros do sistema pra ficar visível no painel de admin
// sem precisar de um serviço externo de logging — só sobrescreve
// console.error pra também empilhar aqui, mantendo o comportamento normal
// de log no terminal/Railway intacto.
const LOGS_ERRO_BUFFER = [];
const MAX_LOGS_BUFFER = 300;
const _consoleErrorOriginal = console.error.bind(console);
console.error = function(...args) {
  _consoleErrorOriginal(...args);
  try {
    const mensagem = args.map(a => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ');
    LOGS_ERRO_BUFFER.push({ timestamp: new Date().toISOString(), mensagem });
    if (LOGS_ERRO_BUFFER.length > MAX_LOGS_BUFFER) LOGS_ERRO_BUFFER.shift();
  } catch(e) { /* nunca deixa o log quebrar a aplicação */ }
};

const app = express();
// Necessário pra req.ip refletir o IP real de quem está acessando, e não
// o do proxy da Railway (que fica na frente de toda requisição em
// produção) — sem isso, todo visitante apareceria com o mesmo IP (o do
// proxy), e qualquer limite por IP feito mais abaixo não serviria pra nada.
app.set('trust proxy', true);
app.use(cors());
// Limite bem generoso — necessário pra importações em lote (ex.: histórico
// de vendas de outro sistema, que pode ter milhares de linhas numa única
// requisição). O padrão do Express (100kb) é pequeno demais pra isso e
// rejeita a requisição antes mesmo de chegar nas rotas.
app.use(express.json({ limit: '15mb' }));

// ── LIMITADOR DE TAXA PRA ROTAS PÚBLICAS ──────────────────
// Protege contra spam nas rotas sem login (agendar, avaliar, cancelar) —
// sem precisar de nenhuma biblioteca nova, só um contador em memória por
// IP. Como o servidor roda numa instância só (não em vários processos
// separados), guardar isso em memória é suficiente; não seria em um
// ambiente com múltiplos servidores atrás de um balanceador, mas não é o
// caso aqui.
const limitesPorIp = new Map(); // chave: "ip:rota" → { count, resetAt }

function limitarTaxa(maxTentativas, janelaMinutos) {
  return function(req, res, next) {
    const chave = req.ip + ':' + req.path;
    const agora = Date.now();
    const registro = limitesPorIp.get(chave);
    if (!registro || agora > registro.resetAt) {
      limitesPorIp.set(chave, { count: 1, resetAt: agora + janelaMinutos * 60000 });
      return next();
    }
    if (registro.count >= maxTentativas) {
      return res.status(429).json({ error: 'Muitas tentativas em pouco tempo. Aguarde alguns minutos antes de tentar de novo.' });
    }
    registro.count++;
    next();
  };
}

// Limpeza periódica — sem isso, IPs antigos ficariam acumulando na
// memória pra sempre e nunca seriam liberados.
setInterval(() => {
  const agora = Date.now();
  for (const [chave, registro] of limitesPorIp) {
    if (agora > registro.resetAt) limitesPorIp.delete(chave);
  }
}, 10 * 60 * 1000);


// ── Supabase ─────────────────────────────────────────
const { createClient } = require('@supabase/supabase-js');

// Valida variáveis obrigatórias
if (!process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_KEY) {
  console.error('ERRO: SUPABASE_URL e SUPABASE_SERVICE_KEY são obrigatórias!');
  process.exit(1);
}
if (!process.env.MP_ACCESS_TOKEN) {
  console.warn('AVISO: MP_ACCESS_TOKEN não configurado — pagamentos desativados');
}

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY,
  { auth: { autoRefreshToken: false, persistSession: false } }
);

const JWT_SECRET = process.env.JWT_SECRET || 'beleza_pro_secret_2026';

// ── Helpers de fuso horário (Brasil = UTC-3) ────────
function utcParaMinutosBrasil(dataHoraUTC) {
  // dataHoraUTC vem como string tipo '2026-06-27T16:00:00+00:00'
  var dt = new Date(dataHoraUTC);
  var totalMinUTC = dt.getUTCHours() * 60 + dt.getUTCMinutes();
  var totalMinBrasil = totalMinUTC - 180; // UTC-3
  if (totalMinBrasil < 0) totalMinBrasil += 1440;
  return totalMinBrasil;
}

// Minutos de dataHoraUTC em relação à MEIA-NOITE (BRT) de diaBaseISO
// ("YYYY-MM-DD") — diferente de utcParaMinutosBrasil, aqui o resultado
// carrega a informação de QUE DIA é, não só a hora: pode vir negativo
// (aconteceu antes da meia-noite de diaBase — ex.: um agendamento de
// ontem às 23h45 vira -15) ou passar de 1439 (se ultrapassar a meia-
// noite de diaBase pro dia seguinte). Isso existe especificamente pra
// checagem de conflito de horário não se confundir quando um
// agendamento atravessa a virada do dia — usar só "hora do dia" faria
// um atendimento de ontem às 23h45 (que só termina 00h15 de hoje)
// parecer não-conflitante com um novo agendamento de hoje aterrissando
// nesse mesmo intervalo, porque os dois teriam "hora do dia" parecidas
// mas em dias diferentes, sem nada ligando um ao outro.
function minutosRelativosAoDia(dataHoraUTC, diaBaseISO) {
  var dt = new Date(dataHoraUTC);
  var meiaNoiteBase = new Date(diaBaseISO + 'T03:00:00Z'); // 00:00 BRT do dia base, em UTC
  return Math.round((dt.getTime() - meiaNoiteBase.getTime()) / 60000);
}

function subtrairDia(dataISO) {
  var d = new Date(dataISO + 'T12:00:00Z');
  d.setUTCDate(d.getUTCDate() - 1);
  return d.toISOString().split('T')[0];
}

// Se o profissional tiver horário de almoço configurado, devolve o
// intervalo [inicioMin, fimMin] pra ser tratado como "ocupado" — igual
// bloquear um horário nesse intervalo. Se não tiver configurado, devolve
// null (não bloqueia nada, comportamento de antes preservado).
// Bloqueios de agenda (folga, feriado, "só atendo até as 15h"): janelas em
// minutos relativos ao dia. Dia inteiro = [0, 1440]. Se a tabela ainda não
// existir no banco, devolve vazio — nada quebra.
function _horaParaMin(h) {
  const [hh, mm] = String(h || '0:0').split(':').map(Number);
  return (hh || 0) * 60 + (mm || 0);
}
async function janelasBloqueioDoDia(salaoId, profissionalId, dataISO) {
  try {
    const { data, error } = await supabase.from('bloqueios_agenda')
      .select('profissional_id, hora_inicio, hora_fim')
      .eq('salao_id', salaoId).lte('data_inicio', dataISO).gte('data_fim', dataISO);
    if (error || !data) return [];
    return data
      .filter(b => !b.profissional_id || b.profissional_id === profissionalId)
      .map(b => (b.hora_inicio && b.hora_fim) ? [_horaParaMin(b.hora_inicio), _horaParaMin(b.hora_fim)] : [0, 1440]);
  } catch (e) { return []; }
}

function janelaAlmocoMinutos(profissional) {
  if (!profissional || !profissional.horario_almoco_inicio || !profissional.horario_almoco_fim) return null;
  const [hIni, mIni] = profissional.horario_almoco_inicio.split(':').map(Number);
  const [hFim, mFim] = profissional.horario_almoco_fim.split(':').map(Number);
  const inicioMin = hIni * 60 + (mIni || 0);
  const fimMin = hFim * 60 + (mFim || 0);
  if (isNaN(inicioMin) || isNaN(fimMin) || fimMin <= inicioMin) return null;
  return [inicioMin, fimMin];
}

function adicionarDia(dataISO) {
  var d = new Date(dataISO + 'T12:00:00Z');
  d.setUTCDate(d.getUTCDate() + 1);
  return d.toISOString().split('T')[0];
}

function dataAtualBrasil() {
  var agora = new Date();
  var brasil = new Date(agora.getTime() - 3 * 60 * 60 * 1000);
  return brasil.toISOString().split('T')[0];
}

function minutosAgoraBrasil() {
  var agora = new Date();
  var brasil = new Date(agora.getTime() - 3 * 60 * 60 * 1000);
  return brasil.getUTCHours() * 60 + brasil.getUTCMinutes();
}


// ── Helpers ──────────────────────────────────────────
function slugify(text) {
  return text.toLowerCase()
    .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}

async function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token necessário' });
  }
  try {
    const payload = jwt.verify(header.split(' ')[1], JWT_SECRET);
    const { data: usuario } = await supabase
      .from('usuarios').select('id, nome, email, perfil, salao_id, ativo, profissional_id, super_admin, ultimo_login, tokens_validos_apos, saloes(ativo, trial_ate)')
      .eq('id', payload.sub).single();
    if (!usuario || !usuario.ativo) return res.status(401).json({ error: 'Usuário inválido' });

    // Se a senha foi trocada (por ela mesma ou por "esqueci senha") depois
    // que esse token foi emitido, ele para de valer — sem isso, se alguém
    // já tivesse copiado o token de sessão de outra pessoa antes da troca,
    // continuaria com acesso até o token expirar por conta própria (até 7
    // dias), mesmo com a senha já trocada. "iat" é o instante em que o
    // token foi emitido, carimbado pela própria biblioteca de JWT.
    if (usuario.tokens_validos_apos && payload.iat * 1000 < new Date(usuario.tokens_validos_apos).getTime()) {
      return res.status(401).json({ error: 'Sua sessão expirou porque a senha foi alterada. Entre novamente.' });
    }

    // Bloqueio de trial vencido / salão suspenso — antes disso, essa
    // checagem só existia em "/api/pagamento/status", que só INFORMA a
    // situação; nada no servidor de fato impedia continuar usando o
    // sistema depois do trial acabar sem pagar (só o frontend escondia
    // telas). Super admin nunca é bloqueado (precisa acessar tudo pra
    // administrar a plataforma), e as rotas de pagamento/login ficam
    // isentas — a pessoa PRECISA conseguir chegar até o pagamento pra
    // reativar o próprio acesso.
    const rotasIsentasDeTrial = ['/api/pagamento/', '/api/auth/', '/health'];
    const rotaIsenta = rotasIsentasDeTrial.some(p => req.path.startsWith(p));
    if (!usuario.super_admin && !rotaIsenta && usuario.saloes) {
      const salaoInfo = usuario.saloes;
      const suspenso = salaoInfo.ativo === false;
      let expirado = false;
      if (salaoInfo.trial_ate) {
        const trial = new Date(salaoInfo.trial_ate);
        trial.setHours(23, 59, 59, 999); // não corta antes do fim do último dia
        expirado = new Date() > trial;
      }
      if (suspenso || expirado) {
        return res.status(402).json({
          error: suspenso ? 'Acesso suspenso. Fale com o suporte.' : 'Seu período de acesso expirou. Renove o pagamento pra continuar usando o sistema.',
          trial_expirado: true
        });
      }
    }

    req.user     = usuario;
    req.salao_id = usuario.salao_id;

    // Mantém "último acesso" refletindo uso de verdade, não só o momento
    // em que a pessoa digitou a senha — sem isso, alguém que loga uma vez
    // e fica com a sessão aberta usando todo dia aparecia como "sumido"
    // há dias pro super admin. Só escreve se fizer mais de 1h desde a
    // última marcação, pra não gravar no banco em toda chamada de API.
    const umaHoraAtras = Date.now() - 60 * 60 * 1000;
    if (!usuario.ultimo_login || new Date(usuario.ultimo_login).getTime() < umaHoraAtras) {
      supabase.from('usuarios').update({ ultimo_login: new Date() }).eq('id', usuario.id)
        .then(() => {}).catch(() => {}); // dispara e esquece — não atrasa a resposta da API por causa disso
    }

    next();
  } catch(e) {
    return res.status(401).json({ error: 'Token inválido ou expirado' });
  }
}

// Retorna o profissional_id que deve filtrar os dados deste usuário.
// Admin sem vínculo = null (vê tudo). Usuário custom vinculado = só o próprio.
function profissionalFiltroDoUsuario(user) {
  if (user.perfil === 'admin') return null;
  return user.profissional_id || null;
}

// Igual a profissionalFiltroDoUsuario, mas respeitando a permissão
// "ver_todas_comandas": o admin pode liberar pra um profissional enxergar
// e fechar as comandas dos colegas (ex.: quem fica no caixa).
async function filtroProfissionalComandas(user) {
  const filtro = profissionalFiltroDoUsuario(user);
  if (!filtro) return null;
  try {
    const { data: perm } = await supabase.from('usuario_permissoes')
      .select('permissoes').eq('usuario_id', user.id).maybeSingle();
    if (perm && Array.isArray(perm.permissoes) && perm.permissoes.includes('ver_todas_comandas')) return null;
  } catch(e) {}
  return filtro;
}

// Bloqueia rotas que só quem é DONO DA PLATAFORMA (não só admin de UM
// salão) pode acessar — usado no painel de gerenciar todos os clientes
// (salões) do Beleza Pro. Diferente de "admin", que só enxerga o próprio
// salão; super_admin enxerga e mexe em todos.
function requireSuperAdmin(req, res, next) {
  if (!req.user || !req.user.super_admin) {
    return res.status(403).json({ error: 'Acesso restrito ao administrador da plataforma' });
  }
  next();
}

// Middleware de permissão por módulo — bloqueia o acesso no SERVIDOR, não só
// no frontend (esconder um botão não impede alguém de chamar a API direto).
// Admin sempre passa; usuário custom só passa se o módulo estiver na lista
// de permissões salva pra ele em usuario_permissoes.
function requirePermissao(modulo) {
  return async function(req, res, next) {
    if (req.user.perfil === 'admin') return next();
    try {
      const { data: perm } = await supabase.from('usuario_permissoes')
        .select('permissoes').eq('usuario_id', req.user.id).maybeSingle();
      const permissoes = (perm && perm.permissoes) || [];
      if (!permissoes.includes(modulo)) {
        return res.status(403).json({ error: 'Você não tem permissão para acessar este módulo' });
      }
      next();
    } catch(e) {
      res.status(500).json({ error: 'Erro ao verificar permissões' });
    }
  };
}

// ── DEDUPLICAÇÃO NA IMPORTAÇÃO EM LOTE ────────────────
// Usado pelas rotas /lote pra não criar registro repetido quando a pessoa
// importa a mesma planilha duas vezes, ou quando a própria planilha já
// vem com linhas duplicadas.
function normalizarTexto(v) {
  return String(v || '').trim().toLowerCase();
}
function normalizarTelefone(v) {
  return String(v || '').replace(/\D/g, '');
}

// Separa um array em { paraInserir, duplicados } com base numa função que
// calcula a "chave" de cada item — compara tanto contra o que já existe no
// banco (chavesExistentes) quanto duplicidade dentro da própria planilha.
function separarDuplicados(itens, chavesExistentes, calcularChave) {
  const chavesVistas = new Set();
  const paraInserir = [];
  let duplicados = 0;
  for (const item of itens) {
    const chave = calcularChave(item);
    if (!chave || chavesExistentes.has(chave) || chavesVistas.has(chave)) { duplicados++; continue; }
    chavesVistas.add(chave);
    paraInserir.push(item);
  }
  return { paraInserir, duplicados };
}

// ── PREÇO POR DIA DA SEMANA ────────────────────────────
// Serviço pode ter um preço diferente em dias específicos (ex.: Corte custa
// R$55, mas R$45 na Terça/Quarta/Quinta). Guardado em servicos.precos_por_dia
// como um objeto { "2": 45, "3": 45, "4": 45 } — chave é o dia da semana
// (0=domingo ... 6=sábado, igual o Date.getDay() do JavaScript).
// dataHoraISO é interpretado direto da data (sem passar pelo fuso do JS
// Date), senão um agendamento perto da meia-noite poderia cair no dia errado.
function diaDaSemanaBrasil(dataHoraISO) {
  const dataParte = String(dataHoraISO).split('T')[0];
  const [ano, mes, dia] = dataParte.split('-').map(Number);
  return new Date(Date.UTC(ano, mes - 1, dia)).getUTCDay();
}

function precoEfetivoServico(servico, dataHoraISO) {
  const precosPorDia = servico.precos_por_dia || {};
  const diaSemana = diaDaSemanaBrasil(dataHoraISO);
  const precoDoDia = precosPorDia[String(diaSemana)];
  return (precoDoDia !== undefined && precoDoDia !== null) ? Number(precoDoDia) : Number(servico.preco);
}

// ── MAQUININHA DE CARTÃO ─────────────────────────────
// Formas de pagamento que sofrem desconto de taxa de maquininha.
// Precisa bater exatamente com os valores enviados pelo frontend (botões fpg-btn).
const FORMAS_PAGAMENTO_CARTAO = new Set(['Cartão Débito', 'Cartão Crédito']);

// Quando um agendamento é concluído com pagamento no cartão, calcula a taxa da
// maquininha sobre o valor total, divide ao meio (metade fica com o salão,
// metade é descontada do profissional) e abate a parte do profissional
// proporcionalmente da comissão de cada serviço do agendamento.
// Retorna { taxa_total, taxa_profissional } para fins de log/depuração.
async function aplicarTaxaMaquininha(agendamentoId, salaoId, valorTotal, formaPgto) {
  if (!FORMAS_PAGAMENTO_CARTAO.has(formaPgto)) return { taxa_total: 0, taxa_profissional: 0 };
  if (!valorTotal || valorTotal <= 0) return { taxa_total: 0, taxa_profissional: 0 };

  const { data: salao } = await supabase.from('saloes')
    .select('configuracoes').eq('id', salaoId).single();
  const cfg = salao?.configuracoes || {};
  const ehDebito = formaPgto === 'Cartão Débito';
  // taxa_maquininha_pct (campo antigo) fica como fallback pra quem configurou
  // antes de débito/crédito virarem campos separados.
  const pct = Number(
    ehDebito
      ? (cfg.taxa_maquininha_debito_pct ?? cfg.taxa_maquininha_pct ?? 0)
      : (cfg.taxa_maquininha_credito_pct ?? cfg.taxa_maquininha_pct ?? 0)
  );
  if (!pct || pct <= 0) return { taxa_total: 0, taxa_profissional: 0 };

  const taxaTotal = Math.round(valorTotal * pct / 100 * 100) / 100;
  const taxaProfissional = Math.round((taxaTotal / 2) * 100) / 100; // metade da taxa

  const { data: servicos } = await supabase.from('agendamento_servicos')
    .select('id, preco, comissao_valor').eq('agendamento_id', agendamentoId);

  if (servicos && servicos.length) {
    for (const s of servicos) {
      const proporcao = Number(s.preco || 0) / valorTotal;
      const deducao = Math.round(taxaProfissional * proporcao * 100) / 100;
      const novaComissao = Math.max(0, Number((Number(s.comissao_valor || 0) - deducao).toFixed(2)));
      await supabase.from('agendamento_servicos')
        .update({ comissao_valor: novaComissao }).eq('id', s.id);
    }
  }

  try {
    await supabase.from('agendamentos')
      .update({ taxa_maquininha_valor: taxaTotal }).eq('id', agendamentoId);
  } catch(e) { /* coluna pode não existir ainda se a migration não rodou */ }

  return { taxa_total: taxaTotal, taxa_profissional: taxaProfissional };
}

// Mesma coisa que aplicarTaxaMaquininha(), mas pra quando o pagamento foi
// DIVIDIDO em mais de uma forma — a taxa só incide na(s) parcela(s) que
// realmente foram no cartão, não no valor total do atendimento. Ex.: R$100
// no total, sendo R$60 em PIX (sem taxa) e R$40 no crédito (com taxa) — só
// os R$40 entram na conta da taxa.
async function aplicarTaxaMaquininhaDividida(agendamentoId, salaoId, valorTotal, formasPagamento) {
  const { data: salao } = await supabase.from('saloes').select('configuracoes').eq('id', salaoId).single();
  const cfg = salao?.configuracoes || {};

  let taxaTotalGeral = 0;
  for (const fp of formasPagamento) {
    if (!FORMAS_PAGAMENTO_CARTAO.has(fp.forma)) continue;
    const ehDebito = fp.forma === 'Cartão Débito';
    const pct = Number(
      ehDebito
        ? (cfg.taxa_maquininha_debito_pct ?? cfg.taxa_maquininha_pct ?? 0)
        : (cfg.taxa_maquininha_credito_pct ?? cfg.taxa_maquininha_pct ?? 0)
    );
    if (!pct || pct <= 0) continue;
    taxaTotalGeral += Math.round(Number(fp.valor || 0) * pct / 100 * 100) / 100;
  }
  if (taxaTotalGeral <= 0) return { taxa_total: 0, taxa_profissional: 0 };

  const taxaProfissional = Math.round((taxaTotalGeral / 2) * 100) / 100;

  const { data: servicos } = await supabase.from('agendamento_servicos')
    .select('id, preco, comissao_valor').eq('agendamento_id', agendamentoId);
  if (servicos && servicos.length) {
    for (const s of servicos) {
      const proporcao = Number(s.preco || 0) / valorTotal;
      const deducao = Math.round(taxaProfissional * proporcao * 100) / 100;
      const novaComissao = Math.max(0, Number((Number(s.comissao_valor || 0) - deducao).toFixed(2)));
      await supabase.from('agendamento_servicos')
        .update({ comissao_valor: novaComissao }).eq('id', s.id);
    }
  }

  try {
    await supabase.from('agendamentos')
      .update({ taxa_maquininha_valor: taxaTotalGeral }).eq('id', agendamentoId);
  } catch(e) { /* coluna pode não existir ainda se a migration não rodou */ }

  return { taxa_total: taxaTotalGeral, taxa_profissional: taxaProfissional };
}

// Calcula o valor líquido de uma caixinha (gorjeta) — diferente da taxa de
// maquininha normal (que é dividida meio a meio entre salão e
// profissional), aqui o desconto da taxa sai TODO da caixinha, porque o
// salão não fica com nada dela — é 100% do profissional, a taxa só existe
// porque o dinheiro passou pelo cartão.
async function calcularCaixinhaLiquida(salaoId, caixinhaValor, formaPgto) {
  if (!caixinhaValor || caixinhaValor <= 0) return { bruta: 0, taxa: 0, liquida: 0 };
  if (!FORMAS_PAGAMENTO_CARTAO.has(formaPgto)) return { bruta: caixinhaValor, taxa: 0, liquida: caixinhaValor };

  const { data: salao } = await supabase.from('saloes').select('configuracoes').eq('id', salaoId).single();
  const cfg = salao?.configuracoes || {};
  const ehDebito = formaPgto === 'Cartão Débito';
  const pct = Number(ehDebito
    ? (cfg.taxa_maquininha_debito_pct ?? cfg.taxa_maquininha_pct ?? 0)
    : (cfg.taxa_maquininha_credito_pct ?? cfg.taxa_maquininha_pct ?? 0));

  if (!pct || pct <= 0) return { bruta: caixinhaValor, taxa: 0, liquida: caixinhaValor };

  const taxa = Math.round(caixinhaValor * pct / 100 * 100) / 100;
  const liquida = Math.round((caixinhaValor - taxa) * 100) / 100;
  return { bruta: caixinhaValor, taxa, liquida };
}

// ── PARCELAMENTO DE PRODUTO PRO PROFISSIONAL ─────────
// Divide um valor total em N parcelas mensais. A última parcela absorve
// qualquer diferença de arredondamento, garantindo que a soma bate exatamente
// com o valor total (evita perder ou sobrar centavos).
function gerarParcelas(valorTotal, numParcelas, dataCompraISO) {
  const valorParcela = Math.floor((valorTotal / numParcelas) * 100) / 100;
  const parcelas = [];
  let somaParcial = 0;
  const [ano, mes, dia] = dataCompraISO.split('-').map(Number);

  for (let i = 1; i <= numParcelas; i++) {
    const mesVencimento = mes - 1 + (i - 1); // 0-indexed pro Date.UTC; pode passar de 11, o próprio Date.UTC normaliza o ano
    // Descobre o mês/ano de destino já normalizado, pra saber quantos dias
    // esse mês tem — sem isso, uma compra no dia 29, 30 ou 31 "vaza" pro
    // mês seguinte quando o mês de destino é mais curto (ex.: comprou dia
    // 31/01 em 3x — a parcela de fevereiro deveria cair no fim de
    // fevereiro, mas fevereiro não tem dia 31, e o JS empurraria sozinho
    // pra 03 de março, fazendo duas parcelas caírem no mesmo mês).
    const dataBase = new Date(Date.UTC(ano, mesVencimento, 1));
    const ultimoDiaDoMesDestino = new Date(Date.UTC(dataBase.getUTCFullYear(), dataBase.getUTCMonth() + 1, 0)).getUTCDate();
    const diaAjustado = Math.min(dia, ultimoDiaDoMesDestino);
    const venc = new Date(Date.UTC(dataBase.getUTCFullYear(), dataBase.getUTCMonth(), diaAjustado));
    let valor = valorParcela;
    if (i === numParcelas) valor = Math.round((valorTotal - somaParcial) * 100) / 100;
    somaParcial = Math.round((somaParcial + valor) * 100) / 100;
    parcelas.push({
      numero_parcela: i,
      valor,
      vencimento: venc.toISOString().split('T')[0],
      status: 'pendente'
    });
  }
  return parcelas;
}

// ── Health ───────────────────────────────────────────
app.get('/',       (req, res) => res.json({ mensagem: 'Beleza Pro API rodando' }));
// Serve o painel diretamente pelo backend (Railway) — uma via alternativa
// de acesso enquanto o GitHub Pages não estiver publicando certo. Não
// substitui o painel.html do GitHub Pages; é só um espelho de emergência.
app.get('/painel-direto', (req, res) => {
  try {
    const html = fs.readFileSync(path.join(__dirname, 'painel.html'), 'utf-8');
    res.type('html').send(html);
  } catch(e) {
    res.status(500).send('Erro ao carregar o painel: ' + e.message);
  }
});

app.get('/health', (req, res) => res.json({ status: 'ok', version: '4.93.1-bloqueios' }));

// ── VERIFICAÇÃO DE E-MAIL ─────────────────────────────
function emailValido(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || '').trim());
}

// E-mail é sempre tratado sem diferenciar maiúscula/minúscula (é assim
// que todo provedor de e-mail de verdade trata) — sem isso, alguém que
// cadastra como "Joao@Gmail.com" e depois digita "joao@gmail.com" pra
// entrar (bem comum, principalmente com autocapitalização do celular)
// recebe "e-mail ou senha incorretos" mesmo com a senha certa.
function normalizarEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function gerarCodigoVerificacao() {
  return String(Math.floor(100000 + Math.random() * 900000)); // 6 dígitos
}

function expiracaoCodigoVerificacao() {
  return new Date(Date.now() + 15 * 60 * 1000); // 15 minutos
}

// O Resend devolve o motivo real do erro no corpo da resposta (geralmente
// JSON com um campo "message", ex: domínio não verificado, chave sem
// permissão pra esse remetente, etc.). Extrai isso pra mostrar pro admin em
// vez de só o código de status HTTP, que sozinho não diz muita coisa.
function extrairMensagemErroResend(textoResposta) {
  try {
    const json = JSON.parse(textoResposta);
    return json.message || json.error || textoResposta || 'sem detalhes';
  } catch(e) {
    return textoResposta || 'sem detalhes';
  }
}

// Calcula as permissões de um usuário — admin sempre tem tudo, funcionário
// usa o que foi configurado pra ele (com uma lista básica como fallback se
// não tiver nada configurado ainda). Usada nos 3 jeitos de logar (senha,
// Google, Apple) — antes só o login por senha calculava isso, e os dois
// logins sociais devolviam permissões vazias pra usuário já existente.
// Guarda um registro de CADA login (não só o "último acesso", que fica
// sobrescrito a cada vez) — é o que permite o histórico de horários de
// acesso por dia. Nunca deixa uma falha aqui quebrar o login em si.
async function registrarAcesso(usuarioId, salaoId) {
  try {
    await supabase.from('acessos_log').insert({ usuario_id: usuarioId, salao_id: salaoId, acessado_em: new Date() });
  } catch(e) { console.error('Erro ao registrar acesso (não impede o login):', e.message); }
}

async function buscarPermissoesUsuario(usuario) {
  if (usuario.perfil === 'admin') {
    return ['dashboard','agenda','clientes','financeiro','estoque','comissoes','profissionais','servicos','pacotes','config'];
  }
  try {
    const { data: perm } = await supabase.from('usuario_permissoes')
      .select('permissoes').eq('usuario_id', usuario.id).maybeSingle();
    return (perm && perm.permissoes && perm.permissoes.length)
      ? perm.permissoes
      : ['dashboard','agenda','clientes','estoque','comissoes'];
  } catch(e) {
    return ['dashboard','agenda','clientes','estoque','comissoes'];
  }
}

async function enviarCodigoVerificacao(email, nome, codigo) {
  const RESEND_KEY = process.env.RESEND_API_KEY || '';
  if (!RESEND_KEY) {
    console.log('RESEND_API_KEY não configurado — código de verificação para ' + email + ': ' + codigo);
    return { enviado: false, motivo: 'RESEND_API_KEY não configurado' };
  }
  // Usa o remetente de teste do Resend por padrão — funciona sem precisar
  // verificar domínio. Defina RESEND_FROM_EMAIL no Railway pra usar um
  // remetente com o seu próprio domínio verificado no Resend.
  const remetente = process.env.RESEND_FROM_EMAIL || 'Beleza Pro <onboarding@resend.dev>';
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + RESEND_KEY },
      body: JSON.stringify({
        from: remetente,
        to: [email],
        subject: 'Seu código de verificação — Beleza Pro',
        text: 'Olá ' + nome + '!\n\nSeu código de verificação é: ' + codigo + '\n\nEle expira em 15 minutos. Se você não pediu isso, pode ignorar este e-mail.'
      })
    });
    if (!r.ok) {
      const detalheTexto = await r.text().catch(() => '');
      const detalheLegivel = extrairMensagemErroResend(detalheTexto);
      console.error('Resend recusou o envio do código (status ' + r.status + '): ' + detalheTexto);
      return { enviado: false, motivo: 'Resend (' + r.status + '): ' + detalheLegivel };
    }
    return { enviado: true };
  } catch(e) {
    console.error('Erro ao enviar código de verificação:', e.message);
    return { enviado: false, motivo: e.message };
  }
}

// ═══════════════════════════════════════════════════
// AUTH
// ═══════════════════════════════════════════════════

// REGISTER — cria salão + admin
app.post('/api/auth/register', limitarTaxa(5, 60), async (req, res) => {
  const { nome_salao, nome, senha, telefone } = req.body;
  const email = normalizarEmail(req.body.email);
  if (!nome_salao || !nome || !email || !senha) {
    return res.status(422).json({ error: 'Preencha todos os campos obrigatórios' });
  }
  if (!emailValido(email)) return res.status(422).json({ error: 'Informe um e-mail válido' });
  try {
    const { data: existe } = await supabase
      .from('usuarios').select('id').eq('email', email).single();
    if (existe) return res.status(409).json({ error: 'Email já cadastrado' });

    const senha_hash = await bcrypt.hash(senha, 12);

    let slug = slugify(nome_salao);
    const { count } = await supabase
      .from('saloes').select('id', { count: 'exact' }).like('slug', slug + '%');
    if (count > 0) slug = slug + '-' + (count + 1);

    const trial_ate = new Date();
    trial_ate.setDate(trial_ate.getDate() + 14);

    const { data: plano } = await supabase
      .from('planos').select('id').eq('nome', 'ProMax').single();

    const { data: salao, error: salaoErr } = await supabase
      .from('saloes')
      .insert({ nome: nome_salao, slug, telefone, plano_id: plano?.id, trial_ate })
      .select().single();
    if (salaoErr) throw salaoErr;

    const codigoVerificacao = gerarCodigoVerificacao();

    const { data: usuario, error: userErr } = await supabase
      .from('usuarios')
      .insert({
        salao_id: salao.id, nome, email, senha_hash, perfil: 'admin',
        email_verificado: false, codigo_verificacao: codigoVerificacao,
        codigo_verificacao_expira: expiracaoCodigoVerificacao()
      })
      .select('id, nome, email, perfil, salao_id, email_verificado').single();
    if (userErr) throw userErr;

    const token = jwt.sign({ sub: usuario.id }, JWT_SECRET, { expiresIn: '7d' });

    // Notificação de novo cadastro (não bloqueia a resposta, não é crítico)
    notificarNovoCadastro(salao.nome, nome, email, telefone).catch(e =>
      console.log('Notificação falhou (não crítico):', e.message)
    );

    // Código de verificação: espera o resultado real do envio, pra devolver
    // pro frontend se deu certo ou não (em vez de falhar em silêncio)
    const resultadoEmail = await enviarCodigoVerificacao(email, nome, codigoVerificacao)
      .catch(e => ({ enviado: false, motivo: e.message }));

    res.status(201).json({
      token, usuario: { ...usuario, saloes: salao }, salao,
      email_enviado: resultadoEmail.enviado,
      email_motivo_falha: resultadoEmail.enviado ? null : resultadoEmail.motivo
    });
  } catch(e) {
    console.error('Register error:', e);
    res.status(500).json({ error: 'Erro ao criar conta: ' + e.message });
  }
});

// ── NOTIFICAÇÕES ─────────────────────────────────────
async function notificarNovoCadastro(nomeSalao, nomeUser, email, telefone) {
  const RESEND_KEY  = process.env.RESEND_API_KEY || '';
  const EMAIL_ADMIN = process.env.ADMIN_EMAIL || '';
  const WPP_NUMERO  = process.env.ADMIN_WHATSAPP || '';

  const msg = `🎉 Novo cadastro no Beleza Pro!

Salão: ${nomeSalao}
Nome: ${nomeUser}
Email: ${email}
Telefone: ${telefone || 'não informado'}
Data: ${new Date().toLocaleString('pt-BR')}

Acesse o Railway para ver os dados completos.`;

  // Notificação por E-mail via Resend
  if (RESEND_KEY && EMAIL_ADMIN) {
    try {
      const remetente = process.env.RESEND_FROM_EMAIL || 'Beleza Pro <onboarding@resend.dev>';
      const r = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + RESEND_KEY },
        body: JSON.stringify({
          from: remetente,
          to: [EMAIL_ADMIN],
          subject: '🎉 Novo cadastro: ' + nomeSalao,
          text: msg
        })
      });
      if (!r.ok) {
        const detalhe = await r.text().catch(() => '');
        console.error('Resend recusou a notificação de cadastro (status ' + r.status + '): ' + detalhe);
      } else {
        console.log('Email de notificação enviado para', EMAIL_ADMIN);
      }
    } catch(e) { console.error('Erro ao enviar email:', e.message); }
  }

  // Notificação por Telegram
  const TELEGRAM_TOKEN   = process.env.TELEGRAM_BOT_TOKEN || '';
  const TELEGRAM_CHAT_ID = process.env.TELEGRAM_CHAT_ID   || '';
  if (TELEGRAM_TOKEN && TELEGRAM_CHAT_ID) {
    try {
      await fetch('https://api.telegram.org/bot' + TELEGRAM_TOKEN + '/sendMessage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chat_id: TELEGRAM_CHAT_ID, text: msg })
      });
      console.log('Telegram notificação enviada');
    } catch(e) { console.error('Erro ao enviar Telegram:', e.message); }
  }
}

// ── LOGIN SOCIAL (Google / Apple) ────────────────────
// Cria salão + usuário do zero na hora, igual o /register normal, só que
// sem senha (login sempre por Google/Apple depois) e com e-mail já
// verificado de cara (a própria Google/Apple já confirmaram o e-mail —
// não faz sentido pedir código de verificação de novo).
async function criarSalaoESocialUsuario({ nome_salao, nome, email, googleId, appleId }) {
  let slug = slugify(nome_salao);
  const { count } = await supabase.from('saloes').select('id', { count: 'exact' }).like('slug', slug + '%');
  if (count > 0) slug = slug + '-' + (count + 1);

  const trial_ate = new Date();
  trial_ate.setDate(trial_ate.getDate() + 14);

  const { data: plano } = await supabase.from('planos').select('id').eq('nome', 'ProMax').single();
  const { data: salao, error: salaoErr } = await supabase.from('saloes')
    .insert({ nome: nome_salao, slug, plano_id: plano?.id, trial_ate }).select().single();
  if (salaoErr) throw salaoErr;

  // Senha aleatória, nunca usada de verdade — a conta só loga via
  // Google/Apple. Existe só porque a coluna não aceita nulo.
  const senha_hash = await bcrypt.hash(crypto.randomBytes(24).toString('hex'), 12);
  const { data: usuario, error: userErr } = await supabase.from('usuarios')
    .insert({
      salao_id: salao.id, nome, email, senha_hash, perfil: 'admin', email_verificado: true,
      google_id: googleId || null, apple_id: appleId || null
    })
    .select('id, nome, email, perfil, salao_id, email_verificado').single();
  if (userErr) throw userErr;

  notificarNovoCadastro(salao.nome, nome, email, null).catch(() => {});
  return { salao, usuario };
}

app.post('/api/auth/google', async (req, res) => {
  if (!process.env.GOOGLE_CLIENT_ID) {
    return res.status(500).json({ error: 'Login com Google ainda não foi configurado no servidor' });
  }
  const { credential, nome_salao } = req.body;
  if (!credential) return res.status(422).json({ error: 'Token do Google ausente' });

  try {
    const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);
    const ticket = await googleClient.verifyIdToken({ idToken: credential, audience: process.env.GOOGLE_CLIENT_ID });
    const payload = ticket.getPayload();
    if (!payload.email_verified) return res.status(403).json({ error: 'Seu e-mail do Google não está verificado' });

    const googleId = payload.sub;
    const email = normalizarEmail(payload.email);
    const nome = payload.name || email.split('@')[0];

    // Já existe conta com esse Google ou esse e-mail (ex.: criou por senha antes)?
    const { data: usuario } = await supabase.from('usuarios')
      .select('id, nome, email, perfil, salao_id, profissional_id, email_verificado, super_admin, google_id, saloes(id, nome, slug, trial_ate)')
      .or('google_id.eq.' + googleId + ',email.eq.' + email).limit(1).maybeSingle();

    if (usuario) {
      if (!usuario.google_id) await supabase.from('usuarios').update({ google_id: googleId }).eq('id', usuario.id);
      await supabase.from('usuarios').update({ ultimo_login: new Date() }).eq('id', usuario.id);
      registrarAcesso(usuario.id, usuario.salao_id);
      usuario.permissoes = await buscarPermissoesUsuario(usuario);
      const token = jwt.sign({ sub: usuario.id }, JWT_SECRET, { expiresIn: '7d' });
      return res.json({ token, usuario, novo_cadastro: false });
    }

    // Conta nova — se ainda não veio o nome do salão, devolve os dados do
    // Google pro frontend pedir só isso antes de finalizar
    if (!nome_salao) {
      return res.json({ precisa_completar_cadastro: true, email, nome });
    }

    const criado = await criarSalaoESocialUsuario({ nome_salao, nome, email, googleId });
    const token = jwt.sign({ sub: criado.usuario.id }, JWT_SECRET, { expiresIn: '7d' });
    res.status(201).json({ token, usuario: { ...criado.usuario, saloes: criado.salao }, salao: criado.salao, novo_cadastro: true });
  } catch(e) {
    console.error('Erro no login com Google:', e.message);
    res.status(401).json({ error: 'Não foi possível verificar sua conta Google. Tente de novo.' });
  }
});

// Busca a chave pública da Apple pra validar a assinatura do token (a
// Apple roda um servidor de chaves — jwks-rsa cuida do cache/rotação disso)
const appleJwksClient = jwksClient({ jwksUri: 'https://appleid.apple.com/auth/keys' });
function getAppleSigningKey(kid) {
  return new Promise((resolve, reject) => {
    appleJwksClient.getSigningKey(kid, (err, key) => {
      if (err) return reject(err);
      resolve(key.getPublicKey());
    });
  });
}

app.post('/api/auth/apple', async (req, res) => {
  if (!process.env.APPLE_CLIENT_ID) {
    return res.status(500).json({ error: 'Login com Apple ainda não foi configurado no servidor' });
  }
  const { id_token, nome_salao, nome: nomeInformado, email: emailInformado } = req.body;
  if (!id_token) return res.status(422).json({ error: 'Token da Apple ausente' });

  try {
    const decoded = jwt.decode(id_token, { complete: true });
    if (!decoded) throw new Error('Token da Apple inválido');
    const publicKey = await getAppleSigningKey(decoded.header.kid);
    const payload = jwt.verify(id_token, publicKey, {
      algorithms: ['RS256'], audience: process.env.APPLE_CLIENT_ID, issuer: 'https://appleid.apple.com'
    });

    const appleId = payload.sub;
    // A Apple só manda o e-mail (e o nome, separado, fora do token) na
    // PRIMEIRA vez que a pessoa autoriza — depois disso o app precisa ter
    // guardado isso já. Por isso aceita vir do corpo da requisição também
    // (o frontend manda no primeiro login), com o token como prioridade.
    const email = normalizarEmail(payload.email || emailInformado);
    if (!email) return res.status(422).json({ error: 'Não recebemos seu e-mail da Apple — tenta entrar de novo' });
    const nome = nomeInformado || email.split('@')[0];

    const { data: usuario } = await supabase.from('usuarios')
      .select('id, nome, email, perfil, salao_id, profissional_id, email_verificado, super_admin, apple_id, saloes(id, nome, slug, trial_ate)')
      .or('apple_id.eq.' + appleId + ',email.eq.' + email).limit(1).maybeSingle();

    if (usuario) {
      if (!usuario.apple_id) await supabase.from('usuarios').update({ apple_id: appleId }).eq('id', usuario.id);
      await supabase.from('usuarios').update({ ultimo_login: new Date() }).eq('id', usuario.id);
      registrarAcesso(usuario.id, usuario.salao_id);
      usuario.permissoes = await buscarPermissoesUsuario(usuario);
      const token = jwt.sign({ sub: usuario.id }, JWT_SECRET, { expiresIn: '7d' });
      return res.json({ token, usuario, novo_cadastro: false });
    }

    if (!nome_salao) {
      return res.json({ precisa_completar_cadastro: true, email, nome });
    }

    const criado = await criarSalaoESocialUsuario({ nome_salao, nome, email, appleId });
    const token = jwt.sign({ sub: criado.usuario.id }, JWT_SECRET, { expiresIn: '7d' });
    res.status(201).json({ token, usuario: { ...criado.usuario, saloes: criado.salao }, salao: criado.salao, novo_cadastro: true });
  } catch(e) {
    console.error('Erro no login com Apple:', e.message);
    res.status(401).json({ error: 'Não foi possível verificar sua conta Apple. Tente de novo.' });
  }
});

// LOGIN
app.post('/api/auth/login', limitarTaxa(10, 15), async (req, res) => {
  const { senha } = req.body;
  const email = normalizarEmail(req.body.email);
  if (!email || !senha) return res.status(422).json({ error: 'Email e senha obrigatórios' });
  try {
    const { data: usuario } = await supabase
      .from('usuarios')
      .select('id, nome, email, senha_hash, perfil, ativo, salao_id, profissional_id, email_verificado, super_admin, saloes(id, nome, slug, trial_ate)')
      .eq('email', email).single();
    if (!usuario) return res.status(401).json({ error: 'Email ou senha incorretos' });
    if (!usuario.ativo) return res.status(403).json({ error: 'Conta desativada' });

    const ok = await bcrypt.compare(senha, usuario.senha_hash);
    if (!ok) return res.status(401).json({ error: 'Email ou senha incorretos' });

    await supabase.from('usuarios').update({ ultimo_login: new Date() }).eq('id', usuario.id);
    registrarAcesso(usuario.id, usuario.salao_id);

    const token = jwt.sign({ sub: usuario.id }, JWT_SECRET, { expiresIn: '7d' });
    const { senha_hash, ...userSafe } = usuario;
    userSafe.permissoes = await buscarPermissoesUsuario(userSafe);
    res.json({ token, usuario: userSafe });
  } catch(e) {
    res.status(500).json({ error: 'Erro ao fazer login' });
  }
});

// ME
app.get('/api/auth/me', auth, async (req, res) => {
  const { data } = await supabase
    .from('usuarios')
    .select('id, nome, email, perfil, profissional_id, email_verificado, ultimo_login, super_admin, saloes(id, nome, slug, trial_ate)')
    .eq('id', req.user.id).single();
  res.json(data);
});

// Confirma o código de verificação enviado por e-mail
app.post('/api/auth/verificar-email', async (req, res) => {
  const { codigo } = req.body;
  const email = normalizarEmail(req.body.email);
  if (!email || !codigo) return res.status(422).json({ error: 'E-mail e código são obrigatórios' });
  try {
    const { data: usuario } = await supabase.from('usuarios')
      .select('id, email_verificado, codigo_verificacao, codigo_verificacao_expira')
      .eq('email', email).single();
    if (!usuario) return res.status(404).json({ error: 'Usuário não encontrado' });
    if (usuario.email_verificado) return res.status(409).json({ error: 'Este e-mail já foi verificado' });
    if (!usuario.codigo_verificacao || String(usuario.codigo_verificacao) !== String(codigo)) {
      return res.status(422).json({ error: 'Código inválido' });
    }
    if (usuario.codigo_verificacao_expira && new Date(usuario.codigo_verificacao_expira) < new Date()) {
      return res.status(422).json({ error: 'Código expirado. Solicite um novo.' });
    }
    await supabase.from('usuarios').update({
      email_verificado: true, codigo_verificacao: null, codigo_verificacao_expira: null
    }).eq('id', usuario.id);
    res.json({ message: 'E-mail verificado com sucesso!' });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Reenvia um novo código de verificação
app.post('/api/auth/reenviar-codigo', async (req, res) => {
  const email = normalizarEmail(req.body.email);
  if (!email) return res.status(422).json({ error: 'E-mail é obrigatório' });
  try {
    const { data: usuario } = await supabase.from('usuarios')
      .select('id, nome, email_verificado').eq('email', email).single();
    if (!usuario) return res.status(404).json({ error: 'Usuário não encontrado' });
    if (usuario.email_verificado) return res.status(409).json({ error: 'Este e-mail já foi verificado' });

    const codigo = gerarCodigoVerificacao();
    await supabase.from('usuarios').update({
      codigo_verificacao: codigo, codigo_verificacao_expira: expiracaoCodigoVerificacao()
    }).eq('id', usuario.id);

    const resultadoEmail = await enviarCodigoVerificacao(email, usuario.nome, codigo)
      .catch(e => ({ enviado: false, motivo: e.message }));

    if (!resultadoEmail.enviado) {
      return res.status(502).json({ error: 'Não foi possível enviar o e-mail: ' + resultadoEmail.motivo });
    }
    res.json({ message: 'Código reenviado! Confira sua caixa de entrada.' });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── ESQUECI MINHA SENHA ────────────────────────────────
function gerarTokenReset() {
  return crypto.randomBytes(32).toString('hex');
}

function expiracaoTokenReset() {
  return new Date(Date.now() + 60 * 60 * 1000); // 1 hora
}

async function enviarEmailRedefinicaoSenha(email, nome, token) {
  const link = 'https://belezaprooficial.com.br/painel.html?redefinir_senha=' + token;
  const RESEND_KEY = process.env.RESEND_API_KEY || '';
  if (!RESEND_KEY) {
    console.log('RESEND_API_KEY não configurado — link de redefinição de senha para ' + email + ': ' + link);
    return { enviado: false, motivo: 'RESEND_API_KEY não configurado' };
  }
  const remetente = process.env.RESEND_FROM_EMAIL || 'Beleza Pro <onboarding@resend.dev>';
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + RESEND_KEY },
      body: JSON.stringify({
        from: remetente,
        to: [email],
        subject: 'Redefinir sua senha — Beleza Pro',
        text: 'Olá ' + nome + '!\n\nClique no link abaixo pra escolher uma nova senha (válido por 1 hora):\n\n' + link + '\n\nSe você não pediu isso, pode ignorar este e-mail — sua senha continua a mesma.'
      })
    });
    if (!r.ok) {
      const detalheTexto = await r.text().catch(() => '');
      const detalheLegivel = extrairMensagemErroResend(detalheTexto);
      console.error('Resend recusou o envio do link de redefinição (status ' + r.status + '): ' + detalheTexto);
      return { enviado: false, motivo: 'Resend (' + r.status + '): ' + detalheLegivel };
    }
    return { enviado: true };
  } catch(e) {
    console.error('Erro ao enviar link de redefinição:', e.message);
    return { enviado: false, motivo: e.message };
  }
}

// ── NOTIFICAÇÕES PRO PROFISSIONAL (agendamento novo / comissão fechada) ──
// Genérico: monta e envia um e-mail simples via Resend. Sempre "best-effort"
// — nunca deve impedir a operação principal (criar agendamento, fechar
// comissão) de completar, mesmo se o envio falhar.
async function enviarEmailSimples(email, assunto, corpo) {
  if (!email) return { enviado: false, motivo: 'Sem e-mail cadastrado' };
  const RESEND_KEY = process.env.RESEND_API_KEY || '';
  if (!RESEND_KEY) return { enviado: false, motivo: 'RESEND_API_KEY não configurado' };
  const remetente = process.env.RESEND_FROM_EMAIL || 'Beleza Pro <onboarding@resend.dev>';
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + RESEND_KEY },
      body: JSON.stringify({ from: remetente, to: [email], subject: assunto, text: corpo })
    });
    if (!r.ok) {
      const detalheTexto = await r.text().catch(() => '');
      const detalheLegivel = extrairMensagemErroResend(detalheTexto);
      console.error('Resend recusou notificação (status ' + r.status + '): ' + detalheTexto);
      return { enviado: false, motivo: 'Resend (' + r.status + '): ' + detalheLegivel };
    }
    return { enviado: true };
  } catch(e) {
    console.error('Erro ao enviar notificação:', e.message);
    return { enviado: false, motivo: e.message };
  }
}

function formatarDataHoraBrasil(dataHoraISO) {
  const dt = new Date(dataHoraISO);
  const data = dt.toLocaleDateString('pt-BR', { timeZone: 'America/Sao_Paulo' });
  const hora = dt.toLocaleTimeString('pt-BR', { timeZone: 'America/Sao_Paulo', hour: '2-digit', minute: '2-digit' });
  return { data, hora };
}

// Avisa o profissional que ganhou um agendamento novo
async function notificarProfissionalNovoAgendamento(email, nomeProfissional, nomeCliente, dataHoraISO, servicosNomes, valorTotal) {
  const { data, hora } = formatarDataHoraBrasil(dataHoraISO);
  const listaServicos = (servicosNomes && servicosNomes.length) ? servicosNomes.join(', ') : 'Serviço';
  const valorFmt = 'R$ ' + Number(valorTotal || 0).toLocaleString('pt-BR', { minimumFractionDigits: 2 });
  const corpo = 'Olá ' + nomeProfissional + '!\n\n' +
    'Você tem um novo agendamento:\n\n' +
    'Cliente: ' + nomeCliente + '\n' +
    'Data: ' + data + ' às ' + hora + '\n' +
    'Serviço(s): ' + listaServicos + '\n' +
    'Valor: ' + valorFmt + '\n\n' +
    '— Beleza Pro';
  return enviarEmailSimples(email, '📅 Novo agendamento — ' + nomeCliente, corpo);
}

// Confirma pro CLIENTE que o agendamento dele foi marcado — só dispara se
// ele tiver informado o e-mail no link público (é opcional, então boa
// parte não vai ter). Diferente da notificação pro profissional (que
// avisa "você ganhou um agendamento"), essa é o comprovante pra quem
// marcou, incluindo o nome do salão pra deixar claro de onde veio.
async function notificarClienteConfirmacaoAgendamento(email, nomeCliente, nomeSalao, nomeProfissional, dataHoraISO, servicoNome, valorTotal, agendamentoId) {
  const { data, hora } = formatarDataHoraBrasil(dataHoraISO);
  const valorFmt = 'R$ ' + Number(valorTotal || 0).toLocaleString('pt-BR', { minimumFractionDigits: 2 });
  const linkCancelar = 'https://belezaprooficial.com.br/agendar.html?cancelar=' + agendamentoId;
  const corpo = 'Olá ' + nomeCliente + '!\n\n' +
    'Seu agendamento em ' + nomeSalao + ' foi confirmado:\n\n' +
    'Serviço: ' + servicoNome + '\n' +
    'Profissional: ' + nomeProfissional + '\n' +
    'Data: ' + data + ' às ' + hora + '\n' +
    'Valor: ' + valorFmt + '\n\n' +
    'Precisa cancelar? ' + linkCancelar + '\n' +
    'Pra remarcar, entre em contato direto com o salão.\n\n' +
    '— ' + nomeSalao;
  return enviarEmailSimples(email, '✅ Agendamento confirmado — ' + nomeSalao, corpo);
}

// Avisa o profissional de uma série de agendamentos recorrentes de uma vez (evita spam de e-mails)
async function notificarProfissionalRecorrencia(email, nomeProfissional, nomeCliente, agendamentosCriados, servicosNomes) {
  const listaServicos = (servicosNomes && servicosNomes.length) ? servicosNomes.join(', ') : 'Serviço';
  const listaDatas = agendamentosCriados.map(a => {
    const { data, hora } = formatarDataHoraBrasil(a.data_hora);
    return '- ' + data + ' às ' + hora;
  }).join('\n');
  const corpo = 'Olá ' + nomeProfissional + '!\n\n' +
    'Você tem ' + agendamentosCriados.length + ' novos agendamentos com ' + nomeCliente + ' (' + listaServicos + '):\n\n' +
    listaDatas + '\n\n— Beleza Pro';
  return enviarEmailSimples(email, '📅 ' + agendamentosCriados.length + ' novos agendamentos — ' + nomeCliente, corpo);
}

// Avisa o profissional que a comissão dele foi fechada/paga
async function notificarProfissionalComissaoFechada(email, nomeProfissional, valorComissao, periodoInicio, periodoFim) {
  const valorFmt = 'R$ ' + Number(valorComissao || 0).toLocaleString('pt-BR', { minimumFractionDigits: 2 });
  const corpo = 'Olá ' + nomeProfissional + '!\n\n' +
    'Sua comissão do período de ' + periodoInicio + ' a ' + periodoFim + ' foi fechada.\n\n' +
    'Valor: ' + valorFmt + '\n\n— Beleza Pro';
  return enviarEmailSimples(email, '💸 Comissão fechada — ' + valorFmt, corpo);
}

// Pede o link de redefinição. Por segurança, SEMPRE responde com sucesso —
// não revela se o e-mail existe ou não no sistema.
app.post('/api/auth/esqueci-senha', limitarTaxa(5, 60), async (req, res) => {
  const email = normalizarEmail(req.body.email);
  if (!email) return res.status(422).json({ error: 'E-mail é obrigatório' });
  try {
    const { data: usuario } = await supabase.from('usuarios')
      .select('id, nome, ativo').eq('email', email).single();
    if (usuario && usuario.ativo) {
      const token = gerarTokenReset();
      await supabase.from('usuarios').update({
        reset_senha_token: token, reset_senha_expira: expiracaoTokenReset()
      }).eq('id', usuario.id);
      enviarEmailRedefinicaoSenha(email, usuario.nome, token).catch(() => {});
    }
    res.json({ message: 'Se este e-mail estiver cadastrado, você vai receber um link pra redefinir a senha.' });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Confirma o token e define a nova senha
app.post('/api/auth/redefinir-senha', async (req, res) => {
  const { token, senha } = req.body;
  if (!token || !senha) return res.status(422).json({ error: 'Token e nova senha são obrigatórios' });
  if (String(senha).length < 6) return res.status(422).json({ error: 'Senha deve ter pelo menos 6 caracteres' });
  try {
    const { data: usuario } = await supabase.from('usuarios')
      .select('id, reset_senha_token, reset_senha_expira')
      .eq('reset_senha_token', token).maybeSingle();
    if (!usuario) return res.status(422).json({ error: 'Link inválido ou já utilizado' });
    if (usuario.reset_senha_expira && new Date(usuario.reset_senha_expira) < new Date()) {
      return res.status(422).json({ error: 'Link expirado. Solicite um novo.' });
    }
    const senha_hash = await bcrypt.hash(senha, 12);
    await supabase.from('usuarios').update({
      senha_hash, reset_senha_token: null, reset_senha_expira: null, tokens_validos_apos: new Date()
    }).eq('id', usuario.id);
    res.json({ message: 'Senha redefinida com sucesso!' });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Troca a própria senha já logado, exigindo a senha atual (diferente do
// "esqueci minha senha", que não precisa da senha antiga)
app.post('/api/auth/alterar-senha', auth, async (req, res) => {
  const { senha_atual, senha_nova } = req.body;
  if (!senha_atual || !senha_nova) return res.status(422).json({ error: 'Informe a senha atual e a nova senha' });
  if (String(senha_nova).length < 6) return res.status(422).json({ error: 'A nova senha deve ter pelo menos 6 caracteres' });
  try {
    const { data: usuario } = await supabase.from('usuarios')
      .select('id, senha_hash').eq('id', req.user.id).single();
    if (!usuario) return res.status(404).json({ error: 'Usuário não encontrado' });

    const confere = await bcrypt.compare(senha_atual, usuario.senha_hash);
    // Usa 403 (não 401) de propósito — 401 é interceptado globalmente no
    // frontend como "sessão expirada" e desloga o usuário, o que aqui seria
    // errado: a sessão continua válida, só a senha atual digitada é que
    // está incorreta.
    if (!confere) return res.status(403).json({ error: 'Senha atual incorreta' });

    const senha_hash = await bcrypt.hash(senha_nova, 12);
    await supabase.from('usuarios').update({ senha_hash, tokens_validos_apos: new Date() }).eq('id', usuario.id);
    res.json({ message: 'Senha alterada com sucesso!' });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ═══════════════════════════════════════════════════
// PROFISSIONAIS
// ═══════════════════════════════════════════════════
app.get('/api/profissionais', auth, async (req, res) => {
  const { data, error } = await supabase
    .from('profissionais').select('*')
    .eq('salao_id', req.salao_id).eq('ativo', true).order('nome');
  if (error) return res.status(500).json({ error: error.message });
  const profissionais = data || [];
  if (!profissionais.length) return res.json([]);

  // Estatísticas do mês atual (serviços feitos, faturado) — a tela de
  // Profissionais mostra isso em cada card. Antes esse campo nunca vinha
  // preenchido (a rota só devolvia as colunas da própria tabela), então
  // todo card mostrava "0 Serviços" e "R$0,00" sempre, mesmo com histórico
  // de verdade. Busca todos os atendimentos concluídos do mês DE UMA VEZ
  // (não um por profissional), e agrupa aqui — evita N+1 consulta.
  const hoje = new Date();
  const inicioMes = new Date(hoje.getFullYear(), hoje.getMonth(), 1).toISOString().split('T')[0];
  const fimMes = new Date(hoje.getFullYear(), hoje.getMonth() + 1, 0).toISOString().split('T')[0];
  const { data: agsMes } = await supabase.from('agendamentos')
    .select('profissional_id, valor_total, agendamento_servicos(id)')
    .eq('salao_id', req.salao_id).eq('status', 'concluido')
    .gte('data_hora', inicioMes + 'T03:00:00+00:00').lte('data_hora', adicionarDia(fimMes) + 'T02:59:59+00:00');

  const statsPorProfissional = {};
  (agsMes || []).forEach(ag => {
    if (!statsPorProfissional[ag.profissional_id]) statsPorProfissional[ag.profissional_id] = { total_servicos: 0, faturado: 0 };
    statsPorProfissional[ag.profissional_id].total_servicos += (ag.agendamento_servicos || []).length;
    statsPorProfissional[ag.profissional_id].faturado += Number(ag.valor_total || 0);
  });

  res.json(profissionais.map(p => ({
    ...p,
    total_servicos: statsPorProfissional[p.id]?.total_servicos || 0,
    faturado: statsPorProfissional[p.id]?.faturado || 0
  })));
});

app.post('/api/profissionais', auth, requirePermissao('profissionais'), async (req, res) => {
  const { data, error } = await supabase
    .from('profissionais')
    .insert({ ...req.body, salao_id: req.salao_id })
    .select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(data);
});

// Importa vários profissionais de uma vez (importação de outro sistema)
app.post('/api/profissionais/lote', auth, requirePermissao('profissionais'), async (req, res) => {
  const { profissionais } = req.body;
  if (!Array.isArray(profissionais) || !profissionais.length) {
    return res.status(422).json({ error: 'Envie uma lista de profissionais em "profissionais"' });
  }
  if (profissionais.length > 20000) return res.status(422).json({ error: 'Máximo de 20.000 registros por importação' });

  function chaveProfissional(p) { return p.nome ? 'nome:' + normalizarTexto(p.nome) : null; }

  const { data: existentes } = await supabase.from('profissionais')
    .select('nome').eq('salao_id', req.salao_id).eq('ativo', true);
  const chavesExistentes = new Set((existentes || []).map(chaveProfissional).filter(Boolean));
  const { paraInserir, duplicados } = separarDuplicados(profissionais, chavesExistentes, chaveProfissional);

  if (!paraInserir.length) {
    return res.status(200).json({ message: 'Nenhum profissional novo — todos já existiam ou estavam duplicados na planilha.', total: 0, duplicados });
  }

  const TAMANHO_BLOCO = 500;
  let totalInseridos = 0;
  try {
    for (let i = 0; i < paraInserir.length; i += TAMANHO_BLOCO) {
      const bloco = paraInserir.slice(i, i + TAMANHO_BLOCO).map(p => ({ ...p, salao_id: req.salao_id }));
      const { error } = await supabase.from('profissionais').insert(bloco);
      if (error) throw error;
      totalInseridos += bloco.length;
    }
    res.status(201).json({
      message: totalInseridos + ' profissional(is) importado(s)' + (duplicados ? ', ' + duplicados + ' duplicado(s) ignorado(s)' : '') + '!',
      total: totalInseridos, duplicados
    });
  } catch(e) {
    res.status(500).json({ error: 'Erro ao importar em lote (parou em ' + totalInseridos + ' de ' + paraInserir.length + '): ' + e.message });
  }
});

// ── Bloqueios de agenda ───────────────────────────────────────
// Fecha um dia (ou período) inteiro, ou só a partir/até certo horário, pra
// um profissional ou pra todos. Vale pro painel e pro link público.
app.get('/api/bloqueios', auth, async (req, res) => {
  const hoje = dataAtualBrasil();
  const { data, error } = await supabase.from('bloqueios_agenda')
    .select('*').eq('salao_id', req.salao_id).gte('data_fim', hoje)
    .order('data_inicio', { ascending: true });
  if (error) return res.status(500).json({ error: 'Não foi possível carregar os bloqueios (a tabela bloqueios_agenda já foi criada no Supabase?)' });
  res.json(data || []);
});

app.post('/api/bloqueios', auth, requirePermissao('config'), async (req, res) => {
  const { data_inicio, data_fim, hora_inicio, hora_fim, profissional_id, motivo } = req.body;
  const reData = /^\d{4}-\d{2}-\d{2}$/, reHora = /^\d{2}:\d{2}$/;
  if (!reData.test(data_inicio || '')) return res.status(422).json({ error: 'Data inicial inválida' });
  const fim = data_fim || data_inicio;
  if (!reData.test(fim) || fim < data_inicio) return res.status(422).json({ error: 'Data final inválida' });
  if ((hora_inicio && !hora_fim) || (!hora_inicio && hora_fim)) return res.status(422).json({ error: 'Preencha início E fim do horário, ou deixe os dois em branco (dia inteiro)' });
  if (hora_inicio && (!reHora.test(hora_inicio) || !reHora.test(hora_fim) || hora_fim <= hora_inicio)) return res.status(422).json({ error: 'O fim do horário precisa ser depois do início' });
  if (profissional_id) {
    const { data: prof } = await supabase.from('profissionais').select('id').eq('id', profissional_id).eq('salao_id', req.salao_id).maybeSingle();
    if (!prof) return res.status(404).json({ error: 'Profissional não encontrado' });
  }
  const { data, error } = await supabase.from('bloqueios_agenda').insert({
    salao_id: req.salao_id, profissional_id: profissional_id || null,
    data_inicio, data_fim: fim, hora_inicio: hora_inicio || null, hora_fim: hora_fim || null,
    motivo: String(motivo || '').slice(0, 120) || null
  }).select().single();
  if (error) return res.status(500).json({ error: 'Erro ao salvar o bloqueio: ' + error.message });
  res.status(201).json(data);
});

app.delete('/api/bloqueios/:id', auth, requirePermissao('config'), async (req, res) => {
  const { error } = await supabase.from('bloqueios_agenda').delete().eq('id', req.params.id).eq('salao_id', req.salao_id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Bloqueio removido' });
});

app.put('/api/profissionais/:id', auth, requirePermissao('profissionais'), async (req, res) => {
  const { data, error } = await supabase
    .from('profissionais').update(req.body)
    .eq('id', req.params.id).eq('salao_id', req.salao_id).select().single();
  if (error || !data) return res.status(404).json({ error: 'Não encontrado' });
  res.json(data);
});

app.delete('/api/profissionais/:id', auth, requirePermissao('profissionais'), async (req, res) => {
  await supabase.from('profissionais').update({ ativo: false })
    .eq('id', req.params.id).eq('salao_id', req.salao_id);
  res.json({ message: 'Desativado' });
});

// ── Compras parceladas (venda de produto pro profissional) ─────
// Registra uma venda de produto (ou item avulso) pro profissional, dividida
// em N parcelas mensais. Só o admin pode registrar/gerenciar essas vendas;
// o próprio profissional pode consultar as suas.
// Registra uma "comanda" de compra do profissional — pode ser um item só
// (formato antigo, ainda funciona) ou vários itens juntos (serviços e/ou
// produtos, estilo comanda completa). Sempre gera parcelas (1 parcela =
// à vista), reaproveitando a mesma estrutura que já alimenta o desconto
// automático na hora de fechar comissão.
app.post('/api/profissionais/:id/compras', auth, async (req, res) => {
  if (req.user.perfil !== 'admin') {
    return res.status(403).json({ error: 'Apenas o administrador pode registrar vendas parceladas' });
  }
  const { produto_id, descricao, valor_total, num_parcelas, data_compra, itens } = req.body;
  const numParcelas = parseInt(num_parcelas) || 1;
  if (numParcelas < 1 || numParcelas > 24) return res.status(422).json({ error: 'Número de parcelas deve ser entre 1 e 24' });

  try {
    const { data: prof } = await supabase.from('profissionais')
      .select('id').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!prof) return res.status(404).json({ error: 'Profissional não encontrado' });

    const dataCompraFinal = data_compra || new Date().toISOString().split('T')[0];
    let valorTotal, descricaoFinal, itensSalvos = null;

    // Formato novo: vários itens numa comanda só (serviços e/ou produtos)
    if (Array.isArray(itens) && itens.length) {
      const itensProcessados = [];
      for (const item of itens) {
        const quantidade = Number(item.quantidade) || 1;
        const valorItem = Number(item.valor) || 0;
        if (valorItem <= 0) return res.status(422).json({ error: 'Cada item precisa ter um valor válido' });

        if (item.tipo === 'produto' && item.produto_id) {
          const { data: produto } = await supabase.from('produtos')
            .select('id, nome, qtd_atual').eq('id', item.produto_id).eq('salao_id', req.salao_id).single();
          if (!produto) return res.status(404).json({ error: 'Produto "' + (item.nome||'') + '" não encontrado' });
          if (Number(produto.qtd_atual) < quantidade) {
            return res.status(422).json({ error: 'Estoque insuficiente pra "' + produto.nome + '". Atual: ' + produto.qtd_atual });
          }
          const { data: estoqueOk1 } = await supabase.from('produtos')
            .update({ qtd_atual: Number(produto.qtd_atual) - quantidade })
            .eq('id', item.produto_id).eq('qtd_atual', produto.qtd_atual).select().maybeSingle();
          if (!estoqueOk1) {
            return res.status(409).json({ error: 'O estoque de "' + produto.nome + '" mudou nesse instante (outra venda concorrente) — confira e tenta de novo.' });
          }
          itensProcessados.push({ tipo: 'produto', produto_id: item.produto_id, nome: produto.nome, quantidade, valor: valorItem });
        } else if (item.tipo === 'servico' && item.servico_id) {
          const { data: servico } = await supabase.from('servicos')
            .select('id, nome').eq('id', item.servico_id).eq('salao_id', req.salao_id).single();
          if (!servico) return res.status(404).json({ error: 'Serviço não encontrado' });
          itensProcessados.push({ tipo: 'servico', servico_id: item.servico_id, nome: servico.nome, quantidade: 1, valor: valorItem });
        } else {
          itensProcessados.push({ tipo: 'outro', nome: item.nome || item.descricao || 'Item avulso', quantidade, valor: valorItem });
        }
      }
      itensSalvos = itensProcessados;
      valorTotal = itensProcessados.reduce((s, i) => s + i.valor, 0);
      descricaoFinal = itensProcessados.map(i => i.nome + (i.quantidade > 1 ? ' (' + i.quantidade + 'x)' : '')).join(', ');
    } else {
      // Formato antigo: um item só (produto_id OU descrição livre)
      valorTotal = Number(valor_total);
      if (!valorTotal || valorTotal <= 0) return res.status(422).json({ error: 'Valor total inválido' });
      if (!descricao && !produto_id) return res.status(422).json({ error: 'Informe um produto ou uma descrição' });

      descricaoFinal = descricao || null;
      if (produto_id) {
        const { data: produto } = await supabase.from('produtos')
          .select('id, nome, qtd_atual').eq('id', produto_id).eq('salao_id', req.salao_id).single();
        if (!produto) return res.status(404).json({ error: 'Produto não encontrado' });
        if (Number(produto.qtd_atual) < 1) return res.status(422).json({ error: 'Produto sem estoque disponível' });
        descricaoFinal = descricaoFinal || produto.nome;
        const { data: estoqueOk2 } = await supabase.from('produtos')
          .update({ qtd_atual: Number(produto.qtd_atual) - 1 })
          .eq('id', produto_id).eq('qtd_atual', produto.qtd_atual).select().maybeSingle();
        if (!estoqueOk2) {
          return res.status(409).json({ error: 'O estoque de "' + produto.nome + '" mudou nesse instante (outra venda concorrente) — confira e tenta de novo.' });
        }
      }
    }

    const { data: compra, error: compraErr } = await supabase.from('compras_profissional')
      .insert({
        salao_id: req.salao_id, profissional_id: req.params.id, produto_id: produto_id || null,
        descricao: descricaoFinal, valor_total: valorTotal, num_parcelas: numParcelas,
        data_compra: dataCompraFinal, itens: itensSalvos
      }).select().single();
    if (compraErr) throw compraErr;

    const parcelas = gerarParcelas(valorTotal, numParcelas, dataCompraFinal)
      .map(p => ({ ...p, compra_id: compra.id }));
    const { data: parcelasInseridas, error: parcErr } = await supabase
      .from('parcelas_compra_profissional').insert(parcelas).select();
    if (parcErr) throw parcErr;

    res.status(201).json({ ...compra, parcelas: parcelasInseridas || parcelas });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Lista as compras parceladas de um profissional (com as parcelas de cada uma)
app.get('/api/profissionais/:id/compras', auth, async (req, res) => {
  const filtroObrigatorio = profissionalFiltroDoUsuario(req.user);
  if (filtroObrigatorio && filtroObrigatorio !== req.params.id) {
    return res.status(403).json({ error: 'Acesso negado' });
  }
  try {
    const { data, error } = await supabase.from('compras_profissional')
      .select('*, parcelas_compra_profissional(*)')
      .eq('salao_id', req.salao_id).eq('profissional_id', req.params.id)
      .order('data_compra', { ascending: false })
      .limit(200); // mais que suficiente pra qualquer profissional; evita crescer sem fim com os anos
    if (error) throw error;
    res.json(data || []);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Compras de profissionais do salão inteiro numa data — usado pra elas
// aparecerem juntas na tela de Comandas (não só escondidas em "Parcelas"
// de cada profissional). Comanda de cliente e compra de profissional são
// coisas tecnicamente diferentes no banco, mas pro dono do salão as duas
// são "uma venda que rolou hoje" e ele quer ver tudo junto.
app.get('/api/compras-profissionais', auth, requirePermissao('agenda'), async (req, res) => {
  const data = req.query.data || new Date().toISOString().split('T')[0];
  try {
    const { data: compras, error } = await supabase.from('compras_profissional')
      .select('*, parcelas_compra_profissional(*)')
      .eq('salao_id', req.salao_id).eq('data_compra', data)
      .order('data_compra', { ascending: false });
    if (error) throw error;

    const { data: profissionais } = await supabase.from('profissionais')
      .select('id, nome, cor_agenda').eq('salao_id', req.salao_id);
    const nomePorId = {};
    (profissionais || []).forEach(p => { nomePorId[p.id] = { nome: p.nome, cor: p.cor_agenda }; });

    const lista = (compras || []).map(c => ({
      ...c,
      profissional_nome: nomePorId[c.profissional_id]?.nome || 'Profissional removido',
      profissional_cor: nomePorId[c.profissional_id]?.cor || '#9A5B3F'
    }));
    res.json(lista);
  } catch(e) { res.status(500).json({ error: e.message }); }
});


// Marca uma parcela específica como paga
app.patch('/api/parcelas/:id/pagar', auth, async (req, res) => {
  if (req.user.perfil !== 'admin') {
    return res.status(403).json({ error: 'Apenas o administrador pode confirmar pagamento de parcelas' });
  }
  try {
    const { data: parcela } = await supabase.from('parcelas_compra_profissional')
      .select('id, status, compra_id, compras_profissional!inner(salao_id)')
      .eq('id', req.params.id).eq('compras_profissional.salao_id', req.salao_id).maybeSingle();
    if (!parcela) return res.status(404).json({ error: 'Parcela não encontrada' });
    if (parcela.status === 'pago') return res.status(409).json({ error: 'Esta parcela já está paga' });

    const { data, error } = await supabase.from('parcelas_compra_profissional')
      .update({ status: 'pago', pago_em: new Date() })
      .eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(data);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ═══════════════════════════════════════════════════
// SERVIÇOS
// ═══════════════════════════════════════════════════
app.get('/api/servicos', auth, async (req, res) => {
  let q = supabase.from('servicos').select('*').eq('salao_id', req.salao_id).order('nome');
  // Por padrão só traz os ativos (é o que todo o resto do sistema espera
  // pra escolher serviço num agendamento/comanda) — só inclui os
  // desativados quando pedido explicitamente, pra dar um jeito de vê-los
  // e reativar, sem bagunçar os outros lugares que usam essa mesma rota.
  if (req.query.incluir_inativos !== 'true') q = q.eq('ativo', true);
  const { data, error } = await q;
  if (error) return res.status(500).json({ error: error.message });
  res.json(data || []);
});

app.post('/api/servicos', auth, requirePermissao('servicos'), async (req, res) => {
  const { data, error } = await supabase
    .from('servicos')
    .insert({ ...req.body, salao_id: req.salao_id })
    .select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(data);
});

// Importa vários serviços de uma vez (importação de outro sistema)
app.post('/api/servicos/lote', auth, requirePermissao('servicos'), async (req, res) => {
  const { servicos } = req.body;
  if (!Array.isArray(servicos) || !servicos.length) {
    return res.status(422).json({ error: 'Envie uma lista de serviços em "servicos"' });
  }
  if (servicos.length > 20000) return res.status(422).json({ error: 'Máximo de 20.000 registros por importação' });

  function chaveServico(s) { return s.nome ? 'nome:' + normalizarTexto(s.nome) : null; }

  const { data: existentes } = await supabase.from('servicos')
    .select('nome').eq('salao_id', req.salao_id).eq('ativo', true);
  const chavesExistentes = new Set((existentes || []).map(chaveServico).filter(Boolean));
  const { paraInserir, duplicados } = separarDuplicados(servicos, chavesExistentes, chaveServico);

  if (!paraInserir.length) {
    return res.status(200).json({ message: 'Nenhum serviço novo — todos já existiam ou estavam duplicados na planilha.', total: 0, duplicados });
  }

  const TAMANHO_BLOCO = 500;
  let totalInseridos = 0;
  try {
    for (let i = 0; i < paraInserir.length; i += TAMANHO_BLOCO) {
      const bloco = paraInserir.slice(i, i + TAMANHO_BLOCO).map(s => ({ ...s, salao_id: req.salao_id }));
      const { error } = await supabase.from('servicos').insert(bloco);
      if (error) throw error;
      totalInseridos += bloco.length;
    }
    res.status(201).json({
      message: totalInseridos + ' serviço(s) importado(s)' + (duplicados ? ', ' + duplicados + ' duplicado(s) ignorado(s)' : '') + '!',
      total: totalInseridos, duplicados
    });
  } catch(e) {
    res.status(500).json({ error: 'Erro ao importar em lote (parou em ' + totalInseridos + ' de ' + paraInserir.length + '): ' + e.message });
  }
});

app.put('/api/servicos/:id', auth, requirePermissao('servicos'), async (req, res) => {
  const { data, error } = await supabase
    .from('servicos').update(req.body)
    .eq('id', req.params.id).eq('salao_id', req.salao_id).select().single();
  if (error || !data) return res.status(404).json({ error: 'Não encontrado' });
  res.json(data);
});

app.delete('/api/servicos/:id', auth, requirePermissao('servicos'), async (req, res) => {
  await supabase.from('servicos').update({ ativo: false })
    .eq('id', req.params.id).eq('salao_id', req.salao_id);
  res.json({ message: 'Desativado' });
});

// ═══════════════════════════════════════════════════
// PACOTES DE SERVIÇO (modelo Trinks)
// ═══════════════════════════════════════════════════
// Um "pacote" é um modelo (template) vendável: um conjunto de serviços com um
// número de sessões cada, por um preço fechado. Quando o cliente compra um
// pacote, cria-se uma instância (pacotes_clientes) com o saldo de sessões
// disponível, que pode ser consumido em agendamentos futuros.

app.get('/api/pacotes', auth, async (req, res) => {
  const { data, error } = await supabase.from('pacotes')
    .select('*').eq('salao_id', req.salao_id).eq('ativo', true).order('nome');
  if (error) return res.status(500).json({ error: error.message });
  // Sinaliza pacotes sem nenhum serviço configurado (ex.: vieram de uma
  // importação que só trouxe nome+preço) — a pessoa precisa completar depois
  const comSinal = (data || []).map(p => ({ ...p, precisa_configurar: !p.servicos || p.servicos.length === 0 }));
  res.json(comSinal);
});

app.post('/api/pacotes', auth, requirePermissao('pacotes'), async (req, res) => {
  const { nome, descricao, preco, validade_dias, servicos, verificar_duplicidade } = req.body;
  if (!nome || !preco) {
    return res.status(422).json({ error: 'Nome e preço são obrigatórios' });
  }

  // Só checa duplicidade quando pedido explicitamente (usado pela
  // importação) — não muda o comportamento de quem cria um pacote manual
  // pelo botão "Novo Pacote", que sempre funcionou sem essa checagem.
  if (verificar_duplicidade) {
    const { data: existente } = await supabase.from('pacotes')
      .select('id').eq('salao_id', req.salao_id).eq('ativo', true)
      .ilike('nome', String(nome).trim()).maybeSingle();
    if (existente) {
      return res.status(200).json({ duplicado: true, message: 'Pacote "' + nome + '" já existe — ignorado na importação.' });
    }
  }

  // Serviços são opcionais na criação — permite importar pacotes de outro
  // sistema que só trazem nome+preço, sem o detalhamento de sessões. Quando
  // informados, cada um precisa ter estrutura válida.
  const servicosFinal = Array.isArray(servicos) ? servicos : [];
  for (const s of servicosFinal) {
    if (!s.servico_id || !s.qtd_sessoes || s.qtd_sessoes < 1) {
      return res.status(422).json({ error: 'Cada serviço do pacote precisa de servico_id e ao menos 1 sessão' });
    }
  }
  try {
    const { data, error } = await supabase.from('pacotes')
      .insert({
        salao_id: req.salao_id, nome, descricao: descricao || null, preco: Number(preco),
        validade_dias: validade_dias ? parseInt(validade_dias) : null, servicos: servicosFinal
      }).select().single();
    if (error) throw error;
    res.status(201).json(data);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/pacotes/:id', auth, requirePermissao('pacotes'), async (req, res) => {
  const { nome, descricao, preco, validade_dias, servicos, ativo } = req.body;
  const updates = {};
  if (nome !== undefined) updates.nome = nome;
  if (descricao !== undefined) updates.descricao = descricao;
  if (preco !== undefined) updates.preco = Number(preco);
  if (validade_dias !== undefined) updates.validade_dias = validade_dias ? parseInt(validade_dias) : null;
  if (servicos !== undefined) updates.servicos = servicos;
  if (ativo !== undefined) updates.ativo = ativo;
  const { data, error } = await supabase.from('pacotes').update(updates)
    .eq('id', req.params.id).eq('salao_id', req.salao_id).select().single();
  if (error || !data) return res.status(404).json({ error: 'Pacote não encontrado' });
  res.json(data);
});

app.delete('/api/pacotes/:id', auth, requirePermissao('pacotes'), async (req, res) => {
  await supabase.from('pacotes').update({ ativo: false }).eq('id', req.params.id).eq('salao_id', req.salao_id);
  res.json({ message: 'Pacote desativado' });
});

// Vende uma instância de um pacote pra um cliente — cria o saldo de sessões
// disponível e lança a entrada financeira do valor pago pelo pacote.
async function venderPacoteParaCliente({ salaoId, clienteId, pacoteId, valorPago, dataCompra, pagoAgora, formaPgto }) {
  const { data: pacote } = await supabase.from('pacotes')
    .select('*').eq('id', pacoteId).eq('salao_id', salaoId).eq('ativo', true).single();
  if (!pacote) { const e = new Error('Pacote não encontrado'); e.status = 404; throw e; }

  const dataCompraFinal = dataCompra || new Date().toISOString().split('T')[0];
  let validade = null;
  if (pacote.validade_dias) {
    const [ano, mes, dia] = dataCompraFinal.split('-').map(Number);
    validade = new Date(Date.UTC(ano, mes - 1, dia + pacote.validade_dias)).toISOString().split('T')[0];
  }

  const sessoes = (pacote.servicos || []).map(s => ({ servico_id: s.servico_id, qtd_total: s.qtd_sessoes, qtd_usada: 0 }));
  const valorFinal = (valorPago !== undefined && valorPago !== null && valorPago !== '') ? Number(valorPago) : Number(pacote.preco);
  // Por padrão o pacote já entra como pago; se pagoAgora=false, fica marcado
  // como "a receber" (opção de pagar depois).
  const pago = (pagoAgora === undefined || pagoAgora === null) ? true : !!pagoAgora;

  const { data: lancamento } = await supabase.from('lancamentos').insert({
    salao_id: salaoId, cliente_id: clienteId, tipo: 'entrada', categoria: 'Pacote',
    descricao: 'Pacote: ' + pacote.nome, valor: valorFinal, data: dataCompraFinal, pago,
    forma_pgto: formaPgto || null
  }).select().single();

  const { data: pacoteCliente, error } = await supabase.from('pacotes_clientes')
    .insert({
      salao_id: salaoId, cliente_id: clienteId, pacote_id: pacote.id, nome_snapshot: pacote.nome,
      data_compra: dataCompraFinal, valor_pago: valorFinal, validade, sessoes, status: 'ativo',
      pago, lancamento_id: lancamento ? lancamento.id : null
    }).select().single();
  if (error) throw error;

  return pacoteCliente;
}

// Marca um pacote vendido "pra pagar depois" como pago (quita o lançamento junto)
app.patch('/api/pacotes-clientes/:id/pagar', auth, requirePermissao('pacotes'), async (req, res) => {
  try {
    const { data: pc } = await supabase.from('pacotes_clientes')
      .select('id, pago, lancamento_id').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!pc) return res.status(404).json({ error: 'Pacote do cliente não encontrado' });
    if (pc.pago) return res.status(409).json({ error: 'Este pacote já está marcado como pago' });

    await supabase.from('pacotes_clientes').update({ pago: true }).eq('id', req.params.id);
    if (pc.lancamento_id) {
      const updatesLancamento = { pago: true };
      if (req.body.forma_pgto) updatesLancamento.forma_pgto = req.body.forma_pgto;
      await supabase.from('lancamentos').update(updatesLancamento).eq('id', pc.lancamento_id);
    }
    res.json({ message: 'Pacote marcado como pago!' });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Importa em lote pacotes que os clientes JÁ TINHAM em uso em outro sistema
// (ex.: migrando do Trinks) — diferente do /api/pacotes/lote, que importa
// só o CATÁLOGO. Aqui é "fulano comprou o pacote X, já usou 3 de 10
// sessões, e ainda deve R$ 80" — o estado real de uso e da dívida.
app.post('/api/pacotes-clientes/lote', auth, async (req, res) => {
  if (req.user.perfil !== 'admin') return res.status(403).json({ error: 'Apenas o administrador pode importar pacotes de clientes' });
  const { pacotes } = req.body;
  if (!Array.isArray(pacotes) || !pacotes.length) {
    return res.status(422).json({ error: 'Envie uma lista de pacotes em "pacotes"' });
  }
  if (pacotes.length > 20000) return res.status(422).json({ error: 'Máximo de 20.000 registros por importação' });

  try {
    // Carrega todos os clientes do salão uma vez só, pra casar por nome
    // sem precisar de uma consulta por linha (isso que deixa rápido)
    const { data: todosClientes } = await supabase.from('clientes')
      .select('id, nome').eq('salao_id', req.salao_id).eq('ativo', true);
    const clientePorNome = {};
    (todosClientes || []).forEach(c => { clientePorNome[normalizarTexto(c.nome)] = c.id; });

    let totalInseridos = 0;
    const naoEncontrados = [];

    for (const item of pacotes) {
      const clienteId = clientePorNome[normalizarTexto(item.cliente_nome)];
      if (!clienteId) { naoEncontrados.push(item.cliente_nome); continue; }

      const qtdTotal = Number(item.qtd_total) || 1;
      const qtdUsada = Math.min(Number(item.qtd_usada) || 0, qtdTotal);
      const pago = item.pago !== false;
      const valor = Number(item.valor) || 0;
      const dataCompra = item.data_compra || new Date().toISOString().split('T')[0];

      let lancamentoId = null;
      if (valor > 0) {
        const { data: lanc } = await supabase.from('lancamentos').insert({
          salao_id: req.salao_id, cliente_id: clienteId, tipo: 'entrada', categoria: 'Pacote',
          descricao: 'Pacote (importado): ' + (item.pacote_nome || 'Sem nome'),
          valor, data: dataCompra, pago
        }).select().single();
        lancamentoId = lanc ? lanc.id : null;
      }

      await supabase.from('pacotes_clientes').insert({
        salao_id: req.salao_id, cliente_id: clienteId, pacote_id: null,
        nome_snapshot: item.pacote_nome || 'Pacote importado',
        data_compra: dataCompra, valor_pago: valor, validade: null,
        sessoes: [{ servico_id: null, qtd_total: qtdTotal, qtd_usada: qtdUsada }],
        status: qtdUsada >= qtdTotal ? 'finalizado' : 'ativo',
        pago, lancamento_id: lancamentoId
      });
      totalInseridos++;
    }

    res.status(201).json({
      message: totalInseridos + ' pacote(s) de cliente importado(s)' + (naoEncontrados.length ? ', ' + naoEncontrados.length + ' cliente(s) não encontrado(s)' : '') + '!',
      total: totalInseridos, nao_encontrados: naoEncontrados
    });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/clientes/:id/pacotes', auth, requirePermissao('pacotes'), async (req, res) => {
  const { pacote_id, valor_pago, data_compra, pago, forma_pgto } = req.body;
  if (!pacote_id) return res.status(422).json({ error: 'pacote_id é obrigatório' });
  try {
    const { data: cliente } = await supabase.from('clientes')
      .select('id').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!cliente) return res.status(404).json({ error: 'Cliente não encontrado' });

    const pc = await venderPacoteParaCliente({
      salaoId: req.salao_id, clienteId: req.params.id, pacoteId: pacote_id,
      valorPago: valor_pago, dataCompra: data_compra, pagoAgora: pago, formaPgto: forma_pgto
    });
    res.status(201).json(pc);
  } catch(e) { res.status(e.status || 500).json({ error: e.message }); }
});

// Lista os pacotes comprados por um cliente, com o saldo de sessões de cada um
app.get('/api/clientes/:id/pacotes', auth, async (req, res) => {
  try {
    const { data, error } = await supabase.from('pacotes_clientes')
      .select('*').eq('salao_id', req.salao_id).eq('cliente_id', req.params.id)
      .order('data_compra', { ascending: false });
    if (error) throw error;
    res.json(data || []);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── CRÉDITO DO CLIENTE ────────────────────────────────
// Diferente de "fiado" (cliente deve pro salão), isso é o contrário: o
// cliente tem um saldo A FAVOR (ex.: pagou um valor adiantado, ou sobrou
// troco combinado como crédito). Fica guardado no próprio cliente, e
// qualquer lançamento (positivo pra adicionar, negativo pra usar/corrigir)
// fica registrado numa tabela separada — dá pra ver depois de onde veio
// cada centavo daquele saldo.
app.get('/api/clientes/:id/credito', auth, async (req, res) => {
  try {
    const { data: cliente } = await supabase.from('clientes')
      .select('saldo_credito').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!cliente) return res.status(404).json({ error: 'Cliente não encontrado' });

    const { data: historico } = await supabase.from('movimentacoes_credito_cliente')
      .select('valor, tipo, motivo, created_at')
      .eq('cliente_id', req.params.id).eq('salao_id', req.salao_id)
      .order('created_at', { ascending: false }).limit(30);

    res.json({ saldo: Number(cliente.saldo_credito || 0), historico: historico || [] });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/clientes/:id/fiado', auth, requirePermissao('clientes'), async (req, res) => {
  const { data: totalFiado, error } = await supabase.from('lancamentos')
    .select('valor').eq('cliente_id', req.params.id).eq('salao_id', req.salao_id)
    .eq('tipo', 'entrada').eq('pago', false);
  if (error) return res.status(500).json({ error: error.message });
  const total = (totalFiado || []).reduce((s, l) => s + Number(l.valor), 0);
  res.json({ total_fiado: total });
});

app.post('/api/clientes/:id/fiado', auth, requirePermissao('clientes'), async (req, res) => {
  const { valor, descricao } = req.body;
  if (!valor || Number(valor) <= 0) return res.status(422).json({ error: 'Informe um valor maior que zero' });
  try {
    const { data: cliente } = await supabase.from('clientes')
      .select('id').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!cliente) return res.status(404).json({ error: 'Cliente não encontrado' });

    // Lançamento manual de fiado — pra quem está migrando cliente de
    // outro sistema e já tem uma dívida existente pra registrar, sem
    // precisar simular uma comanda pra isso.
    const { data: lancamento, error } = await supabase.from('lancamentos').insert({
      salao_id: req.salao_id, cliente_id: req.params.id, tipo: 'entrada', categoria: 'Fiado',
      descricao: descricao || 'Fiado lançado manualmente', valor: Number(valor),
      data: new Date().toISOString().split('T')[0], pago: false
    }).select().single();
    if (error) throw error;

    const { data: totalFiado } = await supabase.from('lancamentos')
      .select('valor').eq('cliente_id', req.params.id).eq('salao_id', req.salao_id)
      .eq('tipo', 'entrada').eq('pago', false);
    const total = (totalFiado || []).reduce((s, l) => s + Number(l.valor), 0);

    res.status(201).json({ lancamento, total_fiado: total });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/clientes/:id/credito', auth, requirePermissao('clientes'), async (req, res) => {
  const { valor, motivo, forma_pgto } = req.body;
  if (!valor || Number(valor) <= 0) return res.status(422).json({ error: 'Informe um valor maior que zero' });
  const formasValidas = ['PIX', 'Dinheiro', 'Cartão Débito', 'Cartão Crédito'];
  if (forma_pgto && !formasValidas.includes(forma_pgto)) return res.status(422).json({ error: 'Forma de pagamento inválida' });
  try {
    const { data: cliente } = await supabase.from('clientes')
      .select('saldo_credito').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!cliente) return res.status(404).json({ error: 'Cliente não encontrado' });

    const novoSaldo = Number((Number(cliente.saldo_credito || 0) + Number(valor)).toFixed(2));
    await supabase.from('clientes').update({ saldo_credito: novoSaldo }).eq('id', req.params.id);
    await supabase.from('movimentacoes_credito_cliente').insert({
      salao_id: req.salao_id, cliente_id: req.params.id, valor: Number(valor),
      tipo: 'adicionado', motivo: motivo || null, criado_por: req.user.id
    });

    // O dinheiro que o cliente deixou como crédito entra no faturamento
    // NO DIA em que foi recebido, na forma de pagamento usada (PIX,
    // débito...). Sem comissão pra ninguém — a comissão só nasce quando o
    // crédito for usado num atendimento.
    if (forma_pgto) {
      await supabase.from('lancamentos').insert({
        salao_id: req.salao_id, cliente_id: req.params.id, tipo: 'entrada', categoria: 'Crédito de cliente',
        descricao: 'Crédito deixado pelo cliente' + (motivo ? ' — ' + motivo : ''),
        valor: Number(valor), data: dataAtualBrasil(), pago: true, forma_pgto
      });
    }

    res.status(201).json({ saldo: novoSaldo });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ═══════════════════════════════════════════════════
// CLIENTES
// ═══════════════════════════════════════════════════
app.get('/api/clientes', auth, async (req, res) => {
  const { q, limit = 100, page = 1 } = req.query;
  const offset = (page - 1) * limit;
  let query = supabase.from('clientes').select('*', { count: 'exact' })
    .eq('salao_id', req.salao_id).eq('ativo', true).order('nome').range(offset, offset + Number(limit) - 1);
  // Busca por nome OU telefone — antes só buscava por nome, o que obrigava
  // a pessoa a lembrar exatamente o nome digitado no cadastro
  if (q) {
    const qLimpo = q.replace(/'/g, "''"); // escapa aspa simples pra não quebrar o filtro .or()
    query = query.or(`nome.ilike.%${qLimpo}%,telefone.ilike.%${qLimpo}%`);
  }
  const { data, count, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json({ data: data || [], total: count });
});

// Desativa um cliente (soft delete — preserva o histórico de agendamentos e
// financeiro já existente, só some da lista e não pode mais ser selecionado)
app.delete('/api/clientes/:id', auth, requirePermissao('clientes'), async (req, res) => {
  await supabase.from('clientes').update({ ativo: false })
    .eq('id', req.params.id).eq('salao_id', req.salao_id);
  res.json({ message: 'Cliente desativado' });
});

// Lista clientes inativos (sem agendamento há 60+ dias, ou nunca agendaram)
app.get('/api/clientes/inativos', auth, async (req, res) => {
  const dias = parseInt(req.query.dias) || 60;
  const limite = new Date();
  limite.setDate(limite.getDate() - dias);
  const limiteStr = limite.toISOString().split('T')[0];

  try {
    const { data, error } = await supabase.from('clientes')
      .select('id, nome, telefone, total_gasto, historico_count, ultimo_agendamento, status')
      .eq('salao_id', req.salao_id)
      .or('ultimo_agendamento.lt.' + limiteStr + ',ultimo_agendamento.is.null')
      .neq('status', 'inativo')
      .order('ultimo_agendamento', { ascending: true, nullsFirst: true });
    if (error) throw error;
    res.json(data || []);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// CPF: guarda só os dígitos e exige 11 (vazio é permitido).
function normalizarCpfCliente(body) {
  if (body.cpf === undefined) return null;
  if (body.cpf === null || String(body.cpf).trim() === '') { body.cpf = null; return null; }
  const d = String(body.cpf).replace(/\D/g, '');
  if (d.length !== 11) return 'CPF inválido — precisa ter 11 números';
  body.cpf = d;
  return null;
}

app.post('/api/clientes', auth, async (req, res) => {
  const erroCpf = normalizarCpfCliente(req.body);
  if (erroCpf) return res.status(422).json({ error: erroCpf });
  const { data, error } = await supabase
    .from('clientes')
    .insert({ ...req.body, salao_id: req.salao_id })
    .select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(data);
});

// Importa vários clientes de uma vez (usado pela importação de outro sistema
// — ex.: histórico do Trinks). Uma requisição só, em blocos de 500 no banco,
// em vez de uma requisição por cliente (que seria lento pra centenas deles).
app.post('/api/clientes/lote', auth, async (req, res) => {
  const { clientes } = req.body;
  if (!Array.isArray(clientes) || !clientes.length) {
    return res.status(422).json({ error: 'Envie uma lista de clientes em "clientes"' });
  }
  if (clientes.length > 20000) return res.status(422).json({ error: 'Máximo de 20.000 registros por importação' });

  // Chave de duplicidade: telefone é o identificador mais confiável (nem
  // todo cliente tem e-mail, mas quase todo tem telefone). Cai pra e-mail,
  // depois pro nome, se não tiver telefone.
  function chaveCliente(c) {
    if (c.telefone) return 'tel:' + normalizarTelefone(c.telefone);
    if (c.email) return 'email:' + normalizarTexto(c.email);
    return c.nome ? 'nome:' + normalizarTexto(c.nome) : null;
  }

  const { data: existentes } = await supabase.from('clientes')
    .select('nome, telefone, email').eq('salao_id', req.salao_id);
  const chavesExistentes = new Set((existentes || []).map(chaveCliente).filter(Boolean));
  const { paraInserir, duplicados } = separarDuplicados(clientes, chavesExistentes, chaveCliente);

  if (!paraInserir.length) {
    return res.status(200).json({ message: 'Nenhum cliente novo — todos já existiam ou estavam duplicados na planilha.', total: 0, duplicados });
  }

  const TAMANHO_BLOCO = 500;
  let totalInseridos = 0;
  try {
    for (let i = 0; i < paraInserir.length; i += TAMANHO_BLOCO) {
      const bloco = paraInserir.slice(i, i + TAMANHO_BLOCO).map(c => ({ ...c, salao_id: req.salao_id }));
      const { error } = await supabase.from('clientes').insert(bloco);
      if (error) throw error;
      totalInseridos += bloco.length;
    }
    res.status(201).json({
      message: totalInseridos + ' cliente(s) importado(s)' + (duplicados ? ', ' + duplicados + ' duplicado(s) ignorado(s)' : '') + '!',
      total: totalInseridos, duplicados
    });
  } catch(e) {
    res.status(500).json({ error: 'Erro ao importar em lote (parou em ' + totalInseridos + ' de ' + paraInserir.length + '): ' + e.message });
  }
});

app.put('/api/clientes/:id', auth, async (req, res) => {
  const erroCpf = normalizarCpfCliente(req.body);
  if (erroCpf) return res.status(422).json({ error: erroCpf });
  const { data, error } = await supabase
    .from('clientes').update(req.body)
    .eq('id', req.params.id).eq('salao_id', req.salao_id).select().single();
  if (error || !data) return res.status(404).json({ error: 'Não encontrado' });
  res.json(data);
});

// ═══════════════════════════════════════════════════
// AGENDAMENTOS
// ═══════════════════════════════════════════════════
app.get('/api/agendamentos', auth, async (req, res) => {
  const { data, data_inicio, data_fim, status } = req.query;
  let q = supabase.from('agendamentos')
    .select(`id, data_hora, duracao_min, status, valor_total, forma_pgto, observacoes, origem, desconto_aplicado,
             clientes(id, nome, telefone),
             profissionais(id, nome, cor_agenda),
             agendamento_servicos(id, preco, servicos(id, nome, duracao_min))`)
    .eq('salao_id', req.salao_id);

  // Janela ampliada em UTC para cobrir o dia completo no fuso do Brasil (UTC-3)
  if (data) {
    q = q.gte('data_hora', data + 'T03:00:00+00:00').lte('data_hora', adicionarDia(data) + 'T02:59:59+00:00');
  } else {
    if (data_inicio) q = q.gte('data_hora', data_inicio + 'T03:00:00+00:00');
    if (data_fim)    q = q.lte('data_hora', adicionarDia(data_fim) + 'T02:59:59+00:00');
  }

  // Funcionário vinculado a um profissional só enxerga a própria agenda,
  // mesmo que tente passar outro profissional_id na query string.
  const filtroObrigatorio = await filtroProfissionalComandas(req.user);
  if (filtroObrigatorio) {
    q = q.eq('profissional_id', filtroObrigatorio);
  } else if (req.query.profissional_id) {
    q = q.eq('profissional_id', req.query.profissional_id);
  }

  if (status)          q = q.in('status', status.split(','));
  if (req.query.cliente_id) q = q.eq('cliente_id', req.query.cliente_id);
  // Bug real corrigido: essa rota ignorava completamente o ?id=X — sempre
  // devolvia a lista inteira do salão, e quem chamava pegava só o primeiro
  // item (data_hora mais cedo), mostrando o cliente/valor ERRADO na tela de
  // Concluir Atendimento (não o que a pessoa realmente clicou).
  if (req.query.id) q = q.eq('id', req.query.id);

  // Salvaguarda: se ninguém passou NENHUM filtro (nem data, nem id, nem
  // cliente), essa consulta devolveria o histórico inteiro do salão desde
  // o primeiro dia — hoje isso ainda é pequeno, mas cresce pra sempre. Só
  // limita quando não tem filtro nenhum (pega os 500 mais recentes);
  // qualquer busca já filtrada continua com a ordem cronológica normal
  // de sempre, sem limite artificial.
  const semNenhumFiltro = !data && !data_inicio && !data_fim && !req.query.id && !req.query.cliente_id && !status;
  q = semNenhumFiltro
    ? q.order('data_hora', { ascending: false }).limit(500)
    : q.order('data_hora');

  const { data: rows, error } = await q;
  if (error) return res.status(500).json({ error: error.message });
  res.json(rows || []);
});

// Edita o preço de UM serviço específico dentro de um agendamento (a
// "comanda" do cliente) — recalcula sozinho o valor_total do agendamento
// (soma de todos os serviços) e o lançamento financeiro vinculado, pra
// tudo ficar consistente sem precisar mexer em mais nada manualmente.
app.put('/api/agendamento-servicos/:id', auth, requirePermissao('agenda'), async (req, res) => {
  const { preco } = req.body;
  if (preco === undefined || preco === null || Number(preco) < 0 || isNaN(Number(preco))) {
    return res.status(422).json({ error: 'Informe um preço válido' });
  }
  try {
    const { data: linha } = await supabase.from('agendamento_servicos')
      .select('*').eq('id', req.params.id).single();
    if (!linha) return res.status(404).json({ error: 'Serviço do agendamento não encontrado' });

    // Confirma que o agendamento pertence ao salão de quem está pedindo
    const { data: agendamento } = await supabase.from('agendamentos')
      .select('id, salao_id').eq('id', linha.agendamento_id).eq('salao_id', req.salao_id).single();
    if (!agendamento) return res.status(404).json({ error: 'Não encontrado' });

    const novoPreco = Number(preco);
    const novaComissao = Number(((novoPreco * (linha.comissao_pct || 0)) / 100).toFixed(2));
    await supabase.from('agendamento_servicos')
      .update({ preco: novoPreco, comissao_valor: novaComissao }).eq('id', req.params.id);

    // Recalcula o valor_total do agendamento = soma de TODOS os serviços dele
    const { data: todasLinhas } = await supabase.from('agendamento_servicos')
      .select('preco').eq('agendamento_id', linha.agendamento_id);
    const novoValorTotal = (todasLinhas || []).reduce((s, l) => s + Number(l.preco || 0), 0);
    await supabase.from('agendamentos').update({ valor_total: novoValorTotal }).eq('id', linha.agendamento_id);

    // Se já existe um lançamento financeiro pra esse agendamento, atualiza o valor também
    await supabase.from('lancamentos').update({ valor: novoValorTotal }).eq('agendamento_id', linha.agendamento_id);

    res.json({ novo_preco: novoPreco, nova_comissao: novaComissao, novo_valor_total: novoValorTotal });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Produtos vendidos DENTRO de uma comanda específica (usado no modal de
// Detalhes do Atendimento) — não exige permissão de financeiro porque é
// acessado a partir da Agenda, não da tela de Financeiro.
app.get('/api/agendamentos/:id/produtos', auth, async (req, res) => {
  try {
    const { data: ag } = await supabase.from('agendamentos')
      .select('id').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!ag) return res.status(404).json({ error: 'Agendamento não encontrado' });

    const { data } = await supabase.from('lancamentos')
      .select('id, descricao, valor, pago')
      .eq('agendamento_id', req.params.id).eq('categoria', 'Produto');
    res.json(data || []);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── AGENDAMENTO RECORRENTE ────────────────────────────
// Soma um intervalo (semanal/quinzenal/mensal) a uma data "YYYY-MM-DD" e
// retorna a próxima data no mesmo formato. Pra "mensal", recebe também o
// diaOriginal (dia da primeira ocorrência da série) — necessário porque
// se um mês no meio da série for mais curto (ex.: fevereiro não tem dia
// 31), o dia "encolhe" só NAQUELE mês (28), mas os meses seguintes que
// TÊM 31 dias precisam voltar a usar o dia 31 original — sem isso, uma
// vez que o dia encolhe ele fica encolhido pra sempre no resto da série,
// mesmo em meses que comportariam o dia certo.
function adicionarIntervaloRecorrencia(dataISO, frequencia, diaOriginal) {
  const [ano, mes, dia] = dataISO.split('-').map(Number);
  if (frequencia === 'semanal')   return new Date(Date.UTC(ano, mes - 1, dia + 7)).toISOString().split('T')[0];
  if (frequencia === 'quinzenal') return new Date(Date.UTC(ano, mes - 1, dia + 14)).toISOString().split('T')[0];
  if (frequencia === 'mensal') {
    const diaAlvo = diaOriginal || dia;
    const dataBase = new Date(Date.UTC(ano, mes, 1)); // dia 1 do mês seguinte, sempre válido
    const ultimoDiaDoMesDestino = new Date(Date.UTC(dataBase.getUTCFullYear(), dataBase.getUTCMonth() + 1, 0)).getUTCDate();
    const diaAjustado = Math.min(diaAlvo, ultimoDiaDoMesDestino);
    return new Date(Date.UTC(dataBase.getUTCFullYear(), dataBase.getUTCMonth(), diaAjustado)).toISOString().split('T')[0];
  }
  throw new Error('Frequência de recorrência inválida');
}

// Gera a lista de datas (strings "YYYY-MM-DD") de uma recorrência, começando
// na data base (inclusive) até a data final (inclusive), com um teto de
// segurança de 52 ocorrências pra nunca gerar uma série absurdamente longa.
function gerarDatasRecorrencia(dataInicialISO, frequencia, dataFimISO) {
  const MAX_OCORRENCIAS = 52;
  const datas = [dataInicialISO];
  const diaOriginal = Number(dataInicialISO.split('-')[2]);
  let atual = dataInicialISO;
  while (datas.length < MAX_OCORRENCIAS) {
    const proxima = adicionarIntervaloRecorrencia(atual, frequencia, diaOriginal);
    if (proxima > dataFimISO) break; // comparação lexicográfica funciona em "YYYY-MM-DD"
    datas.push(proxima);
    atual = proxima;
  }
  return datas;
}

// Cria UM agendamento (usado tanto pelo fluxo normal quanto por cada ocorrência
// de uma recorrência). Faz checagem de conflito de horário e, se livre, insere
// o agendamento + os serviços vinculados + o lançamento financeiro pendente.
// Retorna { status: 'criado', agendamento } ou { status: 'conflito', data_hora }.
async function criarAgendamentoUnico({
  salaoId, clienteId, profissionalId, dataHora, servicosInfo,
  profComissaoPct, observacoes, origem, recorrenciaId, pacotePorServico, pularChecagemConflito
}) {
  pacotePorServico = pacotePorServico || {}; // { [servico_id]: pacote_cliente_id } — serviços pagos via pacote

  const duracao_total = servicosInfo.reduce((s, sv) => s + sv.duracao_min, 0);
  // Só cobra agora os serviços que NÃO vieram de um pacote já pago antes —
  // e usa o preço EFETIVO daquele dia da semana (se o serviço tiver preço
  // diferente configurado pra esse dia; senão usa o preço padrão)
  const valor_total = servicosInfo.reduce((s, sv) => s + (pacotePorServico[sv.id] ? 0 : precoEfetivoServico(sv, dataHora)), 0);

  const data_hora_final = /[+-]\d{2}:\d{2}$|Z$/.test(dataHora) ? dataHora : dataHora + '-03:00';
  const dataParte = data_hora_final.split('T')[0];
  const inicioDia = dataParte + 'T03:00:00+00:00';
  const fimDia     = adicionarDia(dataParte) + 'T02:59:59+00:00';

  // Venda avulsa é o REGISTRO de algo que já aconteceu na hora (não uma
  // reserva de horário futuro) — não faz sentido bloquear por "conflito de
  // agenda" nesse caso, já que não tá reservando nada, só documentando uma
  // venda que já foi concluída.
  if (!pularChecagemConflito) {
    // Busca também o final do dia anterior — pega o caso de um
    // agendamento de ontem que atravessa a virada e ainda ocupa os
    // primeiros minutos de hoje.
    const inicioDiaAmpliado = subtrairDia(dataParte) + 'T03:00:00+00:00';
    const { data: existentes } = await supabase.from('agendamentos')
      .select('id, data_hora, duracao_min')
      .eq('salao_id', salaoId).eq('profissional_id', profissionalId)
      .gte('data_hora', inicioDiaAmpliado).lte('data_hora', fimDia)
      .neq('status', 'cancelado');

    const novoInicioMin = minutosRelativosAoDia(new Date(data_hora_final).toISOString(), dataParte);
    const novoFimMin    = novoInicioMin + duracao_total;

    const conflito = (existentes || []).find(function(ag) {
      var agInicio = minutosRelativosAoDia(ag.data_hora, dataParte);
      var agFim = agInicio + (ag.duracao_min || 60);
      return (novoInicioMin < agFim && novoFimMin > agInicio);
    });

    if (conflito) return { status: 'conflito', data_hora: data_hora_final };

    // Horário de almoço do profissional também bloqueia — mesma checagem de
    // sobreposição usada pra outros agendamentos
    const { data: profDadosAlmoco } = await supabase.from('profissionais')
      .select('horario_almoco_inicio, horario_almoco_fim').eq('id', profissionalId).single();
    const janelaAlmocoAg = janelaAlmocoMinutos(profDadosAlmoco);
    if (janelaAlmocoAg && novoInicioMin < janelaAlmocoAg[1] && novoFimMin > janelaAlmocoAg[0]) {
      return { status: 'conflito', data_hora: data_hora_final, motivo: 'almoco' };
    }

    // Bloqueio de agenda (folga, feriado, horário encerrado)
    const janelasBloq = await janelasBloqueioDoDia(salaoId, profissionalId, dataParte);
    if (janelasBloq.some(j => novoInicioMin < j[1] && novoFimMin > j[0])) {
      return { status: 'conflito', data_hora: data_hora_final, motivo: 'bloqueio' };
    }
  }

  const insertPayload = {
    salao_id: salaoId, cliente_id: clienteId, profissional_id: profissionalId,
    data_hora: data_hora_final, duracao_min: duracao_total, valor_total,
    origem: origem || 'backoffice', observacoes
  };
  if (recorrenciaId) insertPayload.recorrencia_id = recorrenciaId;

  const { data: ag, error } = await supabase.from('agendamentos')
    .insert(insertPayload).select().single();
  if (error) throw error;

  // Reconfere DEPOIS de inserir, pela mesma razão explicada na rota
  // pública de agendamento: a verificação acima e esse insert são duas
  // chamadas separadas ao banco, sem trava atômica entre elas — dois
  // agendamentos pro mesmo profissional/horário criados quase ao mesmo
  // tempo (ex.: duas pessoas da equipe agendando ao mesmo tempo) podem
  // passar as duas pela checagem antes de qualquer uma inserir. Só roda
  // essa reconfirmação quando a checagem de conflito também rodou acima
  // (pularChecagemConflito é pra vendas avulsas, que documentam algo que
  // já aconteceu — não faz sentido "desfazer" isso por conflito de agenda).
  if (!pularChecagemConflito) {
    const inicioDiaAmpliadoReconf = subtrairDia(dataParte) + 'T03:00:00+00:00';
    const { data: conflitantesAposInsert } = await supabase.from('agendamentos')
      .select('id, data_hora, duracao_min, created_at')
      .eq('salao_id', salaoId).eq('profissional_id', profissionalId)
      .gte('data_hora', inicioDiaAmpliadoReconf).lte('data_hora', fimDia)
      .neq('status', 'cancelado');

    const novoInicioMinReconf = minutosRelativosAoDia(new Date(data_hora_final).toISOString(), dataParte);
    const novoFimMinReconf = novoInicioMinReconf + duracao_total;
    const realmenteConflitantes = (conflitantesAposInsert || []).filter(function(a) {
      var aInicio = minutosRelativosAoDia(a.data_hora, dataParte);
      var aFim = aInicio + (a.duracao_min || 60);
      return (novoInicioMinReconf < aFim && novoFimMinReconf > aInicio);
    }).sort(function(a, b) { return new Date(a.created_at) - new Date(b.created_at); });

    if (realmenteConflitantes.length > 1 && realmenteConflitantes[0].id !== ag.id) {
      // Perdeu a corrida — desfaz o que essa chamada criou e devolve
      // conflito, igual devolveria se a primeira checagem já tivesse pego
      await supabase.from('agendamentos').delete().eq('id', ag.id);
      return { status: 'conflito', data_hora: data_hora_final };
    }
  }

  // A comissão é calculada sobre o preço CHEIO do serviço naquele dia (que
  // já reflete o preço específico do dia da semana, se houver) — o
  // profissional continua recebendo normalmente mesmo quando o cliente já
  // pagou pelo pacote antes. Só a cobrança do cliente (lançamento) é que
  // não se repete.
  //
  // Prioridade da % de comissão: a do PROFISSIONAL manda — é o combinado
  // real entre o salão e ele. A % do serviço só entra como reserva, pro
  // caso (raro) do profissional não ter comissão nenhuma configurada.
  const linhas = servicosInfo.map(sv => {
    const precoDoServicoNesseDia = precoEfetivoServico(sv, dataHora);
    const cpct = profComissaoPct ?? sv.comissao_pct ?? 40;
    const pacoteClienteId = pacotePorServico[sv.id] || null;
    return {
      agendamento_id: ag.id, servico_id: sv.id, preco: precoDoServicoNesseDia,
      comissao_pct: cpct, comissao_valor: Number(((precoDoServicoNesseDia * cpct) / 100).toFixed(2)),
      pago_via_pacote: !!pacoteClienteId, pacote_cliente_id: pacoteClienteId
    };
  });
  if (linhas.length) await supabase.from('agendamento_servicos').insert(linhas);

  // Só lança cobrança financeira se sobrou algo pra cobrar do cliente agora
  if (valor_total > 0) {
    await supabase.from('lancamentos').insert({
      salao_id: salaoId, agendamento_id: ag.id, cliente_id: clienteId, tipo: 'entrada',
      categoria: 'Serviço', descricao: 'Agendamento #' + ag.id.slice(-6).toUpperCase(),
      valor: valor_total, data: dataParte, pago: false
    });
  }

  return { status: 'criado', agendamento: ag };
}

// ── VENDA AVULSA ────────────────────────────────────
// Venda rápida sem precisar agendar antes (cliente chegou, comprou um
// produto ou já fez o serviço na hora) — cria a comanda já concluída, na
// hora, com serviços e/ou produtos junto. Reaproveita a mesma lógica de
// criação de agendamento (pra manter a comissão contando certinho) e a
// mesma lógica de venda de produto (pra descontar do estoque igual sempre).
app.post('/api/vendas-avulsas', auth, requirePermissao('agenda'), async (req, res) => {
  const { cliente_id, profissional_id, servicos, produtos, pacotes, pacotes_utilizados, forma_pgto, pago, deixar_aberto } = req.body;
  const servicosIds = Array.isArray(servicos) ? servicos.filter(Boolean) : [];
  const produtosLista = Array.isArray(produtos) ? produtos.filter(p => p && p.produto_id) : [];
  const pacotesLista = Array.isArray(pacotes) ? pacotes.filter(p => p && p.pacote_id) : [];
  const pacotesUsadosLista = Array.isArray(pacotes_utilizados) ? pacotes_utilizados.filter(p => p && p.pacote_cliente_id && p.servico_id) : [];

  if (!cliente_id || !profissional_id) {
    return res.status(422).json({ error: 'Cliente e profissional são obrigatórios' });
  }
  if (!servicosIds.length && !produtosLista.length && !pacotesLista.length) {
    return res.status(422).json({ error: 'Selecione ao menos um serviço, produto ou pacote' });
  }
  if (!deixar_aberto && !forma_pgto) {
    return res.status(422).json({ error: 'Informe a forma de pagamento, ou marque "deixar em aberto" pra cobrar depois' });
  }

  try {
    const { data: prof } = await supabase.from('profissionais')
      .select('comissao_pct, comissao_produto_pct').eq('id', profissional_id).eq('salao_id', req.salao_id).single();
    if (!prof) return res.status(404).json({ error: 'Profissional não encontrado' });

    let srvcs = [];
    if (servicosIds.length) {
      const { data } = await supabase.from('servicos')
        .select('id, nome, preco, duracao_min, comissao_pct, precos_por_dia')
        .in('id', servicosIds).eq('salao_id', req.salao_id);
      srvcs = data || [];
      if (!srvcs.length) return res.status(404).json({ error: 'Serviço(s) não encontrado(s)' });
    }

    const agora = new Date().toISOString();
    const dataBaseISO = agora.split('T')[0];

    // Serviço pago com uma sessão de pacote que o cliente já comprou antes
    // — o serviço entra na comanda normal (conta pra agenda/duração/
    // comissão do profissional), só que com valor R$0 pro cliente, porque
    // ele já pagou isso quando comprou o pacote.
    const pacotePorServico = {};
    const consumosParaAplicar = [];
    for (const uso of pacotesUsadosLista) {
      if (!servicosIds.includes(uso.servico_id)) {
        return res.status(422).json({ error: 'Serviço do pacote não faz parte dos serviços selecionados na comanda' });
      }
      const { data: pc } = await supabase.from('pacotes_clientes')
        .select('*').eq('id', uso.pacote_cliente_id).eq('salao_id', req.salao_id).eq('cliente_id', cliente_id).single();
      if (!pc) return res.status(404).json({ error: 'Pacote do cliente não encontrado' });
      if (pc.status !== 'ativo') return res.status(422).json({ error: 'Este pacote não está mais ativo' });
      if (pc.validade && pc.validade < dataBaseISO) return res.status(422).json({ error: 'Este pacote está vencido' });

      const sessoes = pc.sessoes || [];
      const linha = sessoes.find(s => s.servico_id === uso.servico_id);
      if (!linha || linha.qtd_usada >= linha.qtd_total) {
        return res.status(422).json({ error: 'Este pacote não tem mais sessões disponíveis para o serviço selecionado' });
      }
      pacotePorServico[uso.servico_id] = pc.id;
      consumosParaAplicar.push({ pacoteCliente: pc, servicoId: uso.servico_id });
    }

    const resultado = await criarAgendamentoUnico({
      salaoId: req.salao_id, clienteId: cliente_id, profissionalId: profissional_id,
      dataHora: agora, servicosInfo: srvcs, profComissaoPct: prof?.comissao_pct,
      origem: 'backoffice', pularChecagemConflito: true, pacotePorServico
    });
    if (resultado.status === 'conflito') {
      const msg = resultado.motivo === 'almoco'
        ? 'Esse horário está dentro do intervalo de almoço do profissional.'
        : 'Este profissional já tem um agendamento nesse horário.';
      return res.status(409).json({ error: msg });
    }
    const agendamentoId = resultado.agendamento.id;
    let valorTotalAtual = Number(resultado.agendamento.valor_total || 0);

    // Comanda criada com sucesso — agora sim debita as sessões usadas do(s) pacote(s)
    for (const consumo of consumosParaAplicar) {
      // Rebusca o pacote fresco bem na hora de debitar, em vez de usar o
      // que foi lido no começo da requisição — reduz bastante a janela de
      // corrida entre a checagem de disponibilidade (lá em cima) e esse
      // update (o Supabase via REST não dá pra travar a linha, então não
      // elimina 100%, mas encolhe bastante a chance de duas requisições
      // quase simultâneas debitarem a mesma sessão sobre dados velhos).
      const { data: pcFresco } = await supabase.from('pacotes_clientes')
        .select('sessoes').eq('id', consumo.pacoteCliente.id).single();
      const sessoesBase = (pcFresco && pcFresco.sessoes) || consumo.pacoteCliente.sessoes || [];
      const sessoesAtualizadas = sessoesBase.map(s =>
        s.servico_id === consumo.servicoId ? { ...s, qtd_usada: s.qtd_usada + 1 } : s
      );
      const todasEsgotadas = sessoesAtualizadas.every(s => s.qtd_usada >= s.qtd_total);
      await supabase.from('pacotes_clientes').update({
        sessoes: sessoesAtualizadas,
        status: todasEsgotadas ? 'finalizado' : 'ativo'
      }).eq('id', consumo.pacoteCliente.id);
    }

    // Adiciona cada produto vendido — mesma lógica de "vender produto na
    // comanda": desconta do estoque, gera lançamento vinculado, soma no total
    const produtosVendidos = [];
    for (const item of produtosLista) {
      const { data: prod } = await supabase.from('produtos')
        .select('qtd_atual, nome, preco_venda').eq('id', item.produto_id).eq('salao_id', req.salao_id).single();
      if (!prod) continue; // ignora produto que não existe mais, não derruba a venda toda
      const quantidade = Number(item.quantidade) || 1;
      const nova = Number(prod.qtd_atual) - quantidade;
      if (nova < 0) return res.status(422).json({ error: 'Estoque insuficiente pra "' + prod.nome + '". Atual: ' + prod.qtd_atual });

      const valorProduto = (item.valor !== undefined && item.valor !== null && item.valor !== '')
        ? Number(item.valor) : Number(prod.preco_venda || 0) * quantidade;

      // Só desconta se o estoque ainda estiver exatamente como foi lido —
      // trava contra duas comandas vendendo a mesma última unidade quase
      // ao mesmo tempo (ex.: duas pessoas da equipe atendendo em terminais
      // diferentes). Se outra venda já descontou entre a leitura e agora,
      // esse update não afeta nada, e a gente sabe que precisa avisar.
      const { data: estoqueAtualizado } = await supabase.from('produtos')
        .update({ qtd_atual: nova }).eq('id', item.produto_id).eq('qtd_atual', prod.qtd_atual).select().maybeSingle();
      if (!estoqueAtualizado) {
        return res.status(409).json({ error: 'O estoque de "' + prod.nome + '" mudou nesse instante (outra venda concorrente) — confira o estoque atual e tenta de novo.' });
      }
      valorTotalAtual += valorProduto;
      await supabase.from('agendamentos').update({ valor_total: valorTotalAtual }).eq('id', agendamentoId);

      const { data: lancamento } = await supabase.from('lancamentos').insert({
        salao_id: req.salao_id, cliente_id, agendamento_id: agendamentoId, tipo: 'entrada', categoria: 'Produto',
        descricao: 'Venda: ' + prod.nome + ' (' + quantidade + 'x)',
        valor: valorProduto, data: agora.split('T')[0], forma_pgto: forma_pgto || null, pago: deixar_aberto ? false : (pago !== false)
      }).select().single();

      // Comissão sobre venda de produto — usa a % específica de produto do
      // profissional, separada da % de serviço (uma pessoa pode ganhar 40%
      // no serviço e só 10% em produto, por exemplo — são coisas diferentes)
      const pctProduto = Number(prof.comissao_produto_pct) || 0;
      const comissaoProdutoValor = Number((valorProduto * (pctProduto / 100)).toFixed(2));

      await supabase.from('movimentacoes_estoque').insert({
        salao_id: req.salao_id, produto_id: item.produto_id, tipo: 'venda',
        quantidade, valor: valorProduto, cliente_id, profissional_id,
        usuario_id: req.user.id, lancamento_id: lancamento ? lancamento.id : null,
        comissao_valor: comissaoProdutoValor
      });
      produtosVendidos.push({ produto_id: item.produto_id, nome: prod.nome, quantidade, valor: valorProduto, comissao: comissaoProdutoValor });
    }

    // Adiciona cada pacote vendido — reaproveita a mesma função usada na
    // venda avulsa de pacote (tela de Pacotes), só que agora sem precisar
    // sair da Nova Comanda pra fazer isso separado.
    const pacotesVendidos = [];
    for (const item of pacotesLista) {
      try {
        const valorPacote = (item.valor !== undefined && item.valor !== null && item.valor !== '') ? Number(item.valor) : undefined;
        // Aceita uma data de compra específica pro pacote (independente da
        // hora "agora" do resto da comanda) — útil quando alguém esqueceu
        // de lançar ontem e precisa registrar retroativo.
        const dataCompraPacote = item.data_compra || agora.split('T')[0];
        const vendido = await venderPacoteParaCliente({
          salaoId: req.salao_id, clienteId: cliente_id, pacoteId: item.pacote_id,
          valorPago: valorPacote, dataCompra: dataCompraPacote, pagoAgora: deixar_aberto ? false : (pago !== false),
          formaPgto: deixar_aberto ? null : forma_pgto
        });
        valorTotalAtual += Number(vendido.valor_pago || 0);
        pacotesVendidos.push({ pacote_id: item.pacote_id, nome: vendido.nome_snapshot, valor: Number(vendido.valor_pago || 0) });
      } catch(e) {
        return res.status(e.status || 500).json({ error: e.message });
      }
    }
    if (pacotesVendidos.length) {
      await supabase.from('agendamentos').update({ valor_total: valorTotalAtual }).eq('id', agendamentoId);
    }

    // Cliente pagando com o saldo de crédito que já tinha guardado — só
    // permite se o saldo cobrir o valor TOTAL da comanda (aqui não existe
    // "dividir pagamento" como no Concluir Atendimento, então crédito
    // precisa cobrir tudo ou a pessoa escolhe outra forma).
    if (!deixar_aberto && forma_pgto === 'Credito_Cliente') {
      const { data: clienteCredito } = await supabase.from('clientes')
        .select('saldo_credito').eq('id', cliente_id).eq('salao_id', req.salao_id).single();
      const saldoAtualCliente = Number(clienteCredito?.saldo_credito || 0);
      if (saldoAtualCliente < valorTotalAtual - 0.01) {
        return res.status(422).json({ error: 'Cliente só tem R$ ' + saldoAtualCliente.toFixed(2).replace('.', ',') + ' de crédito — a comanda é de R$ ' + valorTotalAtual.toFixed(2).replace('.', ',') });
      }
      const novoSaldoCliente = Number((saldoAtualCliente - valorTotalAtual).toFixed(2));
      await supabase.from('clientes').update({ saldo_credito: novoSaldoCliente }).eq('id', cliente_id);
      await supabase.from('movimentacoes_credito_cliente').insert({
        salao_id: req.salao_id, cliente_id, valor: -valorTotalAtual,
        tipo: 'usado', motivo: 'Usado na comanda de ' + new Date().toLocaleDateString('pt-BR'), criado_por: req.user.id
      });
    }

    // Se pediu pra deixar em aberto, NÃO conclui agora — fica como
    // "em_atendimento" (cliente já chegou, comanda existe, mas ainda vai
    // decidir/pagar depois). Nesse caso não mexe em forma de pagamento nem
    // aplica taxa de maquininha, porque isso só se sabe na hora de fechar
    // de verdade (pelo fluxo normal de "Concluir Atendimento").
    let statusFinal = 'concluido';
    let infoTaxaMaquininha = { taxa_total: 0, taxa_profissional: 0 };
    if (deixar_aberto) {
      statusFinal = 'em_atendimento';
      await supabase.from('agendamentos').update({ status: statusFinal }).eq('id', agendamentoId);
    } else {
      // Marca como concluída na hora (já é uma venda que aconteceu agora) e
      // aplica a taxa de maquininha se foi no cartão, igual concluir atendimento normal
      const marcarComoPago = pago !== false;
      await supabase.from('agendamentos').update({ status: statusFinal, forma_pgto }).eq('id', agendamentoId);
      await supabase.from('lancamentos')
        .update({ pago: marcarComoPago, forma_pgto, valor: valorTotalAtual - produtosVendidos.reduce((s,p)=>s+p.valor,0) })
        .eq('agendamento_id', agendamentoId).eq('categoria', 'Serviço');

      if (marcarComoPago) {
        try {
          infoTaxaMaquininha = await aplicarTaxaMaquininha(agendamentoId, req.salao_id, valorTotalAtual, forma_pgto);
        } catch(e) { console.error('Erro ao aplicar taxa maquininha (venda avulsa):', e.message); }
      }
    }

    res.status(201).json({
      id: agendamentoId, valor_total: valorTotalAtual, status: statusFinal,
      produtos_vendidos: produtosVendidos, pacotes_vendidos: pacotesVendidos, taxa_maquininha: infoTaxaMaquininha
    });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/agendamentos', auth, async (req, res) => {
  const { cliente_id, profissional_id, data_hora, servicos, observacoes, origem, recorrencia,
          vender_pacote, pacotes_utilizados } = req.body;
  if (!cliente_id || !profissional_id || !data_hora || !servicos || !servicos.length) {
    return res.status(422).json({ error: 'Dados incompletos' });
  }

  // Funcionário vinculado só pode criar agendamento para o próprio profissional
  const filtroObrigatorio = profissionalFiltroDoUsuario(req.user);
  if (filtroObrigatorio && filtroObrigatorio !== profissional_id) {
    return res.status(403).json({ error: 'Você só pode criar agendamentos para sua própria agenda' });
  }

  // Valida a recorrência, se enviada
  const dataBaseISO = data_hora.split('T')[0];
  const horaParte = data_hora.split('T')[1] || '09:00:00';
  let datasRecorrencia = null;
  if (recorrencia && recorrencia.ate) {
    const frequenciasValidas = ['semanal', 'quinzenal', 'mensal'];
    if (!frequenciasValidas.includes(recorrencia.frequencia)) {
      return res.status(422).json({ error: 'Frequência de recorrência inválida (use semanal, quinzenal ou mensal)' });
    }
    if (recorrencia.ate < dataBaseISO) {
      return res.status(422).json({ error: 'A data final da recorrência deve ser depois da data do primeiro agendamento' });
    }
    datasRecorrencia = gerarDatasRecorrencia(dataBaseISO, recorrencia.frequencia, recorrencia.ate);
  }

  // Pacotes (venda na hora e/ou consumo de sessão existente) só valem pra
  // agendamento único — mantém a recorrência simples e previsível
  if (datasRecorrencia && (vender_pacote || (pacotes_utilizados && pacotes_utilizados.length))) {
    return res.status(422).json({ error: 'Pacotes não podem ser combinados com agendamento recorrente' });
  }

  try {
    const { data: srvcs } = await supabase
      .from('servicos').select('id, nome, preco, duracao_min, comissao_pct, precos_por_dia')
      .in('id', servicos).eq('salao_id', req.salao_id);

    const { data: prof } = await supabase
      .from('profissionais').select('comissao_pct, nome, email').eq('id', profissional_id).single();

    const { data: clienteInfo } = await supabase
      .from('clientes').select('nome').eq('id', cliente_id).single();
    const nomesServicos = (srvcs || []).map(s => s.nome).filter(Boolean);

    // ── Sem recorrência: comportamento normal, um único agendamento ──
    if (!datasRecorrencia) {
      // Vende um pacote novo na hora, se pedido (modelo Trinks: oferecer o
      // pacote enquanto agenda). Se falhar, aborta antes de criar o agendamento.
      if (vender_pacote && vender_pacote.pacote_id) {
        await venderPacoteParaCliente({
          salaoId: req.salao_id, clienteId: cliente_id, pacoteId: vender_pacote.pacote_id,
          valorPago: vender_pacote.valor_pago, dataCompra: dataBaseISO, pagoAgora: vender_pacote.pago,
          formaPgto: vender_pacote.forma_pgto
        });
      }

      // Valida e resolve o consumo de sessões de pacotes já existentes
      const pacotePorServico = {};
      const consumosParaAplicar = []; // aplicados só depois que o agendamento for criado com sucesso
      if (pacotes_utilizados && pacotes_utilizados.length) {
        for (const uso of pacotes_utilizados) {
          if (!servicos.includes(uso.servico_id)) {
            return res.status(422).json({ error: 'Serviço do pacote não faz parte dos serviços selecionados no agendamento' });
          }
          const { data: pc } = await supabase.from('pacotes_clientes')
            .select('*').eq('id', uso.pacote_cliente_id).eq('salao_id', req.salao_id).eq('cliente_id', cliente_id).single();
          if (!pc) return res.status(404).json({ error: 'Pacote do cliente não encontrado' });
          if (pc.status !== 'ativo') return res.status(422).json({ error: 'Este pacote não está mais ativo' });
          if (pc.validade && pc.validade < dataBaseISO) return res.status(422).json({ error: 'Este pacote está vencido' });

          const sessoes = pc.sessoes || [];
          const linha = sessoes.find(s => s.servico_id === uso.servico_id);
          if (!linha || linha.qtd_usada >= linha.qtd_total) {
            return res.status(422).json({ error: 'Este pacote não tem mais sessões disponíveis para o serviço selecionado' });
          }

          pacotePorServico[uso.servico_id] = pc.id;
          consumosParaAplicar.push({ pacoteCliente: pc, servicoId: uso.servico_id });
        }
      }

      const resultado = await criarAgendamentoUnico({
        salaoId: req.salao_id, clienteId: cliente_id, profissionalId: profissional_id,
        dataHora: data_hora, servicosInfo: srvcs || [], profComissaoPct: prof?.comissao_pct,
        observacoes, origem, pacotePorServico
      });
      if (resultado.status === 'conflito') {
        const msg = resultado.motivo === 'bloqueio'
          ? 'Esse horário está bloqueado na agenda (folga/horário encerrado). Pra atender mesmo assim, remova o bloqueio em Agenda → Bloquear agenda.'
          : resultado.motivo === 'almoco'
          ? 'Esse horário está dentro do intervalo de almoço do profissional. Escolha outro horário.'
          : 'Este profissional já tem um agendamento nesse horário. Escolha outro horário ou profissional.';
        return res.status(409).json({ error: msg });
      }

      // Agendamento criado com sucesso — agora sim debita as sessões usadas
      for (const consumo of consumosParaAplicar) {
        // Mesma mitigação de corrida da Nova Comanda — rebusca fresco antes de debitar
        const { data: pcFresco } = await supabase.from('pacotes_clientes')
          .select('sessoes').eq('id', consumo.pacoteCliente.id).single();
        const sessoesBase = (pcFresco && pcFresco.sessoes) || consumo.pacoteCliente.sessoes || [];
        const sessoesAtualizadas = sessoesBase.map(s =>
          s.servico_id === consumo.servicoId ? { ...s, qtd_usada: s.qtd_usada + 1 } : s
        );
        const todasEsgotadas = sessoesAtualizadas.every(s => s.qtd_usada >= s.qtd_total);
        await supabase.from('pacotes_clientes').update({
          sessoes: sessoesAtualizadas,
          status: todasEsgotadas ? 'finalizado' : 'ativo'
        }).eq('id', consumo.pacoteCliente.id);
      }

      // Notificação por e-mail pro profissional — best-effort (não atrasa nem
      // quebra a resposta se o envio falhar). A função nunca rejeita a
      // Promise (sempre resolve com {enviado,motivo}), então checamos o
      // resultado explicitamente pra deixar rastro no log se falhar —
      // um .catch() sozinho aqui nunca pegaria nada.
      if (prof && prof.email) {
        notificarProfissionalNovoAgendamento(
          prof.email, prof.nome, clienteInfo?.nome || 'Cliente',
          data_hora, nomesServicos, resultado.agendamento.valor_total
        ).then(r => {
          if (!r.enviado) console.error('Notificação de agendamento NÃO enviada pro profissional ' + prof.email + ': ' + r.motivo);
        }).catch(e => console.error('Erro inesperado ao notificar profissional:', e.message));
      } else {
        console.log('Profissional ' + profissional_id + ' sem e-mail cadastrado — notificação de agendamento não enviada.');
      }

      return res.status(201).json(resultado.agendamento);
    }

    // ── Com recorrência: cria uma ocorrência por data, pulando conflitos ──
    const recorrenciaId = crypto.randomUUID();
    const criados = [];
    const pulados = [];
    for (const dataISO of datasRecorrencia) {
      const dataHoraCompleta = dataISO + 'T' + horaParte;
      const resultado = await criarAgendamentoUnico({
        salaoId: req.salao_id, clienteId: cliente_id, profissionalId: profissional_id,
        dataHora: dataHoraCompleta, servicosInfo: srvcs || [], profComissaoPct: prof?.comissao_pct,
        observacoes, origem, recorrenciaId
      });
      if (resultado.status === 'criado') criados.push(resultado.agendamento);
      else pulados.push(resultado.data_hora);
    }

    if (!criados.length) {
      return res.status(409).json({ error: 'Nenhum agendamento pôde ser criado — todos os horários da recorrência já estão ocupados.' });
    }

    // Notificação por e-mail pro profissional — best-effort, um único e-mail
    // resumindo a série inteira (evita spam de vários e-mails separados)
    if (prof && prof.email) {
      notificarProfissionalRecorrencia(prof.email, prof.nome, clienteInfo?.nome || 'Cliente', criados, nomesServicos)
        .then(r => {
          if (!r.enviado) console.error('Notificação de recorrência NÃO enviada pro profissional ' + prof.email + ': ' + r.motivo);
        }).catch(e => console.error('Erro inesperado ao notificar profissional (recorrência):', e.message));
    } else {
      console.log('Profissional ' + profissional_id + ' sem e-mail cadastrado — notificação de recorrência não enviada.');
    }

    res.status(201).json({
      recorrencia_id: recorrenciaId,
      total_criados: criados.length,
      total_pulados: pulados.length,
      criados, pulados
    });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// Reabre uma comanda já concluída — SÓ admin pode, e essa restrição é
// fixa (não passa pelo sistema normal de permissões por checkbox). É de
// propósito: se um funcionário pudesse editar a data de uma comanda já
// fechada, ele poderia "mover" um atendimento pra outro dia da semana pra
// inflar a comissão em algum período de fechamento — exatamente o tipo de
// brecha que essa restrição existe pra evitar.
app.patch('/api/agendamentos/:id/reabrir', auth, async (req, res) => {
  if (req.user.perfil !== 'admin') {
    return res.status(403).json({ error: 'Só o administrador pode reabrir uma comanda' });
  }
  try {
    const { data: ag } = await supabase.from('agendamentos')
      .select('id, status, salao_id, cliente_id, data_hora').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!ag) return res.status(404).json({ error: 'Comanda não encontrada' });
    if (ag.status !== 'concluido') return res.status(422).json({ error: 'Essa comanda não está concluída — não há o que reabrir' });

    const updates = { status: 'em_atendimento' };
    if (req.body.nova_data_hora) updates.data_hora = req.body.nova_data_hora;

    const { data, error } = await supabase.from('agendamentos')
      .update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;

    // Registro de auditoria — quem reabriu, quando, e se mudou a data. Não
    // é um "erro" de verdade, mas aproveita o mesmo buffer de logs (visível
    // no painel de Super Admin) pra deixar rastro de uma ação sensível.
    console.error('[AUDITORIA] Comanda ' + req.params.id + ' reaberta por ' + (req.user.nome || req.user.id) +
      (req.body.nova_data_hora ? (' — data alterada de ' + ag.data_hora + ' para ' + req.body.nova_data_hora) : ' — sem alteração de data'));

    res.json(data);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Corrige o valor da caixinha de um atendimento já concluído — sem
// precisar reabrir a comanda inteira só pra ajustar um valor de gorjeta
// digitado errado. Só admin, porque é ajuste financeiro direto (mesma
// régua da reabertura de comanda).
app.patch('/api/agendamentos/:id/caixinha', auth, async (req, res) => {
  if (req.user.perfil !== 'admin') {
    return res.status(403).json({ error: 'Só o administrador pode corrigir o valor da caixinha' });
  }
  const novoValor = Number(req.body.valor);
  if (novoValor === undefined || novoValor === null || isNaN(novoValor) || novoValor < 0) {
    return res.status(422).json({ error: 'Informe um valor de caixinha válido (0 ou maior)' });
  }
  try {
    const { data: ag } = await supabase.from('agendamentos')
      .select('id, status, forma_pgto, caixinha_valor').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!ag) return res.status(404).json({ error: 'Comanda não encontrada' });
    if (ag.status !== 'concluido') return res.status(422).json({ error: 'Só dá pra corrigir a caixinha de um atendimento já concluído' });

    const infoCaixinha = await calcularCaixinhaLiquida(req.salao_id, novoValor, ag.forma_pgto);
    await supabase.from('agendamentos').update({
      caixinha_valor: infoCaixinha.bruta, caixinha_liquida: infoCaixinha.liquida
    }).eq('id', req.params.id);

    console.error('[AUDITORIA] Caixinha da comanda ' + req.params.id + ' corrigida por ' + (req.user.nome || req.user.id) +
      ' — de ' + Number(ag.caixinha_valor || 0).toFixed(2) + ' para ' + novoValor.toFixed(2));

    res.json({ caixinha: infoCaixinha });
  } catch(e) { res.status(500).json({ error: e.message }); }
});


app.patch('/api/agendamentos/:id/status', auth, async (req, res) => {
  const { status, forma_pgto, pago, formas_pagamento } = req.body;

  // Trava contra concluir a mesma comanda duas vezes — sem isso, um duplo
  // clique ou uma tentativa de novo por internet ruim reaplicaria tudo de
  // novo (comissão, taxa de maquininha, sessão de pacote debitada de
  // novo...) e duplicaria dinheiro que não existe. Se alguém precisar
  // mesmo corrigir algo depois de já ter concluído, o caminho certo é
  // "Reabrir Comanda" (admin only) — não mandar "concluido" de novo por
  // cima do que já foi processado.
  if (status === 'concluido') {
    const { data: agendamentoAtual } = await supabase.from('agendamentos')
      .select('status').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (agendamentoAtual && agendamentoAtual.status === 'concluido') {
      return res.status(409).json({ error: 'Essa comanda já está concluída. Use "Reabrir Comanda" antes de tentar concluir de novo.' });
    }
  }

  const ehPagamentoDividido = Array.isArray(formas_pagamento) && formas_pagamento.length > 1;

  // Quando divide o pagamento e uma das formas é "Fiado", essa parte não
  // foi recebida de verdade — fica separada do resto, que continua
  // marcado como realmente pago. Sem isso, dividir R$50 Dinheiro + R$10
  // Fiado registrava os R$60 inteiros como recebidos, ou (se marcasse
  // como não pago) perdia o controle dos R$50 que já entraram de
  // verdade.
  const linhaFiadoDividido = ehPagamentoDividido ? formas_pagamento.find(fp => fp.forma === 'Fiado') : null;
  const valorFiadoDividido = linhaFiadoDividido ? Number(linhaFiadoDividido.valor || 0) : 0;
  const formasPagasDividido = ehPagamentoDividido ? formas_pagamento.filter(fp => fp.forma !== 'Fiado') : formas_pagamento;

  // Se veio pagamento dividido, o "forma_pgto" que se guarda no registro
  // principal vira um resumo textual (ex.: "PIX + Dinheiro") — só pra
  // continuar aparecendo algo legível em telas que só mostram uma forma.
  // O detalhamento de verdade (quem pagou quanto) fica em formas_pagamento.
  // A parte "Fiado" não entra nesse resumo — ela vira um lançamento
  // separado, não uma forma de pagamento de verdade.
  const formaPgtoFinal = ehPagamentoDividido
    ? (formasPagasDividido.length ? formasPagasDividido.map(fp => fp.forma).join(' + ') : 'Fiado')
    : forma_pgto;

  const updates = { status };
  if (formaPgtoFinal) updates.forma_pgto = formaPgtoFinal;
  if (ehPagamentoDividido) updates.formas_pagamento = formas_pagamento;

  let query = supabase.from('agendamentos').update(updates)
    .eq('id', req.params.id).eq('salao_id', req.salao_id);

  // Funcionário vinculado só pode alterar status de agendamentos da própria agenda
  const filtroObrigatorio = await filtroProfissionalComandas(req.user);
  if (filtroObrigatorio) query = query.eq('profissional_id', filtroObrigatorio);

  const { data, error } = await query.select().single();
  if (error || !data) return res.status(404).json({ error: 'Não encontrado' });

  let whatsapp_link = null;
  let infoTaxaMaquininha = { taxa_total: 0, taxa_profissional: 0 };
  let infoCaixinha = { bruta: 0, taxa: 0, liquida: 0 };
  let infoAvaliacao = { link: null };

  if (status === 'concluido') {
    // Cliente usando uma sessão de pacote que já tinha comprado antes,
    // pra pagar um dos serviços desse atendimento — zera o preço (e a
    // comissão) daquele serviço específico, porque ele já foi pago
    // quando o pacote foi comprado. Roda ANTES do desconto (abaixo), pra
    // o desconto (se tiver) incidir só sobre o que ainda sobrou a pagar.
    const pacotesUtilizadosConcluir = Array.isArray(req.body.pacotes_utilizados)
      ? req.body.pacotes_utilizados.filter(p => p && p.pacote_cliente_id && p.agendamento_servico_id) : [];
    if (pacotesUtilizadosConcluir.length) {
      for (const uso of pacotesUtilizadosConcluir) {
        const { data: linhaServico } = await supabase.from('agendamento_servicos')
          .select('id, preco, comissao_valor, servico_id').eq('id', uso.agendamento_servico_id)
          .eq('agendamento_id', req.params.id).single();
        if (!linhaServico) continue;

        const { data: pc } = await supabase.from('pacotes_clientes')
          .select('*').eq('id', uso.pacote_cliente_id).eq('salao_id', req.salao_id).eq('cliente_id', data.cliente_id).single();
        if (!pc || pc.status !== 'ativo') {
          return res.status(422).json({ error: 'Esse pacote não está mais disponível pra uso' });
        }
        const sessoesPacote = pc.sessoes || [];
        const linhaSessao = sessoesPacote.find(s => s.servico_id === linhaServico.servico_id);
        if (!linhaSessao || linhaSessao.qtd_usada >= linhaSessao.qtd_total) {
          return res.status(422).json({ error: 'Esse pacote não tem mais sessões disponíveis pra esse serviço' });
        }

        // Desconta o valor desse serviço do total e zera o preço — a comissão
        // do profissional é mantida (ele realizou o atendimento)
        data.valor_total = Number((Number(data.valor_total || 0) - Number(linhaServico.preco || 0)).toFixed(2));
        await supabase.from('agendamento_servicos')
          .update({ preco: 0, pago_via_pacote: true, pacote_cliente_id: pc.id })
          .eq('id', linhaServico.id);

        // Debita a sessão do pacote — só depois de confirmar que deu tudo certo acima.
        // Mesma mitigação de corrida: rebusca fresco em vez de usar o que
        // foi lido no começo dessa requisição.
        const { data: pcFrescoConcluir } = await supabase.from('pacotes_clientes')
          .select('sessoes').eq('id', pc.id).single();
        const sessoesBaseConcluir = (pcFrescoConcluir && pcFrescoConcluir.sessoes) || sessoesPacote;
        const sessoesAtualizadas = sessoesBaseConcluir.map(s =>
          s.servico_id === linhaServico.servico_id ? { ...s, qtd_usada: s.qtd_usada + 1 } : s
        );
        const todasEsgotadas = sessoesAtualizadas.every(s => s.qtd_usada >= s.qtd_total);
        await supabase.from('pacotes_clientes').update({
          sessoes: sessoesAtualizadas, status: todasEsgotadas ? 'finalizado' : 'ativo'
        }).eq('id', pc.id);
      }
      await supabase.from('agendamentos').update({ valor_total: data.valor_total }).eq('id', req.params.id);
    }

    // Desconto opcional aplicado na hora de concluir — desconta tanto do
    // valor cobrado quanto proporcionalmente da comissão do profissional
    // (decisão de negócio: o profissional também sente o desconto, não só
    // o salão).
    const desconto = Number(req.body.desconto || 0);
    if (desconto > 0) {
      const valorOriginal = Number(data.valor_total || 0);
      if (desconto > valorOriginal) {
        return res.status(422).json({ error: 'O desconto não pode ser maior que o valor do atendimento (' + valorOriginal + ')' });
      }
      const valorFinal = Number((valorOriginal - desconto).toFixed(2));
      const fatorDesconto = valorOriginal > 0 ? valorFinal / valorOriginal : 1;

      await supabase.from('agendamentos')
        .update({ valor_total: valorFinal, desconto_aplicado: desconto })
        .eq('id', req.params.id);
      // Atualiza a cópia local também, pro resto da função (taxa de
      // maquininha, lançamento financeiro, resposta) já usar o valor certo
      data.valor_total = valorFinal;
      data.desconto_aplicado = desconto;

      const { data: servicosDoAgendamento } = await supabase
        .from('agendamento_servicos').select('*').eq('agendamento_id', req.params.id);
      for (const linha of (servicosDoAgendamento || [])) {
        // Serviço já pago via pacote fica de fora do rateio do desconto —
        // ele já está zerado, não tem preço nenhum pra descontar em cima
        if (linha.pago_via_pacote) continue;
        await supabase.from('agendamento_servicos').update({
          preco: Number((Number(linha.preco) * fatorDesconto).toFixed(2)),
          comissao_valor: Number((Number(linha.comissao_valor) * fatorDesconto).toFixed(2))
        }).eq('id', linha.id);
      }
    }

    // Ficou combinado de pagar depois (fiado) — não marca como pago e não
    // aplica taxa de maquininha (não teve cartão nenhum passado ainda).
    // O padrão continua sendo "pago", pra não mudar o comportamento de
    // quem não mandar esse campo.
    const marcarComoPago = pago !== false;

    // Se veio pagamento dividido, confere que a soma bate exatamente com o
    // valor total (já considerando desconto, se teve) — senão o dinheiro
    // "some" ou "sobra" sem ninguém perceber.
    if (ehPagamentoDividido && marcarComoPago) {
      const somaFormas = formas_pagamento.reduce((s, fp) => s + Number(fp.valor || 0), 0);
      const diferenca = Math.abs(somaFormas - Number(data.valor_total || 0));
      if (diferenca > 0.01) {
        return res.status(422).json({
          error: 'A soma das formas de pagamento (' + somaFormas.toFixed(2) + ') não bate com o valor total (' + Number(data.valor_total || 0).toFixed(2) + ')'
        });
      }
    }

    // Cliente pagando (total ou parte) com o saldo de crédito que já tinha
    // guardado — desconta do saldo dele na hora, só depois de confirmar
    // que dá pra cobrir o valor usado.
    let valorCreditoUsado = 0;
    if (marcarComoPago) {
      if (ehPagamentoDividido) {
        const linhaCredito = formas_pagamento.find(fp => fp.forma === 'Credito_Cliente');
        if (linhaCredito) valorCreditoUsado = Number(linhaCredito.valor || 0);
      } else if (forma_pgto === 'Credito_Cliente') {
        valorCreditoUsado = Number(data.valor_total || 0);
      }
    }
    if (valorCreditoUsado > 0) {
      const { data: cliente } = await supabase.from('clientes')
        .select('saldo_credito').eq('id', data.cliente_id).eq('salao_id', req.salao_id).single();
      const saldoAtual = Number(cliente?.saldo_credito || 0);
      if (saldoAtual < valorCreditoUsado - 0.01) {
        return res.status(422).json({ error: 'Cliente só tem R$ ' + saldoAtual.toFixed(2).replace('.', ',') + ' de crédito — não dá pra usar R$ ' + valorCreditoUsado.toFixed(2).replace('.', ',') });
      }
      const novoSaldo = Number((saldoAtual - valorCreditoUsado).toFixed(2));
      await supabase.from('clientes').update({ saldo_credito: novoSaldo }).eq('id', data.cliente_id);
      await supabase.from('movimentacoes_credito_cliente').insert({
        salao_id: req.salao_id, cliente_id: data.cliente_id, valor: -valorCreditoUsado,
        tipo: 'usado', motivo: 'Usado no atendimento de ' + new Date().toLocaleDateString('pt-BR'), criado_por: req.user.id
      });
    }

    // Atualiza lancamento — já reflete o valor com desconto (se algum foi
    // aplicado). Se parte foi dividida como Fiado, o lançamento principal
    // só leva a parte que entrou de verdade — o resto vira um lançamento
    // novo, separado, ainda em aberto.
    const valorPagoDeVerdade = Number((Number(data.valor_total || 0) - valorFiadoDividido).toFixed(2));
    const { data: lancamentoPrincipal } = await supabase.from('lancamentos')
      .update({ pago: marcarComoPago, forma_pgto: formaPgtoFinal, valor: valorPagoDeVerdade })
      .eq('agendamento_id', req.params.id).select().maybeSingle();

    // Parte paga com saldo de crédito: vira lançamento próprio (forma
    // Credito_Cliente), que não conta como faturamento do dia — o dinheiro
    // já entrou quando o crédito foi deixado. O principal fica só com o
    // que entrou de verdade agora.
    if (ehPagamentoDividido && valorCreditoUsado > 0 && lancamentoPrincipal) {
      const formasSemCredito = formasPagasDividido.filter(fp => fp.forma !== 'Credito_Cliente').map(fp => fp.forma);
      await supabase.from('lancamentos').update({
        valor: Number((valorPagoDeVerdade - valorCreditoUsado).toFixed(2)),
        forma_pgto: formasSemCredito.length ? formasSemCredito.join(' + ') : 'Credito_Cliente'
      }).eq('id', lancamentoPrincipal.id);
      await supabase.from('lancamentos').insert({
        salao_id: req.salao_id, cliente_id: data.cliente_id, tipo: lancamentoPrincipal.tipo,
        categoria: lancamentoPrincipal.categoria, descricao: (lancamentoPrincipal.descricao || 'Atendimento') + ' (parte paga com crédito)',
        valor: valorCreditoUsado, data: lancamentoPrincipal.data, pago: true, forma_pgto: 'Credito_Cliente',
        agendamento_id: req.params.id
      });
    }

    if (valorFiadoDividido > 0 && lancamentoPrincipal) {
      await supabase.from('lancamentos').insert({
        salao_id: req.salao_id, cliente_id: data.cliente_id, tipo: lancamentoPrincipal.tipo,
        categoria: lancamentoPrincipal.categoria, descricao: (lancamentoPrincipal.descricao || 'Atendimento') + ' (parte fiado)',
        valor: valorFiadoDividido, data: lancamentoPrincipal.data, pago: false,
        agendamento_id: req.params.id
      });
    }

    // Aplica o desconto da taxa da maquininha na comissão do profissional
    // (só se o pagamento foi no cartão, o salão configurou uma taxa, E o
    // atendimento já foi realmente pago agora — fiado não paga taxa ainda)
    if (marcarComoPago) {
      try {
        infoTaxaMaquininha = ehPagamentoDividido
          ? await aplicarTaxaMaquininhaDividida(req.params.id, req.salao_id, Number(data.valor_total || 0), formas_pagamento)
          : await aplicarTaxaMaquininha(req.params.id, req.salao_id, Number(data.valor_total || 0), forma_pgto);
      } catch(e) { console.error('Erro ao aplicar taxa maquininha:', e.message); }
    }

    // Caixinha (gorjeta) opcional — vai 100% pro profissional, só descontando
    // a taxa CHEIA da maquininha (não dividida como na comissão normal, já
    // que o salão não fica com nada dessa parte). Guarda bruto e líquido
    // separados, pra ficar claro no fechamento quanto foi serviço e quanto
    // foi gorjeta.
    const caixinhaValor = Number(req.body.caixinha || 0);
    if (marcarComoPago && caixinhaValor > 0) {
      try {
        infoCaixinha = await calcularCaixinhaLiquida(req.salao_id, caixinhaValor, forma_pgto);
        await supabase.from('agendamentos').update({
          caixinha_valor: infoCaixinha.bruta, caixinha_liquida: infoCaixinha.liquida
        }).eq('id', req.params.id);
      } catch(e) { console.error('Erro ao calcular caixinha:', e.message); }
    }

    // Atualiza estatísticas do cliente automaticamente
    if (data.cliente_id) {
      try {
        // Conta total de visitas e soma total gasto
        const { data: ags } = await supabase
          .from('agendamentos')
          .select('valor_total')
          .eq('cliente_id', data.cliente_id)
          .eq('salao_id', req.salao_id)
          .eq('status', 'concluido');

        const total_visitas = ags ? ags.length : 0;
        const total_gasto   = ags ? ags.reduce((s, a) => s + Number(a.valor_total || 0), 0) : 0;

        // Define status baseado em visitas
        let novo_status = 'ativo';
        if (total_visitas >= 10) novo_status = 'vip';
        else if (total_visitas === 1) novo_status = 'novo';

        await supabase.from('clientes').update({
          historico_count: total_visitas,
          total_gasto: total_gasto,
          ultimo_agendamento: new Date().toISOString().split('T')[0],
          status: novo_status
        }).eq('id', data.cliente_id).eq('salao_id', req.salao_id);
      } catch(e) { console.error('Erro ao atualizar stats cliente:', e.message); }
    }

    // Gera link de WhatsApp convidando o cliente a avaliar o atendimento
    // (linka pra nossa própria tela de avaliação — de lá, se a nota for
    // boa, a gente ainda convida a repetir no Google também)
    try {
      const { data: cliente } = await supabase.from('clientes')
        .select('nome, telefone').eq('id', data.cliente_id).single();
      const { data: salao } = await supabase.from('saloes')
        .select('nome').eq('id', req.salao_id).single();

      const linkAvaliar = 'https://belezaprooficial.com.br/avaliar.html?ag=' + data.id;
      if (cliente && cliente.telefone) {
        const telLimpo = cliente.telefone.replace(/\D/g, '');
        const telComPais = telLimpo.length === 11 ? '55' + telLimpo : telLimpo;
        const msg = 'Oi ' + cliente.nome.split(' ')[0] + '! Foi um prazer te atender hoje na ' +
          (salao?.nome || 'nossa loja') + '. Como foi sua experiência? Conta pra gente: ' + linkAvaliar;
        whatsapp_link = 'https://wa.me/' + telComPais + '?text=' + encodeURIComponent(msg);
      }
      infoAvaliacao.link = linkAvaliar;
    } catch(e) { console.error('Erro ao gerar link WhatsApp:', e.message); }
  }

  // Cancelar (ou marcar "não compareceu") um atendimento que já tinha
  // lançamento financeiro criado precisa REMOVER esse lançamento — senão
  // ele fica pra sempre contando na receita/fiado, mesmo cancelado. Isso
  // cobre tanto cancelar um agendamento pendente (lançamento não pago
  // ainda) quanto cancelar um que já tinha sido CONCLUÍDO por engano
  // (lançamento já pago, mas que não devia mais contar).
  if (status === 'cancelado' || status === 'nao_compareceu') {
    try {
      await supabase.from('lancamentos').delete().eq('agendamento_id', req.params.id).eq('salao_id', req.salao_id);
    } catch(e) { console.error('Erro ao remover lançamento do agendamento cancelado:', e.message); }

    // Recalcula as estatísticas do cliente também — se esse atendimento já
    // tinha sido contado como visita concluída antes, precisa sair da conta
    if (data.cliente_id) {
      try {
        const { data: ags } = await supabase
          .from('agendamentos').select('valor_total')
          .eq('cliente_id', data.cliente_id).eq('salao_id', req.salao_id).eq('status', 'concluido');
        const total_visitas = ags ? ags.length : 0;
        const total_gasto   = ags ? ags.reduce((s, a) => s + Number(a.valor_total || 0), 0) : 0;

        // Conta faltas também — recalculado do zero a cada vez (não só
        // incrementado), pra ficar sempre certo mesmo se um agendamento
        // marcado como falta for reaberto/mudado de volta depois.
        const { count: total_faltas } = await supabase
          .from('agendamentos').select('id', { count: 'exact', head: true })
          .eq('cliente_id', data.cliente_id).eq('salao_id', req.salao_id).eq('status', 'nao_compareceu');

        let novo_status = 'ativo';
        if (total_visitas >= 10) novo_status = 'vip';
        else if (total_visitas === 1) novo_status = 'novo';
        await supabase.from('clientes').update({
          historico_count: total_visitas, total_gasto: total_gasto, status: novo_status,
          faltas_count: total_faltas || 0
        }).eq('id', data.cliente_id).eq('salao_id', req.salao_id);
      } catch(e) { console.error('Erro ao recalcular stats do cliente após cancelamento:', e.message); }
    }
  }

  res.json({ ...data, whatsapp_link, taxa_maquininha: infoTaxaMaquininha, caixinha: infoCaixinha, avaliacao: infoAvaliacao });
});

// ═══════════════════════════════════════════════════
// DASHBOARD
// ═══════════════════════════════════════════════════
// Avaliações recebidas — pro dono ver o feedback dos clientes dentro do
// próprio app (não exige ir atrás no Google pra saber como está indo)
app.get('/api/avaliacoes', auth, async (req, res) => {
  try {
    const { data, error } = await supabase.from('avaliacoes')
      .select(`id, nota, comentario, created_at,
               clientes(nome), profissionais(nome)`)
      .eq('salao_id', req.salao_id).order('created_at', { ascending: false }).limit(200);
    if (error) throw error;

    const lista = (data || []).map(a => ({
      id: a.id, nota: a.nota, comentario: a.comentario, created_at: a.created_at,
      cliente_nome: a.clientes?.nome || 'Cliente', profissional_nome: a.profissionais?.nome || null
    }));
    const media = lista.length ? lista.reduce((s, a) => s + a.nota, 0) / lista.length : 0;
    res.json({ avaliacoes: lista, media: Number(media.toFixed(1)), total: lista.length });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/dashboard/kpis', auth, async (req, res) => {
  const hoje = dataAtualBrasil();
  const inicioMes = hoje.slice(0, 7) + '-01';

  const filtroObrigatorio = profissionalFiltroDoUsuario(req.user);

  let qAgHoje = supabase.from('agendamentos').select('id', { count: 'exact' })
    .eq('salao_id', req.salao_id)
    .gte('data_hora', hoje + 'T03:00:00+00:00').lte('data_hora', adicionarDia(hoje) + 'T02:59:59+00:00')
    .not('status', 'in', '("cancelado","nao_compareceu")');
  if (filtroObrigatorio) qAgHoje = qAgHoje.eq('profissional_id', filtroObrigatorio);

  const [{ count: agHoje }, { data: lancHoje }, { count: clientes }, { data: novos }] = await Promise.all([
    qAgHoje,
    supabase.from('lancamentos').select('tipo, valor, forma_pgto')
      .eq('salao_id', req.salao_id).eq('data', hoje).eq('pago', true),
    supabase.from('clientes').select('id', { count: 'exact' })
      .eq('salao_id', req.salao_id).eq('ativo', true),
    supabase.from('clientes').select('id')
      .eq('salao_id', req.salao_id).gte('created_at', inicioMes + 'T03:00:00+00:00'),
  ]);
  const faturamento = (lancHoje || [])
    .filter(l => l.tipo === 'entrada' && l.forma_pgto !== 'Credito_Cliente').reduce((s, l) => s + Number(l.valor), 0);
  res.json({ agendamentos_hoje: agHoje || 0, faturamento_hoje: faturamento,
             clientes_ativos: clientes || 0, novos_clientes_mes: novos?.length || 0 });
});

app.get('/api/dashboard/agenda-hoje', auth, async (req, res) => {
  const hoje = dataAtualBrasil();
  let q = supabase.from('agendamentos')
    .select(`id, data_hora, status, valor_total,
             clientes(nome, telefone), profissionais(nome, cor_agenda),
             agendamento_servicos(servicos(nome))`)
    .eq('salao_id', req.salao_id)
    .gte('data_hora', hoje + 'T03:00:00+00:00').lte('data_hora', adicionarDia(hoje) + 'T02:59:59+00:00')
    .not('status', 'eq', 'cancelado').order('data_hora');

  const filtroObrigatorio = profissionalFiltroDoUsuario(req.user);
  if (filtroObrigatorio) q = q.eq('profissional_id', filtroObrigatorio);

  const { data } = await q;
  res.json(data || []);
});

app.get('/api/dashboard/top-servicos', auth, async (req, res) => {
  const inicioMes = dataAtualBrasil().slice(0, 7) + '-01';
  let q = supabase.from('agendamento_servicos')
    .select('servicos(nome), preco, agendamentos!inner(data_hora, salao_id, status, profissional_id)')
    .eq('agendamentos.salao_id', req.salao_id)
    .eq('agendamentos.status', 'concluido')
    .gte('agendamentos.data_hora', inicioMes + 'T03:00:00+00:00');

  const filtroObrigatorio = profissionalFiltroDoUsuario(req.user);
  if (filtroObrigatorio) q = q.eq('agendamentos.profissional_id', filtroObrigatorio);

  const { data } = await q;
  const map = {};
  (data || []).forEach(row => {
    const nome = row.servicos?.nome || 'Desconhecido';
    if (!map[nome]) map[nome] = { nome, count: 0, total: 0 };
    map[nome].count++;
    map[nome].total += Number(row.preco);
  });
  res.json(Object.values(map).sort((a, b) => b.total - a.total).slice(0, 8));
});

// Resumo tipo "fechamento de caixa" do dia — faturamento, pagamentos
// separados por forma, custos, comissões e lucro. Pensado pra dar uma
// visão rápida de "como foi o dia hoje", sem precisar ir em cada tela
// separada (Financeiro, Comissões, Estoque) somar tudo na mão.
app.get('/api/dashboard/fechamento-caixa', auth, async (req, res) => {
  const data = req.query.data || dataAtualBrasil();
  const inicioDia = data + 'T03:00:00+00:00';
  const fimDia = adicionarDia(data) + 'T02:59:59+00:00';

  try {
    const [
      { data: lancamentosEntrada },
      { data: lancamentosSaida },
      { data: agendamentosConcluidos },
      { data: movimentacoesVenda },
      { data: lancamentosFiadoDia }
    ] = await Promise.all([
      // Entradas pagas no dia — usadas pro faturado total e pra separar por forma de pagamento
      supabase.from('lancamentos').select('valor, forma_pgto')
        .eq('salao_id', req.salao_id).eq('data', data).eq('tipo', 'entrada').eq('pago', true),
      // Saídas registradas no dia (despesas, sangria)
      supabase.from('lancamentos').select('valor')
        .eq('salao_id', req.salao_id).eq('data', data).eq('tipo', 'saida'),
      // Comandas concluídas no dia — com tudo que precisa pra listar
      // detalhado E agrupar por profissional (bater conta com cada um).
      // A comissão de serviço já vem embutida aqui (agendamento_servicos),
      // não precisa de outra consulta separada só pra somar a mesma coisa.
      supabase.from('agendamentos')
        .select('id, cliente_id, valor_total, forma_pgto, data_hora, profissional_id, clientes(nome), profissionais(nome), agendamento_servicos(servicos(nome), comissao_valor)')
        .eq('salao_id', req.salao_id).eq('status', 'concluido')
        .gte('data_hora', inicioDia).lte('data_hora', fimDia).order('data_hora'),
      // Produtos vendidos no dia — pra separar o custo (preço custo) do que
      // foi vendido, e também pra somar na comissão de cada profissional
      supabase.from('movimentacoes_estoque').select('quantidade, produto_id, comissao_valor, profissional_id, produtos(nome)')
        .eq('salao_id', req.salao_id).eq('tipo', 'venda')
        .gte('created_at', inicioDia).lte('created_at', fimDia),
      // Fiado lançado no dia (ainda não pago) — só informativo, não é faturamento
      supabase.from('lancamentos').select('valor')
        .eq('salao_id', req.salao_id).eq('data', data).eq('tipo', 'entrada').eq('pago', false)
    ]);

    // Parte paga com saldo de crédito do cliente NÃO é faturamento do dia
    // (o dinheiro já entrou no dia em que o crédito foi deixado). Fica só
    // como informação.
    const entradasCredito = (lancamentosEntrada || []).filter(l => l.forma_pgto === 'Credito_Cliente');
    const creditoUsadoNoDia = entradasCredito.reduce((s, l) => s + Number(l.valor || 0), 0);
    const lancamentosEntradaReal = (lancamentosEntrada || []).filter(l => l.forma_pgto !== 'Credito_Cliente');
    const fiadoDoDia = (lancamentosFiadoDia || []).reduce((s, l) => s + Number(l.valor || 0), 0);

    const totalFaturado = lancamentosEntradaReal.reduce((s, l) => s + Number(l.valor || 0), 0);

    // Agrupa por forma de pagamento — junta variações de nome (ex.: "Cartão
    // Débito" e "Débito") só pelo essencial: Pix, Débito, Crédito, Dinheiro, Outros
    const pagamentosPorForma = {};
    lancamentosEntradaReal.forEach(l => {
      const forma = l.forma_pgto || 'Não informado';
      pagamentosPorForma[forma] = (pagamentosPorForma[forma] || 0) + Number(l.valor || 0);
    });

    const totalDespesas = (lancamentosSaida || []).reduce((s, l) => s + Number(l.valor || 0), 0);

    // Custo dos produtos vendidos (COGS) — busca o preço custo de cada
    // produto envolvido e multiplica pela quantidade vendida no dia
    let custoProdutosVendidos = 0;
    if (movimentacoesVenda && movimentacoesVenda.length) {
      const idsProdutos = [...new Set(movimentacoesVenda.map(m => m.produto_id))];
      const { data: produtosInfo } = await supabase.from('produtos')
        .select('id, preco_custo').in('id', idsProdutos);
      const custoPorId = {};
      (produtosInfo || []).forEach(p => { custoPorId[p.id] = Number(p.preco_custo || 0); });
      custoProdutosVendidos = movimentacoesVenda.reduce((s, m) =>
        s + (custoPorId[m.produto_id] || 0) * Number(m.quantidade || 0), 0);
    }

    const totalComissaoServicos = (agendamentosConcluidos || []).reduce((s, ag) =>
      s + (ag.agendamento_servicos || []).reduce((s2, sv) => s2 + Number(sv.comissao_valor || 0), 0), 0);
    const totalComissaoProdutos = (movimentacoesVenda || [])
      .reduce((s, m) => s + Number(m.comissao_valor || 0), 0);
    const totalComissoes = totalComissaoServicos + totalComissaoProdutos;

    const totalCustos = totalDespesas + custoProdutosVendidos;
    const totalLucro = totalFaturado - totalCustos - totalComissoes;

    const comandasFechadas = (agendamentosConcluidos || []).length;
    const clientesUnicos = new Set((agendamentosConcluidos || []).map(a => a.cliente_id).filter(Boolean)).size;
    const ticketMedio = comandasFechadas > 0 ? totalFaturado / comandasFechadas : 0;

    // Detalhamento por profissional — pra bater conta com cada um (quanto
    // faturou, quantas comandas, quanto de comissão) sem precisar ir na
    // tela de Comissões separado.
    const porProfissional = {};
    function garanteProfissional(id, nome) {
      if (!porProfissional[id]) porProfissional[id] = { profissional_id: id, nome: nome || 'Sem profissional', faturado: 0, comandas: 0, comissao: 0 };
      return porProfissional[id];
    }
    (agendamentosConcluidos || []).forEach(ag => {
      const chave = ag.profissional_id || 'sem-profissional';
      const p = garanteProfissional(chave, ag.profissionais?.nome);
      p.faturado += Number(ag.valor_total || 0);
      p.comandas += 1;
      p.comissao += (ag.agendamento_servicos || []).reduce((s, sv) => s + Number(sv.comissao_valor || 0), 0);
    });
    (movimentacoesVenda || []).forEach(m => {
      if (!m.profissional_id) return;
      const p = garanteProfissional(m.profissional_id, null);
      p.comissao += Number(m.comissao_valor || 0);
    });
    const listaPorProfissional = Object.values(porProfissional).sort((a, b) => b.faturado - a.faturado);

    // Lista das comandas do dia, uma por uma — pra conferir item a item se
    // precisar, sem ter que abrir a tela de Comandas em outra aba
    const comandasDetalhe = (agendamentosConcluidos || []).map(ag => ({
      id: ag.id,
      hora: ag.data_hora,
      cliente_nome: ag.clientes?.nome || 'Cliente',
      profissional_nome: ag.profissionais?.nome || '—',
      servicos: (ag.agendamento_servicos || []).map(sv => sv.servicos?.nome).filter(Boolean).join(', ') || 'Produto/Item avulso',
      valor_total: Number(ag.valor_total || 0),
      forma_pgto: ag.forma_pgto || '—'
    }));

    res.json({
      data,
      total_lucro: totalLucro,
      total_faturado: totalFaturado,
      pagamentos_por_forma: pagamentosPorForma,
      credito_usado_no_dia: creditoUsadoNoDia,
      fiado_do_dia: fiadoDoDia,
      total_clientes: clientesUnicos,
      comandas_fechadas: comandasFechadas,
      ticket_medio: ticketMedio,
      total_custos: totalCustos,
      despesas: totalDespesas,
      produtos_de_venda: custoProdutosVendidos,
      total_comissoes: totalComissoes,
      por_profissional: listaPorProfissional,
      comandas_detalhe: comandasDetalhe
    });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ═══════════════════════════════════════════════════
// FINANCEIRO
// ═══════════════════════════════════════════════════
app.get('/api/financeiro/resumo', auth, requirePermissao('financeiro'), async (req, res) => {
  const hoje = new Date();
  const y = hoje.getFullYear(), m = hoje.getMonth() + 1;
  const inicio = `${y}-${String(m).padStart(2,'0')}-01`;
  const fim = new Date(y, m, 0).toISOString().split('T')[0];
  const { data } = await supabase.from('lancamentos').select('tipo, valor, pago, forma_pgto')
    .eq('salao_id', req.salao_id).gte('data', inicio).lte('data', fim);
  // "Receita" só conta o que já foi pago de verdade — fiado em aberto não
  // entra aqui até a pessoa realmente pagar (mesmo que o atendimento em si
  // já tenha acontecido nesse mês). Antes contava fiado como receita na
  // hora, mesmo sem o dinheiro ter entrado ainda.
  const receita = (data || []).filter(l => l.tipo === 'entrada' && l.pago && l.forma_pgto !== 'Credito_Cliente').reduce((s, l) => s + Number(l.valor), 0);
  const despesa = (data || []).filter(l => l.tipo === 'saida').reduce((s, l) => s + Number(l.valor), 0);

  // "A receber" é dívida em aberto de VERDADE — não faz sentido limitar
  // ao mês atual, porque quem ficou devendo em agosto continua devendo em
  // setembro. Antes esse número só batia por coincidência, quando não
  // tinha nenhuma pendência de mês anterior — daí a impressão de estar
  // "errado" quando aparecia um valor menor que o total real. Busca à
  // parte, sem filtro de data, igual a tela de Fiado já faz.
  const { data: pendentesTodos } = await supabase.from('lancamentos')
    .select('valor').eq('salao_id', req.salao_id).eq('tipo', 'entrada').eq('pago', false);
  const apagar = (pendentesTodos || []).reduce((s, l) => s + Number(l.valor), 0);

  res.json({ receita, despesa, lucro: receita - despesa, apagar });
});

// ── FIADO / CONTAS A RECEBER ──────────────────────────
// Agrupa por cliente todos os lançamentos de entrada ainda não pagos —
// "quem me deve e quanto". Só considera lançamentos com cliente_id (os
// vindos de agendamento/pacote têm; um "+Lançamento" manual sem cliente
// selecionado não entra aqui, porque não tem como saber de quem é).
app.get('/api/financeiro/fiado', auth, requirePermissao('fiado'), async (req, res) => {
  try {
    const { data: pendentes, error } = await supabase.from('lancamentos')
      .select('id, cliente_id, valor, data, descricao, categoria, agendamento_id')
      .eq('salao_id', req.salao_id).eq('tipo', 'entrada').eq('pago', false)
      .not('cliente_id', 'is', null);
    if (error) throw error;

    if (!pendentes || !pendentes.length) return res.json([]);

    const idsClientes = [...new Set(pendentes.map(l => l.cliente_id))];
    const { data: clientesInfo } = await supabase.from('clientes')
      .select('id, nome, telefone').in('id', idsClientes);
    const clientesPorId = {};
    (clientesInfo || []).forEach(c => { clientesPorId[c.id] = c; });

    const porCliente = {};
    pendentes.forEach(l => {
      if (!porCliente[l.cliente_id]) {
        const c = clientesPorId[l.cliente_id] || { nome: 'Cliente removido', telefone: '' };
        porCliente[l.cliente_id] = {
          cliente_id: l.cliente_id, nome: c.nome, telefone: c.telefone,
          total_devido: 0, quantidade_lancamentos: 0, data_mais_antiga: l.data, itens: []
        };
      }
      const registro = porCliente[l.cliente_id];
      registro.total_devido += Number(l.valor);
      registro.quantidade_lancamentos += 1;
      if (l.data < registro.data_mais_antiga) registro.data_mais_antiga = l.data;
      registro.itens.push({ id: l.id, valor: l.valor, data: l.data, descricao: l.descricao, categoria: l.categoria, agendamento_id: l.agendamento_id });
    });

    const lista = Object.values(porCliente).sort((a, b) => b.total_devido - a.total_devido);
    res.json(lista);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Mesmo relatório, mas devolvendo um CSV pronto pra baixar/abrir no Excel
// Registra um pagamento (total ou parcial) de um lançamento em aberto — se
// pagar menos que o valor total, "quebra" o lançamento em dois: um já pago
// (o valor que entrou agora) e outro que continua pendente com o restante.
// Assim o relatório de Fiado sempre reflete o saldo real que ainda falta.
app.post('/api/financeiro/lancamentos/:id/pagar', auth, requirePermissao('fiado'), async (req, res) => {
  const { valor, forma_pgto, formas_pagamento } = req.body;
  try {
    const { data: lanc } = await supabase.from('lancamentos')
      .select('*').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!lanc) return res.status(404).json({ error: 'Lançamento não encontrado' });
    if (lanc.pago) return res.status(409).json({ error: 'Esse lançamento já está pago' });

    // Aceita tanto o jeito simples (uma forma só) quanto dividido em mais
    // de uma forma de pagamento — mesma ideia que já existe pra fechar
    // atendimento. Internamente sempre trabalha com uma lista de formas,
    // mesmo quando é só uma.
    let formas;
    if (Array.isArray(formas_pagamento) && formas_pagamento.length) {
      formas = formas_pagamento
        .map(f => ({ forma: f.forma, valor: Number(f.valor) }))
        .filter(f => f.forma && f.valor > 0);
      if (!formas.length) return res.status(422).json({ error: 'Informe ao menos uma forma de pagamento com valor' });
    } else {
      const valorPago = (valor !== undefined && valor !== null && valor !== '')
        ? Number(valor) : Number(lanc.valor);
      if (!valorPago || valorPago <= 0) return res.status(422).json({ error: 'Informe um valor válido' });
      if (!forma_pgto) return res.status(422).json({ error: 'Selecione a forma de pagamento' });
      formas = [{ forma: forma_pgto, valor: valorPago }];
    }

    const valorPagoTotal = Number(formas.reduce((s, f) => s + f.valor, 0).toFixed(2));
    if (valorPagoTotal > Number(lanc.valor) + 0.01) {
      return res.status(422).json({ error: 'O valor pago não pode ser maior que o valor devido (' + lanc.valor + ')' });
    }

    const restante = Number((Number(lanc.valor) - valorPagoTotal).toFixed(2));
    const pagouTudo = restante <= 0.01;
    const hojeStr = new Date().toISOString().split('T')[0];

    // Trava contra duplo-clique/duas ações quase simultâneas pagando o
    // mesmo lançamento: o update só é aceito SE o registro ainda estiver
    // exatamente como foi lido (pago=false E valor igual ao que vimos).
    // O Postgres resolve isso de forma atômica na própria consulta — se
    // outra requisição alterou o registro entre a leitura e agora, esse
    // update afeta ZERO linhas (não é uma corrida, é impossível dar
    // "meio certo": ou pega o registro do jeito que esperava, ou não
    // pega nada).
    if (pagouTudo) {
      // A primeira forma "vira" o próprio lançamento original (mesma
      // trava de sempre). As formas extras (se dividiu entre mais de
      // uma) entram como lançamentos novos, cada um já pago, pra cada
      // forma ficar corretamente contabilizada no relatório por forma
      // de pagamento — em vez de uma só forma "levar a culpa" pelo
      // valor inteiro.
      const { data } = await supabase.from('lancamentos')
        .update({ pago: true, forma_pgto: formas[0].forma, valor: formas[0].valor, data: hojeStr })
        .eq('id', lanc.id).eq('pago', false).eq('valor', lanc.valor).select().maybeSingle();
      if (!data) {
        return res.status(409).json({ error: 'Esse lançamento acabou de ser alterado por outra ação. Atualize a tela e confira antes de tentar de novo.' });
      }
      if (formas.length > 1) {
        await supabase.from('lancamentos').insert(formas.slice(1).map(f => ({
          salao_id: req.salao_id, cliente_id: lanc.cliente_id, tipo: lanc.tipo, categoria: lanc.categoria,
          descricao: lanc.descricao + ' (parte do pagamento)', valor: f.valor,
          data: hojeStr, forma_pgto: f.forma, pago: true, agendamento_id: lanc.agendamento_id || null
        })));
      }
      return res.json({ pago_total: true, lancamento: data });
    }

    // Pagamento parcial: cria um (ou mais, se dividiu forma) novo
    // lançamento com o valor pago agora (já quitado) e reduz o
    // lançamento original pro saldo que ainda falta
    const { data: pagamentos, error: erroPagamentos } = await supabase.from('lancamentos').insert(
      formas.map((f, i) => ({
        salao_id: req.salao_id, cliente_id: lanc.cliente_id, tipo: lanc.tipo, categoria: lanc.categoria,
        descricao: lanc.descricao + (formas.length > 1 ? ' (parte do pagamento)' : ' (pagamento parcial)'),
        valor: f.valor, data: hojeStr, forma_pgto: f.forma, pago: true,
        agendamento_id: lanc.agendamento_id || null
      }))
    ).select();
    if (erroPagamentos) throw erroPagamentos;

    const { data: atualizado } = await supabase.from('lancamentos')
      .update({ valor: restante }).eq('id', lanc.id).eq('pago', false).eq('valor', lanc.valor).select().maybeSingle();

    if (!atualizado) {
      // Outra ação alterou o lançamento original entre a leitura e agora
      // — desfaz esse(s) pagamento(s) que acabou de criar, pra não
      // ficar um registro de pagamento duplicado/fantasma no Financeiro.
      await supabase.from('lancamentos').delete().in('id', pagamentos.map(p => p.id));
      return res.status(409).json({ error: 'Esse lançamento acabou de ser alterado por outra ação. Atualize a tela e tente de novo.' });
    }

    res.json({ pago_total: false, restante, pagamento: pagamentos[0], lancamento: atualizado });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Protege contra "injeção de fórmula" em CSV — se um valor começar com
// =, +, -, @ (ou tab/quebra de linha), o Excel/Sheets pode interpretar
// como fórmula assim que o arquivo é aberto, em vez de tratar como texto
// puro. Isso importa aqui porque o nome do cliente é digitado livremente
// por qualquer pessoa no link público de agendamento — sem essa
// proteção, alguém poderia digitar um nome desses de propósito, e a
// "fórmula" rodaria no computador de quem exportou o CSV depois.
function sanitizarCelulaCsv(valor) {
  var texto = String(valor == null ? '' : valor);
  if (/^[=+\-@\t\r]/.test(texto)) return "'" + texto;
  return texto;
}

app.get('/api/financeiro/fiado/exportar', auth, requirePermissao('financeiro'), async (req, res) => {
  try {
    const { data: pendentes, error } = await supabase.from('lancamentos')
      .select('cliente_id, valor, data, descricao')
      .eq('salao_id', req.salao_id).eq('tipo', 'entrada').eq('pago', false)
      .not('cliente_id', 'is', null);
    if (error) throw error;

    const idsClientes = [...new Set((pendentes || []).map(l => l.cliente_id))];
    const { data: clientesInfo } = await supabase.from('clientes')
      .select('id, nome, telefone').in('id', idsClientes.length ? idsClientes : ['-']);
    const clientesPorId = {};
    (clientesInfo || []).forEach(c => { clientesPorId[c.id] = c; });

    const porCliente = {};
    (pendentes || []).forEach(l => {
      if (!porCliente[l.cliente_id]) {
        const c = clientesPorId[l.cliente_id] || { nome: 'Cliente removido', telefone: '' };
        porCliente[l.cliente_id] = { nome: c.nome, telefone: c.telefone || '', total: 0, qtd: 0, maisAntiga: l.data };
      }
      porCliente[l.cliente_id].total += Number(l.valor);
      porCliente[l.cliente_id].qtd += 1;
      if (l.data < porCliente[l.cliente_id].maisAntiga) porCliente[l.cliente_id].maisAntiga = l.data;
    });

    const linhas = Object.values(porCliente).sort((a, b) => b.total - a.total);
    const cabecalho = 'Cliente;Telefone;Total Devido;Quantidade de Cobrancas;Pendente Desde\n';
    const corpo = linhas.map(l =>
      [sanitizarCelulaCsv(l.nome), sanitizarCelulaCsv(l.telefone), l.total.toFixed(2).replace('.', ','), l.qtd, l.maisAntiga].join(';')
    ).join('\n');

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="fiado.csv"');
    res.send('\uFEFF' + cabecalho + corpo); // BOM na frente pra acentuação abrir certo no Excel
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/financeiro/lancamentos', auth, requirePermissao('financeiro'), async (req, res) => {
  const { tipo, limit = 50, page = 1 } = req.query;
  const offset = (page - 1) * limit;
  let q = supabase.from('lancamentos').select('*', { count: 'exact' })
    .eq('salao_id', req.salao_id).order('data', { ascending: false })
    .range(offset, offset + Number(limit) - 1);
  if (tipo) q = q.eq('tipo', tipo);
  const { data, count, error } = await q;
  if (error) return res.status(500).json({ error: error.message });
  res.json({ data: data || [], total: count });
});

app.post('/api/financeiro/lancamentos', auth, requirePermissao('financeiro'), async (req, res) => {
  const { data, error } = await supabase
    .from('lancamentos').insert({ ...req.body, salao_id: req.salao_id }).select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(data);
});

// Insere vários lançamentos de uma vez (usado pela importação de dados de
// outros sistemas — ex.: histórico de vendas/despesas com milhares de
// linhas). Uma requisição só, em vez de uma por linha, e o banco recebe em
// blocos de 500 pra não estourar o tamanho de uma única inserção.
app.post('/api/financeiro/lancamentos/lote', auth, requirePermissao('financeiro'), async (req, res) => {
  const { lancamentos } = req.body;
  if (!Array.isArray(lancamentos) || !lancamentos.length) {
    return res.status(422).json({ error: 'Envie uma lista de lançamentos em "lancamentos"' });
  }
  if (lancamentos.length > 20000) {
    return res.status(422).json({ error: 'Máximo de 20.000 lançamentos por importação' });
  }

  // Normaliza cada linha primeiro (mesma transformação que ia direto pro
  // insert antes), pra calcular a chave de duplicidade sobre os valores
  // finais — evita "R$ 55,00" e "55" contarem como coisas diferentes.
  const normalizados = lancamentos.map(l => ({
    tipo: l.tipo === 'saida' ? 'saida' : 'entrada',
    categoria: l.categoria || 'Outros',
    descricao: l.descricao || '',
    valor: Number(l.valor) || 0,
    data: l.data,
    pago: l.pago !== false
  }));

  // Chave: mesma data + categoria + descrição + valor = provavelmente o
  // mesmo lançamento (protege contra importar a mesma planilha 2 vezes)
  function chaveLancamento(l) {
    return [l.tipo, normalizarTexto(l.categoria), normalizarTexto(l.descricao), l.valor, l.data].join('|');
  }

  const { data: existentes } = await supabase.from('lancamentos')
    .select('tipo, categoria, descricao, valor, data').eq('salao_id', req.salao_id);
  const chavesExistentes = new Set((existentes || []).map(chaveLancamento));
  const { paraInserir, duplicados } = separarDuplicados(normalizados, chavesExistentes, chaveLancamento);

  if (!paraInserir.length) {
    return res.status(200).json({ message: 'Nenhum lançamento novo — todos já existiam ou estavam duplicados na planilha.', total: 0, duplicados });
  }

  const TAMANHO_BLOCO = 500;
  let totalInseridos = 0;
  try {
    for (let i = 0; i < paraInserir.length; i += TAMANHO_BLOCO) {
      const bloco = paraInserir.slice(i, i + TAMANHO_BLOCO).map(l => ({ ...l, salao_id: req.salao_id }));
      const { error } = await supabase.from('lancamentos').insert(bloco);
      if (error) throw error;
      totalInseridos += bloco.length;
    }
    res.status(201).json({
      message: totalInseridos + ' lançamento(s) importado(s)' + (duplicados ? ', ' + duplicados + ' duplicado(s) ignorado(s)' : '') + '!',
      total: totalInseridos, duplicados
    });
  } catch(e) {
    res.status(500).json({ error: 'Erro ao importar em lote (parou em ' + totalInseridos + ' de ' + paraInserir.length + '): ' + e.message });
  }
});

// Marca um lançamento como pago ou não pago
app.patch('/api/financeiro/lancamentos/:id', auth, requirePermissao('financeiro'), async (req, res) => {
  const { pago, forma_pgto } = req.body;
  const updates = {};
  if (typeof pago === 'boolean') {
    updates.pago = pago;
    // Quando passa a valer como pago agora, a data também vira hoje — é a
    // data do pagamento que decide em qual mês a receita conta, não a
    // data original do atendimento/lançamento (que pode ter sido bem
    // antes, no caso de algo que ficou pendente por um tempo).
    if (pago) updates.data = new Date().toISOString().split('T')[0];
  }
  if (forma_pgto) updates.forma_pgto = forma_pgto;
  const { data, error } = await supabase
    .from('lancamentos').update(updates)
    .eq('id', req.params.id).eq('salao_id', req.salao_id)
    .select().single();
  if (error || !data) return res.status(404).json({ error: 'Lançamento não encontrado' });
  res.json(data);
});

// ═══════════════════════════════════════════════════
// ESTOQUE
// ═══════════════════════════════════════════════════
app.get('/api/estoque', auth, requirePermissao('estoque'), async (req, res) => {
  const { q } = req.query;
  let query = supabase.from('produtos').select('*')
    .eq('salao_id', req.salao_id).eq('ativo', true).order('nome');
  if (q) query = query.ilike('nome', `%${q}%`);
  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json(data || []);
});

app.get('/api/estoque/alertas', auth, requirePermissao('estoque'), async (req, res) => {
  const { data } = await supabase.from('produtos').select('id, nome, qtd_atual, qtd_minima, categoria')
    .eq('salao_id', req.salao_id).eq('ativo', true);
  const alertas = (data || []).filter(p => Number(p.qtd_atual) < Number(p.qtd_minima));
  res.json(alertas);
});

app.post('/api/estoque', auth, requirePermissao('estoque_gerenciar'), async (req, res) => {
  const { data, error } = await supabase
    .from('produtos').insert({ ...req.body, salao_id: req.salao_id }).select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(data);
});

// Importa vários produtos de uma vez (importação de outro sistema)
app.post('/api/estoque/lote', auth, requirePermissao('estoque_gerenciar'), async (req, res) => {
  const { produtos } = req.body;
  if (!Array.isArray(produtos) || !produtos.length) {
    return res.status(422).json({ error: 'Envie uma lista de produtos em "produtos"' });
  }
  if (produtos.length > 20000) return res.status(422).json({ error: 'Máximo de 20.000 registros por importação' });

  function chaveProduto(p) { return p.nome ? 'nome:' + normalizarTexto(p.nome) : null; }

  const { data: existentes } = await supabase.from('produtos')
    .select('nome').eq('salao_id', req.salao_id).eq('ativo', true);
  const chavesExistentes = new Set((existentes || []).map(chaveProduto).filter(Boolean));
  const { paraInserir, duplicados } = separarDuplicados(produtos, chavesExistentes, chaveProduto);

  if (!paraInserir.length) {
    return res.status(200).json({ message: 'Nenhum produto novo — todos já existiam ou estavam duplicados na planilha.', total: 0, duplicados });
  }

  const TAMANHO_BLOCO = 500;
  let totalInseridos = 0;
  try {
    for (let i = 0; i < paraInserir.length; i += TAMANHO_BLOCO) {
      const bloco = paraInserir.slice(i, i + TAMANHO_BLOCO).map(p => ({ ...p, salao_id: req.salao_id }));
      const { error } = await supabase.from('produtos').insert(bloco);
      if (error) throw error;
      totalInseridos += bloco.length;
    }
    res.status(201).json({
      message: totalInseridos + ' produto(s) importado(s)' + (duplicados ? ', ' + duplicados + ' duplicado(s) ignorado(s)' : '') + '!',
      total: totalInseridos, duplicados
    });
  } catch(e) {
    res.status(500).json({ error: 'Erro ao importar em lote (parou em ' + totalInseridos + ' de ' + paraInserir.length + '): ' + e.message });
  }
});

app.put('/api/estoque/:id', auth, requirePermissao('estoque_gerenciar'), async (req, res) => {
  const { data, error } = await supabase.from('produtos').update(req.body)
    .eq('id', req.params.id).eq('salao_id', req.salao_id).select().single();
  if (error || !data) return res.status(404).json({ error: 'Não encontrado' });
  res.json(data);
});

// Desativa um produto (soft delete — mantém o histórico de movimentação e
// de compras parceladas antigas que apontam pra ele)
app.delete('/api/estoque/:id', auth, requirePermissao('estoque_gerenciar'), async (req, res) => {
  await supabase.from('produtos').update({ ativo: false })
    .eq('id', req.params.id).eq('salao_id', req.salao_id);
  res.json({ message: 'Produto desativado' });
});

// Movimentar estoque (reposição manual / ajuste avulso)
app.post('/api/estoque/:id/movimentar', auth, requirePermissao('estoque_gerenciar'), async (req, res) => {
  const { tipo, quantidade, motivo } = req.body;
  const { data: prod } = await supabase.from('produtos')
    .select('qtd_atual, nome').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
  if (!prod) return res.status(404).json({ error: 'Produto não encontrado' });
  const delta = tipo === 'entrada' ? Number(quantidade) : -Number(quantidade);
  const nova  = Number(prod.qtd_atual) + delta;
  if (nova < 0) return res.status(422).json({ error: 'Estoque insuficiente. Atual: ' + prod.qtd_atual });
  const { data: estoqueOkMov } = await supabase.from('produtos')
    .update({ qtd_atual: nova }).eq('id', req.params.id).eq('qtd_atual', prod.qtd_atual).select().maybeSingle();
  if (!estoqueOkMov) {
    return res.status(409).json({ error: 'O estoque de "' + prod.nome + '" mudou nesse instante (outra movimentação concorrente) — confira e tenta de novo.' });
  }
  await supabase.from('movimentacoes_estoque').insert({
    salao_id: req.salao_id, produto_id: req.params.id,
    tipo, quantidade, motivo, usuario_id: req.user.id
  });
  res.json({ nova_quantidade: nova, produto: prod.nome });
});

// Registra CONSUMO de um produto durante um atendimento (ex.: shampoo usado
// no cliente) — desconta do estoque, mas NÃO gera receita nenhuma, só
// histórico de quem usou quanto (pedido específico: rastrear consumo por
// profissional, tipo Jairo usando shampoo nos clientes dele).
app.post('/api/estoque/:id/consumir', auth, requirePermissao('estoque'), async (req, res) => {
  const { profissional_id, quantidade, cliente_id, motivo } = req.body;
  if (!profissional_id || !quantidade || Number(quantidade) <= 0) {
    return res.status(422).json({ error: 'profissional_id e quantidade (maior que zero) são obrigatórios' });
  }
  const { data: prod } = await supabase.from('produtos')
    .select('qtd_atual, nome').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
  if (!prod) return res.status(404).json({ error: 'Produto não encontrado' });

  const nova = Number(prod.qtd_atual) - Number(quantidade);
  if (nova < 0) return res.status(422).json({ error: 'Estoque insuficiente. Atual: ' + prod.qtd_atual });

  const { data: estoqueOkConsumir } = await supabase.from('produtos')
    .update({ qtd_atual: nova }).eq('id', req.params.id).eq('qtd_atual', prod.qtd_atual).select().maybeSingle();
  if (!estoqueOkConsumir) {
    return res.status(409).json({ error: 'O estoque de "' + prod.nome + '" mudou nesse instante (outro registro concorrente) — confira e tenta de novo.' });
  }
  await supabase.from('movimentacoes_estoque').insert({
    salao_id: req.salao_id, produto_id: req.params.id, tipo: 'consumo',
    quantidade, motivo: motivo || null, profissional_id, cliente_id: cliente_id || null,
    usuario_id: req.user.id
  });
  res.json({ nova_quantidade: nova, produto: prod.nome });
});

// Registra a VENDA de um produto pro cliente (ex.: vendeu um shampoo pra
// ele levar pra casa) — desconta do estoque E gera um lançamento financeiro
// de verdade, vinculado ao cliente (entra no relatório de Fiado se marcado
// como pendente).
app.post('/api/estoque/:id/vender', auth, requirePermissao('estoque_gerenciar'), async (req, res) => {
  const { cliente_id, profissional_id, quantidade, valor, forma_pgto, pago, data, agendamento_id } = req.body;
  if (!cliente_id || !quantidade || Number(quantidade) <= 0) {
    return res.status(422).json({ error: 'cliente_id e quantidade (maior que zero) são obrigatórios' });
  }
  const { data: prod } = await supabase.from('produtos')
    .select('qtd_atual, nome, preco_venda').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
  if (!prod) return res.status(404).json({ error: 'Produto não encontrado' });

  const nova = Number(prod.qtd_atual) - Number(quantidade);
  if (nova < 0) return res.status(422).json({ error: 'Estoque insuficiente. Atual: ' + prod.qtd_atual });

  const valorFinal = (valor !== undefined && valor !== null && valor !== '')
    ? Number(valor) : Number(prod.preco_venda || 0) * Number(quantidade);
  const dataFinal = data || new Date().toISOString().split('T')[0];
  const pagoFinal = pago !== false;

  const { data: estoqueOkVender } = await supabase.from('produtos')
    .update({ qtd_atual: nova }).eq('id', req.params.id).eq('qtd_atual', prod.qtd_atual).select().maybeSingle();
  if (!estoqueOkVender) {
    return res.status(409).json({ error: 'O estoque de "' + prod.nome + '" mudou nesse instante (outra venda concorrente) — confira e tenta de novo.' });
  }

  // Se veio um agendamento_id, é uma venda feita DENTRO da comanda de um
  // atendimento que já está aberto (pedido explícito: "vender produto já
  // na comanda do cliente") — nesse caso, soma o valor no valor_total do
  // agendamento também, pra aparecer certinho no resumo daquele atendimento.
  let novoValorTotalAgendamento = null;
  if (agendamento_id) {
    const { data: ag } = await supabase.from('agendamentos')
      .select('valor_total').eq('id', agendamento_id).eq('salao_id', req.salao_id).single();
    if (ag) {
      novoValorTotalAgendamento = Number(ag.valor_total || 0) + valorFinal;
      await supabase.from('agendamentos').update({ valor_total: novoValorTotalAgendamento }).eq('id', agendamento_id);
    }
  }

  const { data: lancamento } = await supabase.from('lancamentos').insert({
    salao_id: req.salao_id, cliente_id, agendamento_id: agendamento_id || null, tipo: 'entrada', categoria: 'Produto',
    descricao: 'Venda: ' + prod.nome + ' (' + quantidade + 'x)',
    valor: valorFinal, data: dataFinal, forma_pgto, pago: pagoFinal
  }).select().single();

  // Comissão sobre venda de produto — usa a % específica de produto do
  // profissional (comissao_produto_pct), separada da % de serviço. Sem
  // profissional vinculado, ou sem essa % configurada, não gera comissão
  // nenhuma (não força custo em cima de venda de balcão sem ninguém envolvido).
  let comissaoProdutoValor = 0;
  if (profissional_id) {
    const { data: profVendedor } = await supabase.from('profissionais')
      .select('comissao_produto_pct').eq('id', profissional_id).eq('salao_id', req.salao_id).single();
    const pctProduto = Number(profVendedor?.comissao_produto_pct) || 0;
    comissaoProdutoValor = Number((valorFinal * (pctProduto / 100)).toFixed(2));
  }

  await supabase.from('movimentacoes_estoque').insert({
    salao_id: req.salao_id, produto_id: req.params.id, tipo: 'venda',
    quantidade, valor: valorFinal, cliente_id, profissional_id: profissional_id || null,
    usuario_id: req.user.id, lancamento_id: lancamento ? lancamento.id : null,
    comissao_valor: comissaoProdutoValor
  });

  res.json({
    nova_quantidade: nova, produto: prod.nome, valor: valorFinal,
    lancamento_id: lancamento ? lancamento.id : null,
    novo_valor_total_agendamento: novoValorTotalAgendamento,
    comissao_produto: comissaoProdutoValor
  });
});

// Histórico de movimentação de estoque — quem deu baixa em quê e quando.
// Filtros opcionais: produto_id, profissional_id, tipo, data_inicio, data_fim.
app.get('/api/estoque/movimentacoes', auth, requirePermissao('estoque'), async (req, res) => {
  const { produto_id, profissional_id, tipo, data_inicio, data_fim, limit = 100 } = req.query;
  try {
    let q = supabase.from('movimentacoes_estoque').select('*')
      .eq('salao_id', req.salao_id).order('created_at', { ascending: false }).limit(Number(limit));
    if (produto_id) q = q.eq('produto_id', produto_id);
    if (profissional_id) q = q.eq('profissional_id', profissional_id);
    if (tipo) q = q.eq('tipo', tipo);
    if (data_inicio) q = q.gte('created_at', data_inicio);
    if (data_fim) q = q.lte('created_at', data_fim + 'T23:59:59');
    const { data: movs, error } = await q;
    if (error) throw error;
    if (!movs || !movs.length) return res.json([]);

    // Busca os nomes de produto/profissional/cliente/usuário separado (evita
    // depender de relacionamento embutido do Supabase, que já deu problema
    // antes com "mais de um relacionamento" quando há FK múltipla)
    const idsProdutos = [...new Set(movs.map(m => m.produto_id).filter(Boolean))];
    const idsProfissionais = [...new Set(movs.map(m => m.profissional_id).filter(Boolean))];
    const idsClientes = [...new Set(movs.map(m => m.cliente_id).filter(Boolean))];
    const idsUsuarios = [...new Set(movs.map(m => m.usuario_id).filter(Boolean))];

    const [produtosInfo, profissionaisInfo, clientesInfo, usuariosInfo] = await Promise.all([
      idsProdutos.length ? supabase.from('produtos').select('id, nome').in('id', idsProdutos) : { data: [] },
      idsProfissionais.length ? supabase.from('profissionais').select('id, nome').in('id', idsProfissionais) : { data: [] },
      idsClientes.length ? supabase.from('clientes').select('id, nome').in('id', idsClientes) : { data: [] },
      idsUsuarios.length ? supabase.from('usuarios').select('id, nome').in('id', idsUsuarios) : { data: [] },
    ]);
    const nomePorId = (lista) => { const m = {}; (lista.data || []).forEach(x => { m[x.id] = x.nome; }); return m; };
    const produtoNome = nomePorId(produtosInfo), profNome = nomePorId(profissionaisInfo),
          cliNome = nomePorId(clientesInfo), userNome = nomePorId(usuariosInfo);

    res.json(movs.map(m => ({
      ...m,
      produto_nome: produtoNome[m.produto_id] || '—',
      profissional_nome: profNome[m.profissional_id] || null,
      cliente_nome: cliNome[m.cliente_id] || null,
      usuario_nome: userNome[m.usuario_id] || null
    })));
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ═══════════════════════════════════════════════════
// COMISSÕES
// ═══════════════════════════════════════════════════

// Histórico de comissões já pagas — diferente da rota abaixo (que só olha
// UM período por vez), aqui lista TODOS os pagamentos já feitos, mais
// recente primeiro. Aceita filtro opcional por profissional.
// Lista detalhada de cada atendimento concluído num período — cliente,
// serviço, valor, forma de pagamento, comissão. Diferente do "Histórico
// de Pagamentos" (que só mostra o TOTAL já fechado por período), aqui é
// item por item, pra conferir/auditar exatamente o que cada profissional
// fez, não só o resultado somado.
app.get('/api/relatorios/atendimentos', auth, requirePermissao('comissoes'), async (req, res) => {
  const { profissional_id, data_inicio, data_fim } = req.query;
  if (!data_inicio || !data_fim) return res.status(422).json({ error: 'Informe data_inicio e data_fim' });

  try {
    let query = supabase.from('agendamentos')
      .select('id, data_hora, valor_total, forma_pgto, caixinha_liquida, clientes(nome), profissionais(nome), agendamento_servicos(preco, comissao_valor, pago_via_pacote, servicos(nome))')
      .eq('salao_id', req.salao_id).eq('status', 'concluido')
      .gte('data_hora', data_inicio + 'T03:00:00+00:00').lte('data_hora', adicionarDia(data_fim) + 'T02:59:59+00:00')
      .order('data_hora', { ascending: false });
    if (profissional_id) query = query.eq('profissional_id', profissional_id);

    const { data, error } = await query;
    if (error) throw error;

    const lista = (data || []).map(ag => {
      const servicosNomes = (ag.agendamento_servicos || []).map(s => s.servicos?.nome).filter(Boolean).join(', ');
      const comissaoServicos = (ag.agendamento_servicos || []).reduce((s, sv) => s + Number(sv.comissao_valor || 0), 0);
      const teveServicoViaPacote = (ag.agendamento_servicos || []).some(s => s.pago_via_pacote);
      return {
        id: ag.id, data_hora: ag.data_hora,
        cliente_nome: ag.clientes?.nome || 'Cliente', profissional_nome: ag.profissionais?.nome || '—',
        servicos: servicosNomes || '—', valor_total: Number(ag.valor_total || 0),
        forma_pgto: ag.forma_pgto || '—', comissao: comissaoServicos,
        caixinha: Number(ag.caixinha_liquida || 0), pago_via_pacote: teveServicoViaPacote
      };
    });

    const totais = {
      total_atendimentos: lista.length,
      total_faturado: lista.reduce((s, a) => s + a.valor_total, 0),
      total_comissao: lista.reduce((s, a) => s + a.comissao, 0),
      total_caixinhas: lista.reduce((s, a) => s + a.caixinha, 0)
    };

    res.json({ atendimentos: lista, totais });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Comissões que ficaram de fora de um fechamento por causa de fiado ainda
// pendente na hora — mostra aqui pra NUNCA ficarem esquecidas. Assim que o
// cliente pagar o fiado, aparece marcado como "já pode liberar".
app.get('/api/comissoes/represadas', auth, requirePermissao('comissoes'), async (req, res) => {
  try {
    const { data: fechamentosComExclusao } = await supabase.from('fechamentos_comissao')
      .select('id, profissional_id, periodo_inicio, periodo_fim, atendimentos_fiado_excluidos, profissionais(nome)')
      .eq('salao_id', req.salao_id).eq('status', 'pago')
      .not('atendimentos_fiado_excluidos', 'eq', '[]');

    // Junta os ids de TODOS os fechamentos numa lista só, pra buscar os
    // agendamentos numa única consulta — antes fazia uma consulta POR
    // fechamento, o que ficava lento com muitos fechamentos acumulados.
    const todosOsIds = [];
    (fechamentosComExclusao || []).forEach(f => {
      (f.atendimentos_fiado_excluidos || []).forEach(id => todosOsIds.push(id));
    });

    const linhas = [];
    if (todosOsIds.length) {
      const { data: agendamentos } = await supabase.from('agendamentos')
        .select('id, data_hora, clientes(nome), agendamento_servicos(comissao_valor), lancamentos(pago)')
        .in('id', todosOsIds);
      const agendamentoPorId = {};
      (agendamentos || []).forEach(ag => { agendamentoPorId[ag.id] = ag; });

      for (const f of (fechamentosComExclusao || [])) {
        for (const idExcluido of (f.atendimentos_fiado_excluidos || [])) {
          const ag = agendamentoPorId[idExcluido];
          if (!ag) continue;
          const comissao = (ag.agendamento_servicos || []).reduce((s, sv) => s + Number(sv.comissao_valor || 0), 0);
          const aindaPendente = (ag.lancamentos || []).some(l => l.pago === false);
          linhas.push({
            agendamento_id: ag.id, fechamento_id: f.id,
            profissional_id: f.profissional_id, profissional_nome: f.profissionais?.nome || '—',
            cliente_nome: ag.clientes?.nome || 'Cliente', data_hora: ag.data_hora,
            comissao, ja_pode_liberar: !aindaPendente
          });
        }
      }
    }

    res.json(linhas);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Libera uma comissão represada — só funciona se o fiado daquele
// atendimento específico já tiver sido pago pelo cliente. Cria um
// pagamento avulso (não um fechamento novo, pra não reabrir todo aquele
// período antigo) e tira esse atendimento da lista de exclusão.
app.post('/api/comissoes/represadas/:agendamentoId/liberar', auth, async (req, res) => {
  if (!(await podeFecharComissao(req.user))) {
    return res.status(403).json({ error: 'Você não tem permissão para liberar comissões' });
  }
  try {
    const { data: ag } = await supabase.from('agendamentos')
      .select('id, agendamento_servicos(comissao_valor), lancamentos(pago)')
      .eq('id', req.params.agendamentoId).eq('salao_id', req.salao_id).single();
    if (!ag) return res.status(404).json({ error: 'Atendimento não encontrado' });

    const aindaPendente = (ag.lancamentos || []).some(l => l.pago === false);
    if (aindaPendente) return res.status(422).json({ error: 'O cliente ainda não pagou esse fiado — não dá pra liberar essa comissão ainda' });

    const { data: fechamento } = await supabase.from('fechamentos_comissao')
      .select('id, atendimentos_fiado_excluidos')
      .eq('salao_id', req.salao_id).contains('atendimentos_fiado_excluidos', [req.params.agendamentoId]).single();
    if (!fechamento) return res.status(404).json({ error: 'Não achei o fechamento original desse atendimento' });

    const novaLista = (fechamento.atendimentos_fiado_excluidos || []).filter(id => id !== req.params.agendamentoId);
    await supabase.from('fechamentos_comissao').update({ atendimentos_fiado_excluidos: novaLista }).eq('id', fechamento.id);

    const comissao = (ag.agendamento_servicos || []).reduce((s, sv) => s + Number(sv.comissao_valor || 0), 0);
    console.error('[AUDITORIA] Comissão represada liberada — atendimento ' + req.params.agendamentoId + ', valor ' + comissao.toFixed(2) + ', por ' + (req.user.nome || req.user.id));

    res.json({ liberado: true, valor: comissao });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/comissoes/historico', auth, requirePermissao('comissoes'), async (req, res) => {
  try {
    let query = supabase.from('fechamentos_comissao')
      .select('id, profissional_id, periodo_inicio, periodo_fim, total_comissao, total_bruto, total_servicos, total_caixinhas, total_comissao_produtos, valor_parcelas_descontado, pago_em')
      .eq('salao_id', req.salao_id).eq('status', 'pago').order('pago_em', { ascending: false });
    if (req.query.profissional_id) query = query.eq('profissional_id', req.query.profissional_id);

    const { data, error } = await query;
    if (error) throw error;

    const { data: profissionais } = await supabase.from('profissionais')
      .select('id, nome, cor_agenda').eq('salao_id', req.salao_id);
    const nomePorId = {};
    (profissionais || []).forEach(p => { nomePorId[p.id] = { nome: p.nome, cor: p.cor_agenda }; });

    const lista = (data || []).map(f => ({
      ...f,
      profissional_nome: nomePorId[f.profissional_id]?.nome || 'Profissional removido',
      profissional_cor: nomePorId[f.profissional_id]?.cor || '#9A5B3F'
    }));

    const total_geral_pago = lista.reduce((s, f) => s + Number(f.total_comissao || 0), 0);
    res.json({ historico: lista, total_geral_pago, total_pagamentos: lista.length });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/comissoes', auth, requirePermissao('comissoes'), async (req, res) => {
  let { data: profissionais } = await supabase.from('profissionais')
    .select('id, nome, comissao_pct, cor_agenda').eq('salao_id', req.salao_id).eq('ativo', true);
  if (!profissionais) return res.json([]);

  // Funcionário vinculado a um profissional só enxerga a própria comissão
  const filtroObrigatorio = profissionalFiltroDoUsuario(req.user);
  if (filtroObrigatorio) {
    profissionais = profissionais.filter(p => p.id === filtroObrigatorio);
  }

  // Aceita um período customizado (?data_inicio=X&data_fim=Y — pra fechar
  // semanal, quinzenal, ou qualquer intervalo) OU o navegador por mês
  // inteiro (?mes=2026-06, comportamento de antes). Sem nenhum dos dois,
  // usa o mês atual como padrão.
  let ini, fim;
  if (req.query.data_inicio && req.query.data_fim) {
    ini = req.query.data_inicio;
    fim = req.query.data_fim;
  } else {
    let ano, mesNum;
    if (req.query.mes && /^\d{4}-\d{2}$/.test(req.query.mes)) {
      [ano, mesNum] = req.query.mes.split('-').map(Number);
    } else {
      const now = new Date();
      ano = now.getFullYear();
      mesNum = now.getMonth() + 1;
    }
    ini = `${ano}-${String(mesNum).padStart(2,'0')}-01`;
    fim = new Date(ano, mesNum, 0).toISOString().split('T')[0];
  }

  const resultado = await Promise.all(profissionais.map(async p => {
    // As duas primeiras consultas não dependem uma da outra — roda junto
    // em vez de esperar uma terminar pra começar a próxima.
    const [{ data: fechamento }, { data: comprasDoProfissional }] = await Promise.all([
      // Verifica se ESSE PERÍODO EXATO já foi fechado/pago (início E fim
      // precisam bater — só o início não basta, senão "mês inteiro" que
      // começa no mesmo dia 1 de uma "semana" já paga seria confundido com
      // ela, escondendo o resto do mês que ainda está pendente)
      supabase.from('fechamentos_comissao')
        .select('id, status, pago_em, total_comissao, total_bruto, total_servicos')
        .eq('salao_id', req.salao_id)
        .eq('profissional_id', p.id).eq('periodo_inicio', ini).eq('periodo_fim', fim).maybeSingle(),
      // Soma as parcelas de compras parceladas ainda pendentes desse profissional
      // (ex: produto que ele comprou parcelado) — pra ficar visível na hora de
      // fechar a comissão que existe um desconto a combinar.
      supabase.from('compras_profissional')
        .select('parcelas_compra_profissional(valor, status)')
        .eq('salao_id', req.salao_id).eq('profissional_id', p.id)
    ]);
    const compras_pendentes_total = (comprasDoProfissional || []).reduce((soma, compra) => {
      const pendentesDaCompra = (compra.parcelas_compra_profissional || [])
        .filter(parcela => parcela.status === 'pendente')
        .reduce((s, parcela) => s + Number(parcela.valor || 0), 0);
      return soma + pendentesDaCompra;
    }, 0);

    // Se já está pago, mostra zerado (já foi quitado, não soma de novo) —
    // e nem precisa rodar as outras 4 consultas abaixo nesse caso
    if (fechamento && fechamento.status === 'pago') {
      return { ...p, total_servicos: 0, total_bruto: 0, total_comissao: 0, total_comissao_produtos: 0, total_caixinhas: 0, total_comissao_fiado_pendente: 0, fechamento, compras_pendentes_total };
    }

    // As 4 consultas daqui pra baixo também não dependem uma da outra —
    // mesma ideia, roda tudo junto em vez de uma fila sequencial
    const [
      { data: svcsBrutos }, periodosPagos, { data: agsComCaixinhaBrutos }, { data: vendasProdutoBrutas }
    ] = await Promise.all([
      // Calcula normalmente a partir dos agendamentos concluídos — já traz
      // os lançamentos ligados a cada um, pra saber quais ainda estão como
      // fiado pendente (usado no aviso de "fechar comissão com fiado em aberto")
      supabase.from('agendamento_servicos')
        .select('preco, comissao_valor, agendamentos!inner(id, data_hora, status, profissional_id, lancamentos(pago))')
        .eq('agendamentos.profissional_id', p.id)
        .eq('agendamentos.status', 'concluido')
        .gte('agendamentos.data_hora', ini + 'T03:00:00+00:00')
        .lte('agendamentos.data_hora', adicionarDia(fim) + 'T02:59:59+00:00'),
      // Mesma proteção contra período sobreposto que existe no fechamento de
      // verdade — pra tela de visualização já mostrar o valor certo, sem
      // contar de novo o que já foi pago num período anterior que se cruza
      periodosJaPagos(req.salao_id, p.id),
      // Caixinhas (gorjetas) desse profissional no período — somadas à parte,
      // porque são 100% dele, não fazem parte do cálculo normal de comissão
      // (que é uma % do serviço). Fica separado no fechamento de propósito,
      // pra ficar claro pro dono e pro profissional quanto foi cada coisa.
      supabase.from('agendamentos')
        .select('id, data_hora, caixinha_liquida')
        .eq('profissional_id', p.id).eq('status', 'concluido').eq('salao_id', req.salao_id)
        .gte('data_hora', ini + 'T03:00:00+00:00').lte('data_hora', adicionarDia(fim) + 'T02:59:59+00:00'),
      // Comissão de venda de produto — soma à parte pra mostrar transparente
      // pro dono e pro profissional (ex.: "R$X foi de serviço, R$Y foi de
      // produto vendido"), mas entra junto no total_comissao final a pagar.
      supabase.from('movimentacoes_estoque')
        .select('created_at, comissao_valor')
        .eq('profissional_id', p.id).eq('tipo', 'venda').eq('salao_id', req.salao_id)
        .gte('created_at', ini + 'T03:00:00+00:00').lte('created_at', adicionarDia(fim) + 'T02:59:59+00:00')
    ]);

    const svcs = (svcsBrutos || []).filter(sv => !servicoJaPago(sv.agendamentos.data_hora, sv.agendamentos.id, periodosPagos));
    const total_bruto    = (svcs || []).reduce((s, sv) => s + Number(sv.preco || 0), 0);
    const total_comissao = (svcs || []).reduce((s, sv) => s + Number(sv.comissao_valor || 0), 0);

    // Quanto dessa comissão vem de atendimento que o CLIENTE ainda não
    // pagou (fiado em aberto) — a comissão já conta a partir da conclusão
    // do atendimento, não de quando o cliente efetivamente paga, então é
    // importante deixar visível antes de fechar/pagar comissão em cima de
    // dinheiro que ainda não entrou no caixa do salão.
    const total_comissao_fiado_pendente = svcs.reduce((s, sv) => {
      const lancamentosDesseAg = sv.agendamentos.lancamentos || [];
      const temFiadoPendente = lancamentosDesseAg.length > 0 && lancamentosDesseAg.some(l => l.pago === false);
      return temFiadoPendente ? s + Number(sv.comissao_valor || 0) : s;
    }, 0);

    const agsComCaixinha = (agsComCaixinhaBrutos || []).filter(a => !servicoJaPago(a.data_hora, a.id, periodosPagos));
    const total_caixinhas = (agsComCaixinha || []).reduce((s, a) => s + Number(a.caixinha_liquida || 0), 0);

    const vendasProduto = (vendasProdutoBrutas || []).filter(v => !servicoJaPago(v.created_at, null, periodosPagos));
    const total_comissao_produtos = vendasProduto.reduce((s, v) => s + Number(v.comissao_valor || 0), 0);

    return { ...p, total_servicos: svcs?.length || 0, total_bruto, total_comissao: total_comissao + total_comissao_produtos, total_comissao_produtos, total_caixinhas, total_comissao_fiado_pendente, fechamento, compras_pendentes_total };
  }));
  res.json(resultado);
});

// Verifica se o usuário pode fechar/reabrir comissões — admin sempre pode;
// usuário custom só pode se tiver a permissão extra 'fechar_comissao' marcada
// (é uma ação sensível de dinheiro, separada da simples permissão de ver 'comissoes').
async function podeFecharComissao(user) {
  if (user.perfil === 'admin') return true;
  const { data: perm } = await supabase.from('usuario_permissoes')
    .select('permissoes').eq('usuario_id', user.id).maybeSingle();
  const permissoes = (perm && perm.permissoes) || [];
  return permissoes.includes('fechar_comissao');
}

// Protege contra pagar a mesma comissão duas vezes quando os períodos se
// sobrepõem — por exemplo: fecha a "Semana atual" (dia 1 a 7), e depois
// sem perceber fecha o "Mês atual" (dia 1 a 31), que inclui aquela mesma
// semana. Sem essa checagem, os serviços da semana já paga entrariam de
// novo no cálculo do mês, duplicando o valor pago ao profissional.
async function periodosJaPagos(salaoId, profissionalId) {
  const { data } = await supabase.from('fechamentos_comissao')
    .select('periodo_inicio, periodo_fim, atendimentos_fiado_excluidos')
    .eq('salao_id', salaoId).eq('profissional_id', profissionalId).eq('status', 'pago');
  return data || [];
}

// Um atendimento é considerado "já contado" se a data dele cai dentro de
// um período já fechado — EXCETO se esse atendimento especificamente foi
// deixado de fora daquele fechamento por conta de fiado ainda pendente
// (marcado em atendimentos_fiado_excluidos). Isso é o que permite: fechar
// a comissão do período SEM incluir o fiado, e mais tarde, quando o
// cliente pagar, ainda conseguir achar e pagar exatamente essa parte —
// sem nunca contar a mesma comissão duas vezes nem perder ela de vista.
function servicoJaPago(dataHoraISO, agendamentoId, periodosPagos) {
  // Converte pra data de Brasília (UTC-3) — os períodos fechados são datas
  // BRT, e atendimentos depois das 21h já caem no dia seguinte em UTC.
  const dataSimples = new Date(Date.parse(dataHoraISO) - 3 * 3600 * 1000).toISOString().slice(0, 10);
  return periodosPagos.some(p => {
    if (dataSimples < p.periodo_inicio || dataSimples > p.periodo_fim) return false;
    const excluidos = p.atendimentos_fiado_excluidos || [];
    return !excluidos.includes(agendamentoId);
  });
}

app.post('/api/comissoes/fechar', auth, async (req, res) => {
  const { profissional_id, periodo_inicio, periodo_fim, descontar_parcelas, excluir_fiado_pendente } = req.body;

  if (!(await podeFecharComissao(req.user))) {
    return res.status(403).json({ error: 'Você não tem permissão para fechar comissões' });
  }

  const now = new Date();
  const ini = periodo_inicio || `${now.getFullYear()}-${String(now.getMonth()+1).padStart(2,'0')}-01`;
  const fim = periodo_fim    || new Date(now.getFullYear(), now.getMonth()+1, 0).toISOString().split('T')[0];

  try {
    // Calcula os totais reais a partir dos agendamentos concluídos do período
    // (não confia em valor mandado pelo frontend — sempre recalcula no servidor)
    const { data: svcsBrutos } = await supabase.from('agendamento_servicos')
      .select('preco, comissao_valor, agendamentos!inner(id, data_hora, status, profissional_id, lancamentos(pago))')
      .eq('agendamentos.profissional_id', profissional_id)
      .eq('agendamentos.status', 'concluido')
      .gte('agendamentos.data_hora', ini + 'T03:00:00+00:00')
      .lte('agendamentos.data_hora', adicionarDia(fim) + 'T02:59:59+00:00');

    // Tira do cálculo qualquer serviço cuja data já caiu num período
    // ANTERIOR que já foi pago — evita pagar a mesma comissão duas vezes
    // quando alguém fecha períodos que se sobrepõem (ex.: fechou a semana,
    // depois fecha o mês inteiro por cima)
    const periodosPagos = await periodosJaPagos(req.salao_id, profissional_id);
    let svcs = (svcsBrutos || []).filter(sv => !servicoJaPago(sv.agendamentos.data_hora, sv.agendamentos.id, periodosPagos));

    // Se pediu pra excluir a comissão de fiado ainda pendente desse
    // fechamento, separa esses atendimentos ANTES de somar — eles ficam
    // de fora do valor pago agora, mas marcados no fechamento (veja
    // abaixo) pra continuar aparecendo como "a pagar" depois, quando o
    // cliente finalmente pagar. Nunca somem, nunca são pagos duas vezes.
    let atendimentosFiadoExcluidos = [];
    if (excluir_fiado_pendente) {
      const comFiadoPendente = svcs.filter(sv => {
        const lancamentosDesseAg = sv.agendamentos.lancamentos || [];
        return lancamentosDesseAg.length > 0 && lancamentosDesseAg.some(l => l.pago === false);
      });
      atendimentosFiadoExcluidos = [...new Set(comFiadoPendente.map(sv => sv.agendamentos.id))];
      svcs = svcs.filter(sv => !atendimentosFiadoExcluidos.includes(sv.agendamentos.id));
    }

    const total_servicos = svcs?.length || 0;
    const total_bruto     = (svcs || []).reduce((s, sv) => s + Number(sv.preco || 0), 0);
    const total_comissao_servicos = (svcs || []).reduce((s, sv) => s + Number(sv.comissao_valor || 0), 0);

    // Caixinhas (gorjetas) do período entram no valor pago também — são
    // 100% do profissional, então na hora de fechar/pagar precisam somar
    // junto com a comissão normal dos serviços. Mesma proteção contra
    // sobreposição de período aplicada aqui também.
    const { data: agsComCaixintaBrutos } = await supabase.from('agendamentos')
      .select('id, data_hora, caixinha_liquida')
      .eq('profissional_id', profissional_id).eq('status', 'concluido').eq('salao_id', req.salao_id)
      .gte('data_hora', ini + 'T03:00:00+00:00').lte('data_hora', adicionarDia(fim) + 'T02:59:59+00:00');
    const agsComCaixinha = (agsComCaixintaBrutos || []).filter(a => !servicoJaPago(a.data_hora, a.id, periodosPagos));
    const total_caixinhas = (agsComCaixinha || []).reduce((s, a) => s + Number(a.caixinha_liquida || 0), 0);

    // Comissão de venda de produto do período — mesma proteção contra
    // período sobreposto que os serviços já têm.
    const { data: vendasProdutoBrutas } = await supabase.from('movimentacoes_estoque')
      .select('created_at, comissao_valor')
      .eq('profissional_id', profissional_id).eq('tipo', 'venda').eq('salao_id', req.salao_id)
      .gte('created_at', ini + 'T03:00:00+00:00').lte('created_at', adicionarDia(fim) + 'T02:59:59+00:00');
    const vendasProduto = (vendasProdutoBrutas || []).filter(v => !servicoJaPago(v.created_at, null, periodosPagos));
    const total_comissao_produtos = vendasProduto.reduce((s, v) => s + Number(v.comissao_valor || 0), 0);

    const total_comissao = total_comissao_servicos + total_caixinhas + total_comissao_produtos;

    // Só bloqueia se realmente não sobrou NADA pra fechar — nem serviço,
    // nem produto, nem sequer algo excluído por fiado. Esse último caso é
    // importante: se o período TODO for fiado e a pessoa escolheu excluir,
    // não é "nada pra fechar" — é "tudo represado", e precisa continuar
    // até criar o fechamento (com R$0 pago agora), senão a exclusão nunca
    // fica registrada e esses atendimentos somem de "Comissões Represadas".
    if (total_servicos === 0 && total_comissao_produtos === 0 && total_caixinhas === 0 && atendimentosFiadoExcluidos.length === 0) {
      return res.status(400).json({ error: 'Nenhum serviço ou venda novo pra fechar neste período (pode já ter sido pago num fechamento anterior que se sobrepõe a essas datas).' });
    }

    // Desconto opcional das parcelas pendentes (compras parceladas que o
    // profissional fez) — só acontece se explicitamente pedido no fechamento.
    // Marca as parcelas descontadas como pagas, já que o valor delas saiu
    // de dentro da própria comissão nesse momento.
    let valor_parcelas_descontado = 0;
    let parcelas_quitadas = [];
    if (descontar_parcelas) {
      const { data: parcelasPendentes } = await supabase.from('parcelas_compra_profissional')
        .select('id, valor, compras_profissional!inner(profissional_id, salao_id)')
        .eq('compras_profissional.profissional_id', profissional_id)
        .eq('compras_profissional.salao_id', req.salao_id)
        .eq('status', 'pendente');

      if (parcelasPendentes && parcelasPendentes.length) {
        valor_parcelas_descontado = parcelasPendentes.reduce((s, p) => s + Number(p.valor || 0), 0);
        parcelas_quitadas = parcelasPendentes.map(p => p.id);
        for (const parcela of parcelasPendentes) {
          await supabase.from('parcelas_compra_profissional')
            .update({ status: 'pago', pago_em: new Date() }).eq('id', parcela.id);
        }
      }
    }
    // Nunca deixa o valor pago ficar negativo — se as parcelas forem
    // maiores que a comissão do período, o excedente fica pra descontar
    // no próximo fechamento (as parcelas já foram marcadas como pagas
    // aqui, então não some — só o VALOR PAGO nesse fechamento não fica
    // negativo).
    const total_comissao_bruta = total_comissao;
    const total_comissao_final = Math.max(0, total_comissao - valor_parcelas_descontado);

    // Verifica se já existe fechamento pra ESSE PERÍODO EXATO (início E fim
    // precisam bater — mesma correção da tela de visualização)
    const { data: existing } = await supabase.from('fechamentos_comissao')
      .select('id, status').eq('salao_id', req.salao_id)
      .eq('profissional_id', profissional_id).eq('periodo_inicio', ini).eq('periodo_fim', fim).maybeSingle();

    if (existing && existing.status === 'pago') {
      return res.status(409).json({ error: 'Este período já foi fechado e pago anteriormente.' });
    }

    let data, error;
    if (existing) {
      // Atualiza o existente
      ({ data, error } = await supabase.from('fechamentos_comissao')
        .update({
          total_comissao: total_comissao_final, total_bruto, total_servicos, total_caixinhas,
          total_comissao_produtos, valor_parcelas_descontado, status: 'pago', pago_em: new Date(), periodo_fim: fim,
          atendimentos_fiado_excluidos: atendimentosFiadoExcluidos
        })
        .eq('id', existing.id).select().single());
    } else {
      // Insere novo
      ({ data, error } = await supabase.from('fechamentos_comissao')
        .insert({
          salao_id: req.salao_id, profissional_id, periodo_inicio: ini, periodo_fim: fim,
          total_comissao: total_comissao_final, total_bruto, total_servicos, total_caixinhas,
          total_comissao_produtos, valor_parcelas_descontado, status: 'pago', pago_em: new Date(),
          atendimentos_fiado_excluidos: atendimentosFiadoExcluidos
        })
        .select().single());
    }
    if (error) throw error;

    // Notificação por e-mail pro profissional — best-effort. A função nunca
    // rejeita a Promise (sempre resolve com {enviado,motivo}), então checa
    // o resultado explicitamente em vez de um .catch() sozinho.
    const { data: profInfo } = await supabase.from('profissionais')
      .select('nome, email').eq('id', profissional_id).single();
    if (profInfo && profInfo.email) {
      notificarProfissionalComissaoFechada(profInfo.email, profInfo.nome, total_comissao_final, ini, fim)
        .then(r => {
          if (!r.enviado) console.error('Notificação de comissão fechada NÃO enviada pro profissional ' + profInfo.email + ': ' + r.motivo);
        }).catch(e => console.error('Erro inesperado ao notificar profissional (comissão):', e.message));
    }

    res.json({ ...data, total_comissao_bruta, total_comissao_produtos, valor_parcelas_descontado, parcelas_quitadas: parcelas_quitadas.length });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// Reabre um fechamento de comissão pago por engano (volta a calcular normalmente)
app.delete('/api/comissoes/fechamento/:id', auth, async (req, res) => {
  if (!(await podeFecharComissao(req.user))) {
    return res.status(403).json({ error: 'Você não tem permissão para reabrir fechamentos de comissão' });
  }
  try {
    const { error } = await supabase.from('fechamentos_comissao')
      .delete().eq('id', req.params.id).eq('salao_id', req.salao_id);
    if (error) throw error;
    res.json({ message: 'Fechamento removido, comissão volta a ser calculada normalmente.' });
  } catch(e) {
    res.status(500).json({ error: e.message });
  }
});

// ═══════════════════════════════════════════════════
// SALÃO
// ═══════════════════════════════════════════════════
// Criar usuário recepcionista / profissional
app.post('/api/usuarios', auth, async (req, res) => {
  // Só admin pode criar usuários
  if (req.user.perfil !== 'admin') return res.status(403).json({ error: 'Acesso negado' });
  const { nome, cargo, senha, perfil, permissoes, profissional_id } = req.body;
  const email = normalizarEmail(req.body.email);
  if (!nome || !email || !senha) return res.status(422).json({ error: 'Nome, email e senha obrigatórios' });
  if (String(senha).length < 6) return res.status(422).json({ error: 'Senha deve ter pelo menos 6 caracteres' });
  if (!emailValido(email)) return res.status(422).json({ error: 'Informe um e-mail válido' });

  const perfil_final = perfil === 'admin' ? 'admin' : 'custom';
  let permissoes_final = perfil_final === 'admin'
    ? ['dashboard','agenda','clientes','financeiro','estoque','comissoes','profissionais','servicos','pacotes','config']
    : (permissoes || ['dashboard','agenda','clientes','estoque','comissoes']);
  // Mesma garantia da rota de editar permissões: "gerenciar estoque" sem
  // o acesso básico de "estoque" deixaria a pessoa sem conseguir nem
  // abrir a tela pra usar o que foi liberado.
  if (permissoes_final.includes('estoque_gerenciar') && !permissoes_final.includes('estoque')) {
    permissoes_final = [...permissoes_final, 'estoque'];
  }

  try {
    const { data: existe } = await supabase.from('usuarios').select('id').eq('email', email).single();
    if (existe) return res.status(409).json({ error: 'Email já cadastrado' });

    // Se veio profissional_id, valida que pertence a este salão
    let profissional_id_final = null;
    if (profissional_id) {
      const { data: prof } = await supabase.from('profissionais')
        .select('id, email').eq('id', profissional_id).eq('salao_id', req.salao_id).single();
      if (!prof) return res.status(422).json({ error: 'Profissional inválido para este salão' });
      profissional_id_final = prof.id;

      // Preenche automaticamente o e-mail do profissional com o e-mail de
      // login, se ele ainda não tiver um e-mail próprio — evita a confusão
      // de "vinculei o usuário mas o profissional continua sem e-mail" (são
      // dois campos separados: o de login e o de notificação).
      if (!prof.email) {
        await supabase.from('profissionais').update({ email }).eq('id', prof.id);
      }
    }

    const senha_hash = await bcrypt.hash(senha, 12);
    const codigoVerificacao = gerarCodigoVerificacao();
    const { data, error } = await supabase.from('usuarios')
      .insert({
        salao_id: req.salao_id, nome, cargo: cargo || null, email, senha_hash, perfil: perfil_final,
        profissional_id: profissional_id_final, email_verificado: false,
        codigo_verificacao: codigoVerificacao, codigo_verificacao_expira: expiracaoCodigoVerificacao()
      })
      .select('id, nome, cargo, email, perfil, profissional_id, email_verificado').single();
    if (error) throw error;

    // Espera o resultado real do envio, pra devolver pro admin se deu certo ou não
    const resultadoEmail = await enviarCodigoVerificacao(email, nome, codigoVerificacao)
      .catch(e => ({ enviado: false, motivo: e.message }));

    // Salva permissões customizadas
    try {
      await supabase.from('usuario_permissoes').upsert({
        usuario_id: data.id, salao_id: req.salao_id, permissoes: permissoes_final
      }, { onConflict: 'usuario_id' });
    } catch(permErr) { console.log('Permissoes nao salvas:', permErr.message); }

    res.status(201).json({
      ...data, permissoes: permissoes_final,
      email_enviado: resultadoEmail.enviado,
      email_motivo_falha: resultadoEmail.enviado ? null : resultadoEmail.motivo
    });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Listar usuários do salão
// Dono do salão entrando como um funcionário do próprio salão (diferente
// do "entrar como" do super admin, que atravessa salões diferentes — esse
// aqui é sempre dentro do mesmo salão, pra ver exatamente o que aquele
// funcionário vê e ajudar a resolver algo na prática).
app.post('/api/usuarios/:id/entrar-como', auth, async (req, res) => {
  if (req.user.perfil !== 'admin') return res.status(403).json({ error: 'Acesso negado' });
  if (req.params.id === req.user.id) return res.status(422).json({ error: 'Você já está na sua própria conta' });
  try {
    const { data: usuarioAlvo } = await supabase.from('usuarios')
      .select('id, nome, email, perfil').eq('id', req.params.id).eq('salao_id', req.salao_id).eq('ativo', true).single();
    if (!usuarioAlvo) return res.status(404).json({ error: 'Usuário não encontrado nesse salão' });

    const token = jwt.sign({ sub: usuarioAlvo.id }, JWT_SECRET, { expiresIn: '2h' });

    console.error('[AUDITORIA] Admin ' + (req.user.nome || req.user.email) + ' (salão ' + req.salao_id + ') entrou como ' +
      usuarioAlvo.nome + ' / ' + usuarioAlvo.email + ' em ' + new Date().toISOString());

    res.json({ token, usuario_nome: usuarioAlvo.nome, usuario_email: usuarioAlvo.email });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Histórico de horários de acesso de um usuário num dia específico —
// usa a data enviada, ou hoje se não vier nenhuma. Só admin do mesmo
// salão pode ver, e só de usuário do próprio salão.
app.get('/api/usuarios/:id/acessos', auth, async (req, res) => {
  if (req.user.perfil !== 'admin') return res.status(403).json({ error: 'Acesso negado' });
  try {
    const { data: alvo } = await supabase.from('usuarios')
      .select('id').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!alvo) return res.status(404).json({ error: 'Usuário não encontrado nesse salão' });

    const dataAlvo = req.query.data || new Date().toISOString().split('T')[0];
    const inicioDia = dataAlvo + 'T03:00:00+00:00';
    const fimDia = adicionarDia(dataAlvo) + 'T02:59:59+00:00';

    const { data, error } = await supabase.from('acessos_log')
      .select('acessado_em').eq('usuario_id', req.params.id).eq('salao_id', req.salao_id)
      .gte('acessado_em', inicioDia).lte('acessado_em', fimDia)
      .order('acessado_em', { ascending: false });
    if (error) throw error;

    res.json((data || []).map(a => a.acessado_em));
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/usuarios', auth, async (req, res) => {
  if (req.user.perfil !== 'admin') return res.status(403).json({ error: 'Acesso negado' });
  try {
    const { data: usuarios, error } = await supabase.from('usuarios')
      .select('id, nome, cargo, email, perfil, ativo, ultimo_login, profissional_id, email_verificado')
      .eq('salao_id', req.salao_id).order('nome');
    if (error) throw error;

    // Busca as permissões separadamente (sem depender de relação/FK declarada
    // entre usuarios e usuario_permissoes — mais seguro e à prova de schema)
    const ids = (usuarios || []).map(u => u.id);
    let permissoesPorUsuario = {};
    if (ids.length) {
      const { data: permsRows } = await supabase.from('usuario_permissoes')
        .select('usuario_id, permissoes').in('usuario_id', ids);
      (permsRows || []).forEach(p => { permissoesPorUsuario[p.usuario_id] = p.permissoes; });
    }

    // Busca os nomes dos profissionais vinculados também separadamente —
    // o embed automático (usuarios -> profissionais) falha quando o banco
    // tem mais de uma relação possível entre essas duas tabelas.
    const profissionalIds = [...new Set((usuarios || []).map(u => u.profissional_id).filter(Boolean))];
    let nomePorProfissional = {};
    if (profissionalIds.length) {
      const { data: profsRows } = await supabase.from('profissionais')
        .select('id, nome').in('id', profissionalIds);
      (profsRows || []).forEach(p => { nomePorProfissional[p.id] = p.nome; });
    }

    const TODAS_PERMISSOES_ADMIN = ['dashboard','agenda','clientes','financeiro','estoque','comissoes','profissionais','servicos','pacotes','config','fechar_comissao'];
    const comPermissoes = (usuarios || []).map(u => ({
      ...u,
      profissionais: (u.profissional_id && nomePorProfissional[u.profissional_id]) ? { nome: nomePorProfissional[u.profissional_id] } : null,
      permissoes: u.perfil === 'admin' ? TODAS_PERMISSOES_ADMIN : (permissoesPorUsuario[u.id] || [])
    }));
    res.json(comPermissoes);
  } catch(e) {
    console.error('Erro ao listar usuarios:', e.message);
    res.status(500).json({ error: 'Erro ao carregar usuários: ' + e.message });
  }
});

// Editar permissões (e vínculo com profissional) do usuário
app.put('/api/usuarios/:id/permissoes', auth, async (req, res) => {
  if (req.user.perfil !== 'admin') return res.status(403).json({ error: 'Acesso negado' });
  const { permissoes, profissional_id } = req.body;
  if (!permissoes || !permissoes.length) return res.status(422).json({ error: 'Permissoes obrigatorias' });
  // "Pode gerenciar estoque" sem o acesso básico de "Estoque" não faz
  // sentido — a pessoa ficaria sem conseguir nem abrir a tela. Garante
  // aqui também (não só na tela), caso essa combinação chegue de outro
  // jeito no futuro.
  const permissoesFinais = permissoes.includes('estoque_gerenciar') && !permissoes.includes('estoque')
    ? [...permissoes, 'estoque'] : permissoes;

  try {
    // Valida que o usuário-alvo pertence a este salão
    const { data: alvo } = await supabase.from('usuarios')
      .select('id, perfil, email').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!alvo) return res.status(404).json({ error: 'Usuário não encontrado' });

    let profissional_id_final = null;
    if (profissional_id) {
      const { data: prof } = await supabase.from('profissionais')
        .select('id, email').eq('id', profissional_id).eq('salao_id', req.salao_id).single();
      if (!prof) return res.status(422).json({ error: 'Profissional inválido para este salão' });
      profissional_id_final = prof.id;

      // Mesmo preenchimento automático do e-mail do profissional, agora pro
      // caso de vincular um usuário já existente (não só na criação)
      if (!prof.email) {
        await supabase.from('profissionais').update({ email: alvo.email }).eq('id', prof.id);
      }
    }

    const { error } = await supabase.from('usuario_permissoes').upsert({
      usuario_id: req.params.id, salao_id: req.salao_id, permissoes: permissoesFinais
    }, { onConflict: 'usuario_id' });
    if (error) throw error;

    await supabase.from('usuarios')
      .update({ profissional_id: profissional_id_final })
      .eq('id', req.params.id).eq('salao_id', req.salao_id);

    res.json({ message: 'Permissoes atualizadas', permissoes: permissoesFinais, profissional_id: profissional_id_final });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Promove um usuário a administrador (acesso total) ou volta pra
// "personalizado". Só admin faz isso, e não dá pra mudar o próprio perfil
// (garante que sempre sobra pelo menos um administrador na conta).
app.put('/api/usuarios/:id/perfil', auth, async (req, res) => {
  if (req.user.perfil !== 'admin') return res.status(403).json({ error: 'Acesso negado' });
  const novoPerfil = req.body.perfil;
  if (!['admin', 'custom'].includes(novoPerfil)) return res.status(422).json({ error: 'Perfil inválido' });
  if (req.params.id === req.user.id) return res.status(422).json({ error: 'Você não pode alterar o seu próprio perfil' });
  try {
    const { data: alvo } = await supabase.from('usuarios')
      .select('id, perfil, super_admin').eq('id', req.params.id).eq('salao_id', req.salao_id).eq('ativo', true).single();
    if (!alvo) return res.status(404).json({ error: 'Usuário não encontrado' });
    if (alvo.super_admin) return res.status(403).json({ error: 'Esse usuário não pode ser alterado' });
    if (alvo.perfil === novoPerfil) return res.json({ message: 'Perfil já era esse', perfil: novoPerfil });

    // Ao voltar pra personalizado, garante que existe uma lista de
    // permissões (senão ele ficaria sem acesso a nada).
    if (novoPerfil === 'custom') {
      const { data: perm } = await supabase.from('usuario_permissoes')
        .select('permissoes').eq('usuario_id', alvo.id).maybeSingle();
      if (!perm || !Array.isArray(perm.permissoes) || !perm.permissoes.length) {
        await supabase.from('usuario_permissoes').upsert({
          usuario_id: alvo.id, salao_id: req.salao_id,
          permissoes: ['dashboard', 'agenda', 'clientes', 'estoque', 'comissoes']
        }, { onConflict: 'usuario_id' });
      }
    }

    // tokens_validos_apos encerra a sessão atual dele: ao entrar de novo o
    // menu e as permissões já vêm do perfil novo.
    const { error } = await supabase.from('usuarios')
      .update({ perfil: novoPerfil, tokens_validos_apos: new Date().toISOString() })
      .eq('id', alvo.id).eq('salao_id', req.salao_id);
    if (error) throw error;
    res.json({ message: 'Perfil atualizado', perfil: novoPerfil });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Deletar/desativar usuário
app.delete('/api/usuarios/:id', auth, async (req, res) => {
  if (req.user.perfil !== 'admin') return res.status(403).json({ error: 'Acesso negado' });
  if (req.params.id === req.user.id) return res.status(400).json({ error: 'Não pode deletar a si mesmo' });
  await supabase.from('usuarios').update({ ativo: false }).eq('id', req.params.id).eq('salao_id', req.salao_id);
  res.json({ message: 'Usuário desativado' });
});

// (proteção real de financeiro/estoque/profissionais/serviços já é feita
// rota a rota via requirePermissao(), acima)


// Envia um e-mail de teste pro endereço informado — forma rápida de
// confirmar se o Resend está configurado certo, sem precisar criar usuário
// de teste nem esperar um agendamento/comissão de verdade.
app.post('/api/admin/testar-email', auth, async (req, res) => {
  if (req.user.perfil !== 'admin') return res.status(403).json({ error: 'Acesso negado' });
  const { email } = req.body;
  if (!email || !emailValido(email)) return res.status(422).json({ error: 'Informe um e-mail válido' });

  const resultado = await enviarEmailSimples(
    email,
    '✅ Teste de e-mail — Beleza Pro',
    'Se você está lendo isso, o envio de e-mail do seu sistema Beleza Pro está funcionando! 🎉\n\nEste é só um teste, não precisa fazer nada.\n\n— Beleza Pro'
  );

  if (!resultado.enviado) {
    return res.status(502).json({ error: 'Falha ao enviar: ' + resultado.motivo });
  }
  res.json({ message: 'E-mail de teste enviado! Confira a caixa de entrada (e o spam) de ' + email });
});

app.get('/api/saloes/meu', auth, async (req, res) => {
  const { data, error } = await supabase.from('saloes')
    .select('*, planos(nome, features)').eq('id', req.salao_id).single();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data || {});
});

app.put('/api/saloes/meu', auth, requirePermissao('config'), async (req, res) => {
  const { nome, telefone, whatsapp, email, endereco, cidade, estado, configuracoes, sobre } = req.body;
  const updates = { nome, telefone, whatsapp, email, endereco, cidade, estado, sobre };
  if (configuracoes) {
    // Faz merge com as configurações existentes em vez de substituir tudo —
    // evita que salvar o horário de funcionamento apague a taxa da maquininha
    // (ou vice-versa), já que ambos vivem dentro da mesma coluna JSONB.
    try {
      const { data: atual } = await supabase.from('saloes')
        .select('configuracoes').eq('id', req.salao_id).single();
      updates.configuracoes = { ...(atual?.configuracoes || {}), ...configuracoes };
    } catch(e) {
      updates.configuracoes = configuracoes;
    }
  }
  const { data, error } = await supabase.from('saloes')
    .update(updates)
    .eq('id', req.salao_id).select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

// Máximo de fotos que um salão pode ter na galeria — evita alguém subir
// centenas de imagens sem querer e estourar o armazenamento do plano
const MAX_FOTOS_SALAO = 12;

// Extrai e valida uma imagem enviada como data URI (data:image/...;base64,...).
// Usa uma LISTA EXPLÍCITA de formatos aceitos, em vez de um padrão genérico
// tipo "image/qualquercoisa" — sem isso, um tipo como "image/svg" (SVG é um
// formato baseado em XML que pode ter <script> embutido) passaria pela
// validação e ficaria hospedado publicamente, arriscando rodar script no
// navegador de quem abrisse a foto direto.
const TIPOS_IMAGEM_ACEITOS = new Set(['image/jpeg', 'image/png', 'image/gif', 'image/webp']);
function extrairImagemValidada(imagemBase64) {
  const match = String(imagemBase64 || '').match(/^data:([\w/+-]+);base64,(.+)$/);
  if (!match || !TIPOS_IMAGEM_ACEITOS.has(match[1])) return null;
  return { tipoMime: match[1], extensao: match[1].split('/')[1], buffer: Buffer.from(match[2], 'base64') };
}

// Recebe a foto em base64 (o front já lê o arquivo e converte antes de
// mandar), sobe pro Supabase Storage, e adiciona a URL na lista de fotos
// do salão. Não precisa de nenhuma biblioteca de upload (multer etc) —
// o limite de 15mb do express.json() já dá folga suficiente pra fotos.
app.post('/api/saloes/fotos', auth, requirePermissao('config'), async (req, res) => {
  const { imagem_base64, nome_arquivo } = req.body;
  if (!imagem_base64) return res.status(422).json({ error: 'Envie a imagem em base64' });

  try {
    const { data: salaoAtual } = await supabase.from('saloes')
      .select('fotos').eq('id', req.salao_id).single();
    const fotosAtuais = salaoAtual?.fotos || [];
    if (fotosAtuais.length >= MAX_FOTOS_SALAO) {
      return res.status(422).json({ error: 'Limite de ' + MAX_FOTOS_SALAO + ' fotos atingido. Remova alguma antes de adicionar outra.' });
    }

    // Separa o cabeçalho "data:image/jpeg;base64," do conteúdo de verdade
    const imagemValida = extrairImagemValidada(imagem_base64);
    if (!imagemValida) return res.status(422).json({ error: 'Formato de imagem inválido — envie JPEG, PNG, GIF ou WEBP' });
    const { tipoMime, extensao, buffer } = imagemValida;

    if (buffer.length > 8 * 1024 * 1024) {
      return res.status(422).json({ error: 'Imagem muito grande (máximo 8MB). Tente comprimir antes de enviar.' });
    }

    const caminho = req.salao_id + '/' + Date.now() + '-' + Math.random().toString(36).slice(2, 8) + '.' + extensao;
    const { error: erroUpload } = await supabase.storage
      .from('fotos-salao').upload(caminho, buffer, { contentType: tipoMime, upsert: false });
    if (erroUpload) throw erroUpload;

    const { data: urlPublica } = supabase.storage.from('fotos-salao').getPublicUrl(caminho);
    const novaLista = [...fotosAtuais, { url: urlPublica.publicUrl, caminho, nome: nome_arquivo || null }];

    await supabase.from('saloes').update({ fotos: novaLista }).eq('id', req.salao_id);
    res.status(201).json({ fotos: novaLista });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Remove uma foto específica da galeria (e do Storage também, não deixa lixo pra trás)
app.delete('/api/saloes/fotos', auth, requirePermissao('config'), async (req, res) => {
  const { caminho } = req.body;
  if (!caminho) return res.status(422).json({ error: 'Informe o caminho da foto a remover' });
  try {
    const { data: salaoAtual } = await supabase.from('saloes')
      .select('fotos').eq('id', req.salao_id).single();
    const fotosAtuais = salaoAtual?.fotos || [];
    const novaLista = fotosAtuais.filter(f => f.caminho !== caminho);

    await supabase.storage.from('fotos-salao').remove([caminho]);
    await supabase.from('saloes').update({ fotos: novaLista }).eq('id', req.salao_id);
    res.json({ fotos: novaLista });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Foto de perfil do profissional — mesmo bucket das fotos do salão, só que
// UMA foto por profissional (não uma galeria), guardada num campo próprio
// (profissionais.foto_url), pra aparecer no lugar da bolinha com a inicial
// tanto no painel quanto no link público de agendamento.
app.post('/api/profissionais/:id/foto', auth, requirePermissao('profissionais'), async (req, res) => {
  const { imagem_base64 } = req.body;
  if (!imagem_base64) return res.status(422).json({ error: 'Envie a imagem em base64' });
  try {
    const { data: prof } = await supabase.from('profissionais')
      .select('id, foto_url, foto_caminho').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!prof) return res.status(404).json({ error: 'Profissional não encontrado' });

    const imagemValida = extrairImagemValidada(imagem_base64);
    if (!imagemValida) return res.status(422).json({ error: 'Formato de imagem inválido — envie JPEG, PNG, GIF ou WEBP' });
    const { tipoMime, extensao, buffer } = imagemValida;
    if (buffer.length > 8 * 1024 * 1024) {
      return res.status(422).json({ error: 'Imagem muito grande (máximo 8MB). Tente comprimir antes de enviar.' });
    }

    // Substitui a foto antiga (se tinha) — não deixa lixo acumulando no Storage
    if (prof.foto_caminho) {
      try { await supabase.storage.from('fotos-salao').remove([prof.foto_caminho]); } catch(e) {}
    }

    const caminho = 'profissionais/' + req.params.id + '-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8) + '.' + extensao;
    const { error: erroUpload } = await supabase.storage
      .from('fotos-salao').upload(caminho, buffer, { contentType: tipoMime, upsert: false });
    if (erroUpload) throw erroUpload;

    const { data: urlPublica } = supabase.storage.from('fotos-salao').getPublicUrl(caminho);
    await supabase.from('profissionais')
      .update({ foto_url: urlPublica.publicUrl, foto_caminho: caminho }).eq('id', req.params.id);

    res.status(201).json({ foto_url: urlPublica.publicUrl });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/profissionais/:id/foto', auth, requirePermissao('profissionais'), async (req, res) => {
  try {
    const { data: prof } = await supabase.from('profissionais')
      .select('foto_caminho').eq('id', req.params.id).eq('salao_id', req.salao_id).single();
    if (!prof) return res.status(404).json({ error: 'Profissional não encontrado' });

    if (prof.foto_caminho) {
      try { await supabase.storage.from('fotos-salao').remove([prof.foto_caminho]); } catch(e) {}
    }
    await supabase.from('profissionais').update({ foto_url: null, foto_caminho: null }).eq('id', req.params.id);
    res.json({ ok: true });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Autoatendimento — troca SÓ a própria foto, sem precisar da permissão de
// "Profissionais" (que dá acesso a editar todo mundo, inclusive comissão
// de outra pessoa). Usa o profissional_id vinculado à PRÓPRIA conta
// logada, nunca um id vindo da URL — assim, mesmo tentando adulterar a
// requisição, não tem como trocar a foto de outra pessoa por essa rota.
app.post('/api/meu-perfil/foto', auth, async (req, res) => {
  if (!req.user.profissional_id) {
    return res.status(422).json({ error: 'Sua conta não está vinculada a um profissional' });
  }
  const { imagem_base64 } = req.body;
  if (!imagem_base64) return res.status(422).json({ error: 'Envie a imagem em base64' });
  try {
    const { data: prof } = await supabase.from('profissionais')
      .select('id, foto_caminho').eq('id', req.user.profissional_id).eq('salao_id', req.salao_id).single();
    if (!prof) return res.status(404).json({ error: 'Profissional não encontrado' });

    const imagemValida = extrairImagemValidada(imagem_base64);
    if (!imagemValida) return res.status(422).json({ error: 'Formato de imagem inválido — envie JPEG, PNG, GIF ou WEBP' });
    const { tipoMime, extensao, buffer } = imagemValida;
    if (buffer.length > 8 * 1024 * 1024) {
      return res.status(422).json({ error: 'Imagem muito grande (máximo 8MB). Tente comprimir antes de enviar.' });
    }

    if (prof.foto_caminho) {
      try { await supabase.storage.from('fotos-salao').remove([prof.foto_caminho]); } catch(e) {}
    }

    const caminho = 'profissionais/' + prof.id + '-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8) + '.' + extensao;
    const { error: erroUpload } = await supabase.storage
      .from('fotos-salao').upload(caminho, buffer, { contentType: tipoMime, upsert: false });
    if (erroUpload) throw erroUpload;

    const { data: urlPublica } = supabase.storage.from('fotos-salao').getPublicUrl(caminho);
    await supabase.from('profissionais')
      .update({ foto_url: urlPublica.publicUrl, foto_caminho: caminho }).eq('id', prof.id);

    res.status(201).json({ foto_url: urlPublica.publicUrl });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/meu-perfil/foto', auth, async (req, res) => {
  if (!req.user.profissional_id) {
    return res.status(422).json({ error: 'Sua conta não está vinculada a um profissional' });
  }
  try {
    const { data: prof } = await supabase.from('profissionais')
      .select('foto_caminho').eq('id', req.user.profissional_id).eq('salao_id', req.salao_id).single();
    if (!prof) return res.status(404).json({ error: 'Profissional não encontrado' });

    if (prof.foto_caminho) {
      try { await supabase.storage.from('fotos-salao').remove([prof.foto_caminho]); } catch(e) {}
    }
    await supabase.from('profissionais').update({ foto_url: null, foto_caminho: null }).eq('id', req.user.profissional_id);
    res.json({ ok: true });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ═══════════════════════════════════════════════════
// MERCADO PAGO
// ═══════════════════════════════════════════════════
const MP_TOKEN = process.env.MP_ACCESS_TOKEN || '';

app.post('/api/pagamento/criar', auth, async (req, res) => {
  if (!MP_TOKEN) return res.status(500).json({ error: 'Mercado Pago nao configurado' });
  try {
    // Busca dados do salao
    const { data: salao } = await supabase.from('saloes')
      .select('nome').eq('id', req.salao_id).single();
    const { data: usuario } = await supabase.from('usuarios')
      .select('nome, email').eq('id', req.user.id).single();

    // Cria preferencia de pagamento (Checkout Pro - aceita cartao, PIX, boleto)
    const response = await fetch('https://api.mercadopago.com/checkout/preferences', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + MP_TOKEN },
      body: JSON.stringify({
        items: [{
          title: 'Beleza Pro - Plano Mensal',
          description: 'Acesso completo ao sistema de gestao para saloes - ' + (salao?.nome || ''),
          quantity: 1,
          currency_id: 'BRL',
          unit_price: 59.90
        }],
        payer: {
          name: usuario?.nome || '',
          email: usuario?.email || ''
        },
        payment_methods: {
          excluded_payment_types: [],
          installments: 1
        },
        back_urls: {
          success: 'https://belezaprooficial.com.br/painel.html?pago=1',
          failure: 'https://belezaprooficial.com.br/painel.html?pago=0',
          pending: 'https://belezaprooficial.com.br/painel.html?pago=2'
        },
        auto_return: 'approved',
        statement_descriptor: 'BELEZA PRO',
        external_reference: req.salao_id
      })
    });
    const preference = await response.json();
    if (!response.ok) throw new Error(preference.message || 'Erro ao criar pagamento');
    res.json({ link: preference.init_point, id: preference.id });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Confere se a notificação do webhook realmente veio do Mercado Pago —
// só ativa quando MP_WEBHOOK_SECRET estiver configurado (variável de
// ambiente), pra nunca quebrar o webhook de quem ainda não gerou essa
// chave no painel do Mercado Pago. Segue exatamente o algoritmo oficial
// deles: HMAC-SHA256 de um "manifest" (id:...;request-id:...;ts:...;)
// comparado, de forma segura contra ataque de tempo, com o valor "v1"
// que vem no cabeçalho x-signature.
function validarAssinaturaWebhookMP(req) {
  if (!process.env.MP_WEBHOOK_SECRET) return true; // segredo não configurado ainda — não bloqueia
  const assinatura = req.headers['x-signature'];
  if (!assinatura) return false;

  let ts, v1;
  assinatura.split(',').forEach(parte => {
    const [chave, valor] = parte.split('=').map(s => s && s.trim());
    if (chave === 'ts') ts = valor;
    if (chave === 'v1') v1 = valor;
  });
  if (!ts || !v1) return false;

  const dataId = req.query['data.id'];
  const requestId = req.headers['x-request-id'];
  let manifest = '';
  if (dataId) manifest += 'id:' + String(dataId).toLowerCase() + ';';
  if (requestId) manifest += 'request-id:' + requestId + ';';
  manifest += 'ts:' + ts + ';';

  const esperado = crypto.createHmac('sha256', process.env.MP_WEBHOOK_SECRET).update(manifest).digest('hex');
  try {
    return crypto.timingSafeEqual(Buffer.from(esperado), Buffer.from(v1));
  } catch(e) {
    return false; // tamanhos diferentes, por exemplo — nunca deixa isso derrubar o servidor
  }
}

app.post('/api/pagamento/webhook', async (req, res) => {
  if (!validarAssinaturaWebhookMP(req)) {
    console.error('[SEGURANÇA] Webhook de pagamento recebido com assinatura inválida ou ausente — recusado.');
    return res.sendStatus(401);
  }
  const { type, data } = req.body;
  try {
    if ((type === 'payment' || type === 'payment.updated' || type === 'payment.created') && data?.id) {
      // Busca detalhes do pagamento
      const r = await fetch('https://api.mercadopago.com/v1/payments/' + data.id, {
        headers: { 'Authorization': 'Bearer ' + MP_TOKEN }
      });
      const pgto = await r.json();

      // Se aprovado, renova acesso do salao por 30 dias
      if (pgto.status === 'approved' && pgto.external_reference) {
        const salao_id = pgto.external_reference;

        // Trava de idempotência — o Mercado Pago (e qualquer webhook de
        // pagamento, por natureza) pode chamar essa rota MAIS de uma vez
        // pro MESMO pagamento (reenvio por falha de rede, retry de
        // confiabilidade, etc.). Sem essa checagem, cada vez que o
        // webhook repetisse a mesma notificação, o sistema estenderia o
        // trial mais 30 dias E lançaria mais uma "receita" no financeiro
        // que na vida real não voltou a entrar — duplicando dinheiro que
        // não existe.
        const { data: jaProcessado } = await supabase.from('lancamentos')
          .select('id').eq('mp_payment_id', String(data.id)).maybeSingle();
        if (jaProcessado) { res.sendStatus(200); return; }

        const prox = new Date();
        prox.setDate(prox.getDate() + 30);
        await supabase.from('saloes')
          .update({ ativo: true, trial_ate: prox })
          .eq('id', salao_id);

        // Registra lancamento financeiro (para controle interno)
        await supabase.from('lancamentos').insert({
          salao_id: salao_id,
          tipo: 'entrada',
          categoria: 'Assinatura',
          descricao: 'Mensalidade Beleza Pro - ' + new Date().toLocaleDateString('pt-BR'),
          valor: pgto.transaction_amount || 59.90,
          data: new Date().toISOString().split('T')[0],
          forma_pgto: pgto.payment_type_id || 'mercado_pago',
          pago: true,
          mp_payment_id: String(data.id)
        }).catch(() => {}); // ignora erro se tabela nao existir
      }

      // Reembolso ou contestação (chargeback) depois do pagamento já ter
      // sido aprovado — suspende o acesso desse salão automaticamente e
      // lança uma saída revertendo a receita que tinha sido registrada,
      // pra o financeiro continuar refletindo a realidade (o dinheiro
      // voltou, não é mais receita de verdade).
      else if ((pgto.status === 'refunded' || pgto.status === 'charged_back') && pgto.external_reference) {
        const salao_id = pgto.external_reference;

        // Mesma trava de idempotência de antes, mas numa categoria
        // separada ("Reembolso") — não pode ser confundida com a checagem
        // do pagamento original (que usa "Assinatura"), senão nunca
        // acharia diferença entre "esse pagamento já foi aprovado" e
        // "esse reembolso já foi processado".
        const { data: reembolsoJaProcessado } = await supabase.from('lancamentos')
          .select('id').eq('mp_payment_id', String(data.id)).eq('categoria', 'Reembolso').maybeSingle();
        if (reembolsoJaProcessado) { res.sendStatus(200); return; }

        await supabase.from('saloes').update({ ativo: false }).eq('id', salao_id);

        await supabase.from('lancamentos').insert({
          salao_id: salao_id,
          tipo: 'saida',
          categoria: 'Reembolso',
          descricao: (pgto.status === 'charged_back' ? 'Chargeback' : 'Reembolso') + ' - Mensalidade Beleza Pro',
          valor: pgto.transaction_amount || 59.90,
          data: new Date().toISOString().split('T')[0],
          forma_pgto: pgto.payment_type_id || 'mercado_pago',
          pago: true,
          mp_payment_id: String(data.id)
        }).catch(() => {});

        console.error('[AUDITORIA] Salão ' + salao_id + ' suspenso automaticamente por ' + pgto.status + ' do pagamento ' + data.id + ' em ' + new Date().toISOString());
      }
    }
  } catch(e) { console.error('Webhook erro:', e.message); }
  res.sendStatus(200);
});

app.get('/api/pagamento/status', auth, async (req, res) => {
  const { data: salao } = await supabase.from('saloes').select('trial_ate, ativo').eq('id', req.salao_id).single();

  // Calcula dias considerando fim do dia da data de vencimento
  let dias = 0;
  if (salao?.trial_ate) {
    const trial = new Date(salao.trial_ate);
    // Ajusta para fim do dia (23:59:59) para não cortar antes da hora
    trial.setHours(23, 59, 59, 999);
    const hoje = new Date();
    dias = Math.ceil((trial - hoje) / 86400000);
  }

  res.json({
    ativo: salao?.ativo,
    em_trial: dias > 0,
    dias_restantes: Math.max(0, dias),
    trial_expirado: dias <= 0,
    trial_ate: salao?.trial_ate
  });
});

// ═══════════════════════════════════════════════════
// SUPER ADMIN — gerenciar todos os salões (clientes) da plataforma.
// Só acessível por quem tem super_admin=true na própria conta (não é a
// mesma coisa que ser "admin" — isso é só dono de UM salão).
// ═══════════════════════════════════════════════════

// Lista todos os salões, com busca por nome e dados de uso real (quantos
// profissionais ativos, quantos agendamentos já fizeram) — pra dar uma
// ideia rápida de quem está usando de verdade vs quem só cadastrou e sumiu.
app.get('/api/super-admin/saloes', auth, requireSuperAdmin, async (req, res) => {
  const busca = (req.query.q || '').trim();
  try {
    let query = supabase.from('saloes')
      .select('id, nome, telefone, trial_ate, ativo, plano_id, planos(nome)')
      .order('nome');
    if (busca) query = query.ilike('nome', '%' + busca + '%');
    const { data: saloes, error } = await query;
    if (error) throw error;

    const resultado = await Promise.all((saloes || []).map(async (s) => {
      const [{ data: adminUser }, { count: qtdProfissionais }, { count: qtdAgendamentos }, { data: usuariosDoSalao }] = await Promise.all([
        supabase.from('usuarios').select('email, nome').eq('salao_id', s.id).eq('perfil', 'admin').limit(1).maybeSingle(),
        supabase.from('profissionais').select('id', { count: 'exact', head: true }).eq('salao_id', s.id).eq('ativo', true),
        supabase.from('agendamentos').select('id', { count: 'exact', head: true }).eq('salao_id', s.id),
        // Pega o login mais recente entre TODOS os usuários desse salão (não
        // só o admin) — dá uma ideia melhor de "alguém desse negócio ainda
        // tá usando o sistema", mesmo que quem entrou tenha sido um funcionário
        supabase.from('usuarios').select('ultimo_login').eq('salao_id', s.id)
          .not('ultimo_login', 'is', null).order('ultimo_login', { ascending: false }).limit(1)
      ]);
      return {
        ...s,
        admin_email: adminUser?.email || null,
        admin_nome: adminUser?.nome || null,
        qtd_profissionais: qtdProfissionais || 0,
        qtd_agendamentos: qtdAgendamentos || 0,
        ultimo_acesso: (usuariosDoSalao && usuariosDoSalao[0] && usuariosDoSalao[0].ultimo_login) || null
      };
    }));
    res.json(resultado);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Prolonga o trial (ou renova manualmente) — soma os dias a partir do que
// for MAIOR entre hoje e o vencimento atual, pra não desperdiçar dias que
// ainda restavam caso o trial não tivesse expirado ainda.
app.post('/api/super-admin/saloes/:id/estender-trial', auth, requireSuperAdmin, async (req, res) => {
  const dias = parseInt(req.body.dias);
  if (!dias || dias <= 0) return res.status(422).json({ error: 'Informe uma quantidade de dias válida' });
  try {
    const { data: salao } = await supabase.from('saloes').select('trial_ate').eq('id', req.params.id).single();
    if (!salao) return res.status(404).json({ error: 'Salão não encontrado' });

    const agora = new Date();
    const trialAtual = salao.trial_ate ? new Date(salao.trial_ate) : agora;
    const baseData = trialAtual > agora ? trialAtual : agora;
    baseData.setDate(baseData.getDate() + dias);

    const { data, error } = await supabase.from('saloes')
      .update({ trial_ate: baseData, ativo: true }).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(data);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Ativa ou desativa manualmente o acesso de um salão (bloqueio/desbloqueio direto)
app.post('/api/super-admin/saloes/:id/status', auth, requireSuperAdmin, async (req, res) => {
  if (typeof req.body.ativo !== 'boolean') return res.status(422).json({ error: 'Informe ativo: true ou false' });
  try {
    const { data, error } = await supabase.from('saloes')
      .update({ ativo: req.body.ativo }).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(data);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Visão geral da plataforma inteira — quantos salões ativos, em trial,
// trial vencendo essa semana, receita estimada (soma do preço do plano de
// quem já não tá mais em trial), e engajamento geral (profissionais
// cadastrados, agendamentos no mês). Dá o "estado geral do negócio" numa
// olhada só, sem precisar somar salão por salão na mão.
app.get('/api/super-admin/visao-geral', auth, requireSuperAdmin, async (req, res) => {
  try {
    const agora = new Date();
    const em7dias = new Date(); em7dias.setDate(em7dias.getDate() + 7);
    const inicioMes = new Date(agora.getFullYear(), agora.getMonth(), 1).toISOString();

    const [{ data: saloes }, { count: totalProfissionais }, { count: totalAgendamentosMes }] = await Promise.all([
      supabase.from('saloes').select('id, ativo, trial_ate, plano_id, planos(nome, preco)'),
      supabase.from('profissionais').select('id', { count: 'exact', head: true }).eq('ativo', true),
      supabase.from('agendamentos').select('id', { count: 'exact', head: true }).gte('data_hora', inicioMes)
    ]);

    let saloesAtivos = 0, saloesEmTrial = 0, trialsVencendoSemana = 0, receitaEstimada = 0;
    (saloes || []).forEach(s => {
      const trial = s.trial_ate ? new Date(s.trial_ate) : null;
      const emTrial = !!(trial && trial > agora);
      if (s.ativo) saloesAtivos++;
      if (emTrial) saloesEmTrial++;
      if (trial && trial > agora && trial <= em7dias) trialsVencendoSemana++;
      // Só conta como receita quem tá ativo E já passou do trial — presume
      // que quem chegou até aqui pagando de verdade (não é garantia
      // absoluta sem integração com o gateway de pagamento, mas é a melhor
      // estimativa disponível com os dados que o sistema já tem).
      if (s.ativo && !emTrial) receitaEstimada += Number(s.planos?.preco) || 0;
    });

    res.json({
      total_saloes: (saloes || []).length,
      saloes_ativos: saloesAtivos,
      saloes_em_trial: saloesEmTrial,
      trials_vencendo_semana: trialsVencendoSemana,
      receita_estimada: receitaEstimada,
      total_profissionais: totalProfissionais || 0,
      total_agendamentos_mes: totalAgendamentosMes || 0
    });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Gera um token de sessão pro admin daquele salão específico, sem precisar
// da senha dele — é uma sessão de suporte, expira rápido (2h) pra não
// virar um acesso permanente esquecido em algum lugar.
app.post('/api/super-admin/saloes/:id/entrar-como', auth, requireSuperAdmin, async (req, res) => {
  try {
    const { data: usuarioAdmin } = await supabase.from('usuarios')
      .select('id, nome, email, perfil, salao_id, profissional_id, email_verificado')
      .eq('salao_id', req.params.id).eq('perfil', 'admin').eq('ativo', true).limit(1).maybeSingle();
    if (!usuarioAdmin) return res.status(404).json({ error: 'Esse salão não tem um usuário admin ativo pra entrar como' });

    const token = jwt.sign({ sub: usuarioAdmin.id }, JWT_SECRET, { expiresIn: '2h' });

    // Registro de auditoria — é uma ação de alto privilégio (o super admin
    // passa a agir como o dono de QUALQUER salão), então fica registrado
    // quem usou, em qual salão, e quando — tanto pra proteção do próprio
    // super admin (prova de quando e por que entrou) quanto pra confiança
    // de quem usa o sistema.
    console.error('[AUDITORIA] Super admin ' + (req.user.nome || req.user.email) + ' entrou como admin do salão ' + req.params.id + ' (' + usuarioAdmin.nome + ' / ' + usuarioAdmin.email + ') em ' + new Date().toISOString());

    res.json({ token, usuario_nome: usuarioAdmin.nome, usuario_email: usuarioAdmin.email });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Edita qualquer dado de qualquer salão diretamente — nome, telefone,
// plano. Igual ao PUT /api/estoque/:id, mas restrito a super admin e
// mexendo na tabela de salões em vez de produtos.
app.put('/api/super-admin/saloes/:id', auth, requireSuperAdmin, async (req, res) => {
  try {
    const updates = {};
    if (req.body.nome !== undefined) updates.nome = req.body.nome;
    if (req.body.telefone !== undefined) updates.telefone = req.body.telefone;
    if (req.body.plano_id !== undefined) updates.plano_id = req.body.plano_id;
    if (!Object.keys(updates).length) return res.status(422).json({ error: 'Nada pra atualizar' });

    const { data, error } = await supabase.from('saloes')
      .update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(data);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Lista de planos disponíveis — usado no formulário de editar salão, pra
// dar pra escolher o plano por nome em vez de digitar um UUID na mão.
app.get('/api/super-admin/planos', auth, requireSuperAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase.from('planos').select('id, nome, preco').order('preco', { ascending: true, nullsFirst: true });
    if (error) throw error;
    res.json(data || []);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Últimos erros registrados no sistema (buffer em memória, reseta quando o
// servidor reinicia) — pra acompanhar se tem algo quebrando sem precisar
// de acesso ao terminal do Railway.
app.get('/api/super-admin/logs', auth, requireSuperAdmin, (req, res) => {
  res.json(LOGS_ERRO_BUFFER.slice().reverse());
});

// ═══════════════════════════════════════════════════
// AGENDAMENTO PÚBLICO (sem autenticação)
// ═══════════════════════════════════════════════════

// Busca dados públicos do salão (nome, logo) — aceita tanto o ID (UUID,
// links antigos continuam funcionando) quanto o slug legível (tipo
// "studio-rezende", pra deixar o link mais bonito e fácil de reconhecer)
app.get('/api/publico/salao/:slug', async (req, res) => {
  try {
    const parametro = req.params.slug;
    // Slug sempre foi gravado em minúsculo (a função que gera slug já faz
    // isso) — se alguém digitar o link com maiúscula, ou o navegador
    // autocapitalizar o começo da URL (acontece em alguns celulares),
    // sem isso o link simplesmente não acha o salão. UUID não precisa
    // desse tratamento — o Postgres já compara por valor, não por texto.
    const parametroSlug = parametro.toLowerCase();
    // "id" é UUID no banco — comparar um valor que não tem cara de UUID
    // (tipo um slug "barbearia-rbs") contra essa coluna trava a consulta
    // INTEIRA com erro de tipo, não só ignora aquele lado do "ou". Por
    // isso só inclui a comparação por id quando o valor realmente parece
    // um UUID; senão, busca só pelo slug.
    const pareceUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(parametro);
    const query = supabase.from('saloes')
      .select('id, nome, slug, telefone, endereco, cidade, fotos, configuracoes, sobre');
    const { data, error } = pareceUuid
      ? await query.or(`id.eq.${parametro},slug.eq.${parametroSlug}`).single()
      : await query.eq('slug', parametroSlug).single();
    if (error || !data) return res.status(404).json({ error: 'Salão não encontrado' });

    // Monta o horário dos 7 dias da semana pro cliente ver de cara — usa o
    // horário específico do dia se tiver configurado, senão cai pro
    // horário único + dias fechados (jeito antigo, continua funcionando
    // pra quem nunca configurou dia por dia).
    const cfg = data.configuracoes || {};
    const horariosPorDia = cfg.horarios_por_dia || {};
    const diasFechadoAntigos = cfg.dias_fechado || [];
    const nomesDias = ['Domingo','Segunda-feira','Terça-feira','Quarta-feira','Quinta-feira','Sexta-feira','Sábado'];
    const semana = nomesDias.map(function(nome, i) {
      const configDia = horariosPorDia[i];
      if (configDia) {
        return { dia: nome, fechado: !!configDia.fechado, abre: configDia.abre || null, fecha: configDia.fecha || null };
      }
      const fechado = diasFechadoAntigos.includes(i);
      return { dia: nome, fechado, abre: fechado ? null : (cfg.horario_abre || '08:00'), fecha: fechado ? null : (cfg.horario_fecha || '19:00') };
    });

    // Calcula "aberto agora" no fuso de Brasília, comparando com o horário de hoje
    const agora = new Date(Date.now() - 3 * 60 * 60 * 1000); // UTC-3
    const diaHoje = semana[agora.getUTCDay()];
    let abertoAgora = false;
    if (diaHoje && !diaHoje.fechado && diaHoje.abre && diaHoje.fecha) {
      const minutosAgora = agora.getUTCHours() * 60 + agora.getUTCMinutes();
      const [ha, ma] = diaHoje.abre.split(':').map(Number);
      const [hf, mf] = diaHoje.fecha.split(':').map(Number);
      abertoAgora = minutosAgora >= (ha * 60 + ma) && minutosAgora < (hf * 60 + mf);
      // Bloqueio de agenda valendo pra TODOS os profissionais = salão fechado
      // (passar null como profissional traz só os bloqueios gerais)
      if (abertoAgora) {
        const bloqueiosHoje = await janelasBloqueioDoDia(data.id, null, agora.toISOString().slice(0, 10));
        if (bloqueiosHoje.some(j => minutosAgora >= j[0] && minutosAgora < j[1])) abertoAgora = false;
      }
    }

    res.json({ ...data, horarios_semana: semana, aberto_agora: abertoAgora });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Avaliações públicas do salão — mostra pros clientes ANTES de agendar,
// tipo prova social (as pessoas que já avaliaram bem). Só mostra quem deu
// nota 4 ou 5 — nota baixa fica só entre o salão e o cliente, não é
// exibida publicamente (mesma regra do resto do sistema).
app.get('/api/publico/avaliacoes/:salaoId', async (req, res) => {
  try {
    const { data: avaliacoes } = await supabase.from('avaliacoes')
      .select('nota, comentario, created_at, clientes(nome)')
      .eq('salao_id', req.params.salaoId).gte('nota', 4)
      .order('created_at', { ascending: false }).limit(20);

    const { data: todasNotas } = await supabase.from('avaliacoes')
      .select('nota').eq('salao_id', req.params.salaoId);
    const total = (todasNotas || []).length;
    const media = total > 0 ? (todasNotas.reduce((s, a) => s + Number(a.nota || 0), 0) / total) : 0;

    // Só mostra primeiro nome + inicial do sobrenome — prova social sem
    // expor o nome completo de ninguém publicamente
    const lista = (avaliacoes || []).map(a => {
      const nomeCompleto = a.clientes?.nome || 'Cliente';
      const partes = nomeCompleto.trim().split(' ');
      const nomeExibido = partes.length > 1 ? partes[0] + ' ' + partes[partes.length - 1][0] + '.' : partes[0];
      return { nome: nomeExibido, nota: a.nota, comentario: a.comentario, data: a.created_at };
    });

    res.json({ media, total, avaliacoes: lista });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── AVALIAÇÃO DO CLIENTE (avaliar.html) ───────────────
// Busca o contexto do atendimento pra montar a tela de avaliação (nome do
// salão, serviço, profissional) — não exige login, é o cliente acessando
// pelo link que recebe depois do atendimento.
app.get('/api/publico/avaliacao/:agendamentoId', async (req, res) => {
  try {
    const { data: ag } = await supabase.from('agendamentos')
      .select(`id, status, salao_id,
               clientes(nome),
               profissionais(nome),
               agendamento_servicos(servicos(nome))`)
      .eq('id', req.params.agendamentoId).single();
    if (!ag) return res.status(404).json({ error: 'Atendimento não encontrado' });

    const { data: salao } = await supabase.from('saloes')
      .select('nome, configuracoes').eq('id', ag.salao_id).single();

    const { data: avaliacaoExistente } = await supabase.from('avaliacoes')
      .select('id').eq('agendamento_id', req.params.agendamentoId).maybeSingle();

    res.json({
      salao_nome: salao?.nome || '',
      cliente_nome: ag.clientes?.nome || '',
      profissional_nome: ag.profissionais?.nome || '',
      servicos: (ag.agendamento_servicos || []).map(s => s.servicos?.nome).filter(Boolean),
      google_review_link: salao?.configuracoes?.google_review_link || null,
      ja_avaliado: !!avaliacaoExistente
    });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Registra a avaliação — nota de 1 a 5 + comentário opcional. Uma nota por
// atendimento (não deixa avaliar o mesmo duas vezes, evita gente girando o
// link e inflando as próprias notas).
app.post('/api/publico/avaliacao/:agendamentoId', limitarTaxa(15, 60), async (req, res) => {
  const { nota, comentario } = req.body;
  const notaNum = Number(nota);
  if (!notaNum || notaNum < 1 || notaNum > 5) {
    return res.status(422).json({ error: 'Informe uma nota de 1 a 5' });
  }
  try {
    const { data: ag } = await supabase.from('agendamentos')
      .select('id, salao_id, cliente_id, profissional_id').eq('id', req.params.agendamentoId).single();
    if (!ag) return res.status(404).json({ error: 'Atendimento não encontrado' });

    const { data: existente } = await supabase.from('avaliacoes')
      .select('id').eq('agendamento_id', req.params.agendamentoId).maybeSingle();
    if (existente) return res.status(409).json({ error: 'Esse atendimento já foi avaliado' });

    await supabase.from('avaliacoes').insert({
      salao_id: ag.salao_id, cliente_id: ag.cliente_id, profissional_id: ag.profissional_id,
      agendamento_id: ag.id, nota: notaNum, comentario: comentario || null
    });
    res.status(201).json({ ok: true });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Lista serviços ativos do salão (público)
app.get('/api/publico/servicos/:salaoId', async (req, res) => {
  try {
    const { data, error } = await supabase.from('servicos')
      .select('id, nome, categoria, duracao_min, preco, precos_por_dia')
      .eq('salao_id', req.params.salaoId).eq('ativo', true).order('nome');
    if (error) throw error;
    res.json(data || []);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Lista profissionais ativos do salão (público)
app.get('/api/publico/profissionais/:salaoId', async (req, res) => {
  try {
    const { data, error } = await supabase.from('profissionais')
      .select('id, nome, especialidade, cor_agenda, foto_url')
      .eq('salao_id', req.params.salaoId).eq('ativo', true).order('nome');
    if (error) throw error;
    res.json(data || []);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Busca horários disponíveis para um profissional em uma data
app.get('/api/publico/horarios/:salaoId', async (req, res) => {
  const { profissional_id, data, duracao_min } = req.query;
  if (!profissional_id || !data) return res.status(422).json({ error: 'profissional_id e data obrigatórios' });

  try {
    // Busca horário de funcionamento configurado (padrão 08:00-19:00 se não definido)
    const { data: salao } = await supabase.from('saloes')
      .select('configuracoes').eq('id', req.params.salaoId).single();
    const cfg = salao?.configuracoes || {};
    const diaSemana = new Date(data + 'T12:00:00').getDay();

    // Horário específico desse dia da semana, se configurado — senão cai
    // pro horário único + lista de dias fechados (jeito antigo)
    const configDia = (cfg.horarios_por_dia || {})[diaSemana];
    let horaAbreCfg, horaFechaCfg, fechado;
    if (configDia) {
      fechado = !!configDia.fechado;
      horaAbreCfg = configDia.abre || '08:00';
      horaFechaCfg = configDia.fecha || '19:00';
    } else {
      fechado = (cfg.dias_fechado || []).includes(diaSemana);
      horaAbreCfg = cfg.horario_abre || '08:00';
      horaFechaCfg = cfg.horario_fecha || '19:00';
    }
    if (fechado) return res.json({ horarios: [], fechado: true });

    const [horaAbre]  = horaAbreCfg.split(':').map(Number);
    const [horaFecha] = horaFechaCfg.split(':').map(Number);

    // Busca agendamentos já marcados nesse dia para esse profissional
    // Janela ampliada em UTC para cobrir o dia completo no fuso do Brasil
    // (UTC-3) — e também o final do dia ANTERIOR, pra pegar um
    // agendamento de ontem que atravessa a virada e ainda ocupa os
    // primeiros minutos de hoje (mesmo cuidado que já existe na
    // checagem de conflito ao criar o agendamento).
    const inicioDia = data + 'T03:00:00+00:00';
    const fimDia     = adicionarDia(data) + 'T02:59:59+00:00';
    const inicioDiaAmpliadoSlots = subtrairDia(data) + 'T03:00:00+00:00';
    const { data: ocupados } = await supabase.from('agendamentos')
      .select('data_hora, duracao_min')
      .eq('salao_id', req.params.salaoId)
      .eq('profissional_id', profissional_id)
      .gte('data_hora', inicioDiaAmpliadoSlots)
      .lte('data_hora', fimDia)
      .neq('status', 'cancelado');

    // Converte ocupados para minutos relativos ao dia sendo consultado —
    // um agendamento de ontem que invade hoje entra com minuto NEGATIVO,
    // continuando corretamente comparável com os horários de hoje
    const ocupadosMin = (ocupados || []).map(function(ag) {
      var inicioMin = minutosRelativosAoDia(ag.data_hora, data);
      var fimMin = inicioMin + (ag.duracao_min || 60);
      return [inicioMin, fimMin];
    });

    // Horário de almoço do profissional também conta como bloqueado —
    // ninguém consegue agendar em cima disso
    const { data: profDados } = await supabase.from('profissionais')
      .select('horario_almoco_inicio, horario_almoco_fim').eq('id', profissional_id).single();
    const janelaAlmoco = janelaAlmocoMinutos(profDados);
    if (janelaAlmoco) ocupadosMin.push(janelaAlmoco);

    // Bloqueios de agenda (folga/feriado/horário encerrado)
    const janelasBloqueio = await janelasBloqueioDoDia(req.params.salaoId, profissional_id, data);
    if (janelasBloqueio.some(j => j[0] <= 0 && j[1] >= 1440)) return res.json({ horarios: [], fechado: true });
    janelasBloqueio.forEach(j => ocupadosMin.push(j));

    // Gera slots de horário dentro do funcionamento configurado, intervalos de 30min
    const slots = [];
    const dur = parseInt(duracao_min) || 60;
    for (let h = horaAbre; h < horaFecha; h++) {
      for (let m = 0; m < 60; m += 30) {
        const inicioMin = h * 60 + m;
        const fimMin = inicioMin + dur;
        if (fimMin > horaFecha * 60) continue; // não passa do horário de fechamento

        const conflito = ocupadosMin.some(function(o) {
          return (inicioMin < o[1] && fimMin > o[0]);
        });

        if (!conflito) {
          const hh = String(h).padStart(2,'0');
          const mm = String(m).padStart(2,'0');
          slots.push(hh + ':' + mm);
        }
      }
    }

    // Remove horários passados se for hoje
    const hojeBrasil = dataAtualBrasil();
    let slotsDisponiveis = slots;
    if (data === hojeBrasil) {
      const horaAtual = minutosAgoraBrasil();
      slotsDisponiveis = slots.filter(function(s) {
        const parts = s.split(':').map(Number);
        return (parts[0] * 60 + parts[1]) > horaAtual + 30;
      });
    }

    res.json({ horarios: slotsDisponiveis });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Cria agendamento público (cliente final)
app.post('/api/publico/agendar/:salaoId', limitarTaxa(8, 15), async (req, res) => {
  const { nome, telefone, servico_id, profissional_id, data, hora_inicio } = req.body;
  const email = req.body.email ? normalizarEmail(req.body.email) : null;
  if (!nome || !telefone || !servico_id || !profissional_id || !data || !hora_inicio || !email) {
    return res.status(422).json({ error: 'Todos os campos são obrigatórios' });
  }
  if (!emailValido(email)) return res.status(422).json({ error: 'Informe um e-mail válido' });

  try {
    const salao_id = req.params.salaoId;

    // Busca dados do serviço
    const { data: servico } = await supabase.from('servicos')
      .select('id, nome, duracao_min, preco, comissao_pct, precos_por_dia').eq('id', servico_id).single();
    if (!servico) return res.status(404).json({ error: 'Serviço não encontrado' });

    const data_hora = data + 'T' + hora_inicio + ':00-03:00';
    // Preço EFETIVO daquele dia da semana (usa o preço especial configurado
    // pro dia, se houver; senão o preço padrão do serviço)
    const precoEfetivo = precoEfetivoServico(servico, data_hora);

    // Busca ou cria cliente pelo telefone — compara só os dígitos (sem
    // parênteses, espaço ou traço), porque a mesma pessoa pode digitar o
    // número diferente em cada visita (ex.: "(11) 98765-4321" numa vez e
    // "11987654321" na outra). Sem isso, o mesmo cliente virava um
    // cadastro novo a cada jeito diferente de digitar, fragmentando
    // histórico, avaliação e pacote da pessoa em vários registros.
    const telefoneLimpo = normalizarTelefone(telefone);
    let { data: cliente } = await supabase.from('clientes')
      .select('id, email').eq('salao_id', salao_id).eq('telefone', telefoneLimpo).maybeSingle();

    if (!cliente) {
      const { data: novoCliente, error: cliErr } = await supabase.from('clientes')
        .insert({ salao_id, nome, telefone: telefoneLimpo, email, status: 'novo' })
        .select('id').single();
      if (cliErr) throw cliErr;
      cliente = novoCliente;
    } else if (email && !cliente.email) {
      // Cliente já existia mas nunca tinha e-mail — completa com o que
      // ele informou agora, sem sobrescrever se já tivesse um cadastrado
      await supabase.from('clientes').update({ email }).eq('id', cliente.id);
    }

    // Verifica conflito de horário (segurança)
    const [h, m] = hora_inicio.split(':').map(Number);
    const inicioMin = h * 60 + m;
    const fimMin = inicioMin + servico.duracao_min;
    const inicioDia = data + 'T03:00:00+00:00';
    const fimDia     = adicionarDia(data) + 'T02:59:59+00:00';
    // Amplia pro final do dia anterior também, pra pegar um agendamento de
    // ontem que atravessa a virada e ainda ocupa os primeiros minutos de hoje
    const inicioDiaAmpliado = subtrairDia(data) + 'T03:00:00+00:00';

    const { data: existentes } = await supabase.from('agendamentos')
      .select('data_hora, duracao_min')
      .eq('salao_id', salao_id).eq('profissional_id', profissional_id)
      .gte('data_hora', inicioDiaAmpliado).lte('data_hora', fimDia)
      .neq('status', 'cancelado');

    const temConflito = (existentes || []).some(function(ag) {
      var agInicio = minutosRelativosAoDia(ag.data_hora, data);
      var agFim = agInicio + (ag.duracao_min || 60);
      return (inicioMin < agFim && fimMin > agInicio);
    });

    if (temConflito) {
      return res.status(409).json({ error: 'Este horário já foi reservado. Escolha outro.' });
    }
    const janelasBloqPub = await janelasBloqueioDoDia(salao_id, profissional_id, data);
    if (janelasBloqPub.some(j => inicioMin < j[1] && fimMin > j[0])) {
      return res.status(409).json({ error: 'Este horário não está disponível. Escolha outro.' });
    }

    // Busca comissão do profissional (fallback) — e nome/e-mail pra notificação
    const { data: prof } = await supabase.from('profissionais')
      .select('comissao_pct, nome, email').eq('id', profissional_id).single();

    // Cria o agendamento já confirmado
    const { data: agendamento, error } = await supabase.from('agendamentos')
      .insert({
        salao_id, cliente_id: cliente.id, profissional_id,
        data_hora, duracao_min: servico.duracao_min,
        status: 'confirmado', valor_total: precoEfetivo,
        origem: 'app_cliente'
      })
      .select().single();

    if (error) throw error;

    // Reconfere DEPOIS de inserir — a verificação de conflito acima e esse
    // insert são duas operações separadas, sem trava atômica entre elas
    // (o Supabase via REST não dá pra fazer isso numa transação só, do
    // jeito que essa parte do sistema está construída). Isso abre uma
    // janela pequena onde DUAS pessoas confirmando o mesmíssimo horário
    // quase ao mesmo tempo passariam as duas pela verificação antes de
    // qualquer uma inserir. Aqui a gente fecha essa janela: busca de novo,
    // já com o que acabou de ser inserido, e se aparecer mais de um
    // agendamento conflitando pro mesmo profissional/horário, só o mais
    // antigo (criado primeiro) fica — o(s) outro(s) são desfeitos, com o
    // cliente que perdeu a corrida recebendo o erro de conflito.
    const { data: conflitantesAposInsert } = await supabase.from('agendamentos')
      .select('id, data_hora, duracao_min, created_at')
      .eq('salao_id', salao_id).eq('profissional_id', profissional_id)
      .gte('data_hora', inicioDiaAmpliado).lte('data_hora', fimDia)
      .neq('status', 'cancelado');

    const realmenteConflitantes = (conflitantesAposInsert || []).filter(function(ag) {
      var agInicio = minutosRelativosAoDia(ag.data_hora, data);
      var agFim = agInicio + (ag.duracao_min || 60);
      return (inicioMin < agFim && fimMin > agInicio);
    }).sort(function(a, b) { return new Date(a.created_at) - new Date(b.created_at); });

    if (realmenteConflitantes.length > 1 && realmenteConflitantes[0].id !== agendamento.id) {
      // Perdeu a corrida — alguém inseriu um agendamento pra esse mesmo
      // horário um instante antes. Desfaz o que essa requisição criou
      // (incluindo o registro de serviço, se já tiver sido criado abaixo)
      // e devolve conflito, igual à verificação normal.
      await supabase.from('agendamento_servicos').delete().eq('agendamento_id', agendamento.id);
      await supabase.from('agendamentos').delete().eq('id', agendamento.id);
      return res.status(409).json({ error: 'Este horário acabou de ser reservado por outra pessoa. Escolha outro horário.' });
    }

    // Cria registro em agendamento_servicos — a % do PROFISSIONAL manda
    // (mesma regra do agendamento criado pelo painel admin), serviço só
    // entra como reserva se ele não tiver comissão configurada.
    const cpct = prof?.comissao_pct ?? servico.comissao_pct ?? 40;
    await supabase.from('agendamento_servicos').insert({
      agendamento_id: agendamento.id, servico_id: servico.id,
      preco: precoEfetivo, comissao_pct: cpct,
      comissao_valor: Number(((precoEfetivo * cpct) / 100).toFixed(2))
    });

    // Cria lançamento financeiro pendente
    try {
      await supabase.from('lancamentos').insert({
        salao_id, agendamento_id: agendamento.id, cliente_id: cliente.id, tipo: 'entrada',
        categoria: 'Serviço', descricao: servico.nome + ' - ' + nome,
        valor: precoEfetivo, data, pago: false
      });
    } catch(lancErr) { console.log('Lancamento nao criado:', lancErr.message); }

    // Notificação por e-mail pro profissional — o link público de agendamento
    // é um caminho SEPARADO do agendamento criado pelo painel admin, então
    // precisa da própria chamada (não reaproveita a lógica de /api/agendamentos)
    if (prof && prof.email) {
      notificarProfissionalNovoAgendamento(prof.email, prof.nome, nome, data_hora, [servico.nome], precoEfetivo)
        .then(r => {
          if (!r.enviado) console.error('Notificação de agendamento (link público) NÃO enviada pro profissional ' + prof.email + ': ' + r.motivo);
        }).catch(e => console.error('Erro inesperado ao notificar profissional (link público):', e.message));
    } else {
      console.log('Profissional ' + profissional_id + ' sem e-mail cadastrado — notificação (link público) não enviada.');
    }

    // Confirmação pro CLIENTE por e-mail (agora obrigatório no formulário
    // do link público, então sempre deveria vir preenchido — o "if"
    // continua aqui como segurança extra, caso algum dia isso mude).
    // Busca o nome do salão só aqui, na hora de montar o e-mail, pra não
    // gastar consulta extra em toda requisição.
    if (email) {
      supabase.from('saloes').select('nome').eq('id', salao_id).single().then(({ data: salaoNome }) => {
        notificarClienteConfirmacaoAgendamento(
          email, nome, (salaoNome && salaoNome.nome) || 'o salão', prof ? prof.nome : '—', data_hora, servico.nome, precoEfetivo, agendamento.id
        ).then(r => {
          if (!r.enviado) console.error('Confirmação de agendamento (cliente) NÃO enviada pra ' + email + ': ' + r.motivo);
        });
      }).catch(e => console.error('Erro inesperado ao notificar cliente (link público):', e.message));
    }

    res.status(201).json({
      message: 'Agendamento confirmado!',
      agendamento: {
        id: agendamento.id,
        servico: servico.nome,
        data: data, hora_inicio: hora_inicio,
        valor: precoEfetivo
      }
    });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Cliente cancela seu próprio agendamento pelo link público (validado por telefone)
app.post('/api/publico/cancelar/:agendamentoId', limitarTaxa(10, 15), async (req, res) => {
  const { telefone } = req.body;
  if (!telefone) return res.status(422).json({ error: 'Telefone obrigatório para confirmar o cancelamento' });

  try {
    const { data: ag } = await supabase.from('agendamentos')
      .select('id, status, data_hora, cliente_id, clientes(telefone)')
      .eq('id', req.params.agendamentoId).single();

    if (!ag) return res.status(404).json({ error: 'Agendamento não encontrado' });

    const telefoneLimpo = normalizarTelefone(telefone);
    const telefoneCadastrado = normalizarTelefone(ag.clientes && ag.clientes.telefone);
    if (telefoneLimpo !== telefoneCadastrado) {
      return res.status(403).json({ error: 'Telefone não corresponde ao agendamento' });
    }

    if (ag.status === 'cancelado') {
      return res.status(409).json({ error: 'Este agendamento já está cancelado' });
    }
    if (ag.status === 'concluido') {
      return res.status(409).json({ error: 'Este agendamento já foi concluído, não pode ser cancelado' });
    }

    await supabase.from('agendamentos').update({ status: 'cancelado' }).eq('id', ag.id);
    await supabase.from('lancamentos').update({ pago: false }).eq('agendamento_id', ag.id);

    res.json({ message: 'Agendamento cancelado com sucesso' });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// 404
app.use((req, res) => res.status(404).json({ error: 'Rota nao encontrada' }));

const PORT = process.env.PORT || 3001;
app.listen(PORT, '0.0.0.0', () => {
  console.log('Beleza Pro API rodando na porta ' + PORT);
});
