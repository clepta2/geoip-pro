/**
 * worker.js — Cloudflare Worker do GeoIP Pro
 *
 * Geolocalização do CLIENTE que consulta, usando exclusivamente `request.cf`
 * (https://developers.cloudflare.com/workers/runtime-apis/request/).
 * Consulta de IP arbitrário NÃO está disponível (HTTP 501) — ver /api/ip/fontes.
 *
 * @license MIT
 * @see https://github.com/clepta2/geoip-pro
 */

import {
  validarIp,
  chaveIp,
  montarGeolocalizacaoCf,
  validarListaPaises,
  verificarGeofencing,
  renderIpCardSvg,
  classificarPaisCf,
  AVISO_PRECISAO,
  FONTE_CLOUDFLARE
} from './ip-engine.js';
import { criarRateLimiter } from './rate-limit.js';

const VERSAO = '2.0.0';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-api-key',
  'Access-Control-Max-Age': '86400',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Ponte-Version': '3.0.0'
};

const PLANOS_CONFIG = {
  free: { nome: 'Free / Sandbox', rpm: 30, cotaDiaria: 500, prefixo: 'geo_free_' },
  starter: { nome: 'Starter 86.400 (1 req/s)', rpm: 60, cotaDiaria: 86400, prefixo: 'geo_start_' },
  pro: { nome: 'Pro (5 req/s)', rpm: 300, cotaDiaria: 250000, prefixo: 'geo_pro_' },
  business: { nome: 'Business (20 req/s)', rpm: 1200, cotaDiaria: 1000000, prefixo: 'geo_biz_' },
  master: { nome: 'Master Admin (Bypass)', rpm: 3000, cotaDiaria: Infinity, prefixo: 'geo_master_' }
};

const limiter = criarRateLimiter({ maxEntradas: 10000, intervaloLimpezaMs: 60 * 1000 });
const BOOT_TIME = Date.now();

const DOCS = {
  requestCf: 'https://developers.cloudflare.com/workers/runtime-apis/request/',
  httpHeaders: 'https://developers.cloudflare.com/fundamentals/reference/http-headers/',
  ipGeolocation: 'https://developers.cloudflare.com/network/ip-geolocation/'
};

const ALTERNATIVA_EM_AVALIACAO =
  'DB-IP Lite (CC BY 4.0) — ainda não integrada; requer carregar a base MMDB/CSV (~120 MB) em R2/KV e atribuição ao DB-IP.com';

const MAX_CORPO_BYTES = 8 * 1024;

function resolverPlanoEChave(request) {
  const authHeader = request.headers.get('Authorization') || '';
  const xApiKey = request.headers.get('x-api-key') || '';
  const url = new URL(request.url);
  const queryKey = url.searchParams.get('key') || url.searchParams.get('api_key') || '';

  let token = '';
  if (authHeader.startsWith('Bearer ')) token = authHeader.slice(7).trim();
  else if (xApiKey) token = xApiKey.trim();
  else if (queryKey) token = queryKey.trim();
  token = token.slice(0, 128);

  if (!token) {
    const clientIp = request.headers.get('cf-connecting-ip') || request.headers.get('x-real-ip') || 'anonymous_ip';
    return { plano: 'free', keyId: `ip_${clientIp}`, config: PLANOS_CONFIG.free, isAnonymous: true };
  }

  if (token.startsWith('geo_master_') || token.startsWith('pnt_master_')) {
    return { plano: 'master', keyId: token, config: PLANOS_CONFIG.master, isAnonymous: false };
  }
  if (token.startsWith('geo_biz_') || token.startsWith('pnt_biz_')) {
    return { plano: 'business', keyId: token, config: PLANOS_CONFIG.business, isAnonymous: false };
  }
  if (token.startsWith('geo_pro_') || token.startsWith('pnt_pro_')) {
    return { plano: 'pro', keyId: token, config: PLANOS_CONFIG.pro, isAnonymous: false };
  }
  if (token.startsWith('geo_start_') || token.startsWith('pnt_start_')) {
    return { plano: 'starter', keyId: token, config: PLANOS_CONFIG.starter, isAnonymous: false };
  }
  return { plano: 'free', keyId: token, config: PLANOS_CONFIG.free, isAnonymous: false };
}

function json(corpo, status, extras = {}) {
  return new Response(JSON.stringify(corpo, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...extras }
  });
}

function cfDisponivel(request) {
  const cf = request.cf;
  return !!cf && typeof cf === 'object' && Object.keys(cf).length > 0;
}

function erroCfIndisponivel(ip, extras) {
  return json({
    ok: false,
    erro: 'DADOS_CLOUDFLARE_INDISPONIVEIS',
    mensagem:
      'request.cf não está disponível neste ambiente (ele só existe no runtime real da Cloudflare, ' +
      'não no dashboard/Playground nem em execução local sem cf). Nenhum dado foi inventado.',
    ip,
    fonte: FONTE_CLOUDFLARE,
    documentacao: DOCS.requestCf,
    avisoPrecisao: AVISO_PRECISAO
  }, 503, extras);
}

function erro501(extras, detalhe) {
  return json({
    ok: false,
    erro: 'CONSULTA_DE_IP_ARBITRARIO_NAO_DISPONIVEL',
    mensagem:
      'Esta API só informa a geolocalização do cliente que faz a consulta (via Cloudflare request.cf). ' +
      'Não há ainda uma fonte aprovada para consultar IPs de terceiros ou ASNs arbitrários.' +
      (detalhe ? ` ${detalhe}` : ''),
    alternativaEmAvaliacao: ALTERNATIVA_EM_AVALIACAO
  }, 501, extras);
}

function erro400Ip(extras) {
  return json({
    ok: false,
    erro: 'IP_INVALIDO',
    mensagem: 'O valor informado não é um endereço IPv4 ou IPv6 válido.'
  }, 400, extras);
}

/**
 * Para uma rota que receberia um IP informado pelo chamador: devolve null se
 * o IP é o do próprio cliente; senão devolve a Response de erro (400/501).
 */
function checarIpInformado(valor, ipCliente, extras) {
  if (typeof valor !== 'string' || !validarIp(valor).valido) return erro400Ip(extras);
  const alvo = chaveIp(valor);
  const cliente = ipCliente ? chaveIp(ipCliente) : null;
  if (cliente && alvo === cliente) return null;
  return erro501(extras);
}

function candidatoAIp(segmento) {
  return /^[0-9a-fA-F:.]+$/.test(segmento) && /[.:]/.test(segmento);
}

async function lerCorpoJson(request) {
  const texto = await request.text();
  if (texto.length > MAX_CORPO_BYTES) return { erro: 'CORPO_MUITO_GRANDE' };
  if (texto.trim() === '') return { corpo: {} };
  try {
    const corpo = JSON.parse(texto);
    if (!corpo || typeof corpo !== 'object' || Array.isArray(corpo)) return { erro: 'JSON_INVALIDO' };
    return { corpo };
  } catch (_) {
    return { erro: 'JSON_INVALIDO' };
  }
}

function rotaFontes(extras) {
  return json({
    ok: true,
    escopo: 'Geolocalização do cliente que consulta (não de IPs arbitrários).',
    fontesEmUso: [{
      nome: FONTE_CLOUDFLARE,
      descricao: 'Propriedades IncomingRequestCfProperties anexadas pela Cloudflare ao request, descrevendo o IP do próprio cliente.',
      campos: ['asn', 'asOrganization', 'colo', 'country', 'isEUCountry', 'city', 'continent', 'latitude', 'longitude', 'postalCode', 'metroCode', 'region', 'regionCode', 'timezone'],
      documentacao: [DOCS.requestCf, DOCS.httpHeaders, DOCS.ipGeolocation],
      observacoes: [
        'request.cf não existe no dashboard/Playground da Cloudflare nem em execução local sem cf.',
        'Campos null ou ausentes são devolvidos como null; nada é preenchido com padrão.',
        'country = "XX" significa sem dado de país; country = "T1" indica cliente na rede Tor.',
        'latitude e longitude chegam como texto e só são convertidas para número quando finitas.'
      ]
    }, {
      nome: 'Intl.DisplayNames (plataforma)',
      descricao: 'Nome do país em pt-BR a partir do código ISO-2; se indisponível, devolve o próprio código.'
    }],
    avisosPrecisao: [
      'IP geolocation é uma estimativa, não uma ciência exata; nada liga um IP a um local físico.',
      'A Cloudflare não garante precisão nem oferece SLA de precisão ou de atualização.',
      'Não use como único sinal em casos críticos ou de conformidade.'
    ],
    emAvaliacao: [{
      nome: 'DB-IP Lite',
      licenca: 'CC BY 4.0',
      situacao: ALTERNATIVA_EM_AVALIACAO
    }],
    naoUtilizado: 'Nenhuma lista própria de Tor, VPN, proxy, datacenter ou ASN: não existe fonte verificada integrada.'
  }, 200, extras);
}

function rotaHealth(request, config, ipCliente, extras) {
  return json({
    ok: true,
    servico: 'GeoIP Pro API — geolocalização do cliente via Cloudflare request.cf',
    versao: VERSAO,
    uptimeIsolateSegundos: Math.floor((Date.now() - BOOT_TIME) / 1000),
    planoAtivo: config.nome,
    ipClienteDetectado: ipCliente,
    requestCfDisponivel: cfDisponivel(request),
    oQueFaz: [
      'GET /api/ip/me: geolocalização estimada do cliente que consulta (Cloudflare request.cf).',
      'GET|POST /api/ip/geofencing: decide permitir/negar pelo país do cliente vindo do request.cf.',
      'GET /api/ip/me/card.svg: card SVG do próprio cliente.',
      'Sinais factuais: isTor (somente country = T1) e isPrivadoOuBogon (cálculo sobre o endereço).',
      'GET /api/ip/fontes: fontes, documentação e avisos de precisão.'
    ],
    oQueNaoFazAinda: [
      'Não consulta IPs de terceiros nem ASNs arbitrários (HTTP 501).',
      'Não detecta VPN, proxy nem datacenter; não calcula nota de ameaça nem recomendação de segurança.',
      'Não usa lista própria de nós Tor; só o sinal country = T1 da Cloudflare.',
      'Não mede nem promete latência.',
      'Sem request.cf (dashboard, Playground, execução local sem cf) as rotas de dados respondem 503.'
    ],
    fonte: FONTE_CLOUDFLARE,
    avisoPrecisao: AVISO_PRECISAO,
    alternativaEmAvaliacao: ALTERNATIVA_EM_AVALIACAO
  }, 200, extras);
}

export default {
  async fetch(request) {
    const t0 = performance.now();
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const { plano, keyId, config } = resolverPlanoEChave(request);
    const rateCheck = limiter.aplicar(keyId, config);

    if (!rateCheck.ok) {
      return json(rateCheck, 429, { 'Retry-After': String(rateCheck.resetEmSegundos || 60) });
    }

    const rateHeaders = {
      'x-geoip-plan': plano,
      'x-geoip-ratelimit-limit': String(config.rpm),
      'x-geoip-ratelimit-remaining': String(rateCheck.rpmRestante),
      'x-geoip-edge-latency': `${Math.max(1, Math.round(performance.now() - t0))}ms`
    };
    const privado = { ...rateHeaders, 'Cache-Control': 'private, no-store' };

    const ipCliente = request.headers.get('cf-connecting-ip');
    const metodoLeitura = request.method === 'GET' || request.method === 'HEAD';

    // Healthcheck
    if (path === '/' || path === '/health' || path === '/status' || path === '/api/ip/health') {
      if (!metodoLeitura) return json({ ok: false, erro: 'METODO_NAO_PERMITIDO' }, 405, { ...rateHeaders, Allow: 'GET, HEAD, OPTIONS' });
      return rotaHealth(request, config, ipCliente, rateHeaders);
    }

    if (path === '/api/ip/fontes') {
      if (!metodoLeitura) return json({ ok: false, erro: 'METODO_NAO_PERMITIDO' }, 405, { ...rateHeaders, Allow: 'GET, HEAD, OPTIONS' });
      return rotaFontes(rateHeaders);
    }

    // Geolocalização do próprio cliente
    if (path === '/api/ip/me' || path === '/api/ip/meu') {
      if (!metodoLeitura) return json({ ok: false, erro: 'METODO_NAO_PERMITIDO' }, 405, { ...rateHeaders, Allow: 'GET, HEAD, OPTIONS' });
      if (!cfDisponivel(request)) return erroCfIndisponivel(ipCliente || null, privado);
      return json({ ok: true, ...montarGeolocalizacaoCf(request.cf, ipCliente) }, 200, privado);
    }

    if (path === '/api/ip/me/card.svg' || path === '/api/ip/meu/card.svg') {
      if (!metodoLeitura) return json({ ok: false, erro: 'METODO_NAO_PERMITIDO' }, 405, { ...rateHeaders, Allow: 'GET, HEAD, OPTIONS' });
      if (!cfDisponivel(request)) return erroCfIndisponivel(ipCliente || null, privado);
      const svg = renderIpCardSvg(montarGeolocalizacaoCf(request.cf, ipCliente));
      return new Response(svg, {
        headers: { 'Content-Type': 'image/svg+xml; charset=utf-8', ...CORS_HEADERS, ...privado }
      });
    }

    // Geofencing (somente sobre o país do cliente)
    if (path === '/api/ip/geofencing') {
      let ipInformado;
      let permitidosBrutos;
      let bloqueadosBrutos;

      if (request.method === 'POST') {
        const { corpo, erro } = await lerCorpoJson(request);
        if (erro) {
          return json({
            ok: false,
            erro,
            mensagem: erro === 'CORPO_MUITO_GRANDE'
              ? `O corpo excede ${MAX_CORPO_BYTES} bytes.`
              : 'O corpo deve ser um objeto JSON válido.'
          }, erro === 'CORPO_MUITO_GRANDE' ? 413 : 400, rateHeaders);
        }
        ipInformado = corpo.ip;
        permitidosBrutos = corpo.permitidos;
        bloqueadosBrutos = corpo.bloqueados;
      } else if (request.method === 'GET' || request.method === 'HEAD') {
        ipInformado = url.searchParams.has('ip') ? url.searchParams.get('ip') : undefined;
        permitidosBrutos = url.searchParams.has('permitidos') ? url.searchParams.get('permitidos') : undefined;
        bloqueadosBrutos = url.searchParams.has('bloqueados') ? url.searchParams.get('bloqueados') : undefined;
      } else {
        return json({ ok: false, erro: 'METODO_NAO_PERMITIDO' }, 405, { ...rateHeaders, Allow: 'GET, POST, OPTIONS' });
      }

      const permitidos = validarListaPaises(permitidosBrutos, 'permitidos');
      if (!permitidos.ok) return json({ ok: false, erro: 'LISTA_INVALIDA', mensagem: permitidos.mensagem }, 400, rateHeaders);
      const bloqueados = validarListaPaises(bloqueadosBrutos, 'bloqueados');
      if (!bloqueados.ok) return json({ ok: false, erro: 'LISTA_INVALIDA', mensagem: bloqueados.mensagem }, 400, rateHeaders);

      if (ipInformado !== undefined && ipInformado !== null && ipInformado !== '') {
        const resposta = checarIpInformado(ipInformado, ipCliente, rateHeaders);
        if (resposta) return resposta;
      }

      if (!cfDisponivel(request)) return erroCfIndisponivel(ipCliente || null, privado);

      const decisao = verificarGeofencing(request.cf.country, permitidos.lista, bloqueados.lista);
      return json({
        ok: true,
        ip: ipCliente && validarIp(ipCliente).valido ? ipCliente : null,
        escopo: 'País do cliente que consulta, conforme Cloudflare request.cf.',
        paisCodigoBruto: classificarPaisCf(request.cf.country).bruto,
        paisCodigo: decisao.paisCodigo,
        isTor: decisao.isTor,
        decisao: decisao.decisao,
        acessoPermitido: decisao.acessoPermitido,
        motivo: decisao.motivo,
        regras: { permitidos: permitidos.lista, bloqueados: bloqueados.lista },
        fonte: FONTE_CLOUDFLARE,
        avisoPrecisao: AVISO_PRECISAO
      }, 200, privado);
    }

    // Rotas removidas: consulta de IP/ASN arbitrário
    if (path === '/api/ip' && url.searchParams.has('ip')) {
      const resposta = checarIpInformado(url.searchParams.get('ip'), ipCliente, rateHeaders);
      return resposta || erro501(rateHeaders, 'Para o seu próprio IP use GET /api/ip/me.');
    }

    const matchAsn = path.match(/^\/api\/ip\/asn\/([^/]+)$/i);
    if (matchAsn) return erro501(rateHeaders);

    const matchCard = path.match(/^\/api\/ip\/([^/]+)\/card\.svg$/i);
    const matchIp = path.match(/^\/api\/ip\/([^/]+)$/i);
    const segmento = matchCard ? matchCard[1] : matchIp ? matchIp[1] : null;
    if (segmento !== null) {
      let ipPath;
      try { ipPath = decodeURIComponent(segmento); } catch (_) { ipPath = segmento; }
      if (candidatoAIp(ipPath)) {
        const resposta = checarIpInformado(ipPath, ipCliente, rateHeaders);
        return resposta || erro501(rateHeaders, 'Para o seu próprio IP use GET /api/ip/me ou GET /api/ip/me/card.svg.');
      }
    }

    return json({
      ok: false,
      erro: 'ROTA_NAO_ENCONTRADA',
      mensagem: `Rota "${path}" não existe.`,
      rotas: ['/', '/health', '/status', '/api/ip/health', '/api/ip/me', '/api/ip/geofencing', '/api/ip/me/card.svg', '/api/ip/fontes']
    }, 404, rateHeaders);
  }
};
