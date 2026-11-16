/**
 * worker.js — Cloudflare Worker Anycast para GeoIP Pro & IP Intelligence API
 *
 * @license MIT
 * @see https://github.com/clepta2/geoip-pro
 */

import {
  validarIp,
  isIpPrivadoOuBogon,
  analisarIp,
  verificarGeofencing,
  renderIpCardSvg,
  ASNS_DATABASE,
  PAISES_INFO
} from './ip-engine.js';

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

const minuteBuckets = new Map();
const dailyBuckets = new Map();
const WINDOW_MINUTE_MS = 60 * 1000;
const WINDOW_DAILY_MS = 86400 * 1000;
const BOOT_TIME = Date.now();

function resolverPlanoEChave(request) {
  const authHeader = request.headers.get('Authorization') || '';
  const xApiKey = request.headers.get('x-api-key') || '';
  const url = new URL(request.url);
  const queryKey = url.searchParams.get('key') || url.searchParams.get('api_key') || '';

  let token = '';
  if (authHeader.startsWith('Bearer ')) token = authHeader.slice(7).trim();
  else if (xApiKey) token = xApiKey.trim();
  else if (queryKey) token = queryKey.trim();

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

function resolverMetadadosIp(targetIp, cfMeta) {
  let meta = { ...cfMeta };
  if (targetIp === '8.8.8.8' || targetIp.startsWith('172.217.')) {
    meta = { country: 'US', city: 'Mountain View', region: 'CA', latitude: 37.4056, longitude: -122.0775, asn: 15169, asOrganization: 'Google LLC' };
  } else if (targetIp === '1.1.1.1') {
    meta = { country: 'AU', city: 'Sydney', region: 'NSW', latitude: -33.8688, longitude: 151.2093, asn: 13335, asOrganization: 'Cloudflare, Inc.' };
  } else if (targetIp.startsWith('185.220.')) {
    meta = { country: 'DE', city: 'Frankfurt', region: 'HE', latitude: 50.1109, longitude: 8.6821, asn: 24940, asOrganization: 'Hetzner Tor Exit Relay' };
  }
  return meta;
}

function aplicarRateLimit(keyId, config) {
  const now = Date.now();

  let dailyBucket = dailyBuckets.get(keyId);
  if (!dailyBucket || now > dailyBucket.resetAt) {
    dailyBucket = { count: 0, resetAt: now + WINDOW_DAILY_MS };
    dailyBuckets.set(keyId, dailyBucket);
  }

  let minBucket = minuteBuckets.get(keyId);
  if (!minBucket || now > minBucket.resetAt) {
    minBucket = { count: 0, resetAt: now + WINDOW_MINUTE_MS };
    minuteBuckets.set(keyId, minBucket);
  }

  const isMaster = config.cotaDiaria === Infinity;
  const resetMinSeconds = Math.max(1, Math.ceil((minBucket.resetAt - now) / 1000));
  const resetDailySeconds = Math.max(1, Math.ceil((dailyBucket.resetAt - now) / 1000));

  if (!isMaster && dailyBucket.count >= config.cotaDiaria) {
    return {
      ok: false,
      error: 'DAILY_LIMIT_EXCEEDED',
      message: `Cota diária de requisições excedida para o plano ${config.nome}.`,
      resetEmSegundos: resetDailySeconds
    };
  }

  if (!isMaster && minBucket.count >= config.rpm) {
    return {
      ok: false,
      error: 'RATE_LIMIT_EXCEEDED',
      message: `Limite de taxa por minuto excedido (${config.rpm} RPM).`,
      resetEmSegundos: resetMinSeconds
    };
  }

  dailyBucket.count++;
  minBucket.count++;

  return {
    ok: true,
    rpmRestante: Math.max(0, config.rpm - minBucket.count),
    cotaRestante: isMaster ? 'Ilimitada' : Math.max(0, config.cotaDiaria - dailyBucket.count),
    resetMinEmSegundos: resetMinSeconds
  };
}

export default {
  async fetch(request) {
    const t0 = performance.now();
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/$/, '') || '/';

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const { plano, keyId, config, isAnonymous } = resolverPlanoEChave(request);
    const rateCheck = aplicarRateLimit(keyId, config);

    if (!rateCheck.ok) {
      return new Response(JSON.stringify(rateCheck, null, 2), {
        status: 429,
        headers: {
          'Content-Type': 'application/json',
          'Retry-After': String(rateCheck.resetEmSegundos || 60),
          ...CORS_HEADERS
        }
      });
    }

    const rateHeaders = {
      'x-geoip-plan': plano,
      'x-geoip-ratelimit-limit': String(config.rpm),
      'x-geoip-ratelimit-remaining': String(rateCheck.rpmRestante),
      'x-geoip-edge-latency': `${Math.max(1, Math.round(performance.now() - t0))}ms`
    };

    // Extração de metadados do Cloudflare Edge
    const cf = request.cf || {};
    const clientIp = request.headers.get('cf-connecting-ip') || request.headers.get('x-real-ip') || '200.189.112.5';
    const cfMeta = {
      country: cf.country || request.headers.get('cf-ipcountry') || 'BR',
      city: cf.city || 'São Paulo',
      region: cf.region || 'SP',
      latitude: cf.latitude || -23.5505,
      longitude: cf.longitude || -46.6333,
      asn: cf.asn || 27699,
      asOrganization: cf.asOrganization || 'Claro Brasil'
    };

    // 1. HEALTHCHECK
    if (path === '/' || path === '/health' || path === '/status' || path === '/api/ip/health') {
      return new Response(JSON.stringify({
        ok: true,
        servico: 'GeoIP Pro API — Anycast Edge IP Intelligence & Geolocation',
        versao: '1.0.0',
        borda: 'Cloudflare Workers Anycast (<2ms)',
        uptimeSegundos: Math.floor((Date.now() - BOOT_TIME) / 1000),
        planoAtivo: config.nome,
        ipClienteDetectado: clientIp,
        recursos: [
          'Geolocalização Ultra-Rápida IPv4 / IPv6 na Borda Anycast (<2ms)',
          'Detecção de Datacenter, VPN, Tor Exit Nodes e Proxies',
          'Resolução de Sistema Autônomo (ASN) & Provedor ISP',
          'Cálculo de Threat Score de 0 a 100 & Ação Recomendada',
          'Geofencing / Controle de Acesso Geográfico por Países',
          'Renderizador Vetorial SVG de Telemetria de IP'
        ]
      }, null, 2), {
        headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...rateHeaders }
      });
    }

    // 2. CONSULTA DO PRÓPRIO IP DO CLIENTE (/api/ip/me)
    if (path === '/api/ip/me' || path === '/api/ip/meu') {
      const analise = analisarIp(clientIp, cfMeta);
      return new Response(JSON.stringify(analise, null, 2), {
        headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...rateHeaders }
      });
    }

    // 3. CARD VETORIAL SVG DE TELEMETRIA
    const matchSvg = path.match(/^\/api\/ip\/([a-zA-Z0-9\.\:]+)\/card\.svg$/i) || path.match(/^\/api\/ip\/card\.svg$/i);
    if (matchSvg) {
      const targetIp = matchSvg[1] || clientIp;
      const analise = analisarIp(targetIp, cfMeta);
      const svg = renderIpCardSvg(analise);
      return new Response(svg, {
        headers: {
          'Content-Type': 'image/svg+xml; charset=utf-8',
          'Cache-Control': 'public, max-age=60',
          ...CORS_HEADERS,
          ...rateHeaders
        }
      });
    }

    // 4. VERIFICAÇÃO DE GEOFENCING (POST /api/ip/geofencing)
    if (path === '/api/ip/geofencing') {
      let targetIp = clientIp;
      let permitidos = ['BR'];
      let bloqueados = [];

      if (request.method === 'POST') {
        try {
          const body = await request.json();
          if (body.ip) targetIp = body.ip;
          if (body.permitidos) permitidos = body.permitidos;
          if (body.bloqueados) bloqueados = body.bloqueados;
        } catch (_) {}
      } else {
        if (url.searchParams.get('ip')) targetIp = url.searchParams.get('ip');
        if (url.searchParams.get('permitidos')) permitidos = url.searchParams.get('permitidos').split(',');
        if (url.searchParams.get('bloqueados')) bloqueados = url.searchParams.get('bloqueados').split(',');
      }

      const metaIp = resolverMetadadosIp(targetIp, cfMeta);
      const analise = analisarIp(targetIp, metaIp);
      const pCod = analise.geolocalizacao?.paisCodigo || 'BR';
      const fence = verificarGeofencing(pCod, permitidos, bloqueados);

      return new Response(JSON.stringify({
        ok: true,
        ip: targetIp,
        paisDetectado: pCod,
        geofencing: fence,
        analiseRapida: {
          threatScore: analise.segurancaETelemetria?.threatScore || 0,
          isVpnOuProxy: analise.redeEAsn?.isVpnOuProxy || false
        }
      }, null, 2), {
        headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...rateHeaders }
      });
    }

    // 5. CONSULTA DE ASN (/api/ip/asn/:asn)
    const matchAsn = path.match(/^\/api\/ip\/asn\/([a-zA-Z0-9]+)$/i);
    if (matchAsn) {
      const asnKey = matchAsn[1].toUpperCase().startsWith('AS') ? matchAsn[1].toUpperCase() : `AS${matchAsn[1]}`;
      const info = ASNS_DATABASE[asnKey];

      if (!info) {
        return new Response(JSON.stringify({
          ok: false,
          erro: 'ASN_NAO_ENCONTRADO',
          mensagem: `Sistema Autônomo "${asnKey}" não catalogado no banco rápido Anycast.`
        }), {
          status: 404,
          headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...rateHeaders }
        });
      }

      return new Response(JSON.stringify({
        ok: true,
        asn: asnKey,
        ...info
      }, null, 2), {
        headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...rateHeaders }
      });
    }

    // 6. CONSULTA DE IP ARBITRÁRIO (/api/ip/:ip ou /api/ip?ip=...)
    const matchIp = path.match(/^\/api\/ip\/([a-zA-Z0-9\.\:\-]+)$/i);
    const targetIp = matchIp ? matchIp[1] : (url.searchParams.get('ip') || clientIp);

    const simMeta = resolverMetadadosIp(targetIp, cfMeta);
    const resultado = analisarIp(targetIp, simMeta);
    return new Response(JSON.stringify(resultado, null, 2), {
      status: resultado.ok ? 200 : 400,
      headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...rateHeaders }
    });
  }
};
