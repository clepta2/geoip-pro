/**
 * ip-engine.js — Funções puras e testáveis do GeoIP Pro.
 *
 * Nenhum dado fixo de geolocalização, ASN, reputação ou rede mora aqui.
 * A única fonte de geolocalização é `request.cf` do Cloudflare Workers
 * (IncomingRequestCfProperties), que descreve o IP do próprio cliente.
 *
 * @see https://developers.cloudflare.com/workers/runtime-apis/request/
 * @license MIT
 */

export const FONTE_CLOUDFLARE = 'Cloudflare request.cf';

export const AVISO_PRECISAO =
  'Geolocalização por IP é uma estimativa, não uma ciência exata: nada vincula um endereço IP a um local físico. ' +
  'A Cloudflare não garante precisão nem oferece SLA de precisão ou de atualização desses dados. ' +
  'Não use como único sinal em casos críticos ou de conformidade (ex.: restrições por estado/região).';

export const MAX_PAISES_POR_LISTA = 50;

const REGEX_PAIS_ISO2 = /^[A-Z]{2}$/;

// ---------------------------------------------------------------------------
// Parsing e validação de IP
// ---------------------------------------------------------------------------

/** Retorna [a, b, c, d] ou null. Só decimal 0–255, sem zero à esquerda. */
function parseIpv4(texto) {
  if (typeof texto !== 'string') return null;
  const partes = texto.split('.');
  if (partes.length !== 4) return null;
  const octetos = [];
  for (const p of partes) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    octetos.push(n);
  }
  return octetos;
}

/** Retorna array de 8 grupos de 16 bits ou null. Aceita `::` e sufixo IPv4. */
function parseIpv6(texto) {
  if (typeof texto !== 'string' || texto.length < 2 || texto.length > 45) return null;
  if (!texto.includes(':')) return null;
  if (/[^0-9a-fA-F:.]/.test(texto)) return null;

  let t = texto;
  const ultimoDoisPontos = t.lastIndexOf(':');
  const sufixo = t.slice(ultimoDoisPontos + 1);
  if (sufixo.includes('.')) {
    const v4 = parseIpv4(sufixo);
    if (!v4) return null;
    t = `${t.slice(0, ultimoDoisPontos + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }

  if (t.includes(':::')) return null;
  const metades = t.split('::');
  if (metades.length > 2) return null;

  const ler = (s) => (s === '' ? [] : s.split(':'));
  const cabeca = ler(metades[0]);
  const cauda = metades.length === 2 ? ler(metades[1]) : [];
  const grupos = [...cabeca, ...cauda];
  if (!grupos.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return null;

  if (metades.length === 1) {
    return grupos.length === 8 ? grupos.map((g) => parseInt(g, 16)) : null;
  }
  if (grupos.length > 7) return null;
  const zeros = new Array(8 - grupos.length).fill('0');
  return [...cabeca, ...zeros, ...cauda].map((g) => parseInt(g, 16));
}

/**
 * Valida um endereço IPv4 ou IPv6 (sem espaços, sem zona `%`, sem máscara).
 * @returns {{valido: boolean, versao: 'IPv4'|'IPv6'|null}}
 */
export function validarIp(ip) {
  if (parseIpv4(ip)) return { valido: true, versao: 'IPv4' };
  if (parseIpv6(ip)) return { valido: true, versao: 'IPv6' };
  return { valido: false, versao: null };
}

/**
 * Chave canônica para comparar dois IPs (IPv6 em formas diferentes e
 * IPv4-mapeado equivalem ao mesmo endereço). null se inválido.
 */
export function chaveIp(ip) {
  const v4 = parseIpv4(ip);
  if (v4) return `v4:${v4.join('.')}`;
  const v6 = parseIpv6(ip);
  if (!v6) return null;
  if (v6.slice(0, 5).every((g) => g === 0) && v6[5] === 0xffff) {
    return `v4:${v6[6] >> 8}.${v6[6] & 255}.${v6[7] >> 8}.${v6[7] & 255}`;
  }
  return `v6:${v6.map((g) => g.toString(16)).join(':')}`;
}

function ipv4PrivadoOuBogon([a, b, c]) {
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT RFC 6598
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
  if (a === 192 && b === 168) return true; // RFC 1918
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24 e documentação 192.0.2.0/24
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // documentação
  if (a === 203 && b === 0 && c === 113) return true; // documentação
  if (a >= 224) return true; // multicast e reservado (inclui broadcast)
  return false;
}

/**
 * Cálculo determinístico sobre o endereço: privado, loopback, link-local,
 * CGNAT, documentação, multicast ou reservado.
 * @returns {boolean|null} null quando o IP é inválido.
 */
export function isIpPrivadoOuBogon(ip) {
  const v4 = parseIpv4(ip);
  if (v4) return ipv4PrivadoOuBogon(v4);

  const g = parseIpv6(ip);
  if (!g) return null;

  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return ipv4PrivadoOuBogon([g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255]);
  }
  if (g.slice(0, 7).every((x) => x === 0) && g[7] <= 1) return true; // :: e ::1
  if ((g[0] & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
  if ((g[0] & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((g[0] & 0xff00) === 0xff00) return true; // multicast ff00::/8
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentação 2001:db8::/32
  return false;
}

// ---------------------------------------------------------------------------
// Países (nome vem da plataforma via Intl, não de tabela própria)
// ---------------------------------------------------------------------------

let nomesRegiao;
function obterNomesRegiao() {
  if (nomesRegiao === undefined) {
    try {
      nomesRegiao = new Intl.DisplayNames(['pt-BR'], { type: 'region' });
    } catch (_) {
      nomesRegiao = null;
    }
  }
  return nomesRegiao;
}

/** Nome do país em pt-BR via Intl.DisplayNames; cai para o próprio código. */
export function nomePais(codigo) {
  if (typeof codigo !== 'string' || !REGEX_PAIS_ISO2.test(codigo)) return null;
  try {
    const nomes = obterNomesRegiao();
    const nome = nomes ? nomes.of(codigo) : null;
    return typeof nome === 'string' && nome ? nome : codigo;
  } catch (_) {
    return codigo;
  }
}

// ---------------------------------------------------------------------------
// request.cf → resposta
// ---------------------------------------------------------------------------

function texto(valor) {
  return typeof valor === 'string' && valor.trim() !== '' ? valor : null;
}

// cf entrega latitude/longitude como string; Number('') e Number(null) dariam 0.
function coordenada(valor, limite) {
  if (typeof valor !== 'string' && typeof valor !== 'number') return null;
  if (typeof valor === 'string' && valor.trim() === '') return null;
  const n = Number(valor);
  return Number.isFinite(n) && Math.abs(n) <= limite ? n : null;
}

function asnTexto(valor) {
  return typeof valor === 'number' && Number.isInteger(valor) && valor >= 0 ? `AS${valor}` : null;
}

/** 'XX' = sem dado de país; 'T1' = rede Tor (documentado pela Cloudflare). */
export function classificarPaisCf(country) {
  if (typeof country !== 'string' || country.trim() === '') return { codigo: null, bruto: null, isTor: null };
  if (country === 'T1') return { codigo: null, bruto: 'T1', isTor: true };
  if (country === 'XX') return { codigo: null, bruto: 'XX', isTor: null };
  if (REGEX_PAIS_ISO2.test(country)) return { codigo: country, bruto: country, isTor: false };
  return { codigo: null, bruto: country, isTor: null };
}

/**
 * Monta a resposta de geolocalização do cliente a partir de `request.cf`.
 * Campos ausentes ou nulos saem `null`; nada é preenchido por padrão.
 * @param {object} cf  request.cf
 * @param {string|null} ipCliente  cabeçalho cf-connecting-ip
 */
export function montarGeolocalizacaoCf(cf, ipCliente) {
  const c = cf && typeof cf === 'object' ? cf : {};
  const ipInfo = typeof ipCliente === 'string' ? validarIp(ipCliente) : { valido: false, versao: null };
  const pais = classificarPaisCf(c.country);

  return {
    ip: ipInfo.valido ? ipCliente : null,
    versao: ipInfo.versao,
    isPrivadoOuBogon: ipInfo.valido ? isIpPrivadoOuBogon(ipCliente) : null,
    geolocalizacao: {
      paisCodigo: pais.codigo,
      paisNome: nomePais(pais.codigo),
      continente: texto(c.continent),
      regiao: texto(c.region),
      regiaoCodigo: texto(c.regionCode),
      cidade: texto(c.city),
      codigoPostal: texto(c.postalCode),
      latitude: coordenada(c.latitude, 90),
      longitude: coordenada(c.longitude, 180),
      fusoHorario: texto(c.timezone),
      ueMembro: c.isEUCountry === '1' ? true : null
    },
    rede: {
      asn: asnTexto(c.asn),
      organizacao: texto(c.asOrganization)
    },
    cloudflare: {
      colo: texto(c.colo),
      codigoPaisBruto: pais.bruto
    },
    isTor: pais.isTor,
    fonte: FONTE_CLOUDFLARE,
    avisoPrecisao: AVISO_PRECISAO
  };
}

// ---------------------------------------------------------------------------
// Geofencing (somente sobre o país do cliente vindo do cf)
// ---------------------------------------------------------------------------

/**
 * Valida uma lista de países ISO-2 maiúsculos (array ou string separada por vírgula).
 * @returns {{ok: true, lista: string[]} | {ok: false, mensagem: string}}
 */
export function validarListaPaises(valor, nomeCampo = 'lista') {
  if (valor === undefined || valor === null) return { ok: true, lista: [] };

  let itens;
  if (Array.isArray(valor)) {
    itens = valor;
  } else if (typeof valor === 'string') {
    itens = valor.trim() === '' ? [] : valor.split(',');
  } else {
    return { ok: false, mensagem: `"${nomeCampo}" deve ser um array ou texto separado por vírgulas de códigos ISO-2 maiúsculos.` };
  }

  if (itens.length > MAX_PAISES_POR_LISTA) {
    return { ok: false, mensagem: `"${nomeCampo}" aceita no máximo ${MAX_PAISES_POR_LISTA} países.` };
  }

  const lista = [];
  for (const item of itens) {
    const codigo = typeof item === 'string' ? item.trim() : item;
    if (typeof codigo !== 'string' || !REGEX_PAIS_ISO2.test(codigo)) {
      return { ok: false, mensagem: `"${nomeCampo}" contém valor inválido; use códigos ISO-2 maiúsculos (ex.: BR).` };
    }
    if (!lista.includes(codigo)) lista.push(codigo);
  }
  return { ok: true, lista };
}

/**
 * @param {string|null} paisCf  `request.cf.country` bruto (inclui 'XX' e 'T1')
 * @returns {{decisao: 'PERMITIDO'|'NEGADO'|'INDETERMINADO', acessoPermitido: boolean|null, motivo: string, paisCodigo: string|null, isTor: boolean|null}}
 */
export function verificarGeofencing(paisCf, permitidos = [], bloqueados = []) {
  const pais = classificarPaisCf(paisCf);

  if (pais.isTor === true) {
    return {
      decisao: 'INDETERMINADO',
      acessoPermitido: null,
      motivo: 'Cliente na rede Tor (country=T1): o país real não é conhecido, então o geofencing não decide.',
      paisCodigo: null,
      isTor: true
    };
  }
  if (!pais.codigo) {
    return {
      decisao: 'INDETERMINADO',
      acessoPermitido: null,
      motivo: 'A Cloudflare não informou o país deste cliente (ausente, nulo ou XX); o geofencing não decide.',
      paisCodigo: null,
      isTor: pais.isTor
    };
  }

  const montar = (decisao, acessoPermitido, motivo) => ({
    decisao,
    acessoPermitido,
    motivo,
    paisCodigo: pais.codigo,
    isTor: false
  });

  if (bloqueados.includes(pais.codigo)) {
    return montar('NEGADO', false, `País "${pais.codigo}" está na lista de bloqueados.`);
  }
  if (permitidos.length > 0 && !permitidos.includes(pais.codigo)) {
    return montar('NEGADO', false, `País "${pais.codigo}" não está na lista de permitidos.`);
  }
  return montar(
    'PERMITIDO',
    true,
    permitidos.length > 0
      ? `País "${pais.codigo}" está na lista de permitidos.`
      : `País "${pais.codigo}" não está bloqueado e nenhuma lista de permitidos foi informada.`
  );
}

// ---------------------------------------------------------------------------
// Card SVG
// ---------------------------------------------------------------------------

/** Escapa texto para XML e remove caracteres de controle inválidos em XML 1.0. */
export function escaparXml(valor) {
  return String(valor)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function campoSvg(valor, max = 40) {
  if (valor === null || valor === undefined || valor === '') return '—';
  const s = String(valor);
  return escaparXml(s.length > max ? `${s.slice(0, max - 1)}…` : s);
}

/** Renderiza o card do próprio cliente. Todo valor vindo do cf é escapado. */
export function renderIpCardSvg(dados) {
  const d = dados || {};
  const g = d.geolocalizacao || {};
  const r = d.rede || {};
  const cf = d.cloudflare || {};

  const local = [g.cidade, g.regiao, g.paisNome].filter(Boolean).join(', ');
  const coords = g.latitude != null && g.longitude != null ? `${g.latitude}, ${g.longitude}` : null;
  const tor = d.isTor === true ? 'SIM (country=T1)' : d.isTor === false ? 'NÃO' : 'indeterminado';

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 300" width="680" height="300" role="img" aria-label="Geolocalização do cliente (estimativa)">
  <rect width="680" height="300" rx="16" fill="#0a1224" stroke="#1e293b" stroke-width="1.5"/>
  <text x="36" y="38" font-family="system-ui, sans-serif" font-size="12" font-weight="800" fill="#a3e635" letter-spacing="1">GEOIP PRO • GEOLOCALIZAÇÃO DO CLIENTE (ESTIMATIVA)</text>
  <text x="36" y="80" font-family="ui-monospace, monospace" font-size="26" font-weight="900" fill="#f8fafc">${campoSvg(d.ip, 45)}</text>
  <text x="36" y="104" font-family="system-ui, sans-serif" font-size="13" font-weight="600" fill="#94a3b8">${campoSvg(local, 80)}</text>

  <g font-family="system-ui, sans-serif" font-size="12" fill="#cbd5e1">
    <text x="36" y="144">País: ${campoSvg(g.paisCodigo)}   Continente: ${campoSvg(g.continente)}</text>
    <text x="36" y="166">Coordenadas: ${campoSvg(coords)}</text>
    <text x="36" y="188">Fuso horário: ${campoSvg(g.fusoHorario)}</text>
    <text x="36" y="210">ASN: ${campoSvg(r.asn)}   Organização: ${campoSvg(r.organizacao, 36)}</text>
    <text x="36" y="232">Rede Tor: ${campoSvg(tor)}   Colo Cloudflare: ${campoSvg(cf.colo)}</text>
  </g>

  <text x="36" y="266" font-family="system-ui, sans-serif" font-size="10.5" fill="#64748b">Fonte: ${campoSvg(d.fonte)}. Estimativa sem garantia de precisão; não use como único sinal em casos críticos.</text>
</svg>`;
}
