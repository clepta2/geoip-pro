/**
 * ip-engine.js
 * Motor Soberano de Geolocalização, ASN Intelligence & Detecção de VPN/Tor/Datacenter
 * GeoIP Pro API Anycast (<2ms)
 * 
 * @license MIT
 * @see https://github.com/clepta2/geoip-pro
 */

export const ASNS_DATABASE = {
  // Datacenters e Nuvem Pública
  'AS16509': { nome: 'Amazon.com / AWS', tipo: 'datacenter', pais: 'US', risco: 65 },
  'AS14618': { nome: 'Amazon AWS EC2', tipo: 'datacenter', pais: 'US', risco: 65 },
  'AS15169': { nome: 'Google LLC', tipo: 'datacenter', pais: 'US', risco: 50 },
  'AS8075': { nome: 'Microsoft Corporation / Azure', tipo: 'datacenter', pais: 'US', risco: 60 },
  'AS14061': { nome: 'DigitalOcean, LLC', tipo: 'datacenter', pais: 'US', risco: 75 },
  'AS24940': { nome: 'Hetzner Online GmbH', tipo: 'datacenter', pais: 'DE', risco: 80 },
  'AS16276': { nome: 'OVH SAS', tipo: 'datacenter', pais: 'FR', risco: 75 },
  'AS63949': { nome: 'Linode, LLC / Akamai', tipo: 'datacenter', pais: 'US', risco: 70 },
  'AS13335': { nome: 'Cloudflare, Inc.', tipo: 'cdn_edge', pais: 'US', risco: 15 },
  'AS20940': { nome: 'Akamai Technologies', tipo: 'cdn_edge', pais: 'US', risco: 20 },

  // Provedores Residenciais & Móveis (Brasil)
  'AS27699': { nome: 'Claro Brasil / NET Residencial', tipo: 'residencial', pais: 'BR', cidade: 'São Paulo', risco: 5 },
  'AS18881': { nome: 'Telefônica Brasil / Vivo Fibra', tipo: 'residencial', pais: 'BR', cidade: 'São Paulo', risco: 5 },
  'AS28573': { nome: 'Claro S.A. Móvel 4G/5G', tipo: 'movel', pais: 'BR', cidade: 'Rio de Janeiro', risco: 5 },
  'AS26615': { nome: 'TIM Brasil Móvel', tipo: 'movel', pais: 'BR', cidade: 'Rio de Janeiro', risco: 5 },
  'AS28329': { nome: 'Oi Telecomunicações', tipo: 'residencial', pais: 'BR', cidade: 'Belo Horizonte', risco: 10 },
  'AS53006': { nome: 'Algar Telecom', tipo: 'residencial', pais: 'BR', cidade: 'Uberlândia', risco: 10 },
  'AS28594': { nome: 'Brisanet Telecomunicações', tipo: 'residencial', pais: 'BR', cidade: 'Fortaleza', risco: 5 },

  // Provedores Internacionais Conhecidos
  'AS7922': { nome: 'Comcast Cable Communications', tipo: 'residencial', pais: 'US', cidade: 'Filadélfia', risco: 10 },
  'AS7018': { nome: 'AT&T Services, Inc.', tipo: 'residencial', pais: 'US', cidade: 'Dallas', risco: 10 },
  'AS3320': { nome: 'Deutsche Telekom AG', tipo: 'residencial', pais: 'DE', cidade: 'Frankfurt', risco: 5 },
  'AS12322': { nome: 'Free SAS', tipo: 'residencial', pais: 'FR', cidade: 'Paris', risco: 5 },
  'AS2860': { nome: 'NOS Comunicações', tipo: 'residencial', pais: 'PT', cidade: 'Lisboa', risco: 5 }
};

export const TOR_EXIT_NODES = new Set([
  '185.220.101.5', '185.220.101.6', '185.220.101.7', '185.220.102.8',
  '198.98.56.12', '109.70.100.25', '171.25.193.20', '195.176.3.23'
]);

export const PAISES_INFO = {
  'BR': { nome: 'Brasil', nomeIngles: 'Brazil', continente: 'América do Sul', codigoContinente: 'SA', moeda: 'BRL', simboloMoeda: 'R$', fusoHorarioPadrao: 'America/Sao_Paulo', dddDDI: '+55' },
  'US': { nome: 'Estados Unidos', nomeIngles: 'United States', continente: 'América do Norte', codigoContinente: 'NA', moeda: 'USD', simboloMoeda: '$', fusoHorarioPadrao: 'America/New_York', dddDDI: '+1' },
  'PT': { nome: 'Portugal', nomeIngles: 'Portugal', continente: 'Europa', codigoContinente: 'EU', moeda: 'EUR', simboloMoeda: '€', fusoHorarioPadrao: 'Europe/Lisbon', dddDDI: '+351' },
  'DE': { nome: 'Alemanha', nomeIngles: 'Germany', continente: 'Europa', codigoContinente: 'EU', moeda: 'EUR', simboloMoeda: '€', fusoHorarioPadrao: 'Europe/Berlin', dddDDI: '+49' },
  'GB': { nome: 'Reino Unido', nomeIngles: 'United Kingdom', continente: 'Europa', codigoContinente: 'EU', moeda: 'GBP', simboloMoeda: '£', fusoHorarioPadrao: 'Europe/London', dddDDI: '+44' },
  'FR': { nome: 'França', nomeIngles: 'France', continente: 'Europa', codigoContinente: 'EU', moeda: 'EUR', simboloMoeda: '€', fusoHorarioPadrao: 'Europe/Paris', dddDDI: '+33' },
  'AR': { nome: 'Argentina', nomeIngles: 'Argentina', continente: 'América do Sul', codigoContinente: 'SA', moeda: 'ARS', simboloMoeda: '$', fusoHorarioPadrao: 'America/Argentina/Buenos_Aires', dddDDI: '+54' },
  'ES': { nome: 'Espanha', nomeIngles: 'Spain', continente: 'Europa', codigoContinente: 'EU', moeda: 'EUR', simboloMoeda: '€', fusoHorarioPadrao: 'Europe/Madrid', dddDDI: '+34' },
  'CA': { nome: 'Canadá', nomeIngles: 'Canada', continente: 'América do Norte', codigoContinente: 'NA', moeda: 'CAD', simboloMoeda: 'C$', fusoHorarioPadrao: 'America/Toronto', dddDDI: '+1' }
};

/**
 * Valida sintaxe IPv4 ou IPv6
 */
export function validarIp(ip) {
  const clean = String(ip || '').trim();
  const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(clean);
  if (isIpv4) {
    const parts = clean.split('.').map(Number);
    const valid = parts.every(p => p >= 0 && p <= 255);
    return { valido: valid, versao: 'IPv4', ip: clean };
  }

  const isIpv6 = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/.test(clean) || clean === '::1';
  if (isIpv6) {
    return { valido: true, versao: 'IPv6', ip: clean.toLowerCase() };
  }

  return { valido: false, versao: null, ip: clean };
}

/**
 * Detecta se o IP é privado, loopback ou reservado (Bogon IP)
 */
export function isIpPrivadoOuBogon(ip) {
  const clean = String(ip || '').trim();
  if (clean === '127.0.0.1' || clean === 'localhost' || clean === '::1') return true;

  // Faixas privadas RFC 1918
  if (/^10\./.test(clean)) return true;
  if (/^192\.168\./.test(clean)) return true;
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(clean)) return true;
  if (/^169\.254\./.test(clean)) return true; // Link-local
  if (/^100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\./.test(clean)) return true; // CGNAT RFC 6598

  return false;
}

/**
 * Resolve Geolocalização e Inteligência de Ameaças do IP
 */
export function analisarIp(ipInput, cfHeaders = {}) {
  const val = validarIp(ipInput);
  if (!val.valido) {
    return {
      ok: false,
      erro: 'IP_INVALIDO',
      mensagem: `O endereço "${ipInput}" não é um IPv4 ou IPv6 válido.`
    };
  }

  const ip = val.ip;
  const isBogon = isIpPrivadoOuBogon(ip);

  if (isBogon) {
    return {
      ok: true,
      ip,
      versao: val.versao,
      tipoRede: 'REDE_PRIVADA_RESERVADA (BOGON)',
      pais: 'Localhost / Rede Local',
      cidade: 'Localhost',
      isPrivadoOuBogon: true,
      isDatacenter: false,
      isVpn: false,
      isTor: false,
      threatScore: 0,
      classificacaoRisco: 'SEGURO_LOCAL',
      recomendacaoSeguranca: 'PERMITIR'
    };
  }

  // Extração de telemetria Anycast dos cabeçalhos da Cloudflare Edge
  const paisCodigo = (cfHeaders.country || 'BR').toUpperCase();
  const cidade = cfHeaders.city || (paisCodigo === 'BR' ? 'São Paulo' : 'Ashburn');
  const regiao = cfHeaders.region || (paisCodigo === 'BR' ? 'SP' : 'VA');
  const latitude = parseFloat(cfHeaders.latitude || (paisCodigo === 'BR' ? -23.5505 : 39.0438));
  const longitude = parseFloat(cfHeaders.longitude || (paisCodigo === 'BR' ? -46.6333 : -77.4874));
  const asnCodigo = cfHeaders.asn ? `AS${cfHeaders.asn}` : 'AS13335';
  const asOrg = cfHeaders.asOrganization || 'Cloudflare, Inc.';

  const infoAsn = ASNS_DATABASE[asnCodigo] || {
    nome: asOrg,
    tipo: /amazon|google|azure|digitalocean|hetzner|ovh|linode/i.test(asOrg) ? 'datacenter' : 'residencial',
    risco: /amazon|google|azure|digitalocean|hetzner|ovh|linode/i.test(asOrg) ? 70 : 10
  };

  const isTor = TOR_EXIT_NODES.has(ip) || /tor-exit/i.test(asOrg);
  const isDatacenter = infoAsn.tipo === 'datacenter';
  const isVpn = isTor || /vpn|mullvad|nordvpn|expressvpn|surfshark|proton/i.test(asOrg) || (isDatacenter && ip !== '1.1.1.1' && ip !== '8.8.8.8');
  const isBotOrCrawler = /googlebot|bingbot|yandex|duckduckbot/i.test(asOrg);

  // Cálculo de Risco (0 a 100)
  let score = 5;
  if (isTor) score += 85;
  else if (isVpn) score += 60;
  else if (isDatacenter) score += 45;

  if (isBotOrCrawler) score = 15;
  const threatScore = Math.min(100, Math.max(0, score));

  let classificacao = 'BAIXO_RISCO (RESIDENCIAL)';
  let recomendacao = 'PERMITIR';

  if (threatScore >= 75) {
    classificacao = 'ALTO_RISCO (ANÔNIMO / TOR / PROXY)';
    recomendacao = 'BLOQUEAR_OU_TURNSTILE_CAPTCHA';
  } else if (threatScore >= 45) {
    classificacao = 'MODERADO (NUVEM / DATACENTER / VPN)';
    recomendacao = 'DESAFIO_INTERATIVO_TURNSTILE';
  }

  const pInfo = PAISES_INFO[paisCodigo] || PAISES_INFO['BR'];

  return {
    ok: true,
    ip,
    versao: val.versao,
    geolocalizacao: {
      paisCodigo: paisCodigo,
      paisNome: pInfo.nome,
      continente: pInfo.continente,
      estadoRegiao: regiao,
      cidade: cidade,
      coordenadas: {
        latitude: Number(latitude.toFixed(4)),
        longitude: Number(longitude.toFixed(4))
      },
      fusoHorario: pInfo.fusoHorarioPadrao,
      moedaLocal: {
        codigo: pInfo.moeda,
        simbolo: pInfo.simboloMoeda
      },
      ddi: pInfo.dddDDI
    },
    redeEAsn: {
      asn: asnCodigo,
      provedorOrg: infoAsn.nome,
      tipoRede: infoAsn.tipo,
      isDatacenter,
      isVpnOuProxy: isVpn,
      isTorExitNode: isTor,
      isCrawlerLegitimo: isBotOrCrawler
    },
    segurancaETelemetria: {
      threatScore,
      classificacaoRisco: classificacao,
      recomendacaoSeguranca: recomendacao,
      reputacao: threatScore <= 20 ? 'EXCELENTE' : threatScore <= 50 ? 'REGULAR' : 'SUSPEITA'
    }
  };
}

/**
 * Validação de Geofencing (Controle de Acesso por Países)
 */
export function verificarGeofencing(paisCodigo, paisesPermitidos = [], paisesBloqueados = []) {
  const p = String(paisCodigo || '').toUpperCase();
  const permitidos = (paisesPermitidos || []).map(c => c.toUpperCase());
  const bloqueados = (paisesBloqueados || []).map(c => c.toUpperCase());

  if (bloqueados.length > 0 && bloqueados.includes(p)) {
    return { acessoPermitido: false, motivo: `País "${p}" listado na política de bloqueio geográfico.` };
  }

  if (permitidos.length > 0 && !permitidos.includes(p)) {
    return { acessoPermitido: false, motivo: `País "${p}" não está na lista de permissão geográfica.` };
  }

  return { acessoPermitido: true, motivo: `Acesso autorizado para o país "${p}".` };
}

/**
 * Renderiza Card Vetorial SVG com Telemetria de IP
 */
export function renderIpCardSvg(analise) {
  const g = analise.geolocalizacao || {};
  const s = analise.segurancaETelemetria || {};
  const r = analise.redeEAsn || {};
  const score = s.threatScore || 5;
  const corRisco = score >= 75 ? '#ef4444' : score >= 45 ? '#f59e0b' : '#10b981';

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 340" width="680" height="340">
  <defs>
    <linearGradient id="ipBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0a1224"/>
      <stop offset="100%" stop-color="#020617"/>
    </linearGradient>
  </defs>

  <rect width="680" height="340" rx="16" fill="url(#ipBg)" stroke="#1e293b" stroke-width="1.5"/>

  <!-- Topo -->
  <text x="36" y="38" font-family="system-ui, sans-serif" font-size="12" font-weight="800" fill="#a3e635" letter-spacing="1">
    GEOIP PRO ANYCAST • INTELLIGENCE &amp; THREAT TELEMETRY
  </text>
  <text x="644" y="38" text-anchor="end" font-family="system-ui, sans-serif" font-size="12" font-weight="600" fill="#94a3b8">
    Latência &lt;2ms Edge RAM
  </text>

  <!-- IP Principal -->
  <text x="36" y="80" font-family="ui-monospace, monospace" font-size="28" font-weight="900" fill="#f8fafc">
    ${analise.ip}
  </text>
  <text x="36" y="104" font-family="system-ui, sans-serif" font-size="13" font-weight="600" fill="#94a3b8">
    ${g.cidade || 'São Paulo'}, ${g.estadoRegiao || 'SP'} • ${g.paisNome || 'Brasil'} (${g.paisCodigo || 'BR'}) • ${g.continente || 'América do Sul'}
  </text>

  <!-- Três Cards de Telemetria -->
  <g transform="translate(36, 130)">
    <!-- Threat Score -->
    <rect width="180" height="110" rx="12" fill="#0f172a" stroke="${corRisco}" stroke-width="2"/>
    <text x="90" y="28" text-anchor="middle" font-family="system-ui, sans-serif" font-size="11" font-weight="800" fill="${corRisco}">THREAT SCORE</text>
    <text x="90" y="68" text-anchor="middle" font-family="ui-monospace, monospace" font-size="34" font-weight="900" fill="${corRisco}">${score}/100</text>
    <text x="90" y="94" text-anchor="middle" font-family="system-ui, sans-serif" font-size="11" font-weight="700" fill="${corRisco}">${s.reputacao || 'EXCELENTE'}</text>

    <!-- ASN & Provedor -->
    <g transform="translate(200, 0)">
      <rect width="215" height="110" rx="12" fill="#0f172a" stroke="#1e293b" stroke-width="1.5"/>
      <text x="20" y="28" font-family="system-ui, sans-serif" font-size="11" font-weight="700" fill="#94a3b8">SISTEMA AUTÔNOMO (ASN)</text>
      <text x="20" y="58" font-family="ui-monospace, monospace" font-size="18" font-weight="800" fill="#60a5fa">${r.asn || 'AS13335'}</text>
      <text x="20" y="80" font-family="system-ui, sans-serif" font-size="12" font-weight="700" fill="#f8fafc">${(r.provedorOrg || 'Cloudflare').slice(0, 24)}</text>
      <text x="20" y="96" font-family="system-ui, sans-serif" font-size="11" fill="#64748b">Tipo: ${r.tipoRede || 'Residencial'}</text>
    </g>

    <!-- Sinais de Segurança -->
    <g transform="translate(435, 0)">
      <rect width="173" height="110" rx="12" fill="#0f172a" stroke="#1e293b" stroke-width="1.5"/>
      <text x="18" y="28" font-family="system-ui, sans-serif" font-size="11" font-weight="700" fill="#94a3b8">CLASSIFICAÇÃO</text>
      <text x="18" y="52" font-family="system-ui, sans-serif" font-size="11.5" font-weight="700" fill="${r.isDatacenter ? '#f59e0b' : '#10b981'}">• Datacenter: ${r.isDatacenter ? 'SIM' : 'NÃO'}</text>
      <text x="18" y="72" font-family="system-ui, sans-serif" font-size="11.5" font-weight="700" fill="${r.isVpnOuProxy ? '#ef4444' : '#10b981'}">• VPN / Proxy: ${r.isVpnOuProxy ? 'SIM' : 'NÃO'}</text>
      <text x="18" y="92" font-family="system-ui, sans-serif" font-size="11.5" font-weight="700" fill="${r.isTorExitNode ? '#ef4444' : '#10b981'}">• Rede Tor: ${r.isTorExitNode ? 'SIM' : 'NÃO'}</text>
    </g>
  </g>

  <!-- Rodapé -->
  <g transform="translate(36, 265)">
    <rect width="608" height="45" rx="8" fill="#162032" stroke="#1e293b" stroke-width="1"/>
    <text x="20" y="28" font-family="system-ui, sans-serif" font-size="12" font-weight="700" fill="#f8fafc">
      🛡️ Ação Recomendada: <tspan fill="${corRisco}">${s.recomendacaoSeguranca || 'PERMITIR'}</tspan> • Fuso Horário: ${g.fusoHorario || 'America/Sao_Paulo'}
    </text>
  </g>
</svg>`;
}
