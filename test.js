import { GeoIpPro } from './geoip-pro.js';
import worker from './worker.js';

console.log('🧪 Iniciando Bateria de Testes do GeoIP Pro & IP Intelligence API...\n');

let passCount = 0;
let failCount = 0;

function assert(condition, message) {
  if (condition) {
    passCount++;
    console.log(`  ✅ ${message}`);
  } else {
    failCount++;
    console.error(`  ❌ FALHA: ${message}`);
    throw new Error(message);
  }
}

// ─── 1. AUTENTICAÇÃO RFC 6750 & MATRIZ DE PLANOS ───
console.log('--- 1. Padrão de Autenticação RFC 6750 & Resolução de Nível ---');

const resFree = await worker.fetch(new Request('https://api.test/api/ip/health'), {});
assert(resFree.status === 200, 'Requisição anônima responde HTTP 200');
assert(resFree.headers.get('x-geoip-plan') === 'free', 'Requisição anônima recebe plano free');
assert(resFree.headers.get('x-geoip-ratelimit-limit') === '30', 'Plano free tem limite de 30 RPM');

const resStarter = await worker.fetch(new Request('https://api.test/api/ip/health', {
  headers: { 'Authorization': 'Bearer geo_start_live123' }
}), {});
assert(resStarter.headers.get('x-geoip-plan') === 'starter', 'Token geo_start_ resolve plano starter');
assert(resStarter.headers.get('x-geoip-ratelimit-limit') === '60', 'Plano starter tem 60 RPM');

const resPro = await worker.fetch(new Request('https://api.test/api/ip/health', {
  headers: { 'x-api-key': 'geo_pro_live456' }
}), {});
assert(resPro.headers.get('x-geoip-plan') === 'pro', 'Header x-api-key geo_pro_ resolve plano pro');
assert(resPro.headers.get('x-geoip-ratelimit-limit') === '300', 'Plano pro tem 300 RPM');

const resMaster = await worker.fetch(new Request('https://api.test/api/ip/health', {
  headers: { 'Authorization': 'Bearer geo_master_suite' }
}), {});
assert(resMaster.headers.get('x-geoip-plan') === 'master', 'Token geo_master_ resolve plano master');
assert(resMaster.headers.get('x-geoip-ratelimit-limit') === '3000', 'Plano master tem 3000 RPM');


// ─── 2. RATE LIMITING DINÂMICO & HTTP 429 ───
console.log('\n--- 2. Rate Limiting Dinâmico & Bloqueio HTTP 429 ---');

let atingiu429 = false;
let retryAfterHeader = null;

for (let i = 0; i < 35; i++) {
  const r = await worker.fetch(new Request('https://api.test/api/ip/health', {
    headers: { 'Authorization': 'Bearer geo_free_test_flood' }
  }), {});
  if (r.status === 429) {
    atingiu429 = true;
    retryAfterHeader = r.headers.get('Retry-After');
    break;
  }
}
assert(atingiu429, 'Rate limiter bloqueia com HTTP 429 ao ultrapassar cota RPM do plano free');
assert(retryAfterHeader !== null, 'Header Retry-After retornado no 429');


// ─── 3. HEALTHCHECK & METADADOS ANYCAST ───
console.log('\n--- 3. Healthcheck & Metadados Anycast ---');

const dataHealth = await (await worker.fetch(new Request('https://api.test/api/ip/health'), {})).json();
assert(dataHealth.ok === true, 'Health reporta status ok: true');
assert(dataHealth.servico.includes('GeoIP Pro'), 'Nome do serviço validado');
assert(dataHealth.recursos.length >= 5, 'Recursos de inteligência listados');


// ─── 4. RESOLUÇÃO DE IP DO CLIENTE (/api/ip/me) ───
console.log('\n--- 4. Resolução do Próprio IP (/api/ip/me) ---');

const resMe = await worker.fetch(new Request('https://api.test/api/ip/me', {
  headers: {
    'cf-connecting-ip': '200.189.112.5',
    'cf-ipcountry': 'BR'
  }
}), {});
assert(resMe.status === 200, 'Endpoint /api/ip/me responde 200');
const dataMe = await resMe.json();
assert(dataMe.ip === '200.189.112.5', 'IP do cliente extraído corretamente');
assert(dataMe.geolocalizacao.paisCodigo === 'BR', 'País Brasil identificado');
assert(dataMe.geolocalizacao.moedaLocal.codigo === 'BRL', 'Moeda BRL associada');


// ─── 5. RESOLUÇÃO DE IP ARBITRÁRIO (GOOGLE 8.8.8.8) ───
console.log('\n--- 5. Resolução de IP Arbitrário & Datacenter ---');

const resGoogle = await worker.fetch(new Request('https://api.test/api/ip/8.8.8.8'), {});
assert(resGoogle.status === 200, 'Consulta 8.8.8.8 responde 200');
const dataGoogle = await resGoogle.json();
assert(dataGoogle.geolocalizacao.paisCodigo === 'US', 'País EUA identificado');
assert(dataGoogle.redeEAsn.asn === 'AS15169', 'ASN AS15169 Google identificado');
assert(dataGoogle.redeEAsn.isDatacenter === true, 'Marcado como Datacenter');


// ─── 6. DETECÇÃO DE NÓ TOR DE ALTO RISCO ───
console.log('\n--- 6. Detecção de Nó Tor de Alto Risco ---');

const resTor = await worker.fetch(new Request('https://api.test/api/ip/185.220.101.5'), {});
assert(resTor.status === 200, 'Consulta nó Tor responde 200');
const dataTor = await resTor.json();
assert(dataTor.redeEAsn.isTorExitNode === true, 'Identificado como nó de saída Tor');
assert(dataTor.redeEAsn.isVpnOuProxy === true, 'Marcado como VPN / Proxy');
assert(dataTor.segurancaETelemetria.threatScore >= 75, 'Threat Score elevado para tráfego anônimo');
assert(dataTor.segurancaETelemetria.recomendacaoSeguranca.includes('BLOQUEAR'), 'Ação de bloqueio recomendada');


// ─── 7. DETECÇÃO DE IP PRIVADO / BOGON ───
console.log('\n--- 7. Detecção de IP Privado / Bogon ---');

const resBogon = await worker.fetch(new Request('https://api.test/api/ip/192.168.1.100'), {});
assert(resBogon.status === 200, 'Consulta IP privado responde 200');
const dataBogon = await resBogon.json();
assert(dataBogon.isPrivadoOuBogon === true, 'Identificado como IP privado / Bogon');
assert(dataBogon.threatScore === 0, 'IP local tem threatScore 0');


// ─── 8. REJEIÇÃO DE FORMATO INVÁLIDO ───
console.log('\n--- 8. Rejeição de IP Inválido ---');

const resInvalido = await worker.fetch(new Request('https://api.test/api/ip/ip-invalido-999'), {});
assert(resInvalido.status === 400, 'IP sintaticamente incorreto rejeitado com 400');


// ─── 9. CONSULTA DE ASN (AS13335) ───
console.log('\n--- 9. Consulta de ASN Direta ---');

const resAsn = await worker.fetch(new Request('https://api.test/api/ip/asn/AS13335'), {});
assert(resAsn.status === 200, 'Endpoint /api/ip/asn/AS13335 responde 200');
const dataAsn = await resAsn.json();
assert(dataAsn.nome.includes('Cloudflare'), 'Nome do provedor ASN validado');

const resAsnInvalido = await worker.fetch(new Request('https://api.test/api/ip/asn/AS9999999'), {});
assert(resAsnInvalido.status === 404, 'ASN não catalogado responde 404');


// ─── 10. GEOFENCING / CONTROLE DE ACESSO POR PAÍS ───
console.log('\n--- 10. Geofencing & Controle Geográfico ---');

// 10.1 Acesso permitido para Brasil
const resFenceOk = await worker.fetch(new Request('https://api.test/api/ip/geofencing', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ ip: '200.189.112.5', permitidos: ['BR', 'PT'] })
}), {});
assert(resFenceOk.status === 200, 'Endpoint /geofencing responde 200');
const dataFenceOk = await resFenceOk.json();
assert(dataFenceOk.geofencing.acessoPermitido === true, 'Acesso autorizado para IP do Brasil');

// 10.2 Acesso bloqueado para IP de fora
const resFenceBlock = await worker.fetch(new Request('https://api.test/api/ip/geofencing', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ ip: '8.8.8.8', permitidos: ['BR'] })
}), {});
const dataFenceBlock = await resFenceBlock.json();
assert(dataFenceBlock.geofencing.acessoPermitido === false, 'Acesso bloqueado para IP fora da lista permitida');


// ─── 11. RENDERIZADOR VETORIAL SVG DE TELEMETRIA ───
console.log('\n--- 11. Renderizador Vetorial SVG de Telemetria de IP ---');

const resSvg = await worker.fetch(new Request('https://api.test/api/ip/200.189.112.5/card.svg'), {});
assert(resSvg.status === 200, 'Endpoint /api/ip/:ip/card.svg responde 200');
assert(resSvg.headers.get('Content-Type').includes('image/svg+xml'), 'Header image/svg+xml retornado');
const svgText = await resSvg.text();
assert(svgText.includes('GEOIP PRO ANYCAST'), 'Marca dágua oficial no SVG');
assert(svgText.includes('THREAT SCORE'), 'Card contém bloco de Threat Score');


// ─── 12. SDK ISOMÓRFICO GEOIPPRO ───
console.log('\n--- 12. Validação do SDK Isomórfico GeoIpPro ---');

const origFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const req = input instanceof Request ? input : new Request(input, init);
  return await worker.fetch(req, {});
};

GeoIpPro.configure({ baseUrl: 'https://api.test', apiKey: 'geo_master_sdk_key' });

const sdkHealth = await GeoIpPro.getHealth();
assert(sdkHealth.ok === true && sdkHealth.servico.includes('GeoIP Pro'), 'SDK getHealth funciona');

const sdkIp = await GeoIpPro.consultarIp('8.8.8.8');
assert(sdkIp.ok === true && sdkIp.redeEAsn.asn === 'AS15169', 'SDK consultarIp funciona');

const sdkFence = await GeoIpPro.verificarGeofencing({ ip: '200.189.112.5', permitidos: ['BR'] });
assert(sdkFence.ok === true && sdkFence.geofencing.acessoPermitido === true, 'SDK verificarGeofencing funciona');

const sdkAsn = await GeoIpPro.consultarAsn('AS13335');
assert(sdkAsn.ok === true && sdkAsn.nome.includes('Cloudflare'), 'SDK consultarAsn funciona');

const sdkSvgUrl = GeoIpPro.getIpCardSvgUrl('200.189.112.5');
assert(sdkSvgUrl.includes('/card.svg'), 'SDK getIpCardSvgUrl gera URL correta');

globalThis.fetch = origFetch;

console.log(`\n🎉 Todos os ${passCount} testes do GeoIP Pro foram executados e APROVADOS com sucesso! Zero falhas (${failCount}).\n`);
