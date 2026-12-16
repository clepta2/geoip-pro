/**
 * test.js — testes do GeoIP Pro (sem rede). Uso: node test.js
 * Os objetos `cf` abaixo são simulados só para validar o mapeamento;
 * eles NÃO representam dados reais de nenhum IP.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  validarIp,
  isIpPrivadoOuBogon,
  chaveIp,
  montarGeolocalizacaoCf,
  verificarGeofencing,
  validarListaPaises,
  renderIpCardSvg,
  nomePais,
  escaparXml
} from './ip-engine.js';
import { criarRateLimiter } from './rate-limit.js';
import worker from './worker.js';
import { GeoIpPro } from './geoip-pro.js';

const AQUI = path.dirname(fileURLToPath(import.meta.url));
let total = 0;
let falhas = 0;

async function teste(nome, fn) {
  total++;
  try {
    await fn();
    console.log(`  ✓ ${nome}`);
  } catch (e) {
    falhas++;
    console.log(`  ✗ ${nome}\n      ${e && e.message ? e.message : e}`);
  }
}

function igual(real, esperado, msg = '') {
  const a = JSON.stringify(real);
  const b = JSON.stringify(esperado);
  if (a !== b) throw new Error(`${msg} esperado ${b}, recebido ${a}`);
}
function verdade(cond, msg = 'condição falsa') {
  if (!cond) throw new Error(msg);
}

let contadorChave = 0;
// Cada requisição usa um IP próprio para não esbarrar no rate limit entre testes (cota é por IP; chave não eleva plano).
function requisicao(caminho, { metodo = 'GET', corpo, cf, ip, chave } = {}) {
  if (ip === undefined) ip = `203.0.${Math.floor(++contadorChave / 250)}.${(contadorChave % 250) + 1}`;
  const headers = new Headers({ 'x-api-key': chave || `geo_free_teste_${++contadorChave}` });
  if (ip) headers.set('cf-connecting-ip', ip);
  if (corpo !== undefined) headers.set('Content-Type', 'application/json');
  const req = new Request(`https://exemplo.test${caminho}`, {
    method: metodo,
    headers,
    body: corpo === undefined ? undefined : typeof corpo === 'string' ? corpo : JSON.stringify(corpo)
  });
  if (cf !== undefined) Object.defineProperty(req, 'cf', { value: cf });
  return req;
}

async function chamar(caminho, opcoes) {
  const resp = await worker.fetch(requisicao(caminho, opcoes));
  const tipo = resp.headers.get('content-type') || '';
  const corpo = tipo.includes('json') ? await resp.json() : await resp.text();
  return { status: resp.status, corpo, headers: resp.headers };
}

const CF_COMPLETO = {
  asn: 64500,
  asOrganization: 'Org Simulada',
  colo: 'XYZ',
  country: 'BR',
  isEUCountry: null,
  city: 'Cidade Simulada',
  continent: 'SA',
  latitude: '-10.5',
  longitude: '20.25',
  postalCode: '00000',
  metroCode: '0',
  region: 'Região Simulada',
  regionCode: 'RS',
  timezone: 'America/Sao_Paulo'
};

console.log('\nvalidarIp');

await teste('IPv4 válidos', () => {
  for (const ip of ['0.0.0.0', '1.2.3.4', '255.255.255.255', '192.168.0.1', '10.0.0.255']) {
    igual(validarIp(ip), { valido: true, versao: 'IPv4' }, ip);
  }
});
await teste('IPv4 inválidos (zeros à esquerda, faixa, formato)', () => {
  for (const ip of ['01.2.3.4', '1.2.3.04', '001.1.1.1', '256.1.1.1', '1.2.3', '1.2.3.4.5', '1..2.3', '1.2.3.-4', ' 1.2.3.4', '1.2.3.4 ', 'a.b.c.d', '', '1.2.3.1000', '0x7f.0.0.1', '1.2.3.4/24']) {
    igual(validarIp(ip).valido, false, `"${ip}"`);
  }
});
await teste('IPv6 completos e comprimidos válidos', () => {
  for (const ip of ['2001:db8:0:0:0:0:0:1', '2001:0db8:85a3:0000:0000:8a2e:0370:7334', '::', '::1', '2001:db8::1', 'fe80::1', '1::', '::ffff:192.168.0.1', '::ffff:8.8.4.4', '1:2:3:4:5:6:7:8', '1:2:3:4:5:6:1.2.3.4', 'ABCD:EF01::2']) {
    igual(validarIp(ip), { valido: true, versao: 'IPv6' }, ip);
  }
});
await teste('IPv6 inválidos', () => {
  for (const ip of ['1::2::3', ':::', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8:9', '12345::1', 'g::1', '1:2:3:4:5:6:7::8', '::ffff:256.1.1.1', '::ffff:01.1.1.1', '2001:db8::1%eth0', '1:2:3:4:5:6:7:8::', ':1:2:3:4:5:6:7', '1:2:3:4:5:6:7:', '::1.2.3', 'fe80::1/64']) {
    igual(validarIp(ip).valido, false, `"${ip}"`);
  }
});
await teste('entradas não-string são inválidas', () => {
  for (const v of [null, undefined, 123, {}, []]) igual(validarIp(v).valido, false);
});

console.log('\nisIpPrivadoOuBogon');

await teste('IPv4 privado/bogon', () => {
  for (const ip of ['10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '127.0.0.1', '169.254.1.1', '100.64.0.1', '100.127.255.255', '0.0.0.0', '224.0.0.1', '255.255.255.255', '192.0.2.5', '198.51.100.1', '203.0.113.9', '198.18.0.1']) {
    igual(isIpPrivadoOuBogon(ip), true, ip);
  }
});
await teste('IPv4 público e limites de faixa', () => {
  for (const ip of ['172.15.255.255', '172.32.0.1', '100.63.255.255', '100.128.0.1', '192.167.1.1', '169.253.1.1', '11.0.0.1', '223.255.255.255', '198.20.0.1']) {
    igual(isIpPrivadoOuBogon(ip), false, ip);
  }
});
await teste('IPv6 privado/bogon', () => {
  for (const ip of ['::1', '::', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'febf::1', 'ff02::1', '2001:db8::1', '::ffff:10.0.0.1', '::ffff:192.168.0.1', '::ffff:7f00:1', '0:0:0:0:0:0:0:1']) {
    igual(isIpPrivadoOuBogon(ip), true, ip);
  }
});
await teste('IPv6 público e IPv4-mapeado público', () => {
  for (const ip of ['2606:4700::1', '2a00:1450::1', 'fec0::1', 'fbff::1', '::ffff:8.8.4.4', '::2']) {
    igual(isIpPrivadoOuBogon(ip), false, ip);
  }
});
await teste('inválido retorna null', () => {
  igual(isIpPrivadoOuBogon('abc'), null);
  igual(isIpPrivadoOuBogon('1.2.3'), null);
});
await teste('chaveIp equipara formas equivalentes', () => {
  igual(chaveIp('::ffff:1.2.3.4'), chaveIp('1.2.3.4'));
  igual(chaveIp('2001:db8::1'), chaveIp('2001:0DB8:0:0:0:0:0:1'));
  igual(chaveIp('1.2.3.4') === chaveIp('1.2.3.5'), false);
  igual(chaveIp('x'), null);
});

console.log('\nmontarGeolocalizacaoCf');

await teste('mapeamento completo', () => {
  const r = montarGeolocalizacaoCf(CF_COMPLETO, '203.0.113.9');
  igual(r.ip, '203.0.113.9');
  igual(r.versao, 'IPv4');
  igual(r.isPrivadoOuBogon, true);
  igual(r.geolocalizacao.paisCodigo, 'BR');
  igual(r.geolocalizacao.paisNome, nomePais('BR'));
  igual(r.geolocalizacao.continente, 'SA');
  igual(r.geolocalizacao.regiao, 'Região Simulada');
  igual(r.geolocalizacao.regiaoCodigo, 'RS');
  igual(r.geolocalizacao.cidade, 'Cidade Simulada');
  igual(r.geolocalizacao.codigoPostal, '00000');
  igual(r.geolocalizacao.latitude, -10.5);
  igual(r.geolocalizacao.longitude, 20.25);
  igual(r.geolocalizacao.fusoHorario, 'America/Sao_Paulo');
  igual(r.geolocalizacao.ueMembro, null);
  igual(r.rede, { asn: 'AS64500', organizacao: 'Org Simulada' });
  igual(r.cloudflare.colo, 'XYZ');
  igual(r.isTor, false);
  igual(r.fonte, 'Cloudflare request.cf');
  verdade(r.avisoPrecisao.includes('não garante precisão'));
});
await teste('isEUCountry "1" → ueMembro true', () => {
  igual(montarGeolocalizacaoCf({ ...CF_COMPLETO, isEUCountry: '1' }, '1.1.1.1').geolocalizacao.ueMembro, true);
});
await teste('campos ausentes/nulos → null (sem padrões)', () => {
  const r = montarGeolocalizacaoCf({ country: null, city: null, latitude: null, longitude: null, asn: null }, null);
  igual(r.ip, null);
  igual(r.versao, null);
  igual(r.isPrivadoOuBogon, null);
  igual(Object.values(r.geolocalizacao).every((v) => v === null), true);
  igual(r.rede, { asn: null, organizacao: null });
  igual(r.cloudflare.colo, null);
  igual(r.isTor, null);
});
await teste('cf undefined/vazio não lança e devolve null', () => {
  for (const cf of [undefined, null, {}]) {
    const r = montarGeolocalizacaoCf(cf, '8.8.4.4');
    igual(r.geolocalizacao.paisCodigo, null);
    igual(r.isTor, null);
  }
});
await teste('country XX → sem país, isTor null', () => {
  const r = montarGeolocalizacaoCf({ country: 'XX' }, '1.2.3.4');
  igual(r.geolocalizacao.paisCodigo, null);
  igual(r.geolocalizacao.paisNome, null);
  igual(r.isTor, null);
  igual(r.cloudflare.codigoPaisBruto, 'XX');
});
await teste('country T1 → isTor true, sem país', () => {
  const r = montarGeolocalizacaoCf({ country: 'T1' }, '1.2.3.4');
  igual(r.isTor, true);
  igual(r.geolocalizacao.paisCodigo, null);
  igual(r.cloudflare.codigoPaisBruto, 'T1');
});
await teste('latitude/longitude: string→number, NaN/vazio/infinito→null, 0 preservado', () => {
  const g = (lat, lon) => montarGeolocalizacaoCf({ latitude: lat, longitude: lon }, null).geolocalizacao;
  igual(g('12.5', '-3.25'), { ...g('12.5', '-3.25') });
  igual([g('12.5', '-3.25').latitude, g('12.5', '-3.25').longitude], [12.5, -3.25]);
  igual([g('abc', 'NaN').latitude, g('abc', 'NaN').longitude], [null, null]);
  igual([g('', '  ').latitude, g('', '  ').longitude], [null, null]);
  igual(g('Infinity', '-Infinity').latitude, null);
  igual(g(NaN, undefined).latitude, null);
  igual(g('0', '0').latitude, 0);
  igual(g('91', '181').latitude, null);
  igual(g('91', '181').longitude, null);
});
await teste('asn só vira AS<n> se for número', () => {
  igual(montarGeolocalizacaoCf({ asn: '15169' }, null).rede.asn, null);
  igual(montarGeolocalizacaoCf({ asn: 15169 }, null).rede.asn, 'AS15169');
  igual(montarGeolocalizacaoCf({ asn: NaN }, null).rede.asn, null);
});
await teste('nomePais usa Intl em pt-BR e cai para null em código inválido', () => {
  igual(nomePais('br'), null);
  igual(nomePais(null), null);
  verdade(typeof nomePais('BR') === 'string' && nomePais('BR').length >= 2);
});
await teste('resposta não contém campos removidos', () => {
  const txt = JSON.stringify(montarGeolocalizacaoCf(CF_COMPLETO, '1.2.3.4'));
  for (const proibido of ['isVpn', 'isProxy', 'isDatacenter', 'threat', 'moeda', 'ddi', 'recomendacao']) {
    verdade(!txt.toLowerCase().includes(proibido.toLowerCase()), `contém ${proibido}`);
  }
});

console.log('\ngeofencing (engine)');

await teste('bloqueado → negado (mesmo se também permitido)', () => {
  const r = verificarGeofencing('RU', ['RU', 'BR'], ['RU']);
  igual([r.decisao, r.acessoPermitido], ['NEGADO', false]);
});
await teste('permitidos não vazio sem o país → negado', () => {
  igual(verificarGeofencing('US', ['BR'], []).acessoPermitido, false);
});
await teste('permitido → permitido', () => {
  const r = verificarGeofencing('BR', ['BR', 'PT'], []);
  igual([r.decisao, r.acessoPermitido, r.paisCodigo], ['PERMITIDO', true, 'BR']);
});
await teste('listas vazias → permitido', () => {
  igual(verificarGeofencing('BR', [], []).acessoPermitido, true);
});
await teste('XX / null / ausente → indeterminado', () => {
  for (const p of ['XX', null, undefined, '']) {
    const r = verificarGeofencing(p, ['BR'], []);
    igual([r.decisao, r.acessoPermitido], ['INDETERMINADO', null], String(p));
    verdade(r.motivo.length > 10);
  }
});
await teste('T1 → indeterminado com isTor true', () => {
  const r = verificarGeofencing('T1', ['BR'], ['T1']);
  igual([r.decisao, r.acessoPermitido, r.isTor, r.paisCodigo], ['INDETERMINADO', null, true, null]);
});
await teste('validarListaPaises', () => {
  igual(validarListaPaises(['BR', 'US']), { ok: true, lista: ['BR', 'US'] });
  igual(validarListaPaises('BR, US ,BR'), { ok: true, lista: ['BR', 'US'] });
  igual(validarListaPaises(undefined), { ok: true, lista: [] });
  igual(validarListaPaises(''), { ok: true, lista: [] });
  for (const ruim of [['br'], ['BRA'], ['B1'], [1], 'br', 'BR;US', 123, {}, [null]]) {
    igual(validarListaPaises(ruim).ok, false, JSON.stringify(ruim));
  }
  const cinquenta = Array.from({ length: 50 }, (_, i) => String.fromCharCode(65 + Math.floor(i / 26)) + String.fromCharCode(65 + (i % 26)));
  igual(validarListaPaises(cinquenta).ok, true);
  igual(validarListaPaises([...cinquenta, 'ZZ']).ok, false);
});

console.log('\nSVG');

await teste('escapa <script> vindo de city e demais campos', () => {
  const dados = montarGeolocalizacaoCf({
    ...CF_COMPLETO,
    city: '<script>alert(1)</script>',
    region: '"&\'<b>',
    asOrganization: '</text><script>x</script>',
    timezone: '<img onerror=x>'
  }, '203.0.113.9');
  const svg = renderIpCardSvg(dados);
  verdade(!svg.includes('<script'), 'tag script sem escape');
  verdade(!svg.includes('<img'), 'tag img sem escape');
  verdade(!svg.includes('<b>'), 'tag b sem escape');
  verdade(svg.includes('&lt;script&gt;'), 'esperava texto escapado');
  verdade(svg.startsWith('<svg'));
});
await teste('SVG com tudo null não inventa dados e não quebra', () => {
  const svg = renderIpCardSvg(montarGeolocalizacaoCf({}, null));
  verdade(svg.includes('—'));
  verdade(!/threat/i.test(svg));
});
await teste('escaparXml remove controles inválidos', () => {
  igual(escaparXml('a\u0000b<&>"\''), 'ab&lt;&amp;&gt;&quot;&apos;');
});

console.log('\nworker — rotas de dados');

await teste('/api/ip/me com cf → 200 e mapeamento', async () => {
  const r = await chamar('/api/ip/me', { cf: CF_COMPLETO, ip: '203.0.113.9' });
  igual(r.status, 200);
  igual(r.corpo.ok, true);
  igual(r.corpo.ip, '203.0.113.9');
  igual(r.corpo.geolocalizacao.paisCodigo, 'BR');
  igual(r.corpo.geolocalizacao.latitude, -10.5);
  igual(r.corpo.rede.asn, 'AS64500');
  verdade(r.headers.get('x-geoip-plan') === 'free');
  verdade(r.headers.get('access-control-allow-origin') === '*');
  verdade(r.headers.get('x-geoip-ratelimit-limit') === '30');
  verdade(r.headers.get('cache-control').includes('no-store'));
});
await teste('/api/ip/meu é alias', async () => {
  igual((await chamar('/api/ip/meu', { cf: CF_COMPLETO })).status, 200);
});
await teste('sem request.cf → 503 DADOS_CLOUDFLARE_INDISPONIVEIS', async () => {
  for (const rota of ['/api/ip/me', '/api/ip/me/card.svg', '/api/ip/geofencing']) {
    const r = await chamar(rota);
    igual(r.status, 503, rota);
    igual(r.corpo.erro, 'DADOS_CLOUDFLARE_INDISPONIVEIS', rota);
    igual(r.corpo.ok, false);
  }
});
await teste('cf vazio ({}) também → 503', async () => {
  igual((await chamar('/api/ip/me', { cf: {} })).status, 503);
});
await teste('sem cf-connecting-ip e sem cf → 503 com ip null', async () => {
  const r = await chamar('/api/ip/me', { ip: null });
  igual(r.status, 503);
  igual(r.corpo.ip, null);
});
await teste('sem cf-connecting-ip mas com cf → 200 com ip null (sem inventar)', async () => {
  const r = await chamar('/api/ip/me', { ip: null, cf: CF_COMPLETO });
  igual(r.status, 200);
  igual(r.corpo.ip, null);
  igual(r.corpo.versao, null);
});
await teste('country T1 e XX em /me', async () => {
  igual((await chamar('/api/ip/me', { cf: { country: 'T1' } })).corpo.isTor, true);
  igual((await chamar('/api/ip/me', { cf: { country: 'XX' } })).corpo.isTor, null);
});
await teste('card.svg do cliente escapa <script> de city', async () => {
  const r = await chamar('/api/ip/me/card.svg', { cf: { ...CF_COMPLETO, city: '<script>alert(1)</script>' } });
  igual(r.status, 200);
  verdade(r.headers.get('content-type').startsWith('image/svg+xml'));
  verdade(!r.corpo.includes('<script'));
  verdade(r.corpo.includes('&lt;script&gt;'));
});

console.log('\nworker — healthcheck, fontes, 404');

await teste('health honesto (sem cf, 200) e rotas equivalentes', async () => {
  for (const rota of ['/', '/health', '/status', '/api/ip/health']) {
    const r = await chamar(rota);
    igual(r.status, 200, rota);
    igual(r.corpo.requestCfDisponivel, false);
    verdade(Array.isArray(r.corpo.oQueNaoFazAinda) && r.corpo.oQueNaoFazAinda.length >= 4);
    verdade(r.corpo.avisoPrecisao.includes('não garante precisão'));
  }
});
await teste('/api/ip/fontes lista fonte, docs e avisos', async () => {
  const r = await chamar('/api/ip/fontes');
  igual(r.status, 200);
  igual(r.corpo.fontesEmUso[0].nome, 'Cloudflare request.cf');
  verdade(r.corpo.fontesEmUso[0].documentacao.includes('https://developers.cloudflare.com/workers/runtime-apis/request/'));
  verdade(r.corpo.avisosPrecisao.length >= 2);
  igual(r.corpo.emAvaliacao[0].nome, 'DB-IP Lite');
});
await teste('rota desconhecida → 404 JSON', async () => {
  for (const rota of ['/nao-existe', '/api/outra', '/api/ip/me/outra', '/api/ip/invalido-qualquer']) {
    const r = await chamar(rota);
    igual(r.status, 404, rota);
    igual(r.corpo.erro, 'ROTA_NAO_ENCONTRADA');
  }
});
await teste('OPTIONS → 204 com CORS', async () => {
  const resp = await worker.fetch(requisicao('/api/ip/me', { metodo: 'OPTIONS' }));
  igual(resp.status, 204);
  verdade(resp.headers.get('access-control-allow-methods').includes('POST'));
});

console.log('\nworker — IP arbitrário → 501 (rotas removidas)');

function verificar501(r, rota) {
  igual(r.status, 501, rota);
  igual(r.corpo.ok, false, rota);
  igual(r.corpo.erro, 'CONSULTA_DE_IP_ARBITRARIO_NAO_DISPONIVEL', rota);
  verdade(typeof r.corpo.mensagem === 'string' && r.corpo.mensagem.length > 10, rota);
  igual(r.corpo.alternativaEmAvaliacao, 'DB-IP Lite (CC BY 4.0) — ainda não integrada; requer carregar a base MMDB/CSV (~120 MB) em R2/KV e atribuição ao DB-IP.com', rota);
}

await teste('rotas removidas com IP de terceiro → 501 (com e sem cf)', async () => {
  for (const cf of [undefined, CF_COMPLETO]) {
    for (const rota of [
      '/api/ip/198.51.100.77',
      '/api/ip/2001:db8::99',
      '/api/ip?ip=198.51.100.77',
      '/api/ip/198.51.100.77/card.svg',
      '/api/ip/asn/AS64500',
      '/api/ip/asn/64500'
    ]) {
      verificar501(await chamar(rota, { cf }), rota);
    }
  }
});
await teste('geofencing com ip de terceiro (GET e POST) → 501', async () => {
  verificar501(await chamar('/api/ip/geofencing?ip=198.51.100.77', { cf: CF_COMPLETO }), 'GET');
  verificar501(await chamar('/api/ip/geofencing', { metodo: 'POST', corpo: { ip: '198.51.100.77' }, cf: CF_COMPLETO }), 'POST');
});
await teste('geofencing com ip igual ao do cliente (inclusive IPv6 equivalente) é aceito', async () => {
  igual((await chamar('/api/ip/geofencing?ip=203.0.113.9', { cf: CF_COMPLETO, ip: '203.0.113.9' })).status, 200);
  igual((await chamar('/api/ip/geofencing', { metodo: 'POST', corpo: { ip: '::ffff:203.0.113.9' }, cf: CF_COMPLETO, ip: '203.0.113.9' })).status, 200);
  igual((await chamar('/api/ip/geofencing', { metodo: 'POST', corpo: { ip: '2001:db8::1' }, ip: '2001:0db8:0:0:0:0:0:1', cf: CF_COMPLETO })).status, 200);
});
await teste('IP malformado → 400 IP_INVALIDO', async () => {
  const a = await chamar('/api/ip/geofencing?ip=999.1.1.1', { cf: CF_COMPLETO });
  igual([a.status, a.corpo.erro], [400, 'IP_INVALIDO']);
  const b = await chamar('/api/ip/geofencing', { metodo: 'POST', corpo: { ip: 123 }, cf: CF_COMPLETO });
  igual([b.status, b.corpo.erro], [400, 'IP_INVALIDO']);
  const c = await chamar('/api/ip?ip=01.2.3.4');
  igual([c.status, c.corpo.erro], [400, 'IP_INVALIDO']);
});

console.log('\nworker — geofencing');

await teste('bloqueado → 200 acessoPermitido false', async () => {
  const r = await chamar('/api/ip/geofencing', { metodo: 'POST', corpo: { bloqueados: ['BR'] }, cf: CF_COMPLETO });
  igual(r.status, 200);
  igual([r.corpo.decisao, r.corpo.acessoPermitido, r.corpo.paisCodigo], ['NEGADO', false, 'BR']);
});
await teste('permitido via POST e GET', async () => {
  const a = await chamar('/api/ip/geofencing', { metodo: 'POST', corpo: { permitidos: ['BR', 'PT'] }, cf: CF_COMPLETO });
  igual([a.corpo.decisao, a.corpo.acessoPermitido], ['PERMITIDO', true]);
  const b = await chamar('/api/ip/geofencing?permitidos=PT,US', { cf: CF_COMPLETO });
  igual([b.corpo.decisao, b.corpo.acessoPermitido], ['NEGADO', false]);
});
await teste('sem listas → permitido (sem padrão inventado)', async () => {
  const r = await chamar('/api/ip/geofencing', { cf: { country: 'US' } });
  igual([r.corpo.decisao, r.corpo.acessoPermitido, r.corpo.regras], ['PERMITIDO', true, { permitidos: [], bloqueados: [] }]);
});
await teste('XX → INDETERMINADO com acessoPermitido null', async () => {
  const r = await chamar('/api/ip/geofencing', { metodo: 'POST', corpo: { permitidos: ['BR'] }, cf: { country: 'XX' } });
  igual(r.status, 200);
  igual([r.corpo.decisao, r.corpo.acessoPermitido, r.corpo.paisCodigo], ['INDETERMINADO', null, null]);
  verdade(r.corpo.motivo.length > 10);
});
await teste('T1 → INDETERMINADO e isTor true', async () => {
  const r = await chamar('/api/ip/geofencing', { metodo: 'POST', corpo: { permitidos: ['BR'] }, cf: { country: 'T1' } });
  igual([r.corpo.decisao, r.corpo.acessoPermitido, r.corpo.isTor], ['INDETERMINADO', null, true]);
});
await teste('country ausente no cf → INDETERMINADO', async () => {
  const r = await chamar('/api/ip/geofencing', { cf: { city: 'X' } });
  igual([r.corpo.decisao, r.corpo.acessoPermitido], ['INDETERMINADO', null]);
});
await teste('validação das listas → 400', async () => {
  for (const corpo of [{ permitidos: ['br'] }, { bloqueados: ['BRA'] }, { permitidos: 'BR' }, { permitidos: [1] }, { permitidos: {} }]) {
    const r = await chamar('/api/ip/geofencing', { metodo: 'POST', corpo, cf: CF_COMPLETO });
    if (typeof corpo.permitidos === 'string') {
      igual(r.status, 200, 'string ISO-2 válida é aceita');
    } else {
      igual([r.status, r.corpo.erro], [400, 'LISTA_INVALIDA'], JSON.stringify(corpo));
    }
  }
  igual((await chamar('/api/ip/geofencing?permitidos=br', { cf: CF_COMPLETO })).status, 400);
  const muitos = Array.from({ length: 51 }, (_, i) => String.fromCharCode(65 + Math.floor(i / 26)) + String.fromCharCode(65 + (i % 26)));
  igual((await chamar('/api/ip/geofencing', { metodo: 'POST', corpo: { permitidos: muitos }, cf: CF_COMPLETO })).status, 400);
});
await teste('corpo JSON inválido → 400; corpo grande → 413; método → 405', async () => {
  igual((await chamar('/api/ip/geofencing', { metodo: 'POST', corpo: '{quebrado', cf: CF_COMPLETO })).status, 400);
  igual((await chamar('/api/ip/geofencing', { metodo: 'POST', corpo: '[1]', cf: CF_COMPLETO })).status, 400);
  igual((await chamar('/api/ip/geofencing', { metodo: 'POST', corpo: ' '.repeat(9000) + '{}', cf: CF_COMPLETO })).status, 413);
  igual((await chamar('/api/ip/geofencing', { metodo: 'DELETE', cf: CF_COMPLETO })).status, 405);
  igual((await chamar('/api/ip/me', { metodo: 'POST', cf: CF_COMPLETO })).status, 405);
});

console.log('\nrate limit');

await teste('429 ao exceder RPM do plano free (worker)', async () => {
  const chave = 'geo_free_limite_rpm';
  let ultimo;
  for (let i = 0; i < 30; i++) {
    ultimo = await chamar('/api/ip/health', { chave, ip: '198.51.100.200' });
    igual(ultimo.status, 200, `req ${i + 1}`);
  }
  const bloqueada = await chamar('/api/ip/health', { chave, ip: '198.51.100.200' });
  igual(bloqueada.status, 429);
  igual(bloqueada.corpo.error, 'RATE_LIMIT_EXCEEDED');
  verdade(Number(bloqueada.headers.get('retry-after')) >= 1);
});
await teste('prefixos de chave NAO elevam plano (cota unica gratuita)', async () => {
  const mapa = { geo_start_x1: 'free', geo_pro_x1: 'free', geo_biz_x1: 'free', geo_master_x1: 'free', pnt_pro_x1: 'free', qualquer_x1: 'free' };
  for (const [chave, plano] of Object.entries(mapa)) {
    const r = await chamar('/api/ip/health', { chave });
    igual(r.headers.get('x-geoip-plan'), plano, chave);
  }
});
await teste('plano master não é limitado por cota', async () => {
  const lim = criarRateLimiter();
  const master = { nome: 'm', rpm: 3000, cotaDiaria: Infinity };
  for (let i = 0; i < 5000; i++) verdade(lim.aplicar('m', master).ok);
});
await teste('limiter: 429 por minuto, reset após a janela e cota diária', () => {
  let t = 1_000_000;
  const lim = criarRateLimiter({ agora: () => t });
  const cfg = { nome: 'x', rpm: 3, cotaDiaria: 4 };
  for (let i = 0; i < 3; i++) verdade(lim.aplicar('k', cfg).ok);
  const r = lim.aplicar('k', cfg);
  igual([r.ok, r.error], [false, 'RATE_LIMIT_EXCEEDED']);
  t += 61_000;
  verdade(lim.aplicar('k', cfg).ok, 'deve liberar após 1 min');
  const d = lim.aplicar('k', cfg);
  igual([d.ok, d.error], [false, 'DAILY_LIMIT_EXCEEDED']);
});
await teste('limiter: varre buckets expirados periodicamente', () => {
  let t = 5_000_000;
  const lim = criarRateLimiter({ agora: () => t, intervaloLimpezaMs: 1000 });
  const cfg = { nome: 'x', rpm: 10, cotaDiaria: 10 };
  for (let i = 0; i < 100; i++) lim.aplicar(`k${i}`, cfg);
  igual(lim.tamanho(), { minuto: 100, dia: 100 });
  t += 61_000;
  lim.aplicar('novo', cfg); // dispara a varredura periódica
  igual(lim.tamanho().minuto, 1, 'minuto limpo');
  igual(lim.tamanho().dia, 101, 'diários ainda vigentes');
  t += 86_400_000 + 1000;
  lim.aplicar('outro', cfg);
  igual(lim.tamanho(), { minuto: 1, dia: 1 });
});
await teste('limiter: teto de entradas impede crescimento ilimitado', () => {
  const lim = criarRateLimiter({ maxEntradas: 50, intervaloLimpezaMs: 1e12 });
  const cfg = { nome: 'x', rpm: 10, cotaDiaria: 10 };
  for (let i = 0; i < 1000; i++) lim.aplicar(`k${i}`, cfg);
  const { minuto, dia } = lim.tamanho();
  verdade(minuto <= 50 && dia <= 50, `minuto=${minuto} dia=${dia}`);
});

console.log('\nSDK (fetch simulado)');

await teste('SDK traduz 503, 501 e 429 em Error útil', async () => {
  const original = globalThis.fetch;
  const falso = (status, corpo) => async () => new Response(JSON.stringify(corpo), { status, headers: { 'Content-Type': 'application/json' } });
  try {
    globalThis.fetch = falso(503, { ok: false, erro: 'DADOS_CLOUDFLARE_INDISPONIVEIS', mensagem: 'sem cf' });
    let e = await GeoIpPro.getMeuIp().then(() => null, (x) => x);
    verdade(e && e.status === 503 && e.codigo === 'DADOS_CLOUDFLARE_INDISPONIVEIS' && e.message.includes('request.cf'));
    globalThis.fetch = falso(501, { ok: false, erro: 'CONSULTA_DE_IP_ARBITRARIO_NAO_DISPONIVEL', mensagem: 'x' });
    e = await GeoIpPro.verificarGeofencing({}).then(() => null, (x) => x);
    verdade(e && e.status === 501 && e.message.includes('IP arbitrário'));
    globalThis.fetch = falso(429, { error: 'RATE_LIMIT_EXCEEDED', message: 'lento' });
    e = await GeoIpPro.getHealth().then(() => null, (x) => x);
    verdade(e && e.status === 429);
    globalThis.fetch = falso(200, { ok: true });
    igual((await GeoIpPro.getFontes()).ok, true);
  } finally {
    globalThis.fetch = original;
  }
  igual(typeof GeoIpPro.consultarIp, 'undefined');
  igual(typeof GeoIpPro.consultarAsn, 'undefined');
  igual(GeoIpPro.getIpCardSvgUrl().endsWith('/api/ip/me/card.svg'), true);
});

console.log('\nvarredura do código de produção');

await teste('nenhum dado inventado / conteúdo removido no código de produção', () => {
  const arquivos = ['worker.js', 'ip-engine.js', 'rate-limit.js', 'geoip-pro.js', 'index.html', path.join('types', 'index.d.ts')];
  const proibidos = ['8.8.8.8', '1.1.1.1', '185.220', 'TOR_EXIT_NODES', 'ASNS_DATABASE', 'threatScore', "'São Paulo'", '"São Paulo"', '-23.5505', 'PAISES_INFO', 'isVpn', 'isProxy', 'isDatacenter', 'recomendacaoSeguranca'];
  const achados = [];
  for (const arq of arquivos) {
    const conteudo = fs.readFileSync(path.join(AQUI, arq), 'utf8');
    for (const p of proibidos) if (conteudo.includes(p)) achados.push(`${arq}: ${p}`);
  }
  igual(achados, []);
});

console.log(`\n${total - falhas}/${total} testes passaram`);
if (falhas > 0) {
  console.log(`${falhas} falha(s)`);
  process.exit(1);
}
