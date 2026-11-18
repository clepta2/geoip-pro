/**
 * rate-limit.js — Limitador em memória (por isolate) com memória limitada.
 * Buckets expirados são varridos periodicamente e há teto de entradas.
 *
 * @license MIT
 */

const JANELA_MINUTO_MS = 60 * 1000;
const JANELA_DIA_MS = 86400 * 1000;

export function criarRateLimiter({ maxEntradas = 10000, intervaloLimpezaMs = 60 * 1000, agora = () => Date.now() } = {}) {
  const minuto = new Map();
  const dia = new Map();
  let ultimaLimpeza = agora();

  function varrer(now) {
    for (const [k, b] of minuto) if (now > b.resetAt) minuto.delete(k);
    for (const [k, b] of dia) if (now > b.resetAt) dia.delete(k);
    ultimaLimpeza = now;
  }

  function aplicarTeto(mapa) {
    // Map preserva ordem de inserção: remove as entradas mais antigas.
    while (mapa.size >= maxEntradas) {
      const maisAntiga = mapa.keys().next().value;
      mapa.delete(maisAntiga);
    }
  }

  function obter(mapa, chave, janela, now) {
    let bucket = mapa.get(chave);
    if (!bucket || now > bucket.resetAt) {
      if (!bucket) aplicarTeto(mapa);
      bucket = { count: 0, resetAt: now + janela };
      mapa.set(chave, bucket);
    }
    return bucket;
  }

  function aplicar(keyId, config) {
    const now = agora();
    if (now - ultimaLimpeza >= intervaloLimpezaMs) varrer(now);

    const diario = obter(dia, keyId, JANELA_DIA_MS, now);
    const porMinuto = obter(minuto, keyId, JANELA_MINUTO_MS, now);

    const ilimitado = config.cotaDiaria === Infinity;
    const resetMinSegundos = Math.max(1, Math.ceil((porMinuto.resetAt - now) / 1000));
    const resetDiaSegundos = Math.max(1, Math.ceil((diario.resetAt - now) / 1000));

    if (!ilimitado && diario.count >= config.cotaDiaria) {
      return {
        ok: false,
        error: 'DAILY_LIMIT_EXCEEDED',
        message: `Cota diária de requisições excedida para o plano ${config.nome}.`,
        resetEmSegundos: resetDiaSegundos
      };
    }
    if (!ilimitado && porMinuto.count >= config.rpm) {
      return {
        ok: false,
        error: 'RATE_LIMIT_EXCEEDED',
        message: `Limite de taxa por minuto excedido (${config.rpm} RPM).`,
        resetEmSegundos: resetMinSegundos
      };
    }

    diario.count++;
    porMinuto.count++;

    return {
      ok: true,
      rpmRestante: Math.max(0, config.rpm - porMinuto.count),
      cotaRestante: ilimitado ? 'Ilimitada' : Math.max(0, config.cotaDiaria - diario.count),
      resetMinEmSegundos: resetMinSegundos
    };
  }

  return {
    aplicar,
    limpar: () => varrer(agora()),
    tamanho: () => ({ minuto: minuto.size, dia: dia.size })
  };
}
