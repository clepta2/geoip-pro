/**
 * geoip-pro.js
 * SDK para Node.js, navegador e runtimes de borda.
 *
 * Só expõe o que a API realmente faz: geolocalização do cliente que consulta
 * (Cloudflare request.cf), geofencing por país do cliente, card SVG e fontes.
 * Consulta de IP/ASN arbitrário NÃO existe (a API responde 501).
 *
 * @license MIT
 * @see https://github.com/clepta2/geoip-pro
 */

export class GeoIpPro {
  static baseUrl = 'https://geoip.ponte.ozpro.com.br';
  static apiKey = '';

  /**
   * @param {Object} config - { apiKey?: string, baseUrl?: string }
   */
  static configure(config = {}) {
    if (config.baseUrl) this.baseUrl = config.baseUrl.replace(/\/$/, '');
    if (config.apiKey) this.apiKey = config.apiKey;
  }

  /** @private */
  static _getHeaders() {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) {
      headers.Authorization = `Bearer ${this.apiKey}`;
      headers['x-api-key'] = this.apiKey;
    }
    return headers;
  }

  /** @private */
  static async _requisitar(caminho, opcoes = {}) {
    const resp = await fetch(`${this.baseUrl}${caminho}`, { method: 'GET', ...opcoes });
    let corpo = null;
    try {
      corpo = await resp.json();
    } catch (_) {
      corpo = null;
    }

    if (resp.ok) return corpo;

    const detalhe = corpo && (corpo.mensagem || corpo.message || corpo.erro || corpo.error);
    let mensagem;
    if (resp.status === 503 && corpo && corpo.erro === 'DADOS_CLOUDFLARE_INDISPONIVEIS') {
      mensagem = `Dados do Cloudflare (request.cf) indisponíveis neste ambiente (HTTP 503). ${detalhe || ''}`.trim();
    } else if (resp.status === 501) {
      mensagem = `Consulta de IP arbitrário não disponível (HTTP 501). ${detalhe || ''}`.trim();
    } else if (resp.status === 429) {
      mensagem = `Limite de requisições excedido (HTTP 429). ${detalhe || ''}`.trim();
    } else {
      mensagem = `Erro na API GeoIP Pro (HTTP ${resp.status}). ${detalhe || ''}`.trim();
    }

    const erro = new Error(mensagem);
    erro.status = resp.status;
    erro.codigo = corpo && (corpo.erro || corpo.error) ? corpo.erro || corpo.error : null;
    erro.resposta = corpo;
    throw erro;
  }

  /** Descrição honesta do que a API faz e não faz. */
  static getHealth() {
    return this._requisitar('/api/ip/health', { headers: this._getHeaders() });
  }

  /** Geolocalização estimada do cliente que faz a chamada (Cloudflare request.cf). */
  static getMeuIp() {
    return this._requisitar('/api/ip/me', { headers: this._getHeaders() });
  }

  /**
   * Geofencing pelo país do cliente. Não aceita IP de terceiros.
   * @param {Object} options - { permitidos?: string[], bloqueados?: string[] } (ISO-2 maiúsculos, máx. 50)
   */
  static verificarGeofencing(options = {}) {
    return this._requisitar('/api/ip/geofencing', {
      method: 'POST',
      headers: { ...this._getHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify(options)
    });
  }

  /** URL do card SVG do próprio cliente. */
  static getIpCardSvgUrl() {
    return `${this.baseUrl}/api/ip/me/card.svg`;
  }

  /** Fontes de dados, documentação e avisos de precisão. */
  static getFontes() {
    return this._requisitar('/api/ip/fontes', { headers: this._getHeaders() });
  }
}

export default GeoIpPro;
