/**
 * geoip-pro.js
 * SDK Oficial para Node.js, Browser e Edge Runtimes
 * GeoIP Pro API — Anycast Edge IP Intelligence & Geolocation
 * 
 * @license MIT
 * @see https://github.com/clepta2/geoip-pro
 */

export class GeoIpPro {
  static baseUrl = 'https://geoip.ponte.ozpro.com.br';
  static apiKey = '';

  /**
   * Configura o cliente global com URL base e chave de autenticação
   * @param {Object} config - { apiKey?: string, baseUrl?: string }
   */
  static configure(config = {}) {
    if (config.baseUrl) this.baseUrl = config.baseUrl.replace(/\/$/, '');
    if (config.apiKey) this.apiKey = config.apiKey;
  }

  /**
   * Headers padrão para requisição com autenticação RFC 6750
   * @private
   */
  static _getHeaders() {
    const headers = {
      'Accept': 'application/json',
      'User-Agent': 'GeoIpPro-SDK/1.0.0'
    };
    if (this.apiKey) {
      headers['Authorization'] = `Bearer ${this.apiKey}`;
      headers['x-api-key'] = this.apiKey;
    }
    return headers;
  }

  /**
   * Consulta a telemetria e integridade do cluster Anycast
   * @returns {Promise<Object>}
   */
  static async getHealth() {
    const resp = await fetch(`${this.baseUrl}/api/ip/health`, {
      method: 'GET',
      headers: this._getHeaders()
    });
    if (!resp.ok) throw new Error(`Erro ao consultar healthcheck: HTTP ${resp.status}`);
    return await resp.json();
  }

  /**
   * Consulta geolocalização e sinais de risco do próprio IP da conexão
   * @returns {Promise<Object>}
   */
  static async getMeuIp() {
    const resp = await fetch(`${this.baseUrl}/api/ip/me`, {
      method: 'GET',
      headers: this._getHeaders()
    });
    if (!resp.ok) throw new Error(`Erro ao consultar próprio IP: HTTP ${resp.status}`);
    return await resp.json();
  }

  /**
   * Consulta qualquer endereço IPv4 ou IPv6 arbitrário
   * @param {string} ip
   * @returns {Promise<Object>}
   */
  static async consultarIp(ip) {
    const resp = await fetch(`${this.baseUrl}/api/ip/${encodeURIComponent(ip)}`, {
      method: 'GET',
      headers: this._getHeaders()
    });
    if (!resp.ok) throw new Error(`Erro ao consultar IP (${ip}): HTTP ${resp.status}`);
    return await resp.json();
  }

  /**
   * Verifica se o IP tem permissão de acesso segundo regras de Geofencing
   * @param {Object} options - { ip?: string, permitidos?: string[], bloqueados?: string[] }
   * @returns {Promise<Object>}
   */
  static async verificarGeofencing(options = {}) {
    const resp = await fetch(`${this.baseUrl}/api/ip/geofencing`, {
      method: 'POST',
      headers: { ...this._getHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify(options)
    });
    if (!resp.ok) throw new Error(`Erro ao verificar Geofencing: HTTP ${resp.status}`);
    return await resp.json();
  }

  /**
   * Obtém a URL do Card SVG de Telemetria de IP
   * @param {string} [ip]
   * @returns {string}
   */
  static getIpCardSvgUrl(ip) {
    const segment = ip ? `${encodeURIComponent(ip)}/card.svg` : 'card.svg';
    return `${this.baseUrl}/api/ip/${segment}`;
  }

  /**
   * Consulta informações de um Sistema Autônomo (ASN)
   * @param {string} asn - Ex: 'AS15169', 'AS13335'
   * @returns {Promise<Object>}
   */
  static async consultarAsn(asn) {
    const resp = await fetch(`${this.baseUrl}/api/ip/asn/${encodeURIComponent(asn)}`, {
      method: 'GET',
      headers: this._getHeaders()
    });
    if (!resp.ok) throw new Error(`Erro ao consultar ASN (${asn}): HTTP ${resp.status}`);
    return await resp.json();
  }
}

export default GeoIpPro;
