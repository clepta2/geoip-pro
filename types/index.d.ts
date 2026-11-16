export interface IpAnaliseResponse {
  ok: boolean;
  ip: string;
  versao: 'IPv4' | 'IPv6';
  geolocalizacao: {
    paisCodigo: string;
    paisNome: string;
    continente: string;
    estadoRegiao: string;
    cidade: string;
    coordenadas: {
      latitude: number;
      longitude: number;
    };
    fusoHorario: string;
    moedaLocal: {
      codigo: string;
      simbolo: string;
    };
    ddi: string;
  };
  redeEAsn: {
    asn: string;
    provedorOrg: string;
    tipoRede: 'datacenter' | 'residencial' | 'movel' | 'cdn_edge';
    isDatacenter: boolean;
    isVpnOuProxy: boolean;
    isTorExitNode: boolean;
    isCrawlerLegitimo: boolean;
  };
  segurancaETelemetria: {
    threatScore: number;
    classificacaoRisco: string;
    recomendacaoSeguranca: 'PERMITIR' | 'DESAFIO_INTERATIVO_TURNSTILE' | 'BLOQUEAR_OU_TURNSTILE_CAPTCHA';
    reputacao: 'EXCELENTE' | 'REGULAR' | 'SUSPEITA';
  };
}

export declare class GeoIpPro {
  static baseUrl: string;
  static apiKey: string;

  static configure(config?: { apiKey?: string; baseUrl?: string }): void;
  static getHealth(): Promise<{ ok: boolean; servico: string; versao: string; borda: string }>;
  static getMeuIp(): Promise<IpAnaliseResponse>;
  static consultarIp(ip: string): Promise<IpAnaliseResponse>;
  static verificarGeofencing(options?: { ip?: string; permitidos?: string[]; bloqueados?: string[] }): Promise<{ ok: boolean; ip: string; paisDetectado: string; geofencing: { acessoPermitido: boolean; motivo: string } }>;
  static getIpCardSvgUrl(ip?: string): string;
  static consultarAsn(asn: string): Promise<{ ok: boolean; asn: string; nome: string; tipo: string; pais: string; risco: number }>;
}

export default GeoIpPro;
