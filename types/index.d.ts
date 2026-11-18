export interface GeolocalizacaoCliente {
  paisCodigo: string | null;
  paisNome: string | null;
  continente: string | null;
  regiao: string | null;
  regiaoCodigo: string | null;
  cidade: string | null;
  codigoPostal: string | null;
  latitude: number | null;
  longitude: number | null;
  fusoHorario: string | null;
  /** true somente quando a Cloudflare informa isEUCountry = "1"; senão null. */
  ueMembro: boolean | null;
}

export interface MeuIpResponse {
  ok: true;
  ip: string | null;
  versao: 'IPv4' | 'IPv6' | null;
  isPrivadoOuBogon: boolean | null;
  geolocalizacao: GeolocalizacaoCliente;
  rede: {
    /** Formato "AS<número>" ou null. */
    asn: string | null;
    organizacao: string | null;
  };
  cloudflare: {
    colo: string | null;
    /** country bruto do request.cf (inclui "XX" e "T1"). */
    codigoPaisBruto: string | null;
  };
  /** true somente se country === "T1"; null se country ausente ou "XX". */
  isTor: boolean | null;
  fonte: 'Cloudflare request.cf';
  avisoPrecisao: string;
}

export interface GeofencingResponse {
  ok: true;
  ip: string | null;
  escopo: string;
  paisCodigoBruto: string | null;
  paisCodigo: string | null;
  isTor: boolean | null;
  decisao: 'PERMITIDO' | 'NEGADO' | 'INDETERMINADO';
  /** null quando a decisão é INDETERMINADO. */
  acessoPermitido: boolean | null;
  motivo: string;
  regras: { permitidos: string[]; bloqueados: string[] };
  fonte: 'Cloudflare request.cf';
  avisoPrecisao: string;
}

export interface GeoIpProError extends Error {
  status: number;
  /** Ex.: 'DADOS_CLOUDFLARE_INDISPONIVEIS' (503), 'CONSULTA_DE_IP_ARBITRARIO_NAO_DISPONIVEL' (501). */
  codigo: string | null;
  resposta: unknown;
}

export declare class GeoIpPro {
  static baseUrl: string;
  static apiKey: string;

  static configure(config?: { apiKey?: string; baseUrl?: string }): void;
  static getHealth(): Promise<Record<string, unknown>>;
  static getMeuIp(): Promise<MeuIpResponse>;
  static verificarGeofencing(options?: { permitidos?: string[]; bloqueados?: string[] }): Promise<GeofencingResponse>;
  static getIpCardSvgUrl(): string;
  static getFontes(): Promise<Record<string, unknown>>;
}

export default GeoIpPro;
