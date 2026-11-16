# 🌐 GeoIP Pro API • Geolocalização & IP Threat Intelligence Anycast

> **API e SDK Oficial de Alta Performance na Borda Cloudflare Anycast (<2ms) para Geolocalização de IPs IPv4/IPv6, Resolução de ASN, Detecção de Datacenter, VPNs, Nós de Saída Tor, Proxies Abertos e Geofencing por País.**

[![Status](https://img.shields.io/badge/Status-Produção%20Tier--1-success.svg)](#)
[![Infra](https://img.shields.io/badge/Infra-Cloudflare%20Workers%20Anycast-orange.svg)](#)
[![Latência](https://img.shields.io/badge/Latência-%3C2ms%20RAM%20Edge-blue.svg)](#)
[![Auth](https://img.shields.io/badge/Auth-RFC%206750%20Bearer%20Token-emerald.svg)](#)
[![License](https://img.shields.io/badge/License-MIT-purple.svg)](LICENSE)

---

## 🧭 Visão Geral

O **GeoIP Pro** é um motor de inteligência de IP projetado para substituir provedores estrangeiros caros com latência sub-2ms Anycast direto da borda Cloudflare:

1. **Geolocalização Ultra-Rápida:** País, ISO-2, continente, estado/região, cidade, coordenadas (latitude/longitude), fuso horário IANA, offset UTC e moeda local.
2. **Classificação de Rede & ASN:** Identifica Sistema Autônomo (ASN), nome do provedor (ISP) e tipo de conexão (Residencial, Móvel 4G/5G, Datacenter / VPS ou CDN).
3. **Detecção de VPN, Tor e Proxies:** Alerta instantâneo quando uma requisição se origina de nós de saída da rede onion Tor, serviços de VPN comerciais ou proxies anônimos.
4. **Threat Score & Avaliação de Risco (0 a 100):** Cálculo de risco ponderado com recomendação acionável de segurança (`PERMITIR`, `DESAFIO_INTERATIVO_TURNSTILE` ou `BLOQUEAR`).
5. **Geofencing / Controle Geográfico:** Validação automática de permissão ou bloqueio de acesso por lista de países.
6. **Detecção de IPs Privados & Bogons:** Reconhecimento imediato de IPs locais (RFC 1918, loopback, CGNAT) com risco nulo.
7. **Renderizador Vetorial SVG de Telemetria:** Gera cards visuais em SVG com país, cidade, ASN e Threat Score.

---

## 📦 Matriz de Planos & Vazão Contínua

| Plano | Limite RPM | Cota Diária | Prefixo de Chave | Latência |
|---|---|---|---|---|
| **Free / Sandbox** | 30 RPM | 500 req/dia | `geo_free_` | &lt; 5ms Anycast |
| **Starter (24/7)** | 60 RPM | 86.400 req/dia (1 req/s) | `geo_start_` | &lt; 2ms Anycast |
| **Pro** | 300 RPM | 250.000 req/dia (5 req/s) | `geo_pro_` | &lt; 1ms Anycast |
| **Business** | 1.200 RPM | 1.000.000 req/dia (20 req/s) | `geo_biz_` | &lt; 1ms Anycast |
| **Master Admin** | 3.000 RPM | Ilimitada (Bypass) | `geo_master_` | &lt; 1ms Anycast |

---

## 🚀 Endpoints REST

- `GET /api/ip/me`: Consulta geolocalização e sinais de risco do próprio IP da requisição.
- `GET /api/ip/:ip`: Consulta geolocalização de qualquer IPv4 ou IPv6.
- `POST /api/ip/geofencing`: Valida se o IP tem permissão de acesso segundo lista de países permitidos e bloqueados.
- `GET /api/ip/asn/:asn`: Consulta metadados de Sistema Autônomo (ex: `AS15169`).
- `GET /api/ip/:ip/card.svg`: Card vetorial SVG de telemetria de IP.

---

## 💻 Uso do SDK Isomórfico

```javascript
import { GeoIpPro } from 'geoip-pro';

// 1. Configurar cliente
GeoIpPro.configure({
  apiKey: 'pnt_live_89f2a7...',
  baseUrl: 'https://geoip.ponte.ozpro.com.br'
});

// 2. Consultar próprio IP
const me = await GeoIpPro.getMeuIp();
console.log('Meu País:', me.geolocalizacao.paisNome);
console.log('Threat Score:', me.segurancaETelemetria.threatScore);

// 3. Consultar IP de cliente
const ipData = await GeoIpPro.consultarIp('8.8.8.8');
console.log('É Datacenter?', ipData.redeEAsn.isDatacenter);
```

---

## 📄 Licença

Distribuído sob licença MIT. Consulte o arquivo `LICENSE` para mais detalhes.
