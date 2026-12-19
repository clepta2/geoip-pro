# GeoIP Pro — geolocalização estimada do cliente (Cloudflare `request.cf`)

> API e SDK que informam o que a **Cloudflare** sabe sobre o IP do **próprio cliente que faz a consulta**, lido de `request.cf` em um Cloudflare Worker. Nada é inventado: o que a Cloudflare não informa sai `null`.

[![License: Proprietary](https://img.shields.io/badge/License-Propriet%C3%A1ria-red.svg)](LICENSE)

---

## ⚠️ Aviso de precisão

Geolocalização por IP é uma **estimativa**, não uma ciência exata: nada vincula um endereço IP a um local físico, e os dados mudam com o tempo. A Cloudflare **não garante precisão** nem oferece SLA de precisão ou de atualização. **Não use como único sinal** em casos críticos ou de conformidade (por exemplo, restrições por estado/região).

Fonte: <https://developers.cloudflare.com/network/ip-geolocation/>

---

## Escopo atual

Hoje a API é **somente geolocalização do cliente que consulta**. O IP vem de `cf-connecting-ip` e os dados vêm de `request.cf` ([documentação](https://developers.cloudflare.com/workers/runtime-apis/request/)).

`request.cf` **não existe** no dashboard/Playground da Cloudflare nem em `wrangler dev` local sem cf. Sem ele, as rotas de dados respondem **HTTP 503** com `erro: "DADOS_CLOUDFLARE_INDISPONIVEIS"`. O comportamento com `request.cf` real **não foi testado em produção**: os testes automatizados usam objetos `cf` simulados apenas para validar o mapeamento.

---

## Status dos dados

| Dado | Fonte | Status |
|---|---|---|
| País (`paisCodigo`) | `request.cf.country` | Cloudflare. `XX` = sem dado → `null`; `T1` = Tor → `null` + `isTor: true` |
| Nome do país (`paisNome`) | `Intl.DisplayNames('pt-BR')` da plataforma | Dado da plataforma; cai para o código se indisponível |
| Continente, região, código da região, cidade, CEP | `continent`, `region`, `regionCode`, `city`, `postalCode` | Cloudflare; `null` quando ausente |
| Latitude / longitude | `latitude`, `longitude` (texto → número se finito) | Cloudflare, estimativa; `null` se ausente ou não numérico |
| Fuso horário | `timezone` | Cloudflare; `null` quando ausente |
| Membro da UE (`ueMembro`) | `isEUCountry` | `true` só quando `"1"`; senão `null` |
| ASN e organização | `asn`, `asOrganization` | Cloudflare; `AS<número>` só se `asn` for número |
| Data center da Cloudflare | `colo` | Cloudflare |
| `isTor` | `country === 'T1'` | Único sinal de Tor usado ([doc](https://developers.cloudflare.com/fundamentals/reference/http-headers/)); `null` se país ausente/`XX` |
| `isPrivadoOuBogon` | Cálculo sobre o endereço (RFC 1918, loopback, link-local, CGNAT RFC 6598, IPv6 `::1`, ULA, link-local, IPv4-mapeado, etc.) | Determinístico, sem fonte externa |
| Qualquer IP de terceiro / ASN arbitrário | — | **Não disponível** (HTTP 501) |
| VPN, proxy, datacenter, nota de ameaça | — | **Não existe**: sem fonte verificada |

---

## O que esta API NÃO faz (ainda)

- **Não consulta IPs de terceiros nem ASNs arbitrários.** Não há fonte aprovada. As antigas rotas `GET /api/ip/:ip`, `/api/ip?ip=`, `/api/ip/:ip/card.svg` e `/api/ip/asn/:asn` foram removidas e respondem **501** `CONSULTA_DE_IP_ARBITRARIO_NAO_DISPONIVEL`. Alternativa em avaliação: **DB-IP Lite (CC BY 4.0)** — ainda não integrada; exige carregar a base MMDB/CSV (~120 MB) em R2/KV e atribuição ao DB-IP.com.
- **Não detecta VPN, proxy nem datacenter** e **não calcula nota de ameaça** nem recomendação de segurança.
- **Tor:** só o sinal `country = T1` da Cloudflare; não há lista própria de nós.
- **Não mede nem promete latência.**
- **Não há geofencing por IP informado:** só pelo país do cliente vindo do `request.cf`.

---

## Planos e limites

| Plano | Limite RPM | Cota diária | Prefixo de chave |
|---|---|---|---|
| Free / Sandbox | 30 | 500 | `geo_free_` |
| Starter | 60 | 86.400 | `geo_start_` |
| Pro | 300 | 250.000 | `geo_pro_` |
| Business | 1.200 | 1.000.000 | `geo_biz_` |
| Master | 3.000 | Ilimitada | `geo_master_` |

O limitador é **em memória, por instância (isolate) do Worker**: não é um contador global. Buckets expirados são varridos periodicamente e há teto de 10.000 entradas por mapa. Headers: `x-geoip-plan`, `x-geoip-ratelimit-limit`, `x-geoip-ratelimit-remaining`.

---

## Rotas

| Rota | Descrição |
|---|---|
| `GET /`, `/health`, `/status`, `/api/ip/health` | Descreve exatamente o que a API faz e não faz |
| `GET /api/ip/me` (ou `/api/ip/meu`) | Geolocalização estimada do cliente (503 sem `request.cf`) |
| `GET\|POST /api/ip/geofencing` | Decisão por país do cliente; `permitidos`/`bloqueados` ISO-2 maiúsculos, máx. 50 |
| `GET /api/ip/me/card.svg` | Card SVG do próprio cliente (campos escapados) |
| `GET /api/ip/fontes` | Fontes, URLs de documentação, avisos e o que está em avaliação |
| Demais rotas | 404 JSON |

IP informado que não é o do cliente (`ip` no geofencing, rotas removidas): **501**. IP inválido: **400** `IP_INVALIDO`.

### Exemplo de `/api/ip/me`

```json
{
  "ok": true,
  "ip": "<cf-connecting-ip>",
  "versao": "IPv4",
  "isPrivadoOuBogon": false,
  "geolocalizacao": {
    "paisCodigo": null, "paisNome": null, "continente": null, "regiao": null,
    "regiaoCodigo": null, "cidade": null, "codigoPostal": null,
    "latitude": null, "longitude": null, "fusoHorario": null, "ueMembro": null
  },
  "rede": { "asn": null, "organizacao": null },
  "cloudflare": { "colo": null, "codigoPaisBruto": null },
  "isTor": null,
  "fonte": "Cloudflare request.cf",
  "avisoPrecisao": "..."
}
```

(Todos os campos acima voltam `null` quando a Cloudflare não os informa.)

### Geofencing

- `bloqueados` contém o país → **negar**.
- `permitidos` não vazio e não contém o país → **negar**.
- Caso contrário → **permitir**.
- País ausente, `XX` ou `T1` (Tor) → `decisao: "INDETERMINADO"`, `acessoPermitido: null` (nem permite nem nega por chute).

---

## SDK

```javascript
import { GeoIpPro } from 'geoip-pro';

GeoIpPro.configure({ baseUrl: 'https://<seu-worker>', apiKey: process.env.GEOIP_API_KEY });

const me = await GeoIpPro.getMeuIp(); // lança Error útil em 429/501/503
console.log(me.geolocalizacao.paisNome, me.avisoPrecisao);

const gf = await GeoIpPro.verificarGeofencing({ permitidos: ['BR'], bloqueados: [] });
console.log(gf.decisao, gf.acessoPermitido);
```

Métodos: `configure`, `getHealth`, `getMeuIp`, `verificarGeofencing`, `getIpCardSvgUrl`, `getFontes`. O `Error` lançado traz `status`, `codigo` e `resposta`.

---

## Desenvolvimento

```powershell
node test.js
node scripts\security-guard.js
```

---

## 📄 Licença

Proprietária — todos os direitos reservados. Veja [LICENSE](LICENSE). Copyright (c) 2026 clepta2.


## Estado e fonte (2026-12-15)

- Fonte única: `request.cf` da Cloudflare (geolocalização estimada do
  próprio cliente que consulta). IP arbitrário responde 501; sem detecção
  de VPN/proxy/datacenter. Respostas pessoais com `no-store`.
- Sem chave obrigatória; cota gratuita por IP (chave não eleva plano);
  escrita recusada (405). Worker ainda não publicado em conta localizada.
