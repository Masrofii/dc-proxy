# DC Proxy — Final Docs

WARP + Surfshark in one gateway, on your domain **commandor.my.id**.

## What is running

- **Gateway** on Render (Frankfurt, free plan): service `dc-proxy`,
  live at https://dc-proxy-il9r.onrender.com (status page, `GET /`).
- **Code**: this repo (`Masrofii/dc-proxy`). `gateway.py` is the server,
  `client/bridge.py` is the PC bridge, `exits.json` is the Surfshark
  server list (public endpoints and public keys only, no secrets).
- **Exits**: 2 Cloudflare WARP accounts (created fresh at runtime) plus
  **142 Surfshark WireGuard locations in 100+ countries**, connected with
  the dedicated WireGuard keypair made for this project. The Surfshark
  private key and the gateway password live only in Render env vars
  (`SS_PRIVATE_KEY`, `GATEWAY_USER`, `GATEWAY_PASS`).
- Each exit runs as a userspace WireGuard (wireproxy) SOCKS5 inside the
  service, started on demand. At most 8 exits run at once (least recently
  used is stopped). First connection to a new exit takes a few seconds
  while the tunnel handshakes.

## How you connect

Render only accepts HTTPS/WSS from the internet, it has no raw proxy
port and its edge rejects proxy CONNECT. So on your PC you run the
bridge once:

```
python client/bridge.py
```

It opens **127.0.0.1:18080** on your PC (SOCKS5 and HTTP, with
username/password auth) and tunnels everything over WSS to the gateway.
Any tool that takes a proxy can then use:

```
127.0.0.1:18080   user = see below   password = the gateway password
```

If the gateway is ever moved to a host with a raw TCP port (Railway,
a VPS), the same `gateway.py` answers standard HTTP proxy requests
directly and the line becomes `dc.commandor.my.id:<port>:<user>:<pass>`
with no bridge. The bridge is only needed while it lives on Render.

## Username grammar — country targeting and sticky sessions

The password never changes. The **username** chooses the exit:

| Username | Exit |
|---|---|
| `commandor` | Rotates the featured pool (WARP, NL, DE, UK, US, AE, EG, TR, SG, JP) |
| `commandor-warp` | WARP only (rotates the 2 WARP accounts) |
| `commandor-de` | Country rotate: a 2-letter country code picks that country's cities in turn |
| `commandor-nl-ams` | One exact city (slug from the list below) |
| `commandor-nl-s-1234` | **Sticky session**: country NL, session `1234` |
| `commandor-warp-s-777` | Sticky WARP session `777` |
| `commandor-us-s-main` | Sticky US session `main` |
| `commandor-s-main` | Sticky session in the featured pool |

Sticky rules:

- Same session id = same exit = **same IP** for every connection.
- A session is pinned for **10 minutes** from its first connection
  (configurable with the `STICKY_MINUTES` env var). After it expires,
  the next connection picks a fresh exit.
- Use a different session id per account or task, e.g. one per Discord
  account, so each keeps its own IP.

## Countries and cities

Country codes are the first two letters of each slug. Cities (slugs):
al-tia, dz-alg, ad-leu, ar-bua, am-evn, au-bne, au-syd, au-mel, au-adl,
au-per, at-vie, az-bak, bs-nas, bd-dac, be-anr, be-bru, bz-blp, bt-pbh,
bo-sre, ba-sjj, br-sao, bn-bwn, bg-sof, kh-pnh, ca-van, ca-tor, ca-mon,
cl-san, co-bog, cr-sjn, hr-zag, cy-nic, cz-prg, dk-cph, ec-uio, eg-cai,
ee-tll, fi-hel, fr-par, fr-bod, fr-mrs, ge-tbs, de-ber, de-fra, gh-acc,
gr-ath, gl-goh, hk-hkg, hu-bud, is-rkv, in-del, in-mum, id-jak, ie-dub,
im-iom, il-tlv, it-mil, it-rom, jp-tok, kz-ura, la-vte, lv-rig, li-qvu,
lt-vno, lu-ste, mo-mfm, my-kul, mt-mla, ma-rab, mx-qro, md-chi, mc-mcm,
mn-uln, me-tgd, mm-nyt, np-ktm, nl-ams, nz-akl, ng-lag, mk-skp, no-osl,
pk-khi, pa-pac, py-asu, pe-lim, ph-mnl, pl-gdn, pl-waw, pt-opo, pt-lis,
pr-sju, ro-buc, sa-ruh, rs-beg, sg-sng, sk-bts, si-lju, za-jnb, kr-seo,
es-mad, es-bcn, es-vlc, lk-cmb, se-sto, ch-zur, tw-tai, th-bkk, tr-ist,
ua-iev, ae-dub, uk-gla, uk-edi, uk-man, uk-lon, us-bdn, us-sea, us-sfo,
us-sjc, us-slc, us-lax, us-las, us-phx, us-den, us-oma, us-kan, us-dal,
us-ltm, us-chi, us-hou, us-dtw, us-bna, us-buf, us-atl, us-clt, us-ash,
us-nyc, us-bos, us-mia, uy-mvd, uz-tas, ve-car, vn-hcm.

Examples: Saudi Arabia is `sa-ruh` (country `sa`), Egypt `eg-cai`,
UAE `ae-dub`, Turkey `tr-ist`, Germany country code `de`.

## Verified results (2026-12-07)

- Outbound UDP from Render works: DNS over UDP answered in 1–4 ms.
- WARP tunnel from inside Render: exit `104.28.197.9`, Germany,
  Frankfurt colo, `warp=on`.
- Surfshark Netherlands tunnel: exit `143.244.42.97`, Amsterdam.
- Gateway status page reports 144 exits loaded (142 Surfshark + 2 WARP).

## Known limits

- **Free plan sleeps.** A free Render service spins down after about
  15 idle minutes, so the first connection after a break can take up to
  a minute while it wakes. Always-on needs a paid instance (about
  $7/month) — that is a Render billing choice, not a code change.
- **The health check alert** Render emailed about on 2026-12-07 was the
  instance being replaced during a deploy. The service answered again
  seconds later. It is safe to ignore when it coincides with a deploy.
- **No raw port on Render.** Standard proxy CONNECT is rejected by
  Render's edge (verified: it answers 400 before the request reaches
  the gateway). Use the bridge, or move the same image to Railway or a
  VPS for a direct `host:port:user:pass` line.
- **Custom domain.** `dc.commandor.my.id` can be added as a CNAME to
  the `onrender.com` host once the domain is attached to the service in
  Render. The bridge then uses `--gateway dc.commandor.my.id`. The
  proxy traffic itself always goes over the WSS tunnel either way.
- Surfshark and WARP exits are shared consumer VPN IPs. They are fine
  for country targeting and sticky sessions, but they are not clean
  residential IPs.
- **Geo databases disagree on VPN IPs.** Country targeting selects the
  right Surfshark server, but each website locates the exit IP with its
  own database, and the databases do not agree. Measured 2026-12-07
  (exit IP, then ip-api / db-ip / ipinfo+Cloudflare): PL 45.128.38.148
  = Poland in all of them. AE 192.228.119.18 = UAE / USA / Italy.
  NP 194.169.170.55 = Nepal / Nepal / Singapore. EG 62.197.147.70 =
  Egypt / Egypt / France. Nothing in the gateway can change which
  country a given website's database reports.

## Operations

- Redeploy: push to this repo (GitHub Actions rebuilds the GHCR image),
  then trigger a deploy in the Render API or dashboard.
- Change the gateway password: update the `GATEWAY_PASS` env var in
  Render and redeploy.
- Rotate the Surfshark key: generate a new keypair, register the public
  key in Surfshark (VPN → Manual setup → WireGuard → Own key), set
  `SS_PRIVATE_KEY` to the new private key, redeploy.
