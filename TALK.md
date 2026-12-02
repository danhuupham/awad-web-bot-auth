# Recorded Talk — Seminar E1: Web Bot Auth (RFC 9421 HTTP Message Signatures)

- **Course:** CSC13114 — Advanced Web Application Development (CQ2023/3)
- **Team:** `20120450` (Phạm Hữu Đan) · `21120595` (Nguyễn Thành Vinh) · `23120256` (Trần Đại Hiệp)
- **Presenter:** Trần Đại Hiệp (`23120256`)
- **Presentation Language:** Vietnamese
- **Slides:** [`slides.pdf`](slides.pdf) (Vietnamese primary deck · English backup: [`slides-en.pdf`](slides-en.pdf))
- **Recorded Talk Link (≤ 8 minutes, viewable by anyone with the link):**  
  `TODO_BEFORE_SUBMISSION: Paste your Unlisted YouTube or shared Google Drive video URL here`

---

## Single-Presenter Timing Plan (Target: `07:20`, Limit: `08:00`)

| Time Window     | Slide / Demo                                     | Content Covered by Trần Đại Hiệp (`23120256`)                                                                                                                                                 |
| --------------- | ------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `00:00 – 00:40` | **Slide 01 — Title & Research Question**         | Research question, `1,000`-request mixed workload, and three headline metrics (`20.0%` → `100.0%` spoofed-bot rejection, `+0.380 ms` `p95` verify latency, `+69.7%` origin active CPU).       |
| `00:40 – 01:30` | **Slide 02 — Motivation & Wire Format**          | Why `User-Agent` + static IPv4 CIDR allowlists fail on shared cloud egress (`203.0.113.0/24`) and how RFC 9421 (`Ed25519`) + WG Draft `-01` (`Signature-Agent` Dictionary) authenticate bots. |
| `01:30 – 02:15` | **Slide 03 — Controlled Setup**                  | What was held fixed (`src/origin-worker.js`, TLS 1.3 `concurrency = 16`, `seed = 20261118`, 1,000-req V8 warm-up, alternating `AB/BA`, per-run JWKS/nonce reset) and the 5 attack classes.    |
| `02:15 – 03:05` | **Slide 04 + Terminal Demo (`npm run measure`)** | Live terminal execution (or recorded terminal capture) of `npm test && npm run measure`, showing 10 passing tests and raw outputs in `results/run-01.json`–`run-07.json` & `summary.json`.    |
| `03:05 – 03:50` | **Slide 05 — Spoofed Bot Rejection**             | `100.0%` valid-bot & human pass-through; `20.0%` → `100.0%` (`+80.0 pp`, IQR `0.0%`) rejection across all 5 attack vectors (`403` / `429`).                                                   |
| `03:50 – 04:35` | **Slide 06 — Latency & Cold JWKS Discovery**     | `p50` `0.017 → 0.221 ms`, `p95` `0.046 → 0.421 ms` (`+0.380 ms`, IQR `0.080 ms`), coalesced cold JWKS fetch (`2.822 ms`, `1` fetch/run), and e2e HTTPS `p95` (`4.600 → 6.043 ms`).            |
| `04:35 – 05:20` | **Slide 07 — Origin CPU & Wire Overhead**        | Origin active CPU (`170.27 → 291.27 ms`, `+69.7%`, `+127.0 µs/req`, IQR `9.7%`), single-core peak throughput (`5,432 → 3,422 req/s`), and `+457 bytes` HPACK/QPACK-incompressible headers.    |
| `05:20 – 06:05` | **Slide 08 — When NOT to Use at Origin**         | Four cases against origin-side verification: L7 DDoS / static assets (`0.221 ms` `p50` CPU), zero key revocation, personal-agent privacy correlation, and missing SSRF fetch guards.          |
| `06:05 – 06:45` | **Slide 09 — Limits & `AI-LOG.md` Catches**      | Loopback (`2.822 ms`) vs. WAN (`50–250 ms`), in-memory nonce map vs. Redis, `GET`/`Ed25519` scope, and real defects caught (Oct 2026 Draft `-01`, `15.625 ms` Windows tick noise, `@path`).   |
| `06:45 – 07:20` | **Slide 10 — Recommendation & Verified Sources** | Scenario matrix (Cloud IP crawlers vs. high-RPS `> 3,400 req/s/core` edge offload vs. static assets), verified primary sources (`2026-11-18`), and 10-second re-run command.                  |

> Full Vietnamese spoken script is maintained in [`docs/TALK_NOTES.md`](docs/TALK_NOTES.md).
