import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import test, { afterEach, beforeEach, mock } from "node:test";
import { POST } from "../src/app/api/mcp/route";
import { prisma } from "../src/lib/db";
import { MCP_TOOLS } from "../src/lib/mcp-server";
import { DEMO_MAGAZALAR, ORTAK_ARACLAR, ORTAK_SINIR, ortakKapiDurumu, ortakMcpIstek, type OrtakDb } from "../src/lib/ortak-kapi";

const ANAHTAR = randomBytes(32).toString("hex"); // her koşuda yeni; depoda değer yok
const ADRES = "https://adseeq.test/api/mcp";
const ACIK = ["search_ads", "get_winning_ads", "search_stores"];

// Hız sınırı penceresi süreç belleğinde; her test yeni pencerede başlasın.
let simdi = Date.now();
beforeEach(() => {
  process.env.ADSEEQ_ORTAK_ANAHTARI = ANAHTAR;
  simdi += 2 * ORTAK_SINIR.sureMs;
  mock.method(Date, "now", () => simdi);
  mock.method(console, "log", () => undefined);
});
afterEach(() => { mock.restoreAll(); delete process.env.ADSEEQ_ORTAK_ANAHTARI; });

const reklam = {
  id: "ic-kimlik", source: "META", externalAdId: "123456789012345", brandPageId: "ic-marka", status: "ACTIVE", mediaType: "VIDEO",
  headline: "Akıllı tasma", primaryText: "Sipariş: +90 532 111 22 33 ya da satis@ornek.test\n3 al 2 öde", description: null, ctaText: "SHOP_NOW",
  landingUrl: "https://ornek.test/tasma?utm_source=fb", language: "tr", countries: ["TR"], firstSeenAt: new Date("2026-10-01"), lastSeenAt: null,
  daysRunning: 80, updatedAt: new Date("2026-12-20"), raw: { publisherPlatforms: ["facebook", "instagram"], gizli: "HAM" },
  estimatedSpendMin: 5, savedBy: [{ userId: "gizli" }],
  brandPage: { name: "Örnek Marka", pageUrl: "https://www.facebook.com/ornek", websiteDomain: null, contactEmails: ["gizli@ornek.test"] }
};
const magaza = {
  id: "ic-magaza", name: "Örnek Mağaza", domain: "ornek.test", shopUrl: "https://ornek.test/", platform: "SHOPIFY", shopifyTheme: "Dawn",
  dataSince: new Date("2026-11-01"), updatedAt: new Date("2026-12-01"), estRevenue30dMax: 9, raw: { gizli: "HAM" }, trackedBy: [{ userId: "gizli" }],
  apps: [{ name: "Klaviyo", category: "Email & SMS" }], pixels: [{ type: "META" }, { type: "META" }]
};
type Sorgu = { where: any; take: number; orderBy: unknown };
function sahteDb() {
  const sorgular: Sorgu[] = [];
  const oku = (kayit: unknown) => async (s: Sorgu) => { sorgular.push(s); return Array.from({ length: Math.min(s.take, 60) }, () => kayit); };
  return { sorgular, db: { ad: { findMany: oku(reklam) }, store: { findMany: oku(magaza) } } as unknown as OrtakDb };
}
const patlar = new Proxy({}, { get: () => assert.fail("veri okunmamalı") }) as OrtakDb;

const prismaModeli = (ad: "apiKey" | "ad", value: unknown) => Object.defineProperty(prisma, ad, { value, configurable: true });

const cagri = (name: unknown, args?: unknown) => ({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } });
const istek = (govde: unknown, headers: Record<string, string> = { authorization: `Bearer ${ANAHTAR}` }, url = ADRES) =>
  new Request(url, { method: "POST", headers, body: typeof govde === "string" ? govde : JSON.stringify(govde) });
const cagir = async (govde: unknown, db: OrtakDb = patlar) => (await ortakMcpIstek(istek(govde), db)).json() as Promise<any>;
const veri = (r: any) => JSON.parse(r.result.content[0].text);

test("anahtar: yalnız Bearer; tanımsız ya da kısa ise kapı kapalı", () => {
  const durum = (h: Record<string, string>, url?: string) => ortakKapiDurumu(istek({}, h, url));
  const dogru = { authorization: `Bearer ${ANAHTAR}` };
  assert.equal(durum(dogru), "acik");
  process.env.ADSEEQ_ORTAK_ANAHTARI = `  ${ANAHTAR}\n`;
  assert.equal(durum(dogru), "acik");
  for (const h of [{}, { authorization: `Bearer ${ANAHTAR}x` }, { authorization: ANAHTAR }, { "x-api-key": ANAHTAR }]) assert.equal(durum(h as Record<string, string>), "degil");
  assert.equal(durum({}, `${ADRES}?api_key=${ANAHTAR}`), "degil");
  for (const deger of [undefined, "", "kisa"]) {
    if (deger === undefined) delete process.env.ADSEEQ_ORTAK_ANAHTARI; else process.env.ADSEEQ_ORTAK_ANAHTARI = deger;
    assert.equal(durum(dogru), "kapali");
    assert.equal(durum({ authorization: "Bearer kisa" }), "kapali");
    assert.equal(durum({ authorization: "Bearer adsq_x" }), "degil");
    assert.equal(durum({ ...dogru, "x-api-key": "adsq_x" }), "degil");
    assert.equal(durum({}), "degil");
  }
});

test("route: anahtarsız, yanlış anahtar, sorgudaki ve x-api-key'deki ortak anahtar 401; kapı kapalıyken 503", async () => {
  // Gerçek kullanıcı anahtarı tablosunda böyle bir kayıt yok.
  prismaModeli("apiKey", { findUnique: async () => null });
  const g = cagri("search_ads", {});
  assert.equal((await POST(istek(g, {}))).status, 401);
  assert.equal((await POST(istek(g, { authorization: `Bearer ${randomBytes(32).toString("hex")}` }))).status, 401);
  assert.equal((await POST(istek(g, {}, `${ADRES}?api_key=${ANAHTAR}`))).status, 401);
  assert.equal((await POST(istek(g, { "x-api-key": ANAHTAR }))).status, 401);
  delete process.env.ADSEEQ_ORTAK_ANAHTARI;
  assert.equal((await POST(istek(g))).status, 503);
});

test("route: adsq_ anahtarı eski yoldan geçer; bütün araçları görür, krediyi düşer, ham yanıtı alır", async () => {
  const guncelle = mock.fn(async (_: any) => ({}));
  const kayit = { id: "k1", revokedAt: null, monthlyCreditLimit: null, usedCreditsThisMonth: 0, user: { id: "u1", role: "ADMIN", subscription: null } };
  prismaModeli("apiKey", { findUnique: async () => kayit, update: guncelle });
  prismaModeli("ad", { findMany: async () => [reklam] });
  const h = { authorization: `Bearer adsq_${randomBytes(24).toString("hex")}` };
  const liste = await (await POST(istek({ jsonrpc: "2.0", id: 1, method: "tools/list" }, h))).json();
  assert.equal(liste.result.tools.length, MCP_TOOLS.length);
  const r = await POST(istek(cagri("search_ads", {}), h));
  assert.equal(r.status, 200);
  assert.equal(veri(await r.json()).ads[0].raw.gizli, "HAM");
  assert.equal(guncelle.mock.calls[0]!.arguments[0].data.usedCreditsThisMonth.increment, 1);
  // Anahtarsız herkese açık yöntemler de aynı.
  assert.equal((await (await POST(istek({ jsonrpc: "2.0", id: 1, method: "tools/list" }, {}))).json()).result.tools.length, MCP_TOOLS.length);
});

test("tools/list yalnız üç araç; diğer bütün araçlar ve yöntemler kapalı", async () => {
  assert.deepEqual((await cagir({ jsonrpc: "2.0", id: 1, method: "tools/list" })).result.tools.map((t: any) => t.name), ACIK);
  const kapali = MCP_TOOLS.map((t) => t.name as string).filter((n) => !ACIK.includes(n));
  assert.equal(kapali.length, 9);
  for (const n of [...kapali, "yok", "__proto__", undefined, {}]) assert.equal((await cagir(cagri(n, {}))).error.code, -32602, String(n));
  for (const method of ["resources/list", "prompts/get", "logging/setLevel"]) assert.equal((await cagir({ jsonrpc: "2.0", id: 1, method })).error.code, -32601);
  assert.equal((await ortakMcpIstek(istek({ jsonrpc: "2.0", method: "notifications/initialized" }), patlar)).status, 202);
  assert.equal((await ortakMcpIstek(istek({ ...cagri("search_ads", {}), id: undefined }), patlar)).status, 202);
});

test("search_ads yalnız izinli alanları döndürür; kişisel bilgi ve ham kayıt çıkmaz", async () => {
  const { db, sorgular } = sahteDb();
  const v = veri(await cagir(cagri("search_ads", { q: "100%_a tasma", country: "tr", minDays: 30, limit: 1 }), db));
  assert.deepEqual(v, { count: 1, ads: [{
    platform: "META", externalAdId: "123456789012345", sourceUrl: "https://www.facebook.com/ads/library/?id=123456789012345", brand: "Örnek Marka",
    brandPageUrl: "https://www.facebook.com/ornek", brandDomain: null, status: "ACTIVE", mediaType: "VIDEO", headline: "Akıllı tasma",
    primaryText: "Sipariş: [telefon] ya da [e-posta]\n3 al 2 öde", description: null, ctaText: "SHOP_NOW", landingUrl: "https://ornek.test/tasma?utm_source=fb",
    language: "tr", countries: ["TR"], publisherPlatforms: ["FACEBOOK", "INSTAGRAM"], firstSeenAt: "2026-10-01T00:00:00.000Z", lastSeenAt: null,
    daysRunning: 80, updatedAt: "2026-12-20T00:00:00.000Z"
  }] });
  const w = sorgular[0]!.where;
  assert.equal(w.OR[0].headline.contains, "100\\%\\_a tasma");
  assert.deepEqual([w.countries, w.daysRunning], [{ has: "TR" }, { gte: 30 }]);
  assert.match(JSON.stringify(w.AND), /demo/);
});

test("get_winning_ads puanı, search_stores tarama bilgisini verir; tahmini ciro ve takip eden kullanıcı çıkmaz", async () => {
  const { db, sorgular } = sahteDb();
  const k = veri(await cagir(cagri("get_winning_ads", { limit: 2 }), db));
  assert.equal(k.count, 2);
  assert.deepEqual(Object.keys(k.winners[0]).slice(0, 7), ["score", "tier", "variantCount", "reasons", "platform", "externalAdId", "sourceUrl"]);
  const m = veri(await cagir(cagri("search_stores", { limit: 1 }), db));
  assert.deepEqual(m, { count: 1, stores: [{ name: "Örnek Mağaza", domain: "ornek.test", sourceUrl: "https://ornek.test/", platform: "SHOPIFY", shopifyTheme: "Dawn",
    apps: [{ name: "Klaviyo", category: "Email & SMS" }], pixels: ["META"], firstSeenAt: "2026-11-01T00:00:00.000Z", updatedAt: "2026-12-01T00:00:00.000Z" }] });
  assert.deepEqual(sorgular[1]!.where.domain.notIn, DEMO_MAGAZALAR);
  assert.doesNotMatch(JSON.stringify([k, m]), /ic-|HAM|gizli/);
});

test("maskeleme: iletişim bilgisi gider, fiyat, tarih ve reklam numarası kalır", async () => {
  const dene = async (primaryText: string, landingUrl: string | null = null) => {
    const db = { ad: { findMany: async () => [{ ...reklam, primaryText, landingUrl }] } } as unknown as OrtakDb;
    return veri(await cagir(cagri("search_ads", {}), db)).ads[0];
  };
  for (const t of ["0532 111 22 33", "05321112233", "(0212) 444 55 66", "+1 (555) 123-4567", "555-123-4567", "00905321112233", "a.b@c.com.tr", "12345678901", "905321112233", "0532–111–22–33", "0532—111−22‑33", "٠٥٣٢ ١١١ ٢٢ ٣٣", "۰۵۳۲۱۱۱۲۲۳۳", "०५३२१११२२३३", "０５３２１１１２２３３", "\u202a+90 532 111 22 33\u202c",
    "wa.me/905321112233", "https://wa.me/+905321112233", "https://api.whatsapp.com/send?phone=905321112233", "api.whatsapp.com/send/?text=a&phone=%2B905321112233", "TR33 0006 1005 1978 6457 8413 26"]) {
    assert.match((await dene(`x ${t} y`)).primaryText, /^x \[(telefon|e-posta|numara)\] y$/, t);
  }
  for (const t of ["1.299,90 TL yerine 999 TL", "01.12.2026 - 31.12.2026", "20.12.2026 10:00", "%50 indirim, 20.000+ müşteri", "2026 model 1000 adet"]) assert.equal((await dene(t)).primaryText, t);
  for (const u of ["https://wa.me/905321112233", "https://api.whatsapp.com/send?phone=905321112233", "tel:+905321112233", "javascript:alert(1)", "https://x.test/%E0%A4%A"]) assert.equal((await dene("a", u)).landingUrl, null, u);
  assert.equal((await dene("a", "https://k:p@x.test/a?mail=a@b.co#c")).landingUrl, "https://x.test/a");
});

test("girdi sınırları ve kayıt üst sınırı", async () => {
  for (const [n, a] of [["search_ads", { limit: 51 }], ["search_ads", { limit: 0 }], ["search_ads", { limit: "5" }], ["search_ads", { q: "a".repeat(121) }], ["search_ads", { q: "%%" }],
    ["search_ads", { q: { contains: "" } }], ["search_ads", { q: "ab\u0000" }], ["search_ads", { q: "ab\u2028" }], ["search_ads", { country: "TUR" }], ["search_ads", { minDays: 1.5 }],
    ["search_ads", { userId: "x" }], ["search_ads", { constructor: "x" }], ["search_ads", []], ["search_stores", { country: "TR" }]] as const) {
    assert.equal((await cagir(cagri(n, a))).error?.code, -32602, `${n} ${JSON.stringify(a)}`);
  }
  const { db } = sahteDb();
  assert.equal(veri(await cagir(cagri("search_ads", { limit: 50 }), db)).count, 50);
  assert.equal(veri(await cagir(cagri("search_ads"), db)).count, 15);
});

test("gövde: büyük, derin, bozuk ve toplu istek reddedilir; iç hata metni sızmaz", async () => {
  const durum = async (g: unknown) => (await ortakMcpIstek(istek(g), patlar)).status;
  assert.equal(await durum(cagri("search_ads", { q: "a".repeat(17_000) })), 400);
  assert.equal(await durum("[".repeat(50) + "]".repeat(50)), 400);
  assert.equal(await durum("{bozuk"), 400);
  assert.equal(await durum(""), 400);
  assert.equal((await cagir([cagri("search_ads", {})])).error.code, -32600);
  const bozuk = { ad: { findMany: async () => { throw new Error("relation Ad /app gizli"); } } } as unknown as OrtakDb;
  assert.deepEqual((await cagir(cagri("search_ads", {}), bozuk)).result, { content: [{ type: "text", text: "Veri şu anda okunamadı" }], isError: true });
});

test("hız sınırı: pencere dolunca 429, istemci adresi değişse de", async () => {
  const ping = (ip: number) => ortakMcpIstek(istek({ jsonrpc: "2.0", id: 1, method: "ping" }, { authorization: `Bearer ${ANAHTAR}`, "x-forwarded-for": `10.0.0.${ip}` }), patlar);
  for (let i = 0; i < ORTAK_SINIR.limit; i += 1) assert.equal((await ping(i)).status, 200);
  const r = await ping(250);
  assert.equal(r.status, 429);
  assert.ok(Number(r.headers.get("retry-after")) > 0);
});

test("tohumlanan bütün demo reklam ve mağazalar süzgeçte", () => {
  const tohum = readFileSync(new URL("../prisma/seed.ts", import.meta.url), "utf8");
  const alanAdlari = new Set([...tohum.matchAll(/domain: "([^"]+)"/g)].map((m) => m[1]));
  assert.deepEqual([...alanAdlari].sort(), [...DEMO_MAGAZALAR].sort());
  const kimlikler = [...tohum.matchAll(/externalAdId: ["`]([^"`]+)["`]/g)].map((m) => m[1]!);
  assert.ok(kimlikler.length >= 5 && kimlikler.every((k) => k.startsWith("demo_")));
  assert.deepEqual(ORTAK_ARACLAR.map((t) => t.name), ACIK);
});

test("maskeleme süresi: 60.000 karakterlik metinler süreci kilitlemez, çıktı 1000 karakteri aşmaz", async () => {
  const uzun = ["a", "1", "a.", "1 ", "a@", "a@a.", "+1-", "(0", "TR00", "wa.me/", "whatsapp.com/send?", "ﷺ"].map((p) => p.repeat(Math.ceil(60_000 / p.length)).slice(0, 60_000));
  for (const t of uzun) {
    const db = { ad: { findMany: async () => Array.from({ length: 50 }, () => ({ ...reklam, headline: t, primaryText: t, description: t })) } } as unknown as OrtakDb;
    const basla = performance.now();
    const { ads } = veri(await cagir(cagri("search_ads", { limit: 50 }), db));
    const sure = performance.now() - basla;
    assert.ok(sure < 1000, `${t.slice(0, 20)}: 50 kayıt ${Math.round(sure)} ms`);
    assert.ok(ads[0].primaryText.length <= 1000);
  }
});
