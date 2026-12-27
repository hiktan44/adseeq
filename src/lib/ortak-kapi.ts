// Ortak kapı: Dijital Kadro uygulama geçidinin POST /api/mcp ucunu tek, kullanıcısız bir anahtarla çağırması.
//
// Anahtar yalnız ADSEEQ_ORTAK_ANAHTARI ortam değişkenindedir ve yalnız Authorization: Bearer ile kabul edilir;
// tanımsızsa ya da 32 karakterden kısaysa kapı kapalıdır. Yalnız aşağıdaki üç araç çağrılabilir; üçü de yalnız
// AdSeeQ veritabanını okur (kredi, plan, Apify, Meta, yapay zekâ yok). executeMcpTool bilerek kullanılmaz: o,
// ham kaydı (raw) olduğu gibi ve tohumlanan demo verisiyle birlikte döndürür. Kullanıcı anahtarları (adsq_…)
// buradan geçmez: api-key-auth.ts.
import { createHash, timingSafeEqual } from "node:crypto";
import { AdSource, Prisma, type PrismaClient } from "@prisma/client";
import { prisma } from "@/lib/db";
import { resolveMetaAdLibraryUrl } from "@/lib/apify";
import { adPlatforms, rankWinners } from "@/lib/winner-score";

const ASGARI_ANAHTAR = 32;
const AZAMI_GOVDE = 16 * 1024;
const AZAMI_DERINLIK = 8;
const AZAMI_KAYIT = 50;
const VARSAYILAN_KAYIT = 15;
const AZAMI_METIN = 1000;
const KAZANAN_ADAYI = 200;
export const ORTAK_SINIR = { limit: 120, sureMs: 60_000 };

// ---- Anahtar ----------------------------------------------------------------

const ozet = (s: string) => createHash("sha256").update(s).digest();

/**
 * "acik": geçerli ortak anahtar. "kapali": kullanıcı anahtarı olmayan bir Bearer geldi ama kapı kapalı.
 * "degil": istek ortak kapıya ait değil; mevcut akış aynen sürer.
 */
export function ortakKapiDurumu(request: Request): "acik" | "kapali" | "degil" {
  const gelen = /^Bearer\s+(\S+)$/i.exec(request.headers.get("authorization")?.trim() || "")?.[1];
  if (!gelen) return "degil";
  const beklenen = (process.env.ADSEEQ_ORTAK_ANAHTARI || "").trim();
  if (beklenen.length >= ASGARI_ANAHTAR) {
    // Özetler hep 32 bayt: karşılaştırma uzunluğu da sızdırmaz.
    return timingSafeEqual(ozet(gelen), ozet(beklenen)) ? "acik" : "degil";
  }
  const kullaniciAnahtari = gelen.startsWith("adsq_") || request.headers.has("x-api-key") || new URL(request.url).searchParams.has("api_key");
  return kullaniciAnahtari ? "degil" : "kapali";
}

// ---- Girdi ------------------------------------------------------------------

type Alan = { type: "string" | "integer"; description?: string; maxLength?: number; pattern?: string; minimum?: number; maximum?: number };
type Sema = { type: "object"; additionalProperties: false; properties: Record<string, Alan> };
type Girdi = { q?: string; country?: string; minDays?: number; limit?: number };

const arama = (description: string): Alan => ({ type: "string", maxLength: 120, pattern: "[\\p{L}\\p{N}]{2}", description });
const ulke: Alan = { type: "string", maxLength: 2, pattern: "^[A-Za-z]{2}$", description: "İki harfli ülke kodu (TR, US, GB)" };
const limit: Alan = { type: "integer", minimum: 1, maximum: AZAMI_KAYIT, description: `Varsayılan ${VARSAYILAN_KAYIT}` };
const sema = (properties: Record<string, Alan>): Sema => ({ type: "object", additionalProperties: false, properties });

export const ORTAK_ARACLAR: ReadonlyArray<{ name: string; description: string; inputSchema: Sema }> = [
  {
    name: "search_ads",
    description: "AdSeeQ arşivindeki Meta (Facebook/Instagram) reklamlarında arama. En uzun süredir yayında olan önce gelir. status ve daysRunning, updatedAt tarihindeki durumdur.",
    inputSchema: sema({ q: arama("Başlıkta, reklam metninde ya da marka adında aranır"), country: ulke, minDays: { type: "integer", minimum: 1, maximum: 3650, description: "En az kaç gündür yayında" }, limit })
  },
  {
    name: "get_winning_ads",
    description: "Reklamları 0-100 puanla sıralar. Puan yayın süresi, aktiflik, varyasyon ve platform sayısından hesaplanan AdSeeQ tahminidir; satış ya da harcama verisi değildir.",
    inputSchema: sema({ q: arama("Başlıkta ya da reklam metninde aranır"), country: ulke, limit })
  },
  {
    name: "search_stores",
    description: "AdSeeQ'te taranmış e-ticaret mağazalarında ad ya da alan adıyla arama: altyapı, tema, uygulamalar, izleme pikselleri. Son taranan önce gelir.",
    inputSchema: sema({ q: arama("Mağaza adında ya da alan adında aranır"), limit })
  }
];

const DENETIM = /[\p{Cc}\u2028\u2029]/u;

/** Girdiyi şemaya göre denetler; uygunsa null, değilse hata metni döner. */
function girdiHatasi({ properties }: Sema, args: unknown): string | null {
  if (!args || typeof args !== "object" || Array.isArray(args)) return "arguments nesne olmalı";
  for (const [ad, deger] of Object.entries(args)) {
    const s = Object.hasOwn(properties, ad) ? properties[ad]! : null;
    if (!s) return "Tanınmayan alan var";
    if (s.type === "integer" && !(Number.isInteger(deger) && (deger as number) >= s.minimum! && (deger as number) <= s.maximum!)) {
      return `${ad} ${s.minimum} ile ${s.maximum} arasında tam sayı olmalı`;
    }
    if (s.type === "string" && !(typeof deger === "string" && deger.length <= s.maxLength! && !DENETIM.test(deger) && new RegExp(s.pattern!, "u").test(deger))) {
      return `${ad} geçersiz`;
    }
  }
  return null;
}

// Prisma contains, LIKE jokerlerini (% _) kaçırmaz.
const icerir = (q: string) => ({ contains: q.trim().replace(/[\\%_]/g, "\\$&"), mode: "insensitive" as const });

// ---- Yanıt ------------------------------------------------------------------

// Reklam metni herkese açıktır ama içinde kişisel iletişim bilgisi olabilir; kapıdan geçmez.
// Tekrarların hepsi üst sınırlıdır: bitişik uzun metinde geri izleme büyümez.
const KISISEL: Array<[RegExp, string]> = [
  [/(?:https?:\/\/)?(?:www\.)?wa\.me\/\+?\d{1,20}/gi, "[telefon]"],
  [/(?:https?:\/\/)?(?:(?:api|web|www)\.)?whatsapp\.com\/send\/?\?[^\s]{0,200}?phone=(?:\+|%2B)?\d{1,20}/gi, "[telefon]"],
  [/[\p{L}\p{N}._%+-]{1,64}@[\p{L}\p{N}-]{1,63}(?:\.[\p{L}\p{N}-]{1,63}){1,8}/gu, "[e-posta]"],
  [/\bTR\d{2}(?:\s?\d){22}(?!\d)/gi, "[numara]"],
  [/(?:\+|\b00)\d(?:[\s().-]{0,2}\d){7,13}(?!\d)/g, "[telefon]"],
  [/(?<!\d)(?:90[\s.-]?)?(?:\(?0\s?)?\(?[2-9]\d{2}\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}(?!\d)/g, "[telefon]"],
  [/(?<!\d)\d{11}(?!\d)/g, "[numara]"]
];
const SIFIRLAR = [0x0660, 0x06f0, 0x0966]; // Arap, Fars/Urdu, Devanagari

/** Aynı numaranın farklı yazımlarını tek biçime indirir: NFKC, 0-9 rakamlar, düz tire, görünmez yön işareti yok. */
const teklestir = (s: string) => s.normalize("NFKC")
  .replace(/[\u0660-\u0669\u06f0-\u06f9\u0966-\u096f]/g, (r) => String(r.charCodeAt(0) - SIFIRLAR.findLast((z) => z <= r.charCodeAt(0))!))
  .replace(/[\p{Pd}\u2212]/gu, "-")
  .replace(/[\u200b\u200e\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, "");
const maskele = (s: string) => KISISEL.reduce((m, [desen, yerine]) => m.replace(desen, yerine), teklestir(s));

function metin(deger: string | null | undefined, azami = AZAMI_METIN) {
  if (!deger) return null;
  // Maskeden önce kesilir: tek uzun kayıt süreci kilitlemesin.
  return maskele(deger.slice(0, 4 * azami).replace(/[^\P{Cc}\n]|[\u2028\u2029]/gu, " ")).slice(0, azami);
}

const MESAJ_ADRESI = /(^|\.)(wa\.me|whatsapp\.com|wa\.link)$/i;

/** Yalnız http(s); kullanıcı bilgisi, parça ve iletişim bilgisi taşıyan adres dönmez. */
function adres(deger: string | null | undefined) {
  if (!deger || deger.length > 2000) return null;
  try {
    const url = new URL(deger);
    if (!/^https?:$/.test(url.protocol) || MESAJ_ADRESI.test(url.hostname)) return null;
    url.username = url.password = url.hash = "";
    const temiz = (s: string) => { const a = decodeURIComponent(s.replace(/\+/g, " ")); return maskele(a) === teklestir(a); };
    if (!temiz(url.search)) url.search = "";
    return temiz(url.pathname) ? url.toString() : null;
  } catch {
    return null;
  }
}

const REKLAM = {
  id: true, source: true, externalAdId: true, brandPageId: true, status: true, mediaType: true, headline: true, primaryText: true,
  description: true, ctaText: true, landingUrl: true, language: true, countries: true, firstSeenAt: true, lastSeenAt: true,
  daysRunning: true, updatedAt: true, raw: true, brandPage: { select: { name: true, pageUrl: true, websiteDomain: true } }
} satisfies Prisma.AdSelect;
type Reklam = Prisma.AdGetPayload<{ select: typeof REKLAM }>;

const reklamYaniti = (ad: Reklam) => ({
  platform: ad.source,
  externalAdId: ad.externalAdId,
  sourceUrl: resolveMetaAdLibraryUrl({ source: ad.source, externalAdId: ad.externalAdId }),
  brand: metin(ad.brandPage?.name, 200),
  brandPageUrl: adres(ad.brandPage?.pageUrl),
  brandDomain: ad.brandPage?.websiteDomain ?? null,
  status: ad.status,
  mediaType: ad.mediaType,
  headline: metin(ad.headline, 300),
  primaryText: metin(ad.primaryText),
  description: metin(ad.description, 300),
  ctaText: metin(ad.ctaText, 100),
  landingUrl: adres(ad.landingUrl),
  language: ad.language,
  countries: ad.countries,
  publisherPlatforms: adPlatforms(ad.raw),
  firstSeenAt: ad.firstSeenAt,
  lastSeenAt: ad.lastSeenAt,
  daysRunning: ad.daysRunning,
  updatedAt: ad.updatedAt
});

// Boş veritabanına prisma/seed.ts uydurma reklam ve mağaza yazar; çalışanlar bunları gerçek sanmamalı.
export const DEMO_MAGAZALAR = ["petpro-demo.com", "glowly-demo.com", "fitfuel-demo.com", "homezen-demo.com"];
const GERCEK_REKLAM: Prisma.AdWhereInput[] = [
  { source: AdSource.META, externalAdId: { not: null } },
  { NOT: { externalAdId: { startsWith: "demo\\_" } } }
];

const EN_UZUN: Prisma.AdOrderByWithRelationInput[] = [{ daysRunning: { sort: "desc", nulls: "last" } }, { id: "asc" }];

export type OrtakDb = Pick<PrismaClient, "ad" | "store">;

async function calistir(name: string, args: Girdi, db: OrtakDb) {
  const take = args.limit ?? VARSAYILAN_KAYIT;
  const q = args.q ? icerir(args.q) : null;

  if (name === "search_stores") {
    // Ciro, trafik, ülke ve niş yalnız demo mağazalarda dolu; ürün sayısı 30'da kesilir, para birimi bulunamazsa USD yazılır. Hiçbiri dönmez.
    const stores = await db.store.findMany({
      where: { domain: { notIn: DEMO_MAGAZALAR }, ...(q ? { OR: [{ name: q }, { domain: q }] } : {}) },
      select: {
        name: true, domain: true, shopUrl: true, platform: true, shopifyTheme: true, dataSince: true, updatedAt: true,
        apps: { select: { name: true, category: true }, orderBy: { name: "asc" }, take: 50 },
        pixels: { select: { type: true }, orderBy: { type: "asc" }, take: 50 }
      },
      orderBy: [{ updatedAt: "desc" }, { id: "asc" }],
      take
    });
    return {
      count: stores.length,
      stores: stores.map((s) => ({
        name: metin(s.name, 200),
        domain: s.domain,
        sourceUrl: adres(s.shopUrl) ?? `https://${s.domain}/`,
        platform: s.platform,
        shopifyTheme: metin(s.shopifyTheme, 200),
        apps: s.apps.map((a) => ({ name: a.name, category: a.category })),
        pixels: [...new Set(s.pixels.map((p) => p.type))],
        firstSeenAt: s.dataSince,
        updatedAt: s.updatedAt
      }))
    };
  }

  const where: Prisma.AdWhereInput = { AND: [...GERCEK_REKLAM] };
  if (args.country) where.countries = { has: args.country.toUpperCase() };

  if (name === "search_ads") {
    if (args.minDays) where.daysRunning = { gte: args.minDays };
    if (q) where.OR = [{ headline: q }, { primaryText: q }, { brandPage: { name: q } }];
    const ads = await db.ad.findMany({ where, select: REKLAM, orderBy: EN_UZUN, take });
    return { count: ads.length, ads: ads.map(reklamYaniti) };
  }

  // get_winning_ads: puanlama mevcut MCP aracıyla aynı (en uzun süredir yayında olan 200 aday).
  where.brandPageId = { not: null };
  if (q) where.OR = [{ headline: q }, { primaryText: q }];
  const adaylar = await db.ad.findMany({ where, select: REKLAM, orderBy: EN_UZUN, take: KAZANAN_ADAYI });
  const winners = rankWinners(adaylar).slice(0, take).map(({ ad, winner }) => ({
    score: winner.score, tier: winner.tier, variantCount: winner.variantCount, reasons: winner.reasons, ...reklamYaniti(ad)
  }));
  return { count: winners.length, winners };
}

// ---- JSON-RPC ve HTTP ---------------------------------------------------------

type RpcId = string | number | null;
const hata = (id: RpcId, code: number, message: string) => ({ jsonrpc: "2.0", id, error: { code, message } });
const sonuc = (id: RpcId, result: unknown) => ({ jsonrpc: "2.0", id, result });
const icerik = (text: string, isError: boolean) => ({ content: [{ type: "text", text }], isError });

/** Tek isteği işler; bildirimler için null döner. */
async function ortakRpc(istek: unknown, db: OrtakDb) {
  const { jsonrpc, id: hamId, method, params } = (istek && typeof istek === "object" && !Array.isArray(istek) ? istek : {}) as Record<string, unknown>;
  const id: RpcId = typeof hamId === "string" || typeof hamId === "number" ? hamId : null;
  if (jsonrpc !== "2.0" || typeof method !== "string") return hata(id, -32600, "Geçersiz istek");
  if (hamId === undefined) return null; // bildirim: hiçbir araç çalışmaz
  if (method === "initialize") {
    return sonuc(id, { protocolVersion: "2024-11-05", serverInfo: { name: "adseeq-mcp", version: "2.0.0" }, capabilities: { tools: {} } });
  }
  if (method === "ping") return sonuc(id, {});
  if (method === "tools/list") return sonuc(id, { tools: ORTAK_ARACLAR });
  if (method !== "tools/call") return hata(id, -32601, "Yöntem bu anahtara kapalı");

  const { name, arguments: girdi = {} } = (params && typeof params === "object" ? params : {}) as Record<string, unknown>;
  const arac = ORTAK_ARACLAR.find((t) => t.name === name);
  if (!arac) return hata(id, -32602, "Araç bu anahtara kapalı");
  const sorun = girdiHatasi(arac.inputSchema, girdi);
  if (sorun) return hata(id, -32602, sorun);

  const basla = Date.now();
  let durum = "tamam";
  try {
    return sonuc(id, icerik(JSON.stringify(await calistir(arac.name, girdi as Girdi, db)), false));
  } catch {
    durum = "hata";
    return sonuc(id, icerik("Veri şu anda okunamadı", true));
  } finally {
    console.log(`[ortak-kapi] ${arac.name} ${durum} ${Date.now() - basla} ms`); // girdi ve anahtar yazılmaz
  }
}

/** Gövdeyi ayrıştırmadan önce boyutunu sınırlar; aşılırsa ya da JSON değilse hata verir. */
async function govdeOku(request: Request): Promise<unknown> {
  if (Number(request.headers.get("content-length")) > AZAMI_GOVDE) throw new Error("GOVDE");
  const parcalar: Uint8Array[] = [];
  let boyut = 0;
  const okuyucu = request.body?.getReader();
  while (okuyucu) {
    const { done, value } = await okuyucu.read();
    if (done) break;
    boyut += value.byteLength;
    if (boyut > AZAMI_GOVDE) {
      await okuyucu.cancel().catch(() => undefined);
      throw new Error("GOVDE");
    }
    parcalar.push(value);
  }
  const govde: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(parcalar)));
  let katman: unknown[] = [govde];
  for (let d = 0; katman.length; d += 1) {
    if (d > AZAMI_DERINLIK) throw new Error("GOVDE");
    katman = katman.flatMap((v) => (v && typeof v === "object" ? Object.values(v) : []));
  }
  return govde;
}

// Tek anahtar olduğu için sayaç geneldir; istemci adresine bakmaz (vekil arkasında güvenilmez).
let pencere = { sayac: 0, bitis: 0 };

const yanit = (govde: unknown, status: number, basliklar: Record<string, string> = {}) =>
  Response.json(govde, { status, headers: { "Cache-Control": "no-store", ...basliklar } });

export const ortakKapali = () => yanit(hata(null, -32000, "Ortak kapı kapalı"), 503);

/** HTTP giriş noktası; route.ts yalnız ortakKapiDurumu "acik" ise çağırır. */
export async function ortakMcpIstek(request: Request, db: OrtakDb = prisma): Promise<Response> {
  const simdi = Date.now();
  if (simdi >= pencere.bitis) pencere = { sayac: 0, bitis: simdi + ORTAK_SINIR.sureMs };
  pencere.sayac += 1;
  if (pencere.sayac > ORTAK_SINIR.limit) {
    return yanit(hata(null, -32000, "Çok fazla istek; biraz bekleyin"), 429, { "Retry-After": String(Math.max(1, Math.ceil((pencere.bitis - simdi) / 1000))) });
  }
  let govde: unknown;
  try {
    govde = await govdeOku(request);
  } catch {
    return yanit(hata(null, -32700, "Gövde okunamadı"), 400);
  }
  const cevap = await ortakRpc(govde, db);
  return cevap ? yanit(cevap, 200) : new Response(null, { status: 202 });
}
