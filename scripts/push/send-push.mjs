#!/usr/bin/env node
/**
 * Micalet FCM Topic Push Dispatcher (Zero external dependencies, Node 20+)
 *
 * Sends localized notifications via Firebase Cloud Messaging HTTP v1 API to:
 *   - weekend_es, weekend_va, weekend_en
 *   - weather_alerts_es, weather_alerts_va, weather_alerts_en
 *   - morning_brief_es, morning_brief_va, morning_brief_en
 *
 * Usage:
 *   node scripts/push/send-push.mjs --mode=weekend [--dry-run] [--check-schedule] [--state-file=.push-alert-state.json]
 *   node scripts/push/send-push.mjs --mode=weather_alerts [--dry-run] [--force-test] [--state-file=.push-alert-state.json]
 *   node scripts/push/send-push.mjs --mode=morning_brief [--dry-run] [--check-schedule] [--state-file=.push-alert-state.json]
 *
 * Environment:
 *   FIREBASE_SERVICE_ACCOUNT  JSON string of a Firebase Admin service account (required unless --dry-run)
 */

import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';

// GitHub Actions Ubuntu runners often have broken IPv6 routes that cause Node 20 undici
// ConnectTimeoutError against endpoints advertising AAAA records (e.g. api.open-meteo.com).
dns.setDefaultResultOrder('ipv4first');

const VALENCIA_TZ = 'Europe/Madrid';
const VALENCIA_LAT = 39.4699;
const VALENCIA_LON = -0.3763;
const EVENTS_FEED_URL = 'https://melodicdiver.github.io/valencia-events-feed/events.json';
const FEEDS_CONFIG_URL = 'https://raw.githubusercontent.com/melodicdiver/valencia-events-feed/main/feeds.json';

const args = process.argv.slice(2);
const modeArg = args.find((a) => a.startsWith('--mode='))?.split('=')[1] || '';
const dryRun = args.includes('--dry-run');
const checkSchedule = args.includes('--check-schedule');
const dedupDaily = args.includes('--dedup-daily');
const forceTest = args.includes('--force-test');
const stateFileArg = args.find((a) => a.startsWith('--state-file='))?.split('=')[1] || '.push-alert-state.json';

const VALID_MODES = ['weekend', 'weather_alerts', 'morning_brief'];
if (!VALID_MODES.includes(modeArg)) {
  console.error(`Invalid or missing --mode. Expected one of: ${VALID_MODES.join(', ')}`);
  process.exit(1);
}

// ---------------------------------------------------------------------------
// Persistent deduplication state (shared across scheduled runs via cache)
// ---------------------------------------------------------------------------
function readPushState() {
  try {
    if (fs.existsSync(stateFileArg)) {
      const parsed = JSON.parse(fs.readFileSync(stateFileArg, 'utf8'));
      return parsed && typeof parsed === 'object' ? parsed : {};
    }
  } catch {}
  return {};
}

function writePushState(state) {
  try {
    const dir = path.dirname(stateFileArg);
    if (dir && dir !== '.') fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(stateFileArg, JSON.stringify(state, null, 2));
  } catch (err) {
    console.warn('Could not write push state file:', err.message);
  }
}

// ---------------------------------------------------------------------------
// Timezone helpers (Europe/Madrid — handles CET/CEST automatically)
// ---------------------------------------------------------------------------
function getMadridParts(date = new Date()) {
  const fmt = new Intl.DateTimeFormat('en-GB', {
    timeZone: VALENCIA_TZ,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    weekday: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
  const parts = fmt.formatToParts(date);
  const get = (type) => parts.find((p) => p.type === type)?.value || '';
  const hour = parseInt(get('hour'), 10) % 24;
  const minute = parseInt(get('minute'), 10);
  const isoDate = `${get('year')}-${get('month')}-${get('day')}`;
  return {
    year: parseInt(get('year'), 10),
    month: parseInt(get('month'), 10),
    day: parseInt(get('day'), 10),
    weekday: get('weekday'), // Mon, Tue, Wed, Thu, Fri, Sat, Sun
    hour,
    minute,
    isoDate,
  };
}

function addDaysIso(isoDate, days) {
  const [y, m, d] = isoDate.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d + days));
  return dt.toISOString().slice(0, 10);
}

/**
 * Checks whether a scheduled digest should dispatch now in Europe/Madrid.
 * Includes a grace window (+45 min into the next hour) to survive GitHub Actions
 * cron queue delays, combined with once-per-day deduplication via push state.
 */
function shouldRunNowForSchedule(mode, state) {
  const now = getMadridParts();
  const lastSentDate = state?.lastSentDate?.[mode] || '';

  if (mode === 'morning_brief') {
    // Target: ~08:30 Europe/Madrid (workflow fires at 06:23 & 07:23 UTC)
    if (lastSentDate === now.isoDate) {
      console.log(`[SCHEDULE] Skipping "morning_brief" — already sent today (${now.isoDate}).`);
      return false;
    }
    return now.hour === 8 || (now.hour === 9 && now.minute < 45);
  }

  if (mode === 'weekend') {
    // Target: Thursday ~18:00 Europe/Madrid (workflow fires at 16:07 & 17:07 UTC Thu)
    if (lastSentDate === now.isoDate) {
      console.log(`[SCHEDULE] Skipping "weekend" — already sent today (${now.isoDate}).`);
      return false;
    }
    return now.weekday === 'Thu' && (now.hour === 18 || (now.hour === 19 && now.minute < 45));
  }

  return true;
}

// ---------------------------------------------------------------------------
// FCM HTTP v1 Auth (RS256 JWT -> OAuth2 access_token)
// ---------------------------------------------------------------------------
function base64url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

async function getFcmAccessToken(serviceAccount) {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const claimSet = {
    iss: serviceAccount.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.messaging',
    aud: 'https://oauth2.googleapis.com/token',
    iat: nowSec,
    exp: nowSec + 3600,
  };

  const unsignedJwt = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(claimSet))}`;
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(unsignedJwt);
  const signature = signer
    .sign(serviceAccount.private_key, 'base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');

  const assertion = `${unsignedJwt}.${signature}`;

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion,
    }),
  });

  if (!tokenRes.ok) {
    const errText = await tokenRes.text();
    throw new Error(`Google OAuth2 token exchange failed (${tokenRes.status}): ${errText}`);
  }
  const tokenJson = await tokenRes.json();
  return tokenJson.access_token;
}

async function sendTopicMessage({ projectId, accessToken, topic, title, body, data, channelId, highPriority = false }) {
  const payload = {
    message: {
      topic,
      notification: { title, body },
      data: Object.fromEntries(Object.entries({ ...data, topic }).map(([k, v]) => [k, String(v)])),
      android: {
        priority: highPriority ? 'HIGH' : 'NORMAL',
        notification: {
          channel_id: channelId,
          color: '#E85D04',
        },
      },
      apns: {
        headers: {
          'apns-push-type': 'alert',
          'apns-priority': '10',
        },
        payload: {
          aps: {
            sound: 'default',
          },
        },
      },
    },
  };

  if (dryRun) {
    console.log(
      `[DRY-RUN] Topic "${topic}" (title=${title.length}ch, body=${body.length}ch):\n${JSON.stringify(payload, null, 2)}\n`
    );
    return { dryRun: true, topic };
  }

  const url = `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/messages:send`;
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  });

  const text = await res.text();
  if (!res.ok) {
    throw new Error(`FCM send failed for topic "${topic}" (${res.status}): ${text}`);
  }
  console.log(`[SENT] Topic "${topic}" -> ${text}`);
  return JSON.parse(text);
}

// ---------------------------------------------------------------------------
// Data fetchers (Open-Meteo + MET Norway fallback, Events Feed, Local RSS)
// ---------------------------------------------------------------------------
function httpsGetTextIPv4(url, extraHeaders = {}, timeoutMs = 15000, redirectsLeft = 3) {
  return new Promise((resolve, reject) => {
    const req = https.get(
      url,
      {
        family: 4,
        timeout: timeoutMs,
        headers: {
          'User-Agent': 'MicaletApp/1.0 (+https://github.com/melodicdiver/notification-service)',
          ...extraHeaders,
        },
      },
      (res) => {
        if (
          res.statusCode &&
          res.statusCode >= 300 &&
          res.statusCode < 400 &&
          res.headers.location &&
          redirectsLeft > 0
        ) {
          res.resume();
          const nextUrl = new URL(res.headers.location, url).toString();
          resolve(httpsGetTextIPv4(nextUrl, extraHeaders, timeoutMs, redirectsLeft - 1));
          return;
        }
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          if (!res.statusCode || res.statusCode < 200 || res.statusCode >= 300) {
            reject(new Error(`HTTP ${res.statusCode}: ${body.slice(0, 200)}`));
            return;
          }
          resolve(body);
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
  });
}

async function httpsGetJsonIPv4(url, extraHeaders = {}, timeoutMs = 15000) {
  const body = await httpsGetTextIPv4(
    url,
    { Accept: 'application/json', ...extraHeaders },
    timeoutMs
  );
  try {
    return JSON.parse(body);
  } catch (err) {
    throw new Error(`Invalid JSON response: ${err.message}`);
  }
}

async function fetchOpenMeteo() {
  const url =
    `https://api.open-meteo.com/v1/forecast?latitude=${VALENCIA_LAT}&longitude=${VALENCIA_LON}` +
    `&timezone=${encodeURIComponent(VALENCIA_TZ)}` +
    `&current=temperature_2m,weather_code,wind_gusts_10m` +
    `&hourly=temperature_2m,precipitation,weather_code,wind_gusts_10m` +
    `&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_sum,wind_gusts_10m_max` +
    `&forecast_days=5`;

  let lastErr;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const data = await httpsGetJsonIPv4(url, {}, 15000);
      if (
        !Array.isArray(data?.daily?.temperature_2m_max) ||
        data.daily.temperature_2m_max.length === 0 ||
        !Array.isArray(data?.hourly?.time) ||
        data.hourly.time.length === 0
      ) {
        throw new Error('Open-Meteo returned incomplete daily/hourly arrays');
      }
      return data;
    } catch (err) {
      lastErr = err;
      console.warn(`[WEATHER] Open-Meteo attempt ${attempt}/3 failed: ${err.message}`);
      if (attempt < 3) {
        await new Promise((r) => setTimeout(r, attempt * 2000));
      }
    }
  }
  throw new Error(`Open-Meteo failed after 3 IPv4 attempts: ${lastErr?.message || lastErr}`);
}

function metSymbolCodeToWmo(code) {
  const clean = String(code || '').split('_')[0];
  switch (clean) {
    case 'clearsky':
      return 0;
    case 'fair':
      return 1;
    case 'partlycloudy':
      return 2;
    case 'cloudy':
      return 3;
    case 'fog':
      return 45;
    case 'lightrain':
      return 61;
    case 'rain':
      return 63;
    case 'heavyrain':
      return 65;
    case 'rainshowers':
      return 80;
    case 'heavyrainshowers':
      return 82;
    case 'lightrainandthunder':
    case 'rainandthunder':
    case 'heavyrainandthunder':
      return 95;
    case 'lightsleet':
    case 'sleet':
      return 68;
    case 'lightsnow':
      return 71;
    case 'snow':
      return 73;
    case 'heavysnow':
      return 75;
    default:
      return 1;
  }
}

async function fetchMetNorwayAsOpenMeteo() {
  const url = `https://api.met.no/weatherapi/locationforecast/2.0/compact?lat=${VALENCIA_LAT}&lon=${VALENCIA_LON}`;
  const json = await httpsGetJsonIPv4(
    url,
    {
      'User-Agent': 'MicaletApp/1.0 (https://github.com/melodicdiver/notification-service micalet.app@gmail.com)',
    },
    15000
  );

  const timeseries = json?.properties?.timeseries;
  if (!Array.isArray(timeseries) || timeseries.length === 0) {
    throw new Error('MET Norway returned empty timeseries');
  }

  const hourlyTime = [];
  const hourlyTemp = [];
  const hourlyPrecip = [];
  const hourlyCode = [];
  const hourlyGusts = [];

  const dailyBuckets = new Map();

  for (const entry of timeseries) {
    const dt = new Date(entry.time);
    if (Number.isNaN(dt.getTime())) continue;
    const madrid = getMadridParts(dt);
    const hourKey = `${madrid.isoDate}T${String(madrid.hour).padStart(2, '0')}:00`;
    const instant = entry?.data?.instant?.details || {};
    const temp = typeof instant.air_temperature === 'number' ? instant.air_temperature : null;
    const windMs = Number(instant.wind_speed_of_gust ?? instant.wind_speed ?? 0);
    const windKmh = Math.round(windMs * 3.6);
    const precip = Number(
      entry?.data?.next_1_hours?.details?.precipitation_amount ??
        entry?.data?.next_6_hours?.details?.precipitation_amount ??
        0
    );
    const symbol =
      entry?.data?.next_1_hours?.summary?.symbol_code ||
      entry?.data?.next_6_hours?.summary?.symbol_code ||
      entry?.data?.next_12_hours?.summary?.symbol_code ||
      'fair_day';
    const code = metSymbolCodeToWmo(symbol);

    hourlyTime.push(hourKey);
    hourlyTemp.push(temp ?? 18);
    hourlyPrecip.push(precip);
    hourlyCode.push(code);
    hourlyGusts.push(windKmh);

    if (!dailyBuckets.has(madrid.isoDate)) {
      dailyBuckets.set(madrid.isoDate, { temps: [], codes: [], gusts: [], daytimeCodes: [] });
    }
    const bucket = dailyBuckets.get(madrid.isoDate);
    if (temp !== null) bucket.temps.push(temp);
    bucket.codes.push(code);
    bucket.gusts.push(windKmh);
    if (madrid.hour >= 9 && madrid.hour <= 20) {
      bucket.daytimeCodes.push(code);
    }
  }

  const dailyTime = [];
  const dailyMax = [];
  const dailyMin = [];
  const dailyCode = [];
  const dailyGustMax = [];

  for (const [isoDate, bucket] of dailyBuckets.entries()) {
    if (dailyTime.length >= 5) break;
    dailyTime.push(isoDate);
    dailyMax.push(bucket.temps.length > 0 ? Math.max(...bucket.temps) : 20);
    dailyMin.push(bucket.temps.length > 0 ? Math.min(...bucket.temps) : 12);
    const preferredCodes = bucket.daytimeCodes.length > 0 ? bucket.daytimeCodes : bucket.codes;
    // Prefer significant weather (storm/rain) if present, otherwise median daytime sky code
    const severeCode = preferredCodes.find((c) => c >= 95) ?? preferredCodes.find((c) => c >= 51);
    dailyCode.push(severeCode ?? preferredCodes[Math.floor(preferredCodes.length / 2)] ?? 1);
    dailyGustMax.push(bucket.gusts.length > 0 ? Math.max(...bucket.gusts) : 0);
  }

  return {
    source: 'met-norway',
    hourly: {
      time: hourlyTime,
      temperature_2m: hourlyTemp,
      precipitation: hourlyPrecip,
      weather_code: hourlyCode,
      wind_gusts_10m: hourlyGusts,
    },
    daily: {
      time: dailyTime,
      weather_code: dailyCode,
      temperature_2m_max: dailyMax,
      temperature_2m_min: dailyMin,
      wind_gusts_10m_max: dailyGustMax,
    },
  };
}

async function fetchWeatherWithFallback() {
  try {
    return await fetchOpenMeteo();
  } catch (openMeteoErr) {
    console.warn(`[WEATHER] Primary Open-Meteo unavailable, trying MET Norway fallback: ${openMeteoErr.message}`);
    try {
      const metData = await fetchMetNorwayAsOpenMeteo();
      console.log('[WEATHER] Succeeded via MET Norway fallback.');
      return metData;
    } catch (metErr) {
      throw new Error(`All weather providers failed (Open-Meteo: ${openMeteoErr.message}; MET Norway: ${metErr.message})`);
    }
  }
}

function wmoCategory(code) {
  if (code === 0 || code === 1) return 'clear';
  if (code === 2) return 'partly';
  if (code === 3) return 'cloudy';
  if (code === 45 || code === 48) return 'fog';
  if (code >= 95) return 'storm';
  if (code >= 51) return 'rain';
  return 'partly';
}

function wmoShortLabel(code, lang) {
  const labels = {
    clear: { es: 'sol', va: 'sol', en: 'sunny' },
    partly: { es: 'nubes y claros', va: 'núvols i clars', en: 'partly cloudy' },
    cloudy: { es: 'nublado', va: 'ennuvolat', en: 'cloudy' },
    fog: { es: 'niebla', va: 'boira', en: 'foggy' },
    rain: { es: 'lluvia', va: 'pluja', en: 'rain' },
    storm: { es: 'tormenta', va: 'tempesta', en: 'storms' },
  };
  const key = wmoCategory(code);
  return labels[key][lang] || labels[key].es;
}

function capitalizeSentence(text) {
  if (!text) return '';
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function decodeHtmlEntities(str) {
  let prev = String(str || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, ' ');
  for (let i = 0; i < 2; i++) {
    prev = prev
      .replace(/&amp;/g, '&')
      .replace(/&quot;/g, '"')
      .replace(/&#39;|&apos;/g, "'")
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&laquo;/g, '«')
      .replace(/&raquo;/g, '»')
      .replace(/&nbsp;/g, ' ')
      .replace(/&ndash;/g, '–')
      .replace(/&mdash;/g, '—')
      .replace(/&aacute;/gi, (m) => (m[1] === 'A' ? 'Á' : 'á'))
      .replace(/&eacute;/gi, (m) => (m[1] === 'E' ? 'É' : 'é'))
      .replace(/&iacute;/gi, (m) => (m[1] === 'I' ? 'Í' : 'í'))
      .replace(/&oacute;/gi, (m) => (m[1] === 'O' ? 'Ó' : 'ó'))
      .replace(/&uacute;/gi, (m) => (m[1] === 'U' ? 'Ú' : 'ú'))
      .replace(/&agrave;/gi, (m) => (m[1] === 'A' ? 'À' : 'à'))
      .replace(/&egrave;/gi, (m) => (m[1] === 'E' ? 'È' : 'è'))
      .replace(/&ograve;/gi, (m) => (m[1] === 'O' ? 'Ò' : 'ò'))
      .replace(/&ntilde;/gi, (m) => (m[1] === 'N' ? 'Ñ' : 'ñ'))
      .replace(/&ccedil;/gi, (m) => (m[1] === 'C' ? 'Ç' : 'ç'))
      .replace(/&#(\d+);/g, (_, code) => String.fromCharCode(Number(code)))
      .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
  }
  return prev.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

function decodeXmlRaw(str) {
  return String(str || '')
    .replace(/^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/g, '$1')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .trim();
}

function capitalizeHeadline(raw) {
  const cleaned = decodeHtmlEntities(raw);
  if (!cleaned) return '';
  return cleaned.replace(/^([«"¿¡'(\[\s]*)(\p{Ll})/u, (_, p, c) => `${p}${c.toLocaleUpperCase('es-ES')}`);
}

function truncateText(text, maxLen) {
  if (!text || text.length <= maxLen) return text;
  const slice = text.slice(0, maxLen - 1);
  const lastSpace = slice.lastIndexOf(' ');
  const cut = lastSpace > maxLen * 0.65 ? slice.slice(0, lastSpace) : slice;
  return `${cut.replace(/[,:;·\-–—\s]+$/, '')}…`;
}

function normalizeTitleKey(raw) {
  return String(raw || '')
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/\(.*?\)|\[.*?\]/g, '')
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

// ---------------------------------------------------------------------------
// Destacadas-parity RSS Engine & Morning Crime Guardrail
// ---------------------------------------------------------------------------
const REMOTE_FEEDS_CONFIG_URLS = [
  FEEDS_CONFIG_URL,
  'https://melodicdiver.github.io/valencia-events-feed/feeds.json',
];

const BUNDLED_NEWS_FEEDS = [
  {
    id: 'lasprovincias',
    name: 'Las Provincias',
    defaultCategory: 'local',
    url: 'https://www.lasprovincias.es/rss/2.0/?section=/valencia',
    fallbackUrl: 'https://www.lasprovincias.es/rss/2.0/?seccion=valencia',
    domain: 'lasprovincias.es',
  },
  {
    id: 'levante',
    name: 'Levante-EMV',
    defaultCategory: 'local',
    url: 'https://www.levante-emv.com/rss/',
    domain: 'levante-emv.com',
  },
  {
    id: 'eldiariocv',
    name: 'elDiario.es CV',
    defaultCategory: 'local',
    url: 'https://www.eldiario.es/rss/comunitat-valenciana/',
    domain: 'eldiario.es',
  },
  {
    id: 'apunt',
    name: 'À Punt',
    defaultCategory: 'local',
    url: 'https://www.apuntmedia.es/rss/',
    fallbackUrl: 'https://www.apuntmedia.es/rss/actualitat',
    domain: 'apuntmedia.es',
  },
  {
    id: 'valenciaextra',
    name: 'València Extra',
    defaultCategory: 'local',
    url: 'https://www.valenciaextra.com/uploads/feeds/feed_valencia-extra_es.xml',
    domain: 'valenciaextra.com',
  },
  {
    id: 'superdeporte-deportes',
    name: 'Superdeporte',
    category: 'deportes',
    defaultCategory: 'deportes',
    url: 'https://www.superdeporte.es/rss/section/43060',
    domain: 'superdeporte.es',
  },
  {
    id: 'superdeporte-valenciacf',
    name: 'Superdeporte',
    category: 'deportes',
    defaultCategory: 'deportes',
    url: 'https://www.superdeporte.es/rss/section/43002',
    domain: 'superdeporte.es',
  },
];

const PRIMARY_PORTADA_FEED_IDS = new Set([
  'lasprovincias',
  'las-provincias',
  'levante',
  'levante-emv',
  'eldiariocv',
  'eldiario',
  'apunt',
  'apunt-actualitat',
  'valenciaextra',
  'valencia-extra',
  'superdeporte-deportes',
]);

const BLOCKED_URL_SEGMENTS = [
  'extras', 'suplementos', 'suplemento', 'especiales', 'branded', 'branded-content',
  'publirreportaje', 'publirreportajes', 'promociones', 'patrocinado',
  'opinion', 'opinión', 'opinio', 'opinió', 'tribuna', 'tribunas', 'editorial', 'editoriales',
  'columna', 'columnas', 'firmas', 'firma', 'la-firma', 'lafirma', 'articulistas', 'articulista',
  'autores', 'autor', 'cartas-al-director', 'cartes-al-director', 'analisis', 'análisis',
  'analisi', 'anàlisi', 'blogs', 'blog', 'punto-de-vista', 'punt-de-vista', 'posdata', 'postdata',
  'zonacritica', 'zona-critica', 'zona_critica', 'desmemoria', 'el-foco', 'elfoco', 'hemeroteca',
  'ensayos', 'ensayo', 'assaig',
  'alacarta', 'a-la-carta', 'programes', 'retransmissions', 'podcast', 'podcasts', 'directos', 'directes',
  'gente', 'famosos', 'corazon', 'corazón', 'television', 'televisión', 'series-tv', 'curiosidades',
  'viral', 'tendencias', 'horoscopo', 'horóscopo', 'zodiaco', 'sorteos', 'loteria', 'lotería',
  'recetas', 'belleza', 'moda',
  'motor', 'coches', 'coche', 'automocion', 'automoción', 'automovil', 'automóvil',
  'mascotas', 'mascota', 'fauna', 'animales', 'xlsemanal', 'mujerhoy', 'corazon-czn',
  'vida-y-estilo', 'vida-estilo', 'gente-estilo',
  'cartelera', 'cartelera-cine', 'carteleracine', 'peliculas', 'pelicula',
  'guia-tv', 'guiatv', 'programacion-tv', 'pasatiempos', 'crucigramas', 'sudokus',
  'clasificados', 'inmobiliaria', 'empleo', 'esquelas', 'obituarios', 'farmacias-de-guardia',
  'internacional', 'mundo',
  'el-tiempo', 'eltiempo', 'el-temps', 'eltemps', 'oratge', 'l-oratge', 'loratge',
  'meteorologia', 'meteorología', 'meteo', 'clima',
  'fotos', 'imagenes', 'imágenes', 'imatges', 'fotogalerias', 'fotogalerías', 'fotogaleria',
  'fotogalería', 'fotorreportaje', 'fotorreportajes', 'fotorreportatge', 'galerias-fotos',
  'galerias-de-fotos', 'galeria-fotos', 'galeria-de-fotos', 'galeria-imagenes',
  'galeria-de-imagenes', 'galerias', 'galería', 'galeria', 'album-fotos', 'album',
  'albumes', 'álbum', 'álbumes', 'multimedia/fotos', 'multimedia/imagenes',
  'pantallas', 'critica', 'criticas', 'critica-cine', 'critica-tv', 'critica-television',
  'critica-teatro', 'critica-libros', 'critica-series', 'critica-musica',
  'levante-tv', 'levantetv', 'videos', 'video', 'multimedia/videos', 'multimedia/video',
  'videos-valencia', 'videos-deportes', 'videogalerias', 'videogaleria',
];

const OPINION_TITLE_REGEX =
  /(?:^|[\s[:|–—\-(])(?:opinión|opinion|opinió|opinio|tribuna|tribunas|editorial|editoriales|análisis|analisis|anàlisi|analisi|firma|firmas|la firma|el retrovisor|punto de vista|punt de vista|columna|columnas|articulista|articulistas|zona crítica|zona critica|zonacritica|posdata|postdata|hemeroteca|ensayo|ensayos|assaig|desmemoria)(?:$|[\s\]):|–—\-)])/i;
const LOTTERY_HOROSCOPE_TITLE_REGEX =
  /\b(cuponazo|once|bonoloto|euromillones|lotería nacional|primitiva|horóscopo|signo del zodíaco|signos del zodiaco)\b/i;
const WEATHER_TITLE_REGEX =
  /^(el tiempo|el temps|l['’]oratge|oratge|previsión del tiempo|previsió del temps|predicción del tiempo|predicció del temps|pronóstico del tiempo|pronòstic del temps|meteo)\b|^(el tiempo|el temps|l['’]oratge)\s*[:|–—-]|(\bel tiempo en\b|\bel temps a\b|\bel temps en\b|\bel tiempo hoy\b|\bel temps hui\b|\bprevisión meteorológica\b|\bprevisió meteorològica\b|\bpredicción meteorológica\b)/i;
const PHOTO_GALLERY_TITLE_REGEX =
  /(?:^|[\s[:|–—\-(])(?:en im[aá]genes|en imagenes|en imatges|en fotos|fotogaler[ií]a|fotogaleria|galer[ií]a de fotos|galeria de fotos|galer[ií]a de im[aá]genes|galeria d'imatges|[aá]lbum de fotos|album de fotos|reportaje gr[aá]fico|reportatge gr[a]fic|fotorreportaje|fotorreportatge|las im[aá]genes de|les imatges de|las fotos de|les fotos de|las mejores im[aá]genes|les millors imatges|las mejores fotos|les millors fotos|todas las im[aá]genes|totes les imatges|todas las fotos|totes les fotos|\d+\s+(?:fotos|im[aá]genes|imagenes|imatges)|en v[ií]deo e im[aá]genes|in images|in photos|photo gallery)(?:$|[\s\]):|–—\-)])/i;
const PHOTO_GALLERY_PREFIX_REGEX =
  /^(?:\[?\s*(?:im[aá]genes|imagenes|imatges|imatge|fotos?|fotogaler[ií]a|fotogaleria|fotorreportaje|fotorreportatge|galer[ií]a|galeria|[aá]lbum|reportaje gr[aá]fico|en im[aá]genes|en imatges|en fotos)\s*\]?)\s*[:|–—\-\/]/i;
const CRITIQUE_TITLE_REGEX =
  /\b(cr[ií]tica\s+de\s+(?:televisi[oó]n|cine|series|teatro|m[uú]sica|libros?|gastronom[ií]a)|cr[ií]tica\s+(?:televisiva|cinematogr[aá]fica|teatral|literaria|musical|gastron[oó]mica)|pantallas:\s*series\s+y\s+cine)\b/i;
const VIDEO_POST_TITLE_REGEX =
  /(?:^|[\s[:|–—\-(])(?:en v[ií]deo|en video|v[ií]deo reportaje|video reportaje|v[ií]deo reportatge|videorreportaje|videorreportatge|videonot[ií]cia|videonoticia|videocr[oóò]nica|resumen en v[ií]deo|mira el v[ií]deo|vea el v[ií]deo|veure el v[ií]deo|levante tv|levante televisi[oó]n|la 8 mediterr[aá]neo|televalencia)(?:$|[\s\]):|–—\-\/])/i;
const VIDEO_POST_PREFIX_REGEX =
  /^(?:\[?\s*(?:v[ií]deos?|videos?|videorreportaje|videonot[ií]cia|en v[ií]deo|en video|en directe|en directo|levante tv)\s*\]?)\s*[:|–—\-\/]/i;
const LIVE_COVERAGE_PREFIX_REGEX =
  /^(?:\[?\s*(?:en\s+directo|en\s+directe|directo|directe|en\s+vivo|minuto\s+a\s+minuto|minut\s+a\s+minut)\s*\]?)\s*[:|–—\-\/]/i;
const LIVE_COVERAGE_TITLE_REGEX =
  /(?:^|[\s[:|–—\-(])(?:en\s+directo|en\s+directe|en\s+vivo|minuto\s+a\s+minuto|minut\s+a\s+minut)(?:$|[\s\]):|–—\-\/])/i;
const OUT_OF_REGION_GEO_REGEX =
  /\b(?:en|de|a|desde|hacia)\s+(?:plasencia|cáceres|caceres|badajoz|mérida|merida|toledo|urda|ciudad real|cuenca|guadalajara|albacete|madrid|móstoles|mostoles|alcalá de henares|alcorcón|alcorcon|leganés|leganes|getafe|barcelona|girona|gerona|tarragona|lleida|lérida|lerida|badalona|sabadell|terrassa|sevilla|málaga|malaga|granada|córdoba|cordoba|cádiz|cadiz|almería|almeria|huelva|jaén|jaen|a coruña|coruña|vigo|ourense|orense|lugo|santiago de compostela|pontevedra|galicia|asturias|oviedo|gijón|gijon|avilés|aviles|santander|cantabria|bilbao|bizkaia|vizcaya|donostia|san sebastián|san sebastian|gipuzkoa|guipúzcoa|guipuzcoa|vitoria|gasteiz|álava|alava|navarra|pamplona|la rioja|logroño|logrono|zaragoza|huesca|teruel|aragón|aragon|valladolid|león|leon|burgos|salamanca|zamora|palencia|ávila|avila|segovia|soria)\b/i;
const VALENCIAN_GEO_REGEX =
  /\b(?:val[eè]ncia|valencian[ao]s?|valencians?|valencianes?|cap i casal|ciutat vella|russafa|ruzafa|cabanyal|caba[nñ]al|benimaclet|malvarrosa|campanar|patraix|nazaret|natzaret|olivereta|pla del real|benicalap|algir[oó]s|castellar|pinedo|el saler|torrent|gand[ií]a|paterna|sagunt[o]?|alzira|burjassot|ontinyent|aldaia|alaqu[aà]s|manises|xirivella|sueca|cullera|algemes[ií]|catarroja|quart de poblet|paiporta|oliva|x[aà]tiva|b[eé]tera|ll[ií]ria|alboraya|alboraia|carcaixent|moncada|picassent|alfafar|pu[çc]ol|silla|albal|benet[uú]sser|sedav[ií]|massanassa|bu[nñ]ol|chiva|cheste|utiel|requena|mislata|generalitat|consell|corts valencianes|diputaci[oó] de val[eè]ncia|diputaci[oó]n de valencia|ayuntamiento de valencia|ajuntament de val[eè]ncia|albufera|barranco del poyo|t[uú]ria|metrovalencia|emt|cecopi|mestalla|ciutat de les arts|port de val[eè]ncia|puerto de valencia|fallas|falles|faller[ao]s?|senyera)\b/i;
const VALENCIAN_URL_SECTION_REGEX =
  /(?:\/valencia\/|\/valencia-ciudad\/|\/comunitat\/|\/comunitat-valenciana\/|\/horta\/|\/ribera\/|\/safor\/|\/costera\/|\/morvedre\/|\/camp-de-turia\/|\/castello\/|\/castellon\/|\/alacant\/|\/alicante\/|\/en-valencia\/|\/fallas\/|valenciaextra\.com)/i;

const HIGH_IMPACT_KEYWORDS_REGEX =
  /(alerta|av[ií]s|urgente|urgent|emerg[eè]ncia|d\.?a\.?n\.?a|evacuaci[oó]n|incendi|incendio|huelga|vaga|desalojo)/i;

// Morning push safety guardrail: avoid graphic/violent crime, stabbings, assaults, and routine police blotters
// when greeting users with "Buenos días / Bon dia", while still allowing major civic/weather emergencies.
const MORNING_PUSH_CRIME_REGEX =
  /\b(detenid[oa]s?|detingu[td]s?|detenci[oó]n?|arrestad[oa]s?|arresta[td]s?|pandilla|banda juvenil|machete|navaja|cuchillo|ganivet|apu[nñ]al\w*|acuchill\w*|tiroteo|tiroteig|disparo[s]?|pistola|asesin\w*|homicid\w*|crimen|crim|cad[aá]ver|violaci[oó][n]?|agresi[oó]n sexual|agressi[oó] sexual|abuso sexual|ab[uú]s sexual|pederast\w*|violencia machista|viol[eè]ncia masclista|violencia de g[eé]nero|atraco|atracador\w*|atracament|robar\w*|robo con violencia|robatori amb viol[eè]ncia|agred\w*|brutal paliza|paliza|pallissa|reyerta|secuestro|segrest|rapto|narcotr[aá]fico|narcotr[aà]fic|narcopiso|prisi[oó]n provisional|ingresa en prisi[oó]n|pres[oó] provisional|calabozo|suicidio|suicida|hallan muerto|troben mort|accidente mortal|accident mortal|atropello mortal|atropellament mortal|muere atropellad\w*|mor atropellat)\b/i;

const NEWS_STOP_WORDS = new Set([
  'el', 'la', 'los', 'las', 'un', 'una', 'unos', 'unas', 'de', 'del', 'dels', 'en', 'para', 'por', 'con', 'sin',
  'sobre', 'tras', 'ante', 'bajo', 'entre', 'hacia', 'hasta', 'desde', 'durante', 'mediante', 'segun', 'contra',
  'este', 'esta', 'estos', 'estas', 'ese', 'esa', 'esos', 'esas', 'aquel', 'aquella', 'aquellos', 'aquellas',
  'su', 'sus', 'mi', 'mis', 'tu', 'tus', 'nuestro', 'nuestra', 'que', 'qui', 'cual', 'quien', 'donde', 'cuando',
  'como', 'porque', 'perque', 'al', 'als', 'pel', 'pels', 'amb', 'sense', 'fins', 'des', 'cap', 'tot', 'tota',
  'tots', 'totes', 'mes', 'molt', 'molts', 'hoy', 'ayer', 'manana', 'hui', 'ahir', 'dema', 'nou', 'nova', 'nous',
  'noves', 'nuevo', 'nueva', 'nuevos', 'nuevas', 'primer', 'primera', 'primero', 'ultim', 'ultima', 'ultimos',
  'ser', 'es', 'son', 'era', 'eran', 'fue', 'fueron', 'ha', 'han', 'hay', 'hi', 'haura', 'habra', 'estar', 'esta',
  'estan', 'mas', 'pero', 'sino', 'tan', 'tanto', 'tanta', 'poco', 'pocos', 'video', 'fotos', 'galeria',
  'directo', 'directe', 'minuto', 'minut', 'hora', 'hores', 'horas', 'noticia', 'noticies', 'noticias', 'aqui',
]);

const UBIQUITOUS_GEO_TOKENS = new Set([
  'valencia', 'valenciana', 'valencianas', 'valenciano', 'valencianos', 'valencians',
  'comunitat', 'alicante', 'alacant', 'castellon', 'castello', 'espana', 'espanya',
  'provincia', 'ciutat', 'ciudad', 'autonomica',
]);

const BILINGUAL_TOPIC_SYNONYMS = {
  pluja: 'lluvia_dana', pluges: 'lluvia_dana', plou: 'lluvia_dana', lluvia: 'lluvia_dana',
  lluvias: 'lluvia_dana', tormenta: 'lluvia_dana', tormentas: 'lluvia_dana', tempesta: 'lluvia_dana',
  tempestes: 'lluvia_dana', temporal: 'lluvia_dana', dana: 'lluvia_dana', inundacion: 'lluvia_dana',
  inundacions: 'lluvia_dana', inundaciones: 'lluvia_dana', aviso: 'alerta_aviso', avis: 'alerta_aviso',
  avisos: 'alerta_aviso', alerta: 'alerta_aviso', alertas: 'alerta_aviso', alertes: 'alerta_aviso',
  emergencia: 'emergencia_112', emergencias: 'emergencia_112', emergencies: 'emergencia_112',
  vent: 'viento', viento: 'viento', fred: 'frio', frio: 'frio',
  incendio: 'incendio_foc', incendios: 'incendio_foc', incendi: 'incendio_foc', incendis: 'incendio_foc',
  foc: 'incendio_foc', fuego: 'incendio_foc', fuegos: 'incendio_foc', crema: 'incendio_foc',
  bombers: 'bomberos', bomberos: 'bomberos', accident: 'accidente', accidents: 'accidente',
  accidente: 'accidente', accidentes: 'accidente', ferit: 'herido_mort', ferits: 'herido_mort',
  herido: 'herido_mort', heridos: 'herido_mort', mort: 'herido_mort', morts: 'herido_mort',
  muerto: 'herido_mort', muertos: 'herido_mort', muerte: 'herido_mort', fallece: 'herido_mort',
  mor: 'herido_mort', detenido: 'detenido', detenidos: 'detenido', detingut: 'detenido',
  detinguts: 'detenido', policia: 'policia',
  ajuntament: 'ayuntamiento', ayuntamiento: 'ayuntamiento', generalitat: 'generalitat_consell',
  consell: 'generalitat_consell', govern: 'gobierno', gobierno: 'gobierno', corts: 'cortes',
  cortes: 'cortes', diputacio: 'diputacion', diputacion: 'diputacion', alcalde: 'alcaldia',
  alcaldessa: 'alcaldia', alcaldesa: 'alcaldia', alcaldia: 'alcaldia', mazon: 'mazon',
  catala: 'catala', ribo: 'ribo', sanchez: 'sanchez', ministro: 'ministro', ministra: 'ministro',
  ministros: 'ministro', ministre: 'ministro', elecciones: 'elecciones', eleccions: 'elecciones',
  presupuesto: 'presupuestos', presupuestos: 'presupuestos', pressupost: 'presupuestos',
  pressupostos: 'presupuestos', tribunal: 'justicia', jutjat: 'justicia', juzgado: 'justicia',
  tsjcv: 'justicia', fiscalia: 'justicia', sentencia: 'justicia',
  valenciacf: 'valenciacf', vcf: 'valenciacf', mestalla: 'valenciacf', baraja: 'valenciacf',
  corberan: 'valenciacf', lim: 'valenciacf', levanteud: 'levanteud', lud: 'levanteud',
  calero: 'levanteud', morales: 'levanteud', villarreal: 'villarreal', basket: 'basket',
  marato: 'maraton', maraton: 'maraton', partit: 'partido', partido: 'partido',
  fitxatge: 'fichaje', fitxatges: 'fichaje', fichaje: 'fichaje', fichajes: 'fichaje', traspaso: 'fichaje',
  metro: 'transporte', metrovalencia: 'transporte', fgv: 'transporte', emt: 'transporte',
  renfe: 'transporte', cercanias: 'transporte', rodalia: 'transporte', rodalies: 'transporte',
  adif: 'transporte', huelga: 'huelga', vaga: 'huelga', fallas: 'fallas', falles: 'fallas',
  mascleta: 'fallas', fallera: 'fallas', ofrena: 'fallas', ofrenda: 'fallas',
  bioparc: 'bioparc', oceanografic: 'oceanografic', albufera: 'albufera', turia: 'turia',
  port: 'puerto', puerto: 'puerto',
};

function getOutletId(feedOrId) {
  const s = String(typeof feedOrId === 'string' ? feedOrId : feedOrId?.id || '').toLowerCase();
  if (s.startsWith('superdeporte')) return 'superdeporte';
  if (s.startsWith('lasprovincias') || s.startsWith('las-provincias')) return 'lasprovincias';
  if (s.startsWith('levante')) return 'levante';
  if (s.startsWith('eldiario')) return 'eldiariocv';
  if (s.startsWith('apunt')) return 'apunt';
  if (s.startsWith('valenciaextra') || s.startsWith('valencia-extra')) return 'valenciaextra';
  const domain = typeof feedOrId === 'object' ? feedOrId?.domain : '';
  if (domain) {
    const clean = domain.replace(/\.(es|com|org|net)$/, '').replace(/[^a-z0-9]/g, '');
    if (clean) return clean;
  }
  return s;
}

function getNormalizedPublisher(item) {
  const s = String(item?.sourceName || item?.source || '').toLowerCase();
  const link = String(item?.link || '').toLowerCase();
  if (s.includes('punt') || link.includes('apuntmedia.es')) return 'apunt';
  if (s.includes('provincias') || link.includes('lasprovincias.es')) return 'lasprovincias';
  if (s.includes('levante') || link.includes('levante-emv.com')) return 'levante';
  if (s.includes('diario') || link.includes('eldiario.es')) return 'eldiario';
  if (s.includes('superdeporte') || link.includes('superdeporte.es')) return 'superdeporte';
  if (s.includes('valenciaextra') || s.includes('valència extra') || s.includes('valencia extra') || link.includes('valenciaextra.com')) {
    return 'valenciaextra';
  }
  if (s.includes('plaza') || link.includes('valenciaplaza.com')) return 'valenciaplaza';
  return s;
}

function normalizeCanonicalUrl(url) {
  if (!url) return '';
  try {
    const u = new URL(url.startsWith('http') ? url : `https://${url}`);
    return `${u.hostname.replace(/^www\./, '')}${u.pathname}`.replace(/\/+$/, '').toLowerCase();
  } catch {
    return String(url).split('?')[0].split('#')[0].replace(/\/+$/, '').toLowerCase();
  }
}

function normalizeTitleForComparison(title) {
  return String(title || '')
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]/g, '');
}

function extractTitleTokens(title) {
  if (!title) return [];
  const normalized = title
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9\s]/g, ' ');
  const rawWords = normalized.split(/\s+/).filter((w) => w.length >= 3 && !NEWS_STOP_WORDS.has(w));
  const canonicalTokens = [];
  for (const word of rawWords) {
    if (UBIQUITOUS_GEO_TOKENS.has(word)) continue;
    canonicalTokens.push(BILINGUAL_TOPIC_SYNONYMS[word] || word);
  }
  return Array.from(new Set(canonicalTokens));
}

function areArticlesDuplicateStory(a, b) {
  if (!a || !b) return false;
  if (a.id && b.id && a.id === b.id) return true;
  const urlA = normalizeCanonicalUrl(a.link);
  const urlB = normalizeCanonicalUrl(b.link);
  if (urlA && urlB && urlA === urlB) return true;

  if (
    a.clusterSiblings?.some((s) => s.id === b.id || (urlB && normalizeCanonicalUrl(s.link) === urlB)) ||
    b.clusterSiblings?.some((s) => s.id === a.id || (urlA && normalizeCanonicalUrl(s.link) === urlA))
  ) {
    return true;
  }

  const normA = normalizeTitleForComparison(a.title);
  const normB = normalizeTitleForComparison(b.title);
  if (normA && normB && normA === normB) return true;

  const tokensA = extractTitleTokens(a.title);
  const tokensB = extractTitleTokens(b.title);
  if (tokensA.length === 0 || tokensB.length === 0) return false;

  const shared = tokensA.filter((t) => tokensB.includes(t));
  if (shared.length === 0) return false;
  if (shared.length >= 3) return true;
  if (shared.length === 2) {
    const hasDistinctive = shared.some((t) => t.length >= 6);
    const hasHighRatio = tokensA.length <= 6 || tokensB.length <= 6;
    if (hasDistinctive || hasHighRatio) return true;
  }
  const unionSize = new Set([...tokensA, ...tokensB]).size;
  return shared.length / unionSize >= 0.45;
}

function isGenericOutletLogo(url) {
  if (!url || typeof url !== 'string') return false;
  const clean = url.trim().toLowerCase();
  if (
    clean.includes('_ph.png') ||
    clean.includes('/logos_sources/') ||
    clean.includes('placeholder') ||
    clean.includes('default-image') ||
    clean.includes('default_image') ||
    clean.includes('no-image') ||
    clean.includes('no_image') ||
    clean.includes('sin-foto') ||
    clean.includes('sin_foto') ||
    clean.includes('sin-imagen') ||
    clean.includes('sin_imagen') ||
    clean.includes('fallback-image') ||
    clean.includes('default-thumbnail') ||
    clean.includes('google.com/s2/favicons') ||
    clean.includes('/apple-touch-icon') ||
    clean.includes('/favicon') ||
    clean.includes('/android-chrome-')
  ) {
    return true;
  }
  if (clean.includes('ppllstatics.com') && clean.includes('.jfif')) return true;
  if (
    clean.includes('valencia-extra/logos') ||
    clean.includes('valenciaextra/logos') ||
    clean.includes('valenciaextra.com/uploads/static') ||
    (clean.includes('valenciaextra') && (clean.includes('logo-') || clean.includes('logo.') || clean.includes('logo_')))
  ) {
    return true;
  }
  if (
    (clean.includes('eldiario.es') ||
      clean.includes('apuntmedia.es') ||
      clean.includes('lasprovincias.es') ||
      clean.includes('vocento') ||
      clean.includes('levante-emv.com') ||
      clean.includes('superdeporte.es')) &&
    (clean.includes('/logos/') || clean.includes('/logo-') || clean.includes('avatar-eldiario') || clean.includes('/cabecera'))
  ) {
    return true;
  }
  return false;
}

function normalizeImageUrl(url, baseUrl) {
  if (!url || typeof url !== 'string') return undefined;
  let clean = decodeHtmlEntities(url).trim();
  if (clean.startsWith('//')) clean = `https:${clean}`;
  if (clean.startsWith('/') && baseUrl) {
    try {
      clean = `${new URL(baseUrl).origin}${clean}`;
    } catch {}
  }
  if (!/^https?:\/\/.+/i.test(clean)) return undefined;
  if (/\.(gif|svg)(?:\?.*)?$/i.test(clean) || clean.includes('pixel') || clean.includes('1x1')) return undefined;
  if (isGenericOutletLogo(clean)) return undefined;
  return clean;
}

function isValencianArticle(title, link = '', descOrText = '') {
  return (
    VALENCIAN_URL_SECTION_REGEX.test(link) ||
    VALENCIAN_GEO_REGEX.test(title) ||
    VALENCIAN_GEO_REGEX.test(link) ||
    (descOrText && VALENCIAN_GEO_REGEX.test(descOrText))
  );
}

function isAPuntBroadcastDigest(title, url = '', rawBlock = '') {
  const nt = String(title || '').toLowerCase().trim();
  const nu = String(url || '').toLowerCase().trim();
  if (
    nu.includes('/alacarta/') ||
    nu.includes('/a-la-carta/') ||
    nu.includes('/programes/') ||
    nu.includes('/documentals/') ||
    nu.includes('/retransmissions/') ||
    nu.includes('/informatius/a-punt-ntc/') ||
    nu.includes('/informatius/les-noticies-') ||
    nu.includes('/directe/') ||
    nu.includes('/directes/') ||
    nu.includes('/podcast/') ||
    nu.includes('/podcasts/') ||
    nu.includes('_134_') ||
    nu.includes('_135_') ||
    nu.includes('video-') ||
    nu.includes('audio-') ||
    nu.includes('/video/') ||
    nu.includes('/videos/')
  ) {
    return true;
  }
  if (/^\d{1,2}[./-]\d{1,2}[./-]\d{2,4}\s*\|/.test(String(title || '').trim())) return true;
  if (/\b(apunts\s+de|cap[ií]tol|capitol|episodi|programa|podcast|retransmissi[oó]|resum\s+de)\s+\d+\b/i.test(title)) {
    return true;
  }
  if (/^[A-ZÀ-Ú\s]{3,}\s+\d+\b/.test(String(title || '').trim())) return true;
  if (
    nt.includes('llengua de signes') ||
    nt.includes('informatiu nit') ||
    nt.includes('informatiu migdia') ||
    nt.includes('informatiu matí') ||
    nt.includes('ntc nit') ||
    nt.includes('ntc migdia') ||
    nt.includes('ntc matí') ||
    nt.includes('ntc llengua de signes') ||
    nt.includes('punt a punt') ||
    nt.includes('90 minuts') ||
    nt.includes('les notícies de migdia') ||
    nt.includes('les notícies de la nit') ||
    nt.includes('les notícies del matí')
  ) {
    return true;
  }
  const lowRaw = String(rawBlock || '').toLowerCase();
  if (
    lowRaw.includes('mira el vídeo en el web') ||
    lowRaw.includes('mira el video en el web') ||
    lowRaw.includes('continua veient el vídeo') ||
    lowRaw.includes('continúa viendo el video') ||
    (lowRaw.includes('escolta') && lowRaw.includes('audio en el web'))
  ) {
    return true;
  }
  return false;
}

function hasSubstantiveArticleText(descText, title) {
  const cleanBody = decodeHtmlEntities(descText);
  if (cleanBody.length < 35) return false;
  const norm = (s) =>
    String(s || '')
      .toLowerCase()
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .replace(/[^\w\s]/g, '')
      .replace(/\s+/g, ' ')
      .trim();
  const normTitle = norm(title);
  const normBody = norm(cleanBody);
  if (normBody === normTitle) return false;
  const remainder = normBody.replace(normTitle, '').trim();
  if (remainder.length < 25) return false;
  if (
    /^(?:v[ií]deos?|en v[ií]deo|en video|mira el v[ií]deo|mira el video|fotogaler[ií]a|fotogaleria|fotos?|[aá]lbum|album|redacci[oó]n|agencias?|efe|europa press)\.?$/i.test(
      remainder
    )
  ) {
    return false;
  }
  return true;
}

function parseTagValues(block, tagRegex) {
  const values = [];
  for (const m of block.matchAll(tagRegex)) {
    if (m[1]) values.push(decodeHtmlEntities(m[1]));
  }
  return values.join(' ').toLowerCase();
}

function parseFirstTagRaw(block, tagName) {
  const re = new RegExp(`<${tagName}\\b[^>]*>([\\s\\S]*?)<\\/${tagName}>`, 'i');
  const m = block.match(re);
  return m ? decodeXmlRaw(m[1]) : '';
}

function normalizeHeadlineAndSpillover(rawTitle) {
  const sanitized = capitalizeHeadline(rawTitle);
  if (!sanitized) return '';
  const wordCount = sanitized.split(/\s+/).length;
  const isBloated =
    sanitized.length > 200 ||
    (sanitized.length > 160 && /[.!?]\s+[A-ZÁÉÍÓÚÀÈÒÏÜÇ]/.test(sanitized)) ||
    (sanitized.length > 175 && wordCount > 28);
  if (!isBloated) return sanitized;
  const sentenceMatch = sanitized.match(/^([^.!?]{25,140}[.!?])\s+[A-ZÁÉÍÓÚÀÈÒÏÜÇ]/s);
  if (sentenceMatch) return capitalizeHeadline(sentenceMatch[1].trim().replace(/[.]$/, ''));
  const delimiterMatch = sanitized.match(/^([^:\-—|]{25,125})[:\-—|]\s+.+$/s);
  if (delimiterMatch) return capitalizeHeadline(delimiterMatch[1].trim());
  const clauseMatch = sanitized.match(/^([^,;]{45,160})[,;]\s+.+$/s);
  if (clauseMatch) return capitalizeHeadline(clauseMatch[1].trim());
  return truncateText(sanitized, 130);
}

function resolveArticleCategory(metaCorpus, cleanLink, title) {
  const corpus = `${cleanLink.toLowerCase()} ${metaCorpus} ${title.toLowerCase()}`;
  if (
    /(\/deportes?\/|plazadeportiva|valenciacf|valencia-cf|levanteud|levante-ud|\bfutbol\b|\bfútbol\b|\bbasket\b|\bbaloncesto\b|\bliga\b|\batletismo\b|\bmarat[oó]n\b|\bmotogp\b|\bf[oó]rmula 1\b|\bpartido\b|\bentrenador\b|\bjornada\b|\bchampions\b|\belche\b|\bvillarreal\b|\bpilota\b|\btenis\b|\bciclismo\b)/i.test(
      corpus
    )
  ) {
    return 'deportes';
  }
  if (
    /(\/econom[ií]a\/|\bempresas?\b|\bfinanzas?\b|\bempleo\b|\bnegocios?\b|\bvivienda\b|\balquiler\b|\brenfe\b|\biryo\b|\bouigo\b|\btransporte\b|\baeropuerto\b)/i.test(
      corpus
    )
  ) {
    return 'economia';
  }
  if (
    /(\/cultur[a-z]*\/|culturplaza|\bfallas?\b|\bfiestas?\b|\bm[uú]sica\b|\bconcierto\b|\bcine\b|\bteatro\b|\bteatre\b|\bexposici[oó]n?\b|\bgastronom[ií]a\b|\bfestivales?\b|\bmuseo\b|\bmuseu\b)/i.test(
      corpus
    )
  ) {
    return 'cultura';
  }
  if (
    /(\/pol[ií]tica\/|\bayuntamiento\b|\bajuntament\b|\bconsell\b|\bcorts\b|\bgeneralitat\b|\balcalde\b|\balcaldesa\b|\bgobierno\b|\belecciones\b|\bcorrupci[oó]n\b)/i.test(
      corpus
    )
  ) {
    return 'politica';
  }
  return 'local';
}

function parseRssFeedItems(xmlText, feedConfig) {
  const isAtom = /<entry\b/i.test(xmlText) && !/<item\b/i.test(xmlText);
  const itemMatches = isAtom
    ? [...xmlText.matchAll(/<entry\b[\s\S]*?<\/entry>/gi)]
    : [...xmlText.matchAll(/<item\b[\s\S]*?<\/item>/gi)];

  const isPrimary =
    PRIMARY_PORTADA_FEED_IDS.has(String(feedConfig.id || '').toLowerCase()) ||
    /apuntmedia\.es\/rss|lasprovincias\.es\/rss|levante-emv\.com\/rss|eldiario\.es\/rss\/comunitat-valenciana|valenciaextra\.com/i.test(
      feedConfig.url || ''
    );

  const items = [];
  for (let i = 0; i < itemMatches.length; i++) {
    const block = itemMatches[i][0];
    const rawTitle = parseFirstTagRaw(block, 'title');
    const title = normalizeHeadlineAndSpillover(rawTitle);
    if (!title || title.length < 3) continue;

    let rawLink = '';
    const linkTagAttr = block.match(/<link\b[^>]*href=["']([^"']+)["'][^>]*\/?>/i);
    if (linkTagAttr?.[1]) {
      rawLink = linkTagAttr[1];
    } else {
      rawLink = parseFirstTagRaw(block, 'link') || parseFirstTagRaw(block, 'guid') || parseFirstTagRaw(block, 'id');
    }
    const cleanLink = decodeHtmlEntities(rawLink).split('?')[0].trim();
    if (!cleanLink || !cleanLink.startsWith('http')) continue;

    const normalizedLink = cleanLink.toLowerCase();
    const normalizedTitle = title.toLowerCase();

    if (feedConfig.id?.startsWith('superdeporte')) {
      if (LOTTERY_HOROSCOPE_TITLE_REGEX.test(title)) continue;
      if (
        normalizedLink.includes('/sucesos/') ||
        normalizedLink.includes('/sociedad/') ||
        normalizedLink.includes('/politica/')
      ) {
        continue;
      }
    }

    const isAPuntFeed = feedConfig.id === 'apunt' || normalizedLink.includes('apuntmedia.es');
    if (isAPuntFeed && isAPuntBroadcastDigest(title, cleanLink, block)) continue;

    if (
      normalizedLink.includes('elperiodico.com') ||
      normalizedLink.includes('elperiodico.') ||
      normalizedLink.includes('neomotor.') ||
      normalizedTitle.includes('el periódico') ||
      normalizedTitle.includes('el periodico')
    ) {
      continue;
    }

    if (feedConfig.id === 'levante' || feedConfig.domain === 'levante-emv.com') {
      if (!normalizedLink.includes('levante-emv.com')) continue;
      if (
        normalizedLink.includes('/postdata') ||
        normalizedLink.includes('/posdata') ||
        normalizedLink.includes('postdata.') ||
        normalizedLink.includes('posdata.') ||
        normalizedTitle.includes('posdata') ||
        normalizedTitle.includes('postdata')
      ) {
        continue;
      }
    }

    const rawDesc =
      parseFirstTagRaw(block, 'description') ||
      parseFirstTagRaw(block, 'summary') ||
      '';
    const rawContent =
      parseFirstTagRaw(block, 'content:encoded') ||
      parseFirstTagRaw(block, 'content') ||
      '';
    const combinedDesc = rawContent ? `${rawDesc} ${rawContent}` : rawDesc;

    const rawCategories = parseTagValues(block, /<category\b[^>]*>([\s\S]*?)<\/category>/gi);
    const rawCreator = parseTagValues(block, /<dc:creator\b[^>]*>([\s\S]*?)<\/dc:creator>/gi);
    const rawSubject = parseTagValues(block, /<dc:subject\b[^>]*>([\s\S]*?)<\/dc:subject>/gi);
    const rawKeywords = parseTagValues(block, /<(?:media:keywords|keywords|dc:keywords)\b[^>]*>([\s\S]*?)<\/(?:media:keywords|keywords|dc:keywords)>/gi);
    const rawMetadataCorpus = `${rawCategories} ${rawSubject} ${rawKeywords} ${rawCreator}`;

    // Skip video enclosures / video posts / photo galleries / opinion / weather / out-of-region wires
    const hasVideoMedia =
      /<(?:enclosure|media:content)\b[^>]*(?:type=["']video\/|medium=["']video["'])/i.test(block);
    if (hasVideoMedia) continue;

    if (
      OPINION_TITLE_REGEX.test(normalizedTitle) ||
      LOTTERY_HOROSCOPE_TITLE_REGEX.test(normalizedTitle) ||
      WEATHER_TITLE_REGEX.test(normalizedTitle) ||
      PHOTO_GALLERY_TITLE_REGEX.test(normalizedTitle) ||
      PHOTO_GALLERY_PREFIX_REGEX.test(normalizedTitle) ||
      CRITIQUE_TITLE_REGEX.test(normalizedTitle) ||
      VIDEO_POST_TITLE_REGEX.test(normalizedTitle) ||
      VIDEO_POST_PREFIX_REGEX.test(normalizedTitle) ||
      LIVE_COVERAGE_PREFIX_REGEX.test(normalizedTitle) ||
      LIVE_COVERAGE_TITLE_REGEX.test(normalizedTitle)
    ) {
      continue;
    }

    const hasBlockedSegment = BLOCKED_URL_SEGMENTS.some(
      (seg) =>
        normalizedLink.includes(`/${seg}/`) ||
        normalizedLink.includes(`/${seg}.`) ||
        normalizedLink.includes(`seccion=${seg}`) ||
        normalizedLink.endsWith(`/${seg}`) ||
        rawMetadataCorpus.includes(seg)
    );
    if (hasBlockedSegment) continue;

    if (normalizedLink.includes('/ocio/cine/') && !/\/\d{4}\/\d{2}\/\d{2}\//.test(normalizedLink)) {
      continue;
    }

    const cleanDescText = decodeHtmlEntities(combinedDesc);
    if (
      (OUT_OF_REGION_GEO_REGEX.test(normalizedTitle) || OUT_OF_REGION_GEO_REGEX.test(normalizedLink)) &&
      !isValencianArticle(normalizedTitle, normalizedLink, cleanDescText.toLowerCase())
    ) {
      continue;
    }

    if (!hasSubstantiveArticleText(combinedDesc, title)) continue;

    // Extract article photo (excluding generic logos so top-3 photo quality gate works accurately)
    let imageUrl;
    const mediaMatches = [
      ...block.matchAll(/<(?:enclosure|media:content|media:thumbnail|voc:foto|voc:multimedia)\b[^>]*url=["']([^"']+)["']/gi),
      ...block.matchAll(/<img\b[^>]*src=["']([^"']+)["']/gi),
      ...combinedDesc.matchAll(/(https?:\/\/[^\s"'<>]+\.(?:jpg|jpeg|png|webp|avif)(?:\?[^\s"'<>]*)?)/gi),
    ];
    for (const mm of mediaMatches) {
      const candidate = normalizeImageUrl(mm[1], cleanLink);
      if (candidate) {
        imageUrl = candidate;
        break;
      }
    }

    const rawDate =
      parseFirstTagRaw(block, 'pubDate') ||
      parseFirstTagRaw(block, 'published') ||
      parseFirstTagRaw(block, 'updated') ||
      parseFirstTagRaw(block, 'dc:date');
    const parsedTime = rawDate ? new Date(decodeHtmlEntities(rawDate)).getTime() : Date.now();
    const pubDate = !Number.isNaN(parsedTime) ? new Date(parsedTime).toISOString() : new Date().toISOString();

    const sourceName = feedConfig.name || feedConfig.sourceName || 'Valencia';
    const category =
      feedConfig.defaultCategory === 'deportes' || sourceName === 'Superdeporte'
        ? 'deportes'
        : resolveArticleCategory(rawMetadataCorpus, cleanLink, title);

    items.push({
      id: cleanLink,
      title,
      link: cleanLink,
      pubDate,
      publishedAt: pubDate,
      sourceName,
      source: sourceName,
      category,
      leadRank: isPrimary ? i + 1 : undefined,
      imageUrl,
    });
  }
  return items;
}

function parseJsonTolerant(rawText) {
  try {
    return JSON.parse(rawText);
  } catch {
    const cleaned = String(rawText || '')
      .replace(/([\]\}"])\s*\n\s*("[\w]+"\s*:)/g, '$1,\n  $2')
      .replace(/,\s*([\]\}])/g, '$1');
    return JSON.parse(cleaned);
  }
}

async function loadActiveNewsFeeds() {
  for (const cfgUrl of REMOTE_FEEDS_CONFIG_URLS) {
    try {
      const raw = await httpsGetTextIPv4(cfgUrl, { Accept: 'application/json, text/plain, */*' }, 8000);
      const payload = parseJsonTolerant(raw);
      if (!payload || !Array.isArray(payload.feeds) || payload.feeds.length === 0) continue;

      const disabledOutlets = new Set(
        (payload.disabledOutlets || []).flatMap((id) => [getOutletId(id), String(id).toLowerCase()])
      );
      const disabledFeeds = new Set(payload.disabledFeeds || []);
      for (const out of payload.outlets || []) {
        if (out.enabled === false || out.active === false) {
          disabledOutlets.add(getOutletId(out.id));
          disabledOutlets.add(String(out.id).toLowerCase());
        }
      }
      for (const feed of payload.feeds) {
        if (feed.enabled === false || feed.active === false || feed.disabled === true) {
          disabledFeeds.add(feed.id);
        }
      }

      const normalized = [];
      for (const feed of payload.feeds) {
        const outletId = getOutletId(feed);
        if (disabledOutlets.has(outletId) || disabledFeeds.has(feed.id)) continue;
        if (feed.id === 'apunt' || feed.name === 'À Punt' || String(feed.url || '').includes('apuntmedia.es')) {
          normalized.push({
            ...feed,
            url: 'https://www.apuntmedia.es/rss/',
            fallbackUrl:
              feed.url && feed.url !== 'https://www.apuntmedia.es/rss/'
                ? feed.url
                : 'https://www.apuntmedia.es/rss/actualitat',
          });
        } else if (
          feed.id === 'lasprovincias' ||
          feed.name === 'Las Provincias' ||
          String(feed.url || '').includes('lasprovincias.es')
        ) {
          normalized.push({
            ...feed,
            url: 'https://www.lasprovincias.es/rss/2.0/?section=/valencia',
            fallbackUrl: 'https://www.lasprovincias.es/rss/2.0/?seccion=valencia',
          });
        } else {
          normalized.push(feed);
        }
      }

      const existingIds = new Set(normalized.map((f) => f.id));
      for (const def of BUNDLED_NEWS_FEEDS) {
        const outletId = getOutletId(def);
        if (disabledOutlets.has(outletId) || disabledFeeds.has(def.id)) continue;
        if (!existingIds.has(def.id)) {
          normalized.push(def);
          existingIds.add(def.id);
        }
      }
      return normalized;
    } catch {
      // Try next config URL
    }
  }
  return BUNDLED_NEWS_FEEDS;
}

async function fetchSingleFeedItems(feedConfig) {
  const endpoints = [feedConfig.url, feedConfig.fallbackUrl].filter(Boolean);
  for (const endpoint of endpoints) {
    try {
      const xml = await httpsGetTextIPv4(
        endpoint,
        {
          Accept: 'application/rss+xml, application/xml, text/xml, application/atom+xml, */*',
          'User-Agent':
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
        },
        10000
      );
      if (xml && (xml.includes('<rss') || xml.includes('<feed') || xml.includes('<channel') || xml.includes('<?xml'))) {
        const items = parseRssFeedItems(xml, feedConfig);
        if (items.length > 0) return items;
      }
    } catch {
      // Try fallback endpoint
    }
  }
  return [];
}

function detectDestacadasAndClusters(articles) {
  if (!articles || articles.length === 0) return [];
  const tokenized = articles.map((item) => ({
    item,
    pubTime: Date.parse(item.pubDate || item.publishedAt || '') || 0,
    publisher: getNormalizedPublisher(item),
  }));

  const clusterMap = new Map();
  const siblingsMap = new Map();
  const MAX_CLUSTER_TIME_DIFF_MS = 36 * 60 * 60 * 1000;

  for (let i = 0; i < tokenized.length; i++) {
    const a = tokenized[i];
    if (!clusterMap.has(a.item.id)) {
      clusterMap.set(a.item.id, new Set([a.publisher]));
      siblingsMap.set(a.item.id, []);
    }
    for (let j = i + 1; j < tokenized.length; j++) {
      const b = tokenized[j];
      if (Math.abs(a.pubTime - b.pubTime) > MAX_CLUSTER_TIME_DIFF_MS) continue;
      if (areArticlesDuplicateStory(a.item, b.item)) {
        if (!clusterMap.has(b.item.id)) {
          clusterMap.set(b.item.id, new Set([b.publisher]));
          siblingsMap.set(b.item.id, []);
        }
        if (a.publisher !== b.publisher) {
          clusterMap.get(a.item.id).add(b.publisher);
          clusterMap.get(b.item.id).add(a.publisher);
        }
        siblingsMap.get(a.item.id).push(b.item);
        siblingsMap.get(b.item.id).push(a.item);
      }
    }
  }

  return articles.map((item) => {
    const sourcesCount = clusterMap.get(item.id)?.size || 1;
    const isDestacada =
      sourcesCount >= 2 ||
      (item.leadRank !== undefined && item.leadRank <= 2) ||
      HIGH_IMPACT_KEYWORDS_REGEX.test(item.title);
    return {
      ...item,
      clusterSourcesCount: sourcesCount,
      isDestacada,
      clusterSiblings: siblingsMap.get(item.id) || [],
    };
  });
}

function buildDestacadasList(clusteredArticles, userLanguage = 'es') {
  if (!clusteredArticles || clusteredArticles.length === 0) return [];
  const now = Date.now();
  const hasPhoto = (it) => Boolean(it?.imageUrl && !isGenericOutletLogo(it.imageUrl));

  const scored = clusteredArticles.map((item) => {
    const pubTime = Date.parse(item.pubDate || item.publishedAt || '') || 0;
    const ageHours = Math.max(0, (now - pubTime) / (1000 * 60 * 60));
    const consensusScore = (item.clusterSourcesCount || 1) >= 2 ? item.clusterSourcesCount * 85 : 0;
    const leadScore = item.leadRank === 1 ? 45 : item.leadRank === 2 ? 25 : 0;
    const isHighImpact = HIGH_IMPACT_KEYWORDS_REGEX.test(item.title);
    const isRecentEmergency = isHighImpact && ageHours <= 1.25;
    const impactScore = isRecentEmergency ? 70 : isHighImpact ? 35 : 0;

    const clusterItems = [item, ...(item.clusterSiblings || [])];
    const recentNewsrooms90m = new Set();
    const breakingNewsrooms45m = new Set();
    for (const cand of clusterItems) {
      const pTime = Date.parse(cand.pubDate || cand.publishedAt || '') || 0;
      const candAge = Math.max(0, (now - pTime) / (1000 * 60 * 60));
      const pub = getNormalizedPublisher(cand);
      if (candAge <= 1.5) recentNewsrooms90m.add(pub);
      if (candAge <= 0.75) breakingNewsrooms45m.add(pub);
    }

    let velocityScore = 0;
    if (recentNewsrooms90m.size >= 3) velocityScore = 75;
    else if (breakingNewsrooms45m.size >= 2) velocityScore = 60;
    else if (recentNewsrooms90m.size >= 2) velocityScore = 35;

    const isHighVelocityBreaking =
      (breakingNewsrooms45m.size >= 2 && ageHours <= 1.0) ||
      (recentNewsrooms90m.size >= 3 && ageHours <= 1.5);

    const itemHasPhoto = hasPhoto(item);
    const clusterHasPhoto = itemHasPhoto || Boolean(item.clusterSiblings?.some(hasPhoto));
    const imageScore = itemHasPhoto ? 60 : clusterHasPhoto ? 15 : -150;

    let recencyScore = 0;
    if (ageHours <= 4) recencyScore = 32;
    else if (ageHours <= 8) recencyScore = 32 - (ageHours - 4) * 2.0;
    else if (ageHours <= 18) recencyScore = 24 - (ageHours - 8) * 1.0;
    else recencyScore = Math.max(0, 14 * Math.pow(0.85, ageHours - 18));

    const totalScore = consensusScore + leadScore + impactScore + velocityScore + imageScore + recencyScore;
    const isFastTrackCandidate =
      (isRecentEmergency || isHighVelocityBreaking) &&
      (item.leadRank !== undefined ? item.leadRank <= 3 : true);

    return {
      item,
      totalScore,
      isFastTrackCandidate,
      isRecentEmergency,
      isHighVelocityBreaking,
    };
  });

  const qualifying = scored.filter((cand) => {
    const distinctPubs = new Set([
      getNormalizedPublisher(cand.item),
      ...(cand.item.clusterSiblings || []).map(getNormalizedPublisher),
    ]).size;
    return (
      (cand.item.clusterSourcesCount || 1) >= 2 ||
      distinctPubs >= 2 ||
      (cand.item.leadRank !== undefined && cand.item.leadRank <= 3) ||
      HIGH_IMPACT_KEYWORDS_REGEX.test(cand.item.title) ||
      cand.isFastTrackCandidate
    );
  });

  const TARGET_LIMIT = 10;
  const MAX_CEILING = 12;
  if (qualifying.length < 12) {
    const qIds = new Set(qualifying.map((c) => c.item.id));
    for (const c of [...scored].filter((x) => !qIds.has(x.item.id)).sort((a, b) => b.totalScore - a.totalScore)) {
      qualifying.push(c);
      if (qualifying.length >= 12) break;
    }
  }

  const sortedCandidates = qualifying.sort((a, b) => b.totalScore - a.totalScore);
  const seenUrls = new Set();
  const seenIds = new Set();
  const sourceUsage = new Map();
  const curated = [];
  const deferredSports = [];
  const deferredFatigue = [];
  const acceptedEntities = new Map();
  const acceptedTokens = [];
  const isValencianLang = userLanguage === 'va' || userLanguage === 'ca';

  const markSeen = (art, siblings = []) => {
    if (art.id) seenIds.add(art.id);
    const u = normalizeCanonicalUrl(art.link);
    if (u) seenUrls.add(u);
    for (const s of siblings) {
      if (s.id) seenIds.add(s.id);
      const su = normalizeCanonicalUrl(s.link);
      if (su) seenUrls.add(su);
    }
  };

  for (const entry of sortedCandidates) {
    const entryUrl = normalizeCanonicalUrl(entry.item.link);
    if (seenIds.has(entry.item.id) || (entryUrl && seenUrls.has(entryUrl))) continue;

    const siblings = entry.item.clusterSiblings || [];
    const clusterItems = [entry.item, ...siblings];
    const distinctPubs = new Set(clusterItems.map(getNormalizedPublisher));
    const isMultiSource = distinctPubs.size >= 2 || (entry.item.clusterSourcesCount || 1) >= 2;
    const isLead = entry.item.leadRank !== undefined && entry.item.leadRank <= 3;
    const isHighImpact = HIGH_IMPACT_KEYWORDS_REGEX.test(entry.item.title);
    const allowSingle = isLead || isHighImpact || entry.isFastTrackCandidate || curated.length < 8;
    if (!isMultiSource && !allowSingle) {
      markSeen(entry.item, siblings);
      continue;
    }

    const clusterHasPhoto = clusterItems.some(hasPhoto);
    if (curated.length === 0) {
      if (!clusterHasPhoto) continue;
      if (!isMultiSource && entry.item.leadRank !== 1 && entry.item.leadRank !== 2 && !isHighImpact && !entry.isFastTrackCandidate) {
        const betterLead = sortedCandidates.slice(1, 6).find((cand) => {
          const cPhoto = hasPhoto(cand.item) || Boolean(cand.item.clusterSiblings?.some(hasPhoto));
          return (
            cPhoto &&
            ((cand.item.clusterSourcesCount || 1) >= 2 ||
              cand.item.leadRank === 1 ||
              cand.item.leadRank === 2 ||
              HIGH_IMPACT_KEYWORDS_REGEX.test(cand.item.title))
          );
        });
        if (betterLead) continue;
      }
    }

    if (curated.some((ex) => clusterItems.some((c) => areArticlesDuplicateStory(ex, c)))) {
      markSeen(entry.item, siblings);
      continue;
    }

    const withPhoto = clusterItems.filter(hasPhoto);
    let pool = withPhoto.length > 0 ? withPhoto : clusterItems;
    if (isValencianLang) {
      const vaPool = pool.filter((c) => getNormalizedPublisher(c) === 'apunt');
      if (vaPool.length > 0) pool = vaPool;
    } else {
      const esPool = pool.filter((c) => getNormalizedPublisher(c) !== 'apunt');
      if (esPool.length > 0) pool = esPool;
    }

    pool.sort((a, b) => {
      const pA = hasPhoto(a) ? 1 : 0;
      const pB = hasPhoto(b) ? 1 : 0;
      if (pA !== pB) return pB - pA;
      const uA = sourceUsage.get(getNormalizedPublisher(a)) || 0;
      const uB = sourceUsage.get(getNormalizedPublisher(b)) || 0;
      if (uA !== uB) return uA - uB;
      return (a.leadRank ?? 99) - (b.leadRank ?? 99);
    });

    const chosen = { ...pool[0] };
    if (!hasPhoto(chosen) && withPhoto.length > 0) {
      chosen.imageUrl = withPhoto[0].imageUrl;
    }
    if (!hasPhoto(chosen)) {
      if (curated.length < 3) {
        markSeen(entry.item, clusterItems);
        continue;
      }
      const hasPendingPhoto = sortedCandidates.some(
        (cand) =>
          !seenIds.has(cand.item.id) &&
          !seenUrls.has(normalizeCanonicalUrl(cand.item.link)) &&
          (hasPhoto(cand.item) || cand.item.clusterSiblings?.some(hasPhoto))
      );
      if (hasPendingPhoto && curated.length < TARGET_LIMIT) {
        markSeen(entry.item, clusterItems);
        continue;
      }
    }

    markSeen(chosen, clusterItems);

    const formatted = {
      ...chosen,
      clusterSourcesCount: Math.max(entry.item.clusterSourcesCount || 1, distinctPubs.size),
      isRecentEmergency: entry.isRecentEmergency,
    };

    const sportsTop5 = curated.slice(0, 5).filter((x) => x.category === 'deportes').length;
    if (curated.length < 5 && chosen.category === 'deportes' && sportsTop5 >= 2) {
      deferredSports.push(formatted);
      continue;
    }

    const candTokens = extractTitleTokens(chosen.title).filter((t) => t.length >= 4);
    let maxShared = 0;
    for (const acc of acceptedTokens) {
      const shared = candTokens.filter((t) => acc.includes(t)).length;
      if (shared > maxShared) maxShared = shared;
    }
    let maxFreq = 0;
    for (const tok of candTokens) {
      maxFreq = Math.max(maxFreq, acceptedEntities.get(tok) || 0);
    }
    const isExempt = entry.isRecentEmergency || entry.isHighVelocityBreaking;
    if (curated.length < 3 && (maxShared >= 2 || maxFreq >= 1) && !isExempt) {
      deferredFatigue.push(formatted);
      continue;
    }
    if ((maxFreq >= 2 || maxShared >= 3) && !entry.isRecentEmergency) {
      deferredFatigue.push(formatted);
      continue;
    }

    for (const tok of candTokens) acceptedEntities.set(tok, (acceptedEntities.get(tok) || 0) + 1);
    acceptedTokens.push(candTokens);
    sourceUsage.set(getNormalizedPublisher(chosen), (sourceUsage.get(getNormalizedPublisher(chosen)) || 0) + 1);
    curated.push(formatted);

    if (curated.length === 5 && deferredSports.length > 0) {
      while (deferredSports.length > 0 && curated.length < TARGET_LIMIT) {
        const d = deferredSports.shift();
        sourceUsage.set(getNormalizedPublisher(d), (sourceUsage.get(getNormalizedPublisher(d)) || 0) + 1);
        curated.push(d);
      }
    }
    if (curated.length >= TARGET_LIMIT && (curated.length >= MAX_CEILING || !entry.isRecentEmergency)) {
      break;
    }
  }

  while (deferredFatigue.length > 0 && curated.length < TARGET_LIMIT) {
    curated.push(deferredFatigue.shift());
  }
  while (deferredSports.length > 0 && curated.length < TARGET_LIMIT) {
    curated.push(deferredSports.shift());
  }
  return curated;
}

function isMorningCrimeOrGrimSuceso(item) {
  if (!item) return false;
  const title = String(item.title || '');
  const link = String(item.link || '').toLowerCase();
  if (MORNING_PUSH_CRIME_REGEX.test(title)) {
    return true;
  }
  // Suppress routine local police-blotter / traffic fatality wires in /sucesos/ during morning greeting,
  // unless it is a major civic/weather emergency (DANA, fire evacuation, citywide disruption).
  if (link.includes('/sucesos/') && !HIGH_IMPACT_KEYWORDS_REGEX.test(title)) {
    return true;
  }
  return false;
}

function pickCleanMorningStory(destacadasList, preferValencianOnly = false) {
  if (!Array.isArray(destacadasList) || destacadasList.length === 0) return null;
  const isCleanGeneral = (it) => it.category !== 'deportes' && !isMorningCrimeOrGrimSuceso(it);
  const isCleanAny = (it) => !isMorningCrimeOrGrimSuceso(it);

  if (preferValencianOnly) {
    return (
      destacadasList.find((it) => getNormalizedPublisher(it) === 'apunt' && isCleanGeneral(it)) ||
      destacadasList.find((it) => getNormalizedPublisher(it) === 'apunt' && isCleanAny(it)) ||
      null
    );
  }

  return (
    destacadasList.find((it) => getNormalizedPublisher(it) !== 'apunt' && isCleanGeneral(it)) ||
    destacadasList.find((it) => isCleanGeneral(it)) ||
    destacadasList.find((it) => isCleanAny(it)) ||
    null
  );
}

async function fetchLocalizedMorningHeadlines() {
  const feeds = await loadActiveNewsFeeds();
  const feedResults = await Promise.allSettled(feeds.map((f) => fetchSingleFeedItems(f)));

  const allItems = [];
  for (const res of feedResults) {
    if (res.status === 'fulfilled' && Array.isArray(res.value)) {
      allItems.push(...res.value);
    }
  }

  if (allItems.length === 0) {
    console.warn('[MORNING] All RSS feeds returned 0 items.');
    return { es: '', va: '' };
  }

  const seenUrls = new Set();
  const uniqueArticles = allItems
    .filter((art) => {
      const u = normalizeCanonicalUrl(art.link);
      if (!u || seenUrls.has(u)) return false;
      seenUrls.add(u);
      return true;
    })
    .sort((a, b) => (Date.parse(b.pubDate) || 0) - (Date.parse(a.pubDate) || 0));

  const clustered = detectDestacadasAndClusters(uniqueArticles);
  const destacadasEs = buildDestacadasList(clustered, 'es');
  const destacadasVa = buildDestacadasList(clustered, 'va');

  const esPick = pickCleanMorningStory(destacadasEs, false);
  const vaPick = pickCleanMorningStory(destacadasVa, true) || pickCleanMorningStory(destacadasVa, false) || esPick;

  console.log(
    `[MORNING] Destacadas pool=${destacadasEs.length}, esPick=[${esPick?.sourceName || '-'}] "${esPick?.title || ''}" (rank=${destacadasEs.indexOf(esPick) + 1}, sources=${esPick?.clusterSourcesCount || 0}), vaPick=[${vaPick?.sourceName || '-'}] "${vaPick?.title || ''}"`
  );

  return {
    es: esPick?.title || '',
    va: vaPick?.title || esPick?.title || '',
  };
}

// ---------------------------------------------------------------------------
// Mode 1: Weekend Plans Digest (weekend_es / weekend_va / weekend_en)
// ---------------------------------------------------------------------------
const FLAGSHIP_VENUE_REGEX =
  /\b(roig arena|palau de les arts|palau de la m[uú]sica|circuit ricardo tormo|mestalla|ciutat de val[eè]ncia|teatre principal|la rambleta|caixaforum|ivam|marina de val[eè]ncia|ciutat de les arts|ciudad de las artes|font de sant llu[ií]s|olympia|teatre talia)\b/i;

const LOW_APPEAL_EVENT_REGEX =
  /\b(club de lectura|taller|conferencia|mesa redonda|asamblea|charla|presentaci[oó]n de libro|visita guiada|seminario|jornada t[eé]cnica)\b/i;

function formatHighlightLabel(rawTitle) {
  let label = decodeHtmlEntities(rawTitle);
  // Remove "@ Venue" suffixes (e.g. "Yerai Cortés @ Auditorio del Palau...")
  label = label.replace(/\s+@\s+.+$/, '').trim();
  // Remove trailing year (e.g. "MotoGP Gran Premio de Valencia 2026")
  label = label.replace(/\s+20\d{2}$/, '').trim();
  // Compact verbose MotoGP / flagship names cleanly
  if (/^motogp\b/i.test(label)) {
    return 'MotoGP València';
  }
  // If overly long with a subtitle separator, prefer the concise main title
  if (label.length > 26 && label.includes(':')) {
    const mainPart = label.split(':')[0].trim();
    if (mainPart.length >= 6 && mainPart.length <= 26) {
      label = mainPart;
    }
  }
  return label;
}

function scoreWeekendEvent(ev, cleanLabel) {
  let score = 0;
  const venue = `${ev?.venue?.name || ''} ${ev?.venueName || ''}`;
  if (FLAGSHIP_VENUE_REGEX.test(venue)) score += 40;

  const cat = String(ev?.category || '').toLowerCase();
  if (cat === 'musica') score += 20;
  else if (cat === 'esports') score += 18;
  else if (cat === 'teatre') score += 12;
  else if (cat === 'exposicions') score += 10;

  if (cleanLabel.length >= 4 && cleanLabel.length <= 20) score += 12;
  else if (cleanLabel.length > 26) score -= 18;

  if (LOW_APPEAL_EVENT_REGEX.test(cleanLabel)) score -= 35;

  return score;
}

function pickWeekendHighlights(uniqueEvents) {
  const scored = uniqueEvents
    .map((ev) => {
      const label = formatHighlightLabel(ev.title);
      return {
        label,
        category: String(ev.category || '').toLowerCase(),
        score: scoreWeekendEvent(ev, label),
      };
    })
    .filter((item) => item.label.length >= 3 && item.label.length <= 26 && item.score > 0)
    .sort((a, b) => b.score - a.score);

  const picked = [];
  const usedCats = new Map();
  let totalChars = 0;

  for (const item of scored) {
    if (picked.length >= 3) break;
    // Encourage category variety when picking top highlights
    const catCount = usedCats.get(item.category) || 0;
    if (catCount >= 2 && scored.some((other) => !picked.includes(other) && (usedCats.get(other.category) || 0) === 0 && other.score >= item.score - 15)) {
      continue;
    }
    const nextChars = totalChars + (picked.length > 0 ? 2 : 0) + item.label.length;
    if (picked.length >= 2 && nextChars > 42) continue;
    picked.push(item);
    usedCats.set(item.category, catCount + 1);
    totalChars = nextChars;
  }

  return picked.map((p) => p.label);
}

async function buildWeekendMessages() {
  const now = getMadridParts();
  // Upcoming Fri/Sat/Sun ISO dates relative to today in Madrid
  const dayOffsetMap = { Mon: 4, Tue: 3, Wed: 2, Thu: 1, Fri: 0, Sat: -1, Sun: -2 };
  const fridayOffset = dayOffsetMap[now.weekday] ?? 1;
  const weekendDates = new Set([
    addDaysIso(now.isoDate, fridayOffset),
    addDaysIso(now.isoDate, fridayOffset + 1),
    addDaysIso(now.isoDate, fridayOffset + 2),
  ]);

  const movieKeys = new Set();
  const uniqueEventsMap = new Map();

  try {
    const res = await fetch(EVENTS_FEED_URL, { signal: AbortSignal.timeout(12000) });
    if (res.ok) {
      const json = await res.json();
      const list = Array.isArray(json) ? json : Array.isArray(json?.events) ? json.events : [];
      for (const ev of list) {
        const startDay = String(ev?.startDate || ev?.date || '').slice(0, 10);
        if (!weekendDates.has(startDay)) continue;
        const key = normalizeTitleKey(ev?.title);
        if (!key) continue;
        if (ev?.category === 'cine') {
          movieKeys.add(key);
        } else if (!uniqueEventsMap.has(key)) {
          uniqueEventsMap.set(key, ev);
        }
      }
    }
  } catch (err) {
    console.warn('Events feed warning:', err.message);
  }

  let satTemp = null;
  let satCode = 1;
  try {
    const weather = await fetchWeatherWithFallback();
    const satIso = addDaysIso(now.isoDate, fridayOffset + 1);
    const idx = weather?.daily?.time?.indexOf(satIso) ?? -1;
    if (idx >= 0) {
      satTemp = Math.round(weather.daily.temperature_2m_max[idx]);
      satCode = weather.daily.weather_code[idx];
    }
  } catch (err) {
    console.warn('Weekend weather warning:', err.message);
  }

  const uniqueEvents = Array.from(uniqueEventsMap.values());
  const uniqueEventsCount = uniqueEvents.length;
  const hasCinema = movieKeys.size > 0;
  const highlights = pickWeekendHighlights(uniqueEvents);
  const remainingCount = Math.max(0, uniqueEventsCount - highlights.length);

  console.log(
    `[WEEKEND] Unique events=${uniqueEventsCount}, unique movies=${movieKeys.size}, highlights=[${highlights.join(', ')}]`
  );

  const buildTitle = (lang) => {
    const tempPart = satTemp !== null ? ` · ${satTemp}°` : '';
    if (lang === 'va') return `Cap de setmana${tempPart}`;
    if (lang === 'en') return `Valencia weekend${tempPart}`;
    return `Finde en València${tempPart}`;
  };

  const buildBody = (lang) => {
    const satCond = satTemp !== null ? wmoShortLabel(satCode, lang) : '';

    if (lang === 'va') {
      const weatherTail = satCond ? ` Dissabte: ${satCond}.` : '';
      if (highlights.length > 0) {
        const names = highlights.join(', ');
        const morePart = remainingCount > 0 ? ` i ${remainingCount} plans` : '';
        const cinemaPart = hasCinema ? ', més cartellera de cinema' : '';
        return `${names}${morePart}${cinemaPart}.${weatherTail}`;
      }
      if (uniqueEventsCount > 0) {
        return `${uniqueEventsCount} plans a València${hasCinema ? ', més cartellera de cinema' : ''}.${weatherTail}`;
      }
      return `Concerts, teatre, exposicions i cartellera de cinema per a este cap de setmana.${weatherTail}`;
    }

    if (lang === 'en') {
      const weatherTail = satCond ? ` Saturday: ${satCond}.` : '';
      if (highlights.length > 0) {
        const names = highlights.join(', ');
        const morePart = remainingCount > 0 ? ` & ${remainingCount} more plans` : '';
        const cinemaPart = hasCinema ? ', plus cinema listings' : '';
        return `${names}${morePart}${cinemaPart}.${weatherTail}`;
      }
      if (uniqueEventsCount > 0) {
        return `${uniqueEventsCount} events in Valencia${hasCinema ? ', plus cinema listings' : ''}.${weatherTail}`;
      }
      return `Concerts, theatre, exhibitions, and cinema listings for this weekend.${weatherTail}`;
    }

    const weatherTail = satCond ? ` Sábado: ${satCond}.` : '';
    if (highlights.length > 0) {
      const names = highlights.join(', ');
      const morePart = remainingCount > 0 ? ` y ${remainingCount} planes` : '';
      const cinemaPart = hasCinema ? ', más la cartelera de cine' : '';
      return `${names}${morePart}${cinemaPart}.${weatherTail}`;
    }
    if (uniqueEventsCount > 0) {
      return `${uniqueEventsCount} planes en València${hasCinema ? ', más la cartelera de cine' : ''}.${weatherTail}`;
    }
    return `Conciertos, teatro, exposiciones y la cartelera de cine para este finde.${weatherTail}`;
  };

  return (['es', 'va', 'en']).map((lang) => ({
    topic: `weekend_${lang}`,
    title: buildTitle(lang),
    body: buildBody(lang),
    data: { type: 'weekend', tab: 'events', timeframe: 'weekend' },
    channelId: 'micalet_general',
  }));
}

// ---------------------------------------------------------------------------
// Mode 2: Weather Alerts (weather_alerts_es / weather_alerts_va / weather_alerts_en)
// ---------------------------------------------------------------------------
function formatHourLabel(hourNum) {
  return `${String(((hourNum % 24) + 24) % 24).padStart(2, '0')}:00`;
}

function extractHourFromIso(isoTime) {
  const m = /T(\d{2}):/.exec(String(isoTime || ''));
  return m ? parseInt(m[1], 10) : null;
}

function computePeakWindow(times, startIdx, endIdx, peakIdx, isActiveAt) {
  if (peakIdx < startIdx || peakIdx >= endIdx) return null;
  let winStart = peakIdx;
  let winEnd = peakIdx;

  while (winStart > startIdx && isActiveAt(winStart - 1)) {
    winStart -= 1;
  }
  while (winEnd + 1 < endIdx && isActiveAt(winEnd + 1)) {
    winEnd += 1;
  }

  const startHour = extractHourFromIso(times[winStart]);
  const endHourRaw = extractHourFromIso(times[winEnd]);
  if (startHour === null || endHourRaw === null) return null;

  return {
    start: formatHourLabel(startHour),
    end: formatHourLabel(endHourRaw + 1),
  };
}

async function buildWeatherAlertMessages(state) {
  const weather = await fetchWeatherWithFallback();
  const now = getMadridParts();
  const nowHourKey = `${now.isoDate}T${String(now.hour).padStart(2, '0')}:00`;

  const times = weather?.hourly?.time || [];
  let startIdx = times.findIndex((t) => t >= nowHourKey);
  if (startIdx < 0) startIdx = 0;

  // Inspect next 14 hours for genuinely alert-worthy conditions in Valencia
  const horizon = 14;
  const endIdx = Math.min(times.length, startIdx + horizon);
  let maxHourlyRain = 0;
  let maxRainIdx = -1;
  let totalRain12h = 0;
  let hasStorm = false;
  let firstStormIdx = -1;
  let maxGusts = 0;
  let maxGustIdx = -1;
  let maxTemp = -99;
  let maxTempIdx = -1;

  for (let i = startIdx; i < endIdx; i++) {
    const rain = Number(weather.hourly.precipitation?.[i] || 0);
    const code = Number(weather.hourly.weather_code?.[i] || 0);
    const gust = Number(weather.hourly.wind_gusts_10m?.[i] || 0);
    const temp = Number(weather.hourly.temperature_2m?.[i] ?? -99);

    if (rain > maxHourlyRain) {
      maxHourlyRain = rain;
      maxRainIdx = i;
    }
    if (i < startIdx + 12) totalRain12h += rain;
    if (code >= 95) {
      hasStorm = true;
      if (firstStormIdx < 0) firstStormIdx = i;
    }
    if (gust > maxGusts) {
      maxGusts = gust;
      maxGustIdx = i;
    }
    if (temp > maxTemp) {
      maxTemp = temp;
      maxTempIdx = i;
    }
  }

  let alertKind = null;
  let severity = 'moderate'; // 'moderate' | 'severe'
  let peakWindow = null;

  if (hasStorm || maxHourlyRain >= 10 || totalRain12h >= 25) {
    alertKind = hasStorm ? 'storm' : 'heavy_rain';
    if (maxHourlyRain >= 20 || totalRain12h >= 45 || (hasStorm && maxHourlyRain >= 12)) {
      severity = 'severe';
    }
    const anchorIdx = maxRainIdx >= startIdx ? maxRainIdx : firstStormIdx;
    peakWindow = computePeakWindow(
      times,
      startIdx,
      endIdx,
      anchorIdx,
      (idx) =>
        Number(weather.hourly.precipitation?.[idx] || 0) >= 2 ||
        Number(weather.hourly.weather_code?.[idx] || 0) >= 95
    );
  } else if (maxGusts >= 65) {
    alertKind = 'wind';
    if (maxGusts >= 85) severity = 'severe';
    peakWindow = computePeakWindow(
      times,
      startIdx,
      endIdx,
      maxGustIdx,
      (idx) => Number(weather.hourly.wind_gusts_10m?.[idx] || 0) >= 50
    );
  } else if (maxTemp >= 38) {
    alertKind = 'heat';
    if (maxTemp >= 41) severity = 'severe';
    peakWindow = computePeakWindow(
      times,
      startIdx,
      endIdx,
      maxTempIdx,
      (idx) => Number(weather.hourly.temperature_2m?.[idx] ?? -99) >= 36
    );
  }

  if (!alertKind && forceTest) {
    console.log('[WEATHER] --force-test enabled: simulating a heavy_rain alert for live push verification.');
    alertKind = 'heavy_rain';
    severity = 'severe';
    totalRain12h = Math.max(totalRain12h, 32);
    peakWindow = {
      start: formatHourLabel(now.hour + 2),
      end: formatHourLabel(now.hour + 5),
    };
  }

  if (!alertKind) {
    console.log(
      `[WEATHER] No alert threshold met (maxRain=${maxHourlyRain.toFixed(1)}mm/h, rain12h=${totalRain12h.toFixed(1)}mm, storm=${hasStorm}, gusts=${Math.round(maxGusts)}km/h, maxTemp=${Math.round(maxTemp)}°C). Skipping.`
    );
    return [];
  }

  // Respect quiet hours (22:00 - 08:59 Madrid) except for severe warnings or forced tests
  const isQuietHours = now.hour >= 22 || now.hour < 9;
  if (!forceTest && isQuietHours && severity !== 'severe') {
    console.log(`[WEATHER] Alert "${alertKind}" suppressed during quiet hours (${now.hour}:00 CET).`);
    return [];
  }

  // Deduplicate: do not repeat the same alert type within 12 hours
  const lastSentAt = Number(state[alertKind] || 0);
  const TWELVE_HOURS_MS = 12 * 60 * 60 * 1000;
  if (!dryRun && !forceTest && Date.now() - lastSentAt < TWELVE_HOURS_MS) {
    console.log(`[WEATHER] Alert "${alertKind}" already sent within the last 12h. Skipping duplicate.`);
    return [];
  }

  const rainMm = Math.round(totalRain12h);
  const gustKmh = Math.round(maxGusts);
  const peakC = Math.round(maxTemp);
  const sevPrefix = severity === 'severe' ? '⚠️ ' : '';

  const copy = {
    storm: {
      es: {
        title: `${sevPrefix}Aviso: tormenta`,
        body: `Tormentas${rainMm >= 5 ? ` y ${rainMm} mm` : ''}${peakWindow ? `, pico de ${peakWindow.start} a ${peakWindow.end}` : ' en las próximas horas'}. Consulta la previsión por horas.`,
      },
      va: {
        title: `${sevPrefix}Avís: tempesta`,
        body: `Tempestes${rainMm >= 5 ? ` i ${rainMm} mm` : ''}${peakWindow ? `, pic de ${peakWindow.start} a ${peakWindow.end}` : ' en les pròximes hores'}. Consulta la previsió per hores.`,
      },
      en: {
        title: `${sevPrefix}Storm warning`,
        body: `Thunderstorms${rainMm >= 5 ? ` & ${rainMm} mm rain` : ''}${peakWindow ? `, peaking ${peakWindow.start}–${peakWindow.end}` : ' over the next hours'}. Check the hourly forecast.`,
      },
    },
    heavy_rain: {
      es: {
        title: `${sevPrefix}Aviso: lluvia intensa`,
        body: `${rainMm >= 5 ? `${rainMm} mm previstos` : 'Lluvia intensa prevista'}${peakWindow ? `, pico de ${peakWindow.start} a ${peakWindow.end}` : ' en las próximas horas'}. Consulta la previsión por horas.`,
      },
      va: {
        title: `${sevPrefix}Avís: pluja intensa`,
        body: `${rainMm >= 5 ? `${rainMm} mm previstos` : 'Pluja intensa prevista'}${peakWindow ? `, pic de ${peakWindow.start} a ${peakWindow.end}` : ' en les pròximes hores'}. Consulta la previsió per hores.`,
      },
      en: {
        title: `${sevPrefix}Heavy rain alert`,
        body: `${rainMm >= 5 ? `${rainMm} mm expected` : 'Heavy rain expected'}${peakWindow ? `, peaking ${peakWindow.start}–${peakWindow.end}` : ' over the next hours'}. Check the hourly forecast.`,
      },
    },
    wind: {
      es: {
        title: `${sevPrefix}Aviso: viento fuerte`,
        body: `Rachas de hasta ${gustKmh} km/h${peakWindow ? ` de ${peakWindow.start} a ${peakWindow.end}` : ' en las próximas horas'}. Consulta el viento por horas.`,
      },
      va: {
        title: `${sevPrefix}Avís: vent fort`,
        body: `Ratxes de fins a ${gustKmh} km/h${peakWindow ? ` de ${peakWindow.start} a ${peakWindow.end}` : ' en les pròximes hores'}. Consulta el vent per hores.`,
      },
      en: {
        title: `${sevPrefix}Strong wind alert`,
        body: `Wind gusts up to ${gustKmh} km/h${peakWindow ? ` (${peakWindow.start}–${peakWindow.end})` : ' over the next hours'}. Check the hourly wind forecast.`,
      },
    },
    heat: {
      es: {
        title: `${sevPrefix}Aviso: calor extremo`,
        body: `Máxima de ${peakC}° hoy${peakWindow ? `, pico de ${peakWindow.start} a ${peakWindow.end}` : ''}. Consulta el índice UV por horas.`,
      },
      va: {
        title: `${sevPrefix}Avís: calor extrema`,
        body: `Màxima de ${peakC}° hui${peakWindow ? `, pic de ${peakWindow.start} a ${peakWindow.end}` : ''}. Consulta l'índex UV per hores.`,
      },
      en: {
        title: `${sevPrefix}Extreme heat alert`,
        body: `Highs reaching ${peakC}° today${peakWindow ? `, peaking ${peakWindow.start}–${peakWindow.end}` : ''}. Check hourly heat and UV index.`,
      },
    },
  };

  if (!dryRun && !forceTest) {
    state[alertKind] = Date.now();
    writePushState(state);
  }

  return (['es', 'va', 'en']).map((lang) => ({
    topic: `weather_alerts_${lang}`,
    title: copy[alertKind][lang].title,
    body: copy[alertKind][lang].body,
    data: { type: 'weather_alerts', tab: 'weather', alert_kind: alertKind, severity },
    channelId: 'micalet_weather_alerts',
    highPriority: true,
  }));
}

// ---------------------------------------------------------------------------
// Mode 3: Morning Brief (morning_brief_es / morning_brief_va / morning_brief_en)
// ---------------------------------------------------------------------------
async function buildMorningBriefMessages() {
  const [weather, headlines] = await Promise.all([
    fetchWeatherWithFallback().catch((err) => {
      console.warn(`[MORNING] Weather fetch failed (title will omit temperature): ${err.message}`);
      return null;
    }),
    fetchLocalizedMorningHeadlines().catch((err) => {
      console.warn(`[MORNING] Headlines fetch failed: ${err.message}`);
      return { es: '', va: '' };
    }),
  ]);

  const maxTemp = weather?.daily?.temperature_2m_max?.[0];
  const minTemp = weather?.daily?.temperature_2m_min?.[0];
  const code = weather?.daily?.weather_code?.[0] ?? 1;
  const maxWind = Number(weather?.daily?.wind_gusts_10m_max?.[0] || 0);
  const highStr = typeof maxTemp === 'number' ? `${Math.round(maxTemp)}°` : '';
  const lowStr = typeof minTemp === 'number' ? `${Math.round(minTemp)}°` : '';
  const condKey = wmoCategory(code);

  const weatherPrefix = (lang) => {
    if (condKey === 'storm') {
      return lang === 'va' ? 'Tempesta hui · ' : 'Tormenta hoy · ';
    }
    if (condKey === 'rain') {
      return lang === 'va' ? 'Pluja hui · ' : 'Lluvia hoy · ';
    }
    if (maxWind >= 48) {
      return lang === 'va' ? 'Vent hui · ' : 'Viento hoy · ';
    }
    return '';
  };

  const buildTitle = (lang) => {
    const tempPart = highStr && lowStr ? ` · ${highStr}/${lowStr}` : '';
    if (lang === 'va') return `Bon dia${tempPart}`;
    if (lang === 'en') return `Good morning${tempPart}`;
    return `Buenos días${tempPart}`;
  };

  const buildBody = (lang) => {
    if (lang === 'en') {
      const condEn = capitalizeSentence(wmoShortLabel(code, 'en'));
      if (condKey === 'rain' || condKey === 'storm') {
        return `${condEn} expected in Valencia today. Top local stories and hourly forecast are ready.`;
      }
      return `${condEn} today in Valencia. Catch up on today's top local stories and hourly forecast.`;
    }

    const rawHeadline = lang === 'va' ? headlines.va : headlines.es;
    if (rawHeadline) {
      const prefix = weatherPrefix(lang);
      const maxHeadlineLen = Math.max(60, 96 - prefix.length);
      return `${prefix}${truncateText(rawHeadline, maxHeadlineLen)}`;
    }

    if (lang === 'va') return "Consulta les notícies destacades i l'oratge de hui a València.";
    return 'Consulta las noticias destacadas y el tiempo de hoy en València.';
  };

  return (['es', 'va', 'en']).map((lang) => ({
    topic: `morning_brief_${lang}`,
    title: buildTitle(lang),
    body: buildBody(lang),
    data: { type: 'morning_brief', tab: 'news' },
    channelId: 'micalet_general',
  }));
}

// ---------------------------------------------------------------------------
// Main execution
// ---------------------------------------------------------------------------
async function main() {
  const state = readPushState();

  if (checkSchedule && !shouldRunNowForSchedule(modeArg, state)) {
    const now = getMadridParts();
    console.log(
      `[SCHEDULE] Skipping "${modeArg}" — current Europe/Madrid time is ${now.weekday} ${String(now.hour).padStart(2, '0')}:${String(now.minute).padStart(2, '0')}.`
    );
    return;
  }

  if (dedupDaily && !dryRun && !forceTest && (modeArg === 'morning_brief' || modeArg === 'weekend')) {
    const now = getMadridParts();
    if (state?.lastSentDate?.[modeArg] === now.isoDate) {
      console.log(`[DEDUP] Skipping "${modeArg}" — already sent today (${now.isoDate}).`);
      return;
    }
  }

  let messages = [];
  if (modeArg === 'weekend') {
    messages = await buildWeekendMessages();
  } else if (modeArg === 'weather_alerts') {
    messages = await buildWeatherAlertMessages(state);
  } else if (modeArg === 'morning_brief') {
    messages = await buildMorningBriefMessages();
  }

  if (messages.length === 0) {
    console.log(`[DONE] No messages to dispatch for mode="${modeArg}".`);
    return;
  }

  let projectId = 'micalet-dry-run';
  let accessToken = '';

  if (!dryRun) {
    const rawSa = process.env.FIREBASE_SERVICE_ACCOUNT;
    if (!rawSa) {
      throw new Error(
        'Missing FIREBASE_SERVICE_ACCOUNT environment variable. Set it in GitHub Actions Secrets or pass --dry-run.'
      );
    }
    const serviceAccount = JSON.parse(rawSa);
    projectId = serviceAccount.project_id;
    accessToken = await getFcmAccessToken(serviceAccount);
  }

  for (const msg of messages) {
    await sendTopicMessage({
      projectId,
      accessToken,
      ...msg,
    });
  }

  if (!dryRun && !forceTest && (modeArg === 'morning_brief' || modeArg === 'weekend')) {
    const now = getMadridParts();
    state.lastSentDate = { ...(state.lastSentDate || {}), [modeArg]: now.isoDate };
    writePushState(state);
  }

  console.log(`[DONE] Dispatched ${messages.length} topic message(s) for mode="${modeArg}".`);
}

main().catch((err) => {
  console.error('[ERROR]', err);
  process.exit(1);
});
