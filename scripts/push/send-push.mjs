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

const FALLBACK_ES_RSS_URLS = [
  'https://www.lasprovincias.es/rss/2.0/?seccion=valencia',
  'https://www.levante-emv.com/rss/',
  'https://www.eldiario.es/rss/comunitat-valenciana/',
  'https://www.valenciaextra.com/uploads/feeds/feed_valencia-extra_es.xml',
];

const FALLBACK_VA_RSS_URLS = [
  'https://www.apuntmedia.es/rss/',
  'https://www.apuntmedia.es/rss/actualitat',
];

const args = process.argv.slice(2);
const modeArg = args.find((a) => a.startsWith('--mode='))?.split('=')[1] || '';
const dryRun = args.includes('--dry-run');
const checkSchedule = args.includes('--check-schedule');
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
    // Target: ~09:30 Europe/Madrid (workflow fires at 07:23 & 08:23 UTC)
    if (lastSentDate === now.isoDate) {
      console.log(`[SCHEDULE] Skipping "morning_brief" — already sent today (${now.isoDate}).`);
      return false;
    }
    return now.hour === 9 || (now.hour === 10 && now.minute < 45);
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
// Data fetchers (Open-Meteo, Valencia Events Feed, Local RSS)
// ---------------------------------------------------------------------------
function httpsGetJsonIPv4(url, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const req = https.get(
      url,
      {
        family: 4,
        timeout: timeoutMs,
        headers: {
          'User-Agent': 'MicaletPushBot/1.0 (+https://micalet.app)',
          Accept: 'application/json',
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          if (!res.statusCode || res.statusCode < 200 || res.statusCode >= 300) {
            reject(new Error(`HTTP ${res.statusCode}: ${body.slice(0, 200)}`));
            return;
          }
          try {
            resolve(JSON.parse(body));
          } catch (err) {
            reject(new Error(`Invalid JSON response: ${err.message}`));
          }
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
  });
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
      return await httpsGetJsonIPv4(url, 15000);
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
  return String(str || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&laquo;/g, '«')
    .replace(/&raquo;/g, '»')
    .replace(/&nbsp;/g, ' ')
    .replace(/&#(\d+);/g, (_, code) => String.fromCharCode(Number(code)))
    .replace(/\s+/g, ' ')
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

const VALENCIA_LOCAL_NEWS_REGEX =
  /\b(val[eè]ncia|valencian[oa]s?|generalitat|ayuntamiento|ajuntament|metrovalencia|emt|cercan[ií]as|rodalies|puerto|port|mestalla|turia|t[uú]ria|dana|albufera|fallas|falles|les corts|consell|comunitat|marina|cabanyal|ruzafa|russafa|campanar|benimaclet|patraix|manises|torrent|paterna|mislata|burjassot|tr[aá]fico|tr[aà]nsit|vivienda|habitatge|sanidad|sanitat|huelga|vaga)\b/i;

const FLUFF_HEADLINE_REGEX =
  /\b(hor[oó]scopo|loter[ií]a|euromillones|cuponazo|trucos|consejos|receta|branded|patrocinado|oferta|descuento|sorteo|emprender)\b/i;

async function fetchBestHeadlineFromUrls(urls) {
  for (const rssUrl of urls) {
    try {
      const res = await fetch(rssUrl, {
        headers: { 'User-Agent': 'MicaletPushBot/1.0 (+https://micalet.app)' },
        signal: AbortSignal.timeout(8000),
      });
      if (!res.ok) continue;
      const xml = await res.text();
      const items = [...xml.matchAll(/<item\b[\s\S]*?<\/item>/gi)].slice(0, 8);
      if (items.length === 0) continue;

      const candidates = items
        .map((m, idx) => {
          const titleMatch = m[0].match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
          const headline = capitalizeHeadline(titleMatch?.[1] || '');
          let score = Math.max(0, 12 - idx * 2); // Slight recency preference
          if (VALENCIA_LOCAL_NEWS_REGEX.test(headline)) score += 25;
          if (headline.length >= 42 && headline.length <= 96) score += 10;
          if (FLUFF_HEADLINE_REGEX.test(headline)) score -= 30;
          return { headline, score };
        })
        .filter(
          (c) =>
            c.headline.length >= 24 &&
            !/^(en directo|directo|última hora|vídeo|fotos)\s*[:|·-]?$/i.test(c.headline)
        )
        .sort((a, b) => b.score - a.score);

      if (candidates.length > 0) {
        return candidates[0].headline;
      }
    } catch {
      // Try next outlet
    }
  }
  return '';
}

async function fetchLocalizedMorningHeadlines() {
  let esUrls = [...FALLBACK_ES_RSS_URLS];
  let vaUrls = [...FALLBACK_VA_RSS_URLS];

  try {
    const cfgRes = await fetch(FEEDS_CONFIG_URL, { signal: AbortSignal.timeout(8000) });
    if (cfgRes.ok) {
      const cfg = await cfgRes.json();
      if (Array.isArray(cfg?.feeds)) {
        const activeNonSports = cfg.feeds.filter(
          (f) =>
            f &&
            f.url &&
            f.enabled !== false &&
            f.active !== false &&
            f.disabled !== true &&
            !['deportes', 'sports'].includes(String(f.category || f.defaultCategory || '').toLowerCase())
        );

        const vaFeedUrls = activeNonSports
          .filter((f) => f.id === 'apunt' || String(f.url).includes('apuntmedia.es'))
          .flatMap((f) => [f.url, f.fallbackUrl].filter(Boolean));
        if (vaFeedUrls.length > 0) {
          vaUrls = [...new Set([...vaFeedUrls, ...FALLBACK_VA_RSS_URLS])];
        }

        const esFeedUrls = activeNonSports
          .filter((f) => f.id !== 'apunt' && !String(f.url).includes('apuntmedia.es'))
          .map((f) => f.url);
        if (esFeedUrls.length > 0) {
          esUrls = [...new Set([...esFeedUrls.slice(0, 6), ...FALLBACK_ES_RSS_URLS])];
        }
      }
    }
  } catch {
    // Use built-in fallback RSS lists
  }

  const [esHeadline, vaHeadline] = await Promise.all([
    fetchBestHeadlineFromUrls(esUrls),
    fetchBestHeadlineFromUrls(vaUrls),
  ]);

  return {
    es: esHeadline,
    va: vaHeadline || esHeadline,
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
    const weather = await fetchOpenMeteo();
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
  const weather = await fetchOpenMeteo();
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
    fetchOpenMeteo().catch(() => null),
    fetchLocalizedMorningHeadlines().catch(() => ({ es: '', va: '' })),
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
