import { Database } from "bun:sqlite";
import { parseFeed } from "feedsmith";
import { basename } from "path";

export type FeedRow = {
  id: number;
  url: string;
  title: string | null;
  description: string | null;
  image_url: string | null;
  last_checked: string | null;
  short_name?: string | null;
};

type EpisodeUpsert = {
  guid: string;
  title: string | null;
  description: string | null;
  audio_url: string;
  published_at: string | null;
  duration_secs: number | null;
  short_name?: string | null;
};

const DEFAULT_DB_PATH = "db.sqlite";
const TEST_DB_PATH = "db.test.sqlite";

const isSafeTestDbPath = (path: string) =>
  path === ":memory:" || basename(path).toLowerCase().includes("test");

const resolveDbPath = () => {
  const explicitPath = process.env.PODRUSH_DB_PATH || process.env.DB_PATH;
  const path = explicitPath || (process.env.NODE_ENV === "test" ? TEST_DB_PATH : DEFAULT_DB_PATH);

  if (process.env.NODE_ENV === "test" && !isSafeTestDbPath(path)) {
    throw new Error(
      `Refusing to run tests against DB path "${path}". Test DB paths must include "test" or use ":memory:".`
    );
  }

  return path;
};

const DB_PATH = resolveDbPath();
export const db = new Database(DB_PATH);

// Keep schema creation in TS too so Bun entrypoint mirrors Python init.
db.exec(`
  CREATE TABLE IF NOT EXISTS feeds (
    id INTEGER PRIMARY KEY,
    url TEXT UNIQUE,
    title TEXT,
    description TEXT,
    image_url TEXT,
    last_checked TEXT,
    short_name TEXT
  );
  CREATE TABLE IF NOT EXISTS episodes (
    id INTEGER PRIMARY KEY,
    feed_id INTEGER REFERENCES feeds(id),
    guid TEXT,
    title TEXT,
    description TEXT,
    audio_url TEXT,
    published_at TEXT,
    duration_secs INTEGER,
    local_path TEXT,
    short_name TEXT,
    UNIQUE(feed_id, guid)
  );
  CREATE TABLE IF NOT EXISTS garmin_sightings (
    filename TEXT PRIMARY KEY,
    seen_at TEXT NOT NULL
  );
`);

const updateFeedStmt = db.prepare(
  `
  UPDATE feeds
  SET title = ?, description = ?, image_url = ?, last_checked = ?
  WHERE id = ?
`
);

const markFeedCheckedStmt = db.prepare(
  `
  UPDATE feeds
  SET last_checked = ?
  WHERE id = ?
`
);

const upsertEpisodeStmt = db.prepare(
  `
  INSERT INTO episodes (feed_id, guid, title, description, audio_url, published_at, duration_secs)
  VALUES (?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(feed_id, guid) DO UPDATE SET
    title = excluded.title,
    description = excluded.description,
    audio_url = excluded.audio_url,
    published_at = excluded.published_at,
    duration_secs = excluded.duration_secs
`
);

const USER_AGENT = process.env.USER_AGENT || "podrush/0.1";
const DEFAULT_REFRESH_MAX_AGE_HOURS = 24;

export const CUSTOM_FEED_URL = "custom://uploads";
export const CUSTOM_FEED_TITLE = "Custom uploads";
export const isCustomFeedUrl = (url: string) => url === CUSTOM_FEED_URL;
const isHttpFeedUrl = (url: string) => /^https?:\/\//i.test(url);

const selectFeedByUrlStmt = db.prepare(
  `SELECT id, url, title, description, image_url, last_checked, short_name
   FROM feeds WHERE url = ?`
);

const insertCustomFeedStmt = db.prepare(
  `INSERT INTO feeds (url, title, description, last_checked) VALUES (?, ?, ?, ?)`
);

export const ensureCustomFeed = (): FeedRow => {
  const existing = selectFeedByUrlStmt.get(CUSTOM_FEED_URL) as FeedRow | undefined;
  if (existing) return existing;
  insertCustomFeedStmt.run(
    CUSTOM_FEED_URL,
    CUSTOM_FEED_TITLE,
    "MP3 files uploaded directly in podrush.",
    new Date().toISOString()
  );
  return selectFeedByUrlStmt.get(CUSTOM_FEED_URL) as FeedRow;
};
const refreshMaxAgeHoursFromEnv = Number(
  process.env.FEED_REFRESH_MAX_AGE_HOURS || process.env.REFRESH_MAX_AGE_HOURS
);
export const REFRESH_MAX_AGE_HOURS =
  Number.isFinite(refreshMaxAgeHoursFromEnv) && refreshMaxAgeHoursFromEnv > 0
    ? refreshMaxAgeHoursFromEnv
    : DEFAULT_REFRESH_MAX_AGE_HOURS;

const parseDuration = (raw: unknown): number | null => {
  if (raw === null || raw === undefined) return null;
  if (typeof raw === "number" && Number.isFinite(raw)) return Math.max(0, Math.trunc(raw));
  if (typeof raw !== "string") return null;
  const parts = raw.split(":").map((p) => parseInt(p, 10));
  if (parts.some((n) => Number.isNaN(n))) {
    const asNumber = Number.parseInt(raw, 10);
    return Number.isNaN(asNumber) ? null : asNumber;
  }
  if (parts.length === 3) {
    const [hours, minutes, seconds] = parts;
    return hours * 3600 + minutes * 60 + seconds;
  }
  if (parts.length === 2) {
    const [minutes, seconds] = parts;
    return minutes * 60 + seconds;
  }
  return parts[0] ?? null;
};

const toIsoString = (value: unknown): string | null => {
  if (!value) return null;
  const date = value instanceof Date ? value : new Date(value as string | number);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString();
};

const pickAudioFromEnclosures = (enclosures?: Array<{ url?: string; type?: string }>): string | null => {
  if (!enclosures?.length) return null;
  const audio = enclosures.find((e) => e.type?.startsWith("audio")) || enclosures[0];
  return audio?.url || null;
};

const pickAudioFromLinks = (
  links?: Array<{ href?: string; rel?: string; type?: string }>
): string | null => {
  if (!links?.length) return null;
  const enclosure = links.find((l) => l.rel === "enclosure" || l.type?.startsWith("audio"));
  const candidate = enclosure || links[0];
  return candidate?.href || null;
};

const normalizeRss = (feed: any) => {
  const items = Array.isArray(feed.items) ? feed.items : [];
  const episodes: EpisodeUpsert[] = [];

  for (const item of items) {
    const guid =
      (typeof item.guid === "string" ? item.guid : item.guid?.value) ||
      item.link ||
      item.title;
    const audioUrl =
      pickAudioFromEnclosures(item.enclosures) ||
      item.itunes?.enclosure?.url ||
      item.podcast?.enclosure?.url ||
      item.link;
    if (!guid || !audioUrl) continue;

    const publishedAt =
      toIsoString(item.pubDate) ||
      toIsoString(item.dc?.date) ||
      toIsoString(item.dcterms?.date);

    const durationSecs =
      parseDuration(item.itunes?.duration) ||
      parseDuration(item.podcast?.duration) ||
      parseDuration(item.media?.duration);

    const description =
      item.description ||
      item.content?.encoded ||
      item.content ||
      item.summary ||
      null;

    episodes.push({
      guid,
      title: item.title || null,
      description,
      audio_url: audioUrl,
      published_at: publishedAt,
      duration_secs: durationSecs,
    });
  }

  return {
    title: feed.title || null,
    description: feed.description || feed.subtitle || feed.summary || null,
    image_url: feed.image?.url || feed.itunes?.image || feed.podcast?.image || null,
    episodes,
  };
};

const normalizeAtom = (feed: any) => {
  const items = Array.isArray(feed.entries) ? feed.entries : [];
  const episodes: EpisodeUpsert[] = [];

  for (const entry of items) {
    const guid = entry.id || entry.link || entry.title;
    const audioUrl =
      pickAudioFromLinks(entry.links) ||
      entry.media?.content?.url ||
      entry.media?.group?.url ||
      entry.link;
    if (!guid || !audioUrl) continue;

    const publishedAt = toIsoString(entry.published) || toIsoString(entry.updated);
    const durationSecs = parseDuration(entry.itunes?.duration);
    const description = entry.summary || entry.content || null;

    episodes.push({
      guid,
      title: entry.title || null,
      description,
      audio_url: audioUrl,
      published_at: publishedAt,
      duration_secs: durationSecs,
    });
  }

  return {
    title: feed.title || null,
    description: feed.subtitle || feed.summary || null,
    image_url: feed.icon || feed.logo || feed.itunes?.image || null,
    episodes,
  };
};

const normalizeJson = (feed: any) => {
  const items = Array.isArray(feed.items) ? feed.items : [];
  const episodes: EpisodeUpsert[] = [];

  for (const item of items) {
    const guid = item.id || item.url || item.external_url || item.title;
    const attachment =
      item.attachments?.find((a: any) => a.mime_type?.startsWith("audio")) ||
      item.attachments?.[0];
    const audioUrl = attachment?.url || item.external_url || item.url;
    if (!guid || !audioUrl) continue;

    const publishedAt = toIsoString(item.date_published) || toIsoString(item.date_modified);
    const durationSecs = parseDuration(attachment?.duration_in_seconds);
    const description = item.summary || item.content_text || item.content_html || null;

    episodes.push({
      guid,
      title: item.title || null,
      description,
      audio_url: audioUrl,
      published_at: publishedAt,
      duration_secs: durationSecs,
    });
  }

  return {
    title: feed.title || null,
    description: feed.description || feed.user_comment || null,
    image_url: feed.icon || feed.favicon || null,
    episodes,
  };
};

const normalizeParsedFeed = (format: string, feed: any) => {
  if (format === "atom") return normalizeAtom(feed);
  if (format === "json") return normalizeJson(feed);
  // Treat RDF the same as RSS for our purposes.
  return normalizeRss(feed);
};

const markFeedChecked = (feedId: number) => {
  markFeedCheckedStmt.run(new Date().toISOString(), feedId);
};

export async function refreshFeed(feed: FeedRow | { id: number; url: string }) {
  if (!isHttpFeedUrl(feed.url)) {
    // Local-only feeds (e.g. custom uploads) have nothing to fetch.
    return;
  }
  let response: Response;
  try {
    const { fetchWithTimeout } = await import("./lib");
    response = await fetchWithTimeout(feed.url, {
      redirect: "follow",
      headers: { "User-Agent": USER_AGENT },
    });
  } catch (err) {
    console.error("Failed to fetch feed", feed.url, err);
    markFeedChecked(feed.id);
    return;
  }
  if (!response.ok) {
    console.error("Failed to fetch feed", feed.url, response.status, response.statusText);
    markFeedChecked(feed.id);
    return;
  }

  const body = await response.text();
  let parsed;
  try {
    parsed = parseFeed(body);
  } catch (err) {
    console.error("Failed to parse feed", feed.url, err);
    markFeedChecked(feed.id);
    return;
  }

  const normalized = normalizeParsedFeed(parsed.format, parsed.feed);
  const nowIso = new Date().toISOString();

  updateFeedStmt.run(
    normalized.title || feed.url,
    normalized.description,
    normalized.image_url,
    nowIso,
    feed.id
  );

  const upsertBatch = db.transaction((episodes: EpisodeUpsert[]) => {
    for (const episode of episodes) {
      upsertEpisodeStmt.run(
        feed.id,
        episode.guid,
        episode.title,
        episode.description,
        episode.audio_url,
        episode.published_at,
        episode.duration_secs
      );
    }
  });

  upsertBatch(normalized.episodes);
}

export const isFeedStale = (feed: FeedRow, maxAgeHours = REFRESH_MAX_AGE_HOURS) => {
  if (!isHttpFeedUrl(feed.url)) return false;
  const thresholdMs = maxAgeHours * 60 * 60 * 1000;
  const now = Date.now();
  const lastCheckedMs = feed.last_checked ? Date.parse(feed.last_checked) : NaN;
  return Number.isNaN(lastCheckedMs) || now - lastCheckedMs > thresholdMs;
};

export async function refreshFeedsIfStale(feeds: FeedRow[], maxAgeHours = REFRESH_MAX_AGE_HOURS) {
  for (const feed of feeds) {
    if (isFeedStale(feed, maxAgeHours)) {
      await refreshFeed(feed);
    }
  }
}

export async function refreshAllFeeds(feeds: FeedRow[]) {
  for (const feed of feeds) {
    await refreshFeed(feed);
  }
}
