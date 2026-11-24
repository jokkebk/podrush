import { join, resolve } from "path";
import { readdirSync, statSync, unlinkSync } from "fs";
import {
  refreshFeed, refreshAllFeeds, isFeedStale, ensureCustomFeed,
  REFRESH_MAX_AGE_HOURS, CUSTOM_FEED_URL, type FeedRow,
} from "./feedService";
import {
  MEDIA_DIR, CONVERTED_DIR, ORIGINAL_DIR, MAX_AUDIO_SIZE, log,
  htmlResponse, notFound, logRequest, getRouteParam,
  selectFeeds, selectFeedById, selectEpisodesForFeed, selectEpisodeById,
  selectEpisodeWithFeed, findFeedByUrl, insertFeed, insertEpisode, deleteEpisode,
  updateFeedShortName, updateEpisodeLocalPath, updateEpisodeDuration,
  formatSpeedLabel, formatId3Date, slugify,
  conversionsInProgress, retagsInProgress, getGarminSeenAt, recordGarminSightings,
  type EpisodeRow, type ConvertedEntry,
} from "./lib";
import {
  ensureFeedShortName, ensureOriginalAudio, buildFilenameBase, convertAudio,
  readId3Tags, writeId3Tags, probeAudioDurationSecs,
} from "./audio";
import {
  renderFeeds, renderFeedShortNameForm, renderEpisodeList, renderFeedDetail,
  renderConvertedRow, renderConvertedManagement, renderGarminPanel,
} from "./renderers";
import {
  serveFeedsPage, serveFeedDetailPage, serveConvertedPage, serveGarminPage,
} from "./layout";
import {
  generatePodcastFeed,
  parseConvertedPodcastFilename,
  uploadConvertedMedia,
  type PodcastFeedStatus,
} from "./podcastFeed";
import {
  scanGarmin, sendConvertedToGarmin, deleteGarminFiles, type GarminState, type GarminView,
} from "./garmin";

// ─── Data helpers ─────────────────────────────────────────
function getFeeds(): FeedRow[] {
  return selectFeeds.all() as FeedRow[];
}

let feedRefreshJob: Promise<void> | null = null;

const isFeedRefreshRunning = () => feedRefreshJob !== null;

const startFeedRefresh = (feeds: FeedRow[], force = false): boolean => {
  if (isFeedRefreshRunning()) return false;
  const targets = force ? feeds : feeds.filter((feed) => isFeedStale(feed, REFRESH_MAX_AGE_HOURS));
  if (!targets.length) return false;

  feedRefreshJob = (async () => {
    log("Feed refresh started", {
      force,
      feedCount: targets.length,
      maxAgeHours: REFRESH_MAX_AGE_HOURS,
    });
    await refreshAllFeeds(targets);
    log("Feed refresh completed", { feedCount: targets.length });
  })()
    .catch((err) => {
      const message = err instanceof Error ? err.message : String(err);
      log("Feed refresh failed", { message });
    })
    .finally(() => {
      feedRefreshJob = null;
    });
  return true;
};

const hasStaleFeeds = (feeds: FeedRow[]) =>
  feeds.some((feed) => isFeedStale(feed, REFRESH_MAX_AGE_HOURS));

const renderFeedsHtml = (notice = "") => {
  const feeds = getFeeds();
  return renderFeeds(feeds, {
    notice,
    refreshInProgress: isFeedRefreshRunning(),
    hasStaleFeeds: hasStaleFeeds(feeds),
    refreshMaxAgeHours: REFRESH_MAX_AGE_HOURS,
  });
};

async function getFeedDetail(feedId: number): Promise<{
  feed: FeedRow;
  episodes: EpisodeRow[];
  conversions: Record<number, Record<string, string>>;
} | null> {
  const feed = selectFeedById.get(feedId) as FeedRow | undefined;
  if (!feed) return null;

  if (isFeedStale(feed, REFRESH_MAX_AGE_HOURS)) {
    startFeedRefresh([feed], false);
  }

  const refreshedFeed = selectFeedById.get(feedId) as FeedRow | undefined;
  if (!refreshedFeed) return null;
  const episodes = selectEpisodesForFeed.all(feedId) as EpisodeRow[];
  const conversions = listConvertedByEpisode();
  return { feed: refreshedFeed, episodes, conversions };
}

const listConvertedByEpisode = (): Record<number, Record<string, string>> => {
  const mapping: Record<number, Record<string, string>> = {};
  let entries: string[] = [];
  try {
    entries = readdirSync(CONVERTED_DIR);
  } catch {
    return mapping;
  }
  for (const name of entries) {
    if (!name.toLowerCase().endsWith(".mp3")) continue;
    const fullPath = join(CONVERTED_DIR, name);
    try {
      if (!statSync(fullPath).isFile()) continue;
    } catch {
      continue;
    }
    const match = name.match(/-id(\d+)-([0-9.]+)x\.mp3$/);
    if (!match) continue;
    const episodeId = Number(match[1]);
    const speedLabel = formatSpeedLabel(Number(match[2]));
    mapping[episodeId] ||= {};
    mapping[episodeId][speedLabel] = `/media/converted/${name}`;
  }
  return mapping;
};

const parseConvertedFilename = (name: string) => {
  return parseConvertedPodcastFilename(name);
};

const isConvertedMp3 = (name: string) => {
  const lower = name.toLowerCase();
  return lower.endsWith(".mp3") && !lower.endsWith(".tmp.mp3");
};

const listConvertedFiles = (): ConvertedEntry[] => {
  let entries: string[] = [];
  try {
    entries = readdirSync(CONVERTED_DIR);
  } catch {
    return [];
  }
  const rows: ConvertedEntry[] = [];
  for (const name of entries) {
    if (!isConvertedMp3(name)) continue;
    const fullPath = join(CONVERTED_DIR, name);
    try {
      if (!statSync(fullPath).isFile()) continue;
    } catch {
      continue;
    }
    const garminSeenAt = getGarminSeenAt(name);
    const parsed = parseConvertedFilename(name);
    if (!parsed || !Number.isFinite(parsed.episodeId)) {
      rows.push({ filename: name, path: fullPath, garminSeenAt });
      continue;
    }
    const speedLabel = formatSpeedLabel(parsed.speed);
    const details = selectEpisodeWithFeed.get(parsed.episodeId) as
      | { episode_title: string | null; feed_title: string | null; published_at: string | null }
      | undefined;
    rows.push({
      filename: name,
      path: fullPath,
      episodeId: parsed.episodeId,
      speedLabel,
      episodeTitle: details?.episode_title ?? null,
      feedTitle: details?.feed_title ?? null,
      publishedAt: details?.published_at ?? null,
      garminSeenAt,
    });
  }
  return rows;
};

const regeneratePodcastFeedSafe = (message = "RSS regenerated."): PodcastFeedStatus => {
  try {
    return generatePodcastFeed(message);
  } catch (err) {
    const errorMessage = err instanceof Error ? err.message : String(err);
    log("Podcast RSS generation failed", { message: errorMessage });
    return {
      feedPath: `${CONVERTED_DIR}/podrush-feed.xml`,
      feedFilename: "podrush-feed.xml",
      publicFeedUrl: "",
      publicBaseUrl: "",
      configuredPublicBaseUrl: false,
      uploadTarget: "",
      configuredUploadTarget: false,
      generatedAt: new Date().toISOString(),
      itemCount: 0,
      unmatchedCount: 0,
      matchedFileCount: 0,
      skippedFiles: [],
      message: `RSS generation failed: ${errorMessage}`,
    };
  }
};

const renderConvertedManagementHtml = async (message = "RSS regenerated.", fileNotice = "") => {
  const status = regeneratePodcastFeedSafe(message);
  return renderConvertedManagement(listConvertedFiles(), status, fileNotice);
};

// ─── Route handlers ───────────────────────────────────────
async function addFeed(request: Request) {
  const form = await request.formData();
  const rawUrl = form.get("url");
  const url = typeof rawUrl === "string" ? rawUrl.trim() : "";
  if (!url) {
    return htmlResponse("<p>Missing URL</p>", 400);
  }

  try {
    const parsed = new URL(url);
    if (!["http:", "https:"].includes(parsed.protocol)) {
      return htmlResponse("<p>Only HTTP and HTTPS URLs are supported</p>", 400);
    }
  } catch {
    return htmlResponse("<p>Invalid URL format</p>", 400);
  }

  const existing = findFeedByUrl.get(url) as { id: number } | undefined;
  let feedId = existing?.id as number | undefined;
  if (!existing) {
    const result = insertFeed.run(url);
    feedId = Number(result.lastInsertRowid);
    log("Feed added", { feedId, url });
  }

  if (feedId) {
    await refreshFeed({ id: feedId, url });
    const feed = selectFeedById.get(feedId) as FeedRow | undefined;
    if (feed) {
      await ensureFeedShortName(feed);
    }
  }

  return htmlResponse(renderFeedsHtml());
}

export const serveIndex = (request: Request) => {
  logRequest(request);
  return serveFeedsPage();
};

export const serveFeedHtml = (request: Request) => {
  logRequest(request);
  return serveFeedDetailPage();
};

export const serveConvertedHtml = (request: Request) => {
  logRequest(request);
  return serveConvertedPage();
};

export const serveGarminHtml = (request: Request) => {
  logRequest(request);
  return serveGarminPage();
};

export const listFeeds = async (request: Request) => {
  logRequest(request);
  const feeds = getFeeds();
  startFeedRefresh(feeds, false);
  return htmlResponse(renderFeedsHtml());
};

export const refreshFeedsNow = async (request: Request) => {
  logRequest(request);
  const feeds = getFeeds();
  let notice = "Refresh already in progress.";

  if (!feeds.length) {
    notice = "No feeds available to refresh.";
  } else if (startFeedRefresh(feeds, true)) {
    notice = "Refresh started in background.";
  }

  return htmlResponse(renderFeedsHtml(notice));
};

export const createFeed = (request: Request) => {
  logRequest(request);
  return addFeed(request);
};

export const updateFeedShortNameHandler = async (request: Request) => {
  logRequest(request);
  const feedId = Number(getRouteParam(request, "id"));
  if (!Number.isFinite(feedId)) return htmlResponse("<span>Invalid feed</span>", 400);

  const form = await request.formData();
  const rawName = form.get("short_name");
  const proposed = typeof rawName === "string" ? rawName.trim() : "";
  const feed = selectFeedById.get(feedId) as FeedRow | undefined;
  if (!feed) return notFound();

  if (!proposed) {
    return htmlResponse(renderFeedShortNameForm(feed, "Short name required"), 400);
  }

  const name = slugify(proposed, 32);
  updateFeedShortName.run(name, feedId);
  feed.short_name = name;
  return htmlResponse(renderFeedShortNameForm(feed, "Saved"));
};

export const feedDetail = async (request: Request) => {
  logRequest(request);
  const feedId = Number(getRouteParam(request, "id"));
  if (!Number.isFinite(feedId)) return notFound();
  const data = await getFeedDetail(feedId);
  if (!data) return notFound();

  const url = new URL(request.url);
  const offsetParam = url.searchParams.get("offset");
  if (offsetParam !== null) {
    const offset = Math.max(0, Number(offsetParam) || 0);
    return htmlResponse(renderEpisodeList(feedId, data.episodes, data.conversions, offset));
  }

  return htmlResponse(renderFeedDetail(data.feed, data.episodes, data.conversions));
};

export const listConverted = async (request: Request) => {
  logRequest(request);
  const html = await renderConvertedManagementHtml("RSS regenerated from current files.");
  return htmlResponse(html);
};

const respondWithGarminState = (state: GarminState) => {
  const entries = listConvertedFiles();
  if (state.connected && state.files?.length) {
    const remoteNames = new Set(state.files.map((file) => file.name));
    const sightings = entries.filter((entry) => remoteNames.has(entry.filename));
    if (sightings.length) {
      recordGarminSightings(sightings.map((entry) => entry.filename), new Date().toISOString());
    }
  }
  return htmlResponse(renderGarminPanel(state, entries));
};

const garminViewFromRequest = (request: Request): GarminView =>
  new URL(request.url).searchParams.get("view") === "all" ? "all" : "podcasts";

const garminErrorState = (err: unknown): GarminState => ({
  connected: false,
  error: err instanceof Error ? err.message : String(err),
});

export const garminStatus = async (request: Request) => {
  logRequest(request);
  const view = garminViewFromRequest(request);
  try {
    return respondWithGarminState(await scanGarmin(view));
  } catch (err) {
    log("Garmin scan failed", { error: err instanceof Error ? err.message : String(err) });
    return respondWithGarminState(garminErrorState(err));
  }
};

export const garminSend = async (request: Request) => {
  logRequest(request);
  try {
    const form = await request.formData();
    const filenames = form.getAll("filename").filter(
      (value): value is string => typeof value === "string"
    );
    const state = await sendConvertedToGarmin(filenames, listConvertedFiles());
    return respondWithGarminState(state);
  } catch (err) {
    log("Garmin send failed", { error: err instanceof Error ? err.message : String(err) });
    return respondWithGarminState(garminErrorState(err));
  }
};

export const garminDelete = async (request: Request) => {
  logRequest(request);
  try {
    const form = await request.formData();
    const ids = form.getAll("object_id")
      .filter((value): value is string => typeof value === "string")
      .map(Number);
    const state = await deleteGarminFiles(ids);
    return respondWithGarminState(state);
  } catch (err) {
    log("Garmin delete failed", { error: err instanceof Error ? err.message : String(err) });
    return respondWithGarminState(garminErrorState(err));
  }
};

export const regeneratePodcastFeedHandler = async (request: Request) => {
  logRequest(request);
  const html = await renderConvertedManagementHtml("RSS regenerated.");
  return htmlResponse(html);
};

export const uploadPodcastFeedHandler = async (request: Request) => {
  logRequest(request);
  let status = regeneratePodcastFeedSafe("RSS regenerated before upload.");
  status = await uploadConvertedMedia(status);
  const html = await renderConvertedManagement(listConvertedFiles(), status);
  return htmlResponse(html);
};

export const retagConverted = async (request: Request) => {
  logRequest(request);
  const form = await request.formData();
  const rawFilename = form.get("filename");
  const filename = typeof rawFilename === "string" ? rawFilename : "";
  if (!filename) return htmlResponse("<tr><td colspan='3'>Missing filename</td></tr>", 400);
  if (filename.includes("/") || filename.includes("\\")) {
    return htmlResponse("<tr><td colspan='3'>Invalid filename</td></tr>", 400);
  }

  const parsed = parseConvertedFilename(filename);
  if (!parsed || !Number.isFinite(parsed.episodeId)) {
    return htmlResponse("<tr><td colspan='3'>Unmatched filename</td></tr>", 400);
  }

  const entry = listConvertedFiles().find((item) => item.filename === filename);
  if (!entry?.episodeId) {
    return htmlResponse("<tr><td colspan='3'>File not found</td></tr>", 404);
  }

  const details = selectEpisodeWithFeed.get(entry.episodeId) as
    | { episode_title: string | null; feed_title: string | null; published_at: string | null }
    | undefined;
  if (!details) {
    return htmlResponse("<tr><td colspan='3'>Missing episode data</td></tr>", 404);
  }

  const tags = {
    title: details.episode_title || undefined,
    artist: details.feed_title || undefined,
    album: details.feed_title || undefined,
    date: formatId3Date(details.published_at) || undefined,
    genre: "Podcast",
  };

  try {
    await writeId3Tags(entry.path, tags);
    regeneratePodcastFeedSafe("RSS regenerated after retag.");
    const updatedTags = await readId3Tags(entry.path);
    return htmlResponse(renderConvertedRow(entry, updatedTags, "Updated"));
  } catch (err) {
    console.error("Tag update failed", err);
    const currentTags = await readId3Tags(entry.path).catch(() => ({}));
    return htmlResponse(renderConvertedRow(entry, currentTags, "Failed to update"), 500);
  }
};

export const deleteConverted = async (request: Request) => {
  logRequest(request);
  const form = await request.formData();
  const rawFilename = form.get("filename");
  const filename = typeof rawFilename === "string" ? rawFilename : "";
  if (!filename) return htmlResponse("<tr><td colspan='3'>Missing filename</td></tr>", 400);
  if (filename.includes("/") || filename.includes("\\")) {
    return htmlResponse("<tr><td colspan='3'>Invalid filename</td></tr>", 400);
  }
  if (!filename.toLowerCase().endsWith(".mp3")) {
    return htmlResponse("<tr><td colspan='3'>Invalid file</td></tr>", 400);
  }

  const entry = listConvertedFiles().find((item) => item.filename === filename);
  if (!entry) {
    return htmlResponse("<tr><td colspan='3'>File not found</td></tr>", 404);
  }

  try {
    removeConvertedFile(entry);
    regeneratePodcastFeedSafe("RSS regenerated after delete.");
    return htmlResponse("<tr><td colspan='3'>Deleted</td></tr>");
  } catch (err) {
    console.error("Delete failed", err);
    return htmlResponse("<tr><td colspan='3'>Delete failed</td></tr>", 500);
  }
};

const removeConvertedFile = (entry: ConvertedEntry): boolean => {
  if (conversionsInProgress.has(entry.path) || retagsInProgress.has(entry.path)) {
    throw new Error("Audio processing in progress.");
  }
  try {
    unlinkSync(entry.path);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw err;
  }
};

export const deleteSelectedConverted = async (request: Request) => {
  logRequest(request);
  const form = await request.formData();
  const filenames = [...new Set(form.getAll("filename"))];
  if (!filenames.length) return htmlResponse("<p>Select at least one file.</p>", 400);
  if (!filenames.every((name): name is string =>
    typeof name === "string" && !name.includes("/") && !name.includes("\\") && isConvertedMp3(name)
  )) {
    return htmlResponse("<p>Invalid converted filename.</p>", 400);
  }

  const entries = new Map(listConvertedFiles().map((entry) => [entry.filename, entry]));
  let deleted = 0;
  let missing = 0;
  const failures: string[] = [];
  for (const filename of filenames) {
    const entry = entries.get(filename);
    try {
      if (entry && removeConvertedFile(entry)) deleted++;
      else missing++;
    } catch (err) {
      failures.push(filename);
      log("Converted file deletion failed", { filename, error: String(err) });
    }
  }

  const notice = [
    deleted === 1 ? "Deleted 1 file." : `Deleted ${deleted} files.`,
    missing ? `${missing} already missing.` : "",
    failures.length ? `Could not delete ${failures.join(", ")}.` : "",
  ].filter(Boolean).join(" ");
  const html = await renderConvertedManagementHtml("RSS regenerated from current files.", notice);
  return htmlResponse(html);
};

export const uploadCustomEpisode = async (request: Request) => {
  logRequest(request);
  const form = await request.formData();
  const uploaded = form.get("file");
  if (!(uploaded instanceof File) || uploaded.size === 0) {
    return htmlResponse("<p>Missing MP3 file</p>", 400);
  }
  if (uploaded.size > MAX_AUDIO_SIZE) {
    return htmlResponse(
      `<p>File too large (max ${Math.floor(MAX_AUDIO_SIZE / 1024 / 1024)} MB)</p>`,
      400
    );
  }
  const originalName = (uploaded.name || "").trim() || "custom.mp3";
  if (!originalName.toLowerCase().endsWith(".mp3")) {
    return htmlResponse("<p>Only .mp3 files are supported</p>", 400);
  }

  const rawTitle = form.get("title");
  const title =
    (typeof rawTitle === "string" ? rawTitle.trim() : "") ||
    originalName.replace(/\.mp3$/i, "").trim() ||
    "Custom episode";

  let publishedAt = new Date().toISOString();
  const rawDate = form.get("published_at");
  if (typeof rawDate === "string" && /^\d{4}-\d{2}-\d{2}$/.test(rawDate.trim())) {
    const parsed = new Date(`${rawDate.trim()}T00:00:00Z`);
    if (!Number.isNaN(parsed.getTime())) publishedAt = parsed.toISOString();
  }

  const speeds = form
    .getAll("speeds")
    .map((value) => (typeof value === "string" ? Number.parseFloat(value) : NaN))
    .filter((speed) => Number.isFinite(speed) && speed > 0);

  const feed = ensureCustomFeed();
  const guid = `custom-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  let episodeId: number | null = null;
  const createdPaths: string[] = [];

  try {
    const result = insertEpisode.run(
      feed.id,
      guid,
      title,
      "Uploaded directly to podrush.",
      `${CUSTOM_FEED_URL}/${guid}`,
      publishedAt,
      null
    );
    episodeId = Number(result.lastInsertRowid);
    const episode = selectEpisodeById.get(episodeId) as EpisodeRow | undefined;
    if (!episode) throw new Error("Failed to load new episode");

    const base = await buildFilenameBase(feed, episode);
    const originalPath = join(ORIGINAL_DIR, `${base}-orig.mp3`);
    await Bun.write(originalPath, await uploaded.arrayBuffer());
    createdPaths.push(originalPath);
    updateEpisodeLocalPath.run(originalPath, episodeId);

    const durationSecs = await probeAudioDurationSecs(originalPath);
    if (durationSecs !== null) {
      updateEpisodeDuration.run(durationSecs, episodeId);
      episode.duration_secs = durationSecs;
    }

    for (const speed of speeds) {
      const speedLabel = formatSpeedLabel(speed);
      const targetPath = join(CONVERTED_DIR, `${base}-${speedLabel}x.mp3`);
      const targetExisted = await Bun.file(targetPath).exists();
      const tags = {
        title: episode.title || undefined,
        artist: feed.title || undefined,
        album: feed.title || undefined,
        date: formatId3Date(episode.published_at) || undefined,
        genre: "Podcast",
      };
      await convertAudio(originalPath, targetPath, speed, tags);
      createdPaths.push(targetPath);
      if (targetExisted) await writeId3Tags(targetPath, tags);
    }
    regeneratePodcastFeedSafe("RSS regenerated after custom upload.");
  } catch (err) {
    console.error("Custom upload failed", err);
    if (episodeId !== null) deleteEpisode.run(episodeId);
    for (const path of createdPaths) {
      try {
        unlinkSync(path);
      } catch {
        // Ignore cleanup errors after failed upload.
      }
    }
    regeneratePodcastFeedSafe("RSS regenerated after failed custom upload.");
    return htmlResponse("<p>Upload failed</p>", 500);
  }

  log("Custom episode uploaded", { episodeId, title, speeds });
  const data = await getFeedDetail(feed.id);
  if (!data) return notFound();
  return htmlResponse(renderFeedDetail(data.feed, data.episodes, data.conversions));
};

export const convertEpisode = async (request: Request) => {
  logRequest(request);
  const episodeId = Number(getRouteParam(request, "id"));
  if (!Number.isFinite(episodeId)) return htmlResponse("<span>Invalid episode</span>", 400);

  const speedForm = await request.formData();
  const rawSpeed = speedForm.get("speed");
  const speed = Number.parseFloat(typeof rawSpeed === "string" ? rawSpeed : "1.5");
  if (!Number.isFinite(speed) || speed <= 0) {
    return htmlResponse("<span>Invalid speed</span>", 400);
  }

  const episode = selectEpisodeById.get(episodeId) as EpisodeRow | undefined;
  if (!episode) return notFound();
  const feed = selectFeedById.get(episode.feed_id) as FeedRow | undefined;
  if (!feed) return notFound();

  try {
    const originalPath = await ensureOriginalAudio(feed, episode);
    const base = await buildFilenameBase(feed, episode);
    const speedLabel = formatSpeedLabel(speed);
    const targetPath = join(CONVERTED_DIR, `${base}-${speedLabel}x.mp3`);
    const targetExisted = await Bun.file(targetPath).exists();
    const tags = {
      title: episode.title || undefined,
      artist: feed.title || undefined,
      album: feed.title || undefined,
      date: formatId3Date(episode.published_at) || undefined,
      genre: "Podcast",
    };
    await convertAudio(originalPath, targetPath, speed, tags);
    if (targetExisted) await writeId3Tags(targetPath, tags);
    regeneratePodcastFeedSafe("RSS regenerated after conversion.");
    const filename = targetPath.split(/[/\\\\]/).pop();
    const html = `<a class="contrast" href="/media/converted/${filename}" download>Download ${speedLabel}x</a>`;
    return htmlResponse(html);
  } catch (err) {
    console.error("Conversion failed", err);
    return htmlResponse("<span>Conversion failed</span>", 500);
  }
};

// ─── Static file serving ──────────────────────────────────
export const serveMediaFile = async (request: Request) => {
  logRequest(request);
  const { pathname } = new URL(request.url);
  const safePath = resolve("." + pathname);
  const mediaRoot = resolve(MEDIA_DIR);

  if (!safePath.startsWith(mediaRoot)) {
    return notFound();
  }

  const file = Bun.file(safePath);
  if (await file.exists()) {
    const contentType = pathname.endsWith(".mp3") ? "audio/mpeg" : "application/octet-stream";
    return new Response(file, { headers: { "Content-Type": contentType } });
  }
  return notFound();
};

const contentTypeForPath = (pathname: string): string => {
  if (pathname.endsWith(".css")) return "text/css; charset=utf-8";
  if (pathname.endsWith(".js")) return "application/javascript; charset=utf-8";
  if (pathname.endsWith(".svg")) return "image/svg+xml";
  if (pathname.endsWith(".png")) return "image/png";
  if (pathname.endsWith(".jpg") || pathname.endsWith(".jpeg")) return "image/jpeg";
  if (pathname.endsWith(".webp")) return "image/webp";
  if (pathname.endsWith(".ico")) return "image/x-icon";
  if (pathname.endsWith(".json")) return "application/json; charset=utf-8";
  return "application/octet-stream";
};

export const serveStaticFile = async (request: Request) => {
  logRequest(request);
  const { pathname } = new URL(request.url);
  const safePath = resolve("." + pathname);
  const staticRoot = resolve("./static");
  if (safePath !== staticRoot && !safePath.startsWith(staticRoot + "/")) {
    return notFound();
  }

  const file = Bun.file(safePath);
  if (!(await file.exists())) return notFound();
  return new Response(file, {
    headers: { "Content-Type": contentTypeForPath(pathname.toLowerCase()) },
  });
};

export const serveFavicon = async (request: Request) => {
  logRequest(request);
  const file = Bun.file("./static/favicon.ico");
  if (await file.exists()) {
    return new Response(file, { headers: { "Content-Type": "image/x-icon" } });
  }
  return notFound();
};

export const fallbackNotFound = (request: Request) => {
  logRequest(request);
  return notFound();
};
