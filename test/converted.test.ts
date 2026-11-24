import { expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

test("batch deletion validates the selection and refreshes RSS from the remaining files", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "podrush-converted-test-"));
  const script = `
    import { strict as assert } from "node:assert";
    import { deleteSelectedConverted } from ${JSON.stringify(import.meta.resolve("../handlers.ts"))};
    import { CONVERTED_DIR, conversionsInProgress, insertEpisode } from ${JSON.stringify(import.meta.resolve("../lib.ts"))};
    import { ensureCustomFeed } from ${JSON.stringify(import.meta.resolve("../feedService.ts"))};
    import { join } from "node:path";

    const { id: feedId } = ensureCustomFeed();
    const id = insertEpisode.run(feedId, "test", "Test episode", null, "test", "2026-06-01", 120).lastInsertRowid;
    const selected = ["1.1", "1.25"].map(speed => \`test-id\${id}-\${speed}x.mp3\`);
    const busy = \`test-id\${id}-1.5x.mp3\`;
    const retained = \`test-id\${id}-2x.mp3\`;
    const media = filename => Bun.file(join(CONVERTED_DIR, filename));
    const remove = filenames => {
      const form = new FormData();
      for (const filename of filenames) form.append("filename", filename);
      return deleteSelectedConverted(new Request("http://localhost/api/converted/delete-selected", {
        method: "POST", body: form,
      }));
    };

    for (const filename of [...selected, busy, retained]) {
      await Bun.write(media(filename), "fixture");
    }
    const invalid = await remove([selected[0], "../outside.mp3"]);
    assert.equal(invalid.status, 400);
    assert.ok(await media(selected[0]).exists());

    conversionsInProgress.add(join(CONVERTED_DIR, busy));
    const result = await remove([...selected, selected[0], busy, "missing.mp3"]);
    assert.equal(result.status, 200);
    assert.match(await result.text(), /Deleted 2 files. 1 already missing. Could not delete/);
    for (const filename of selected) assert.ok(!await media(filename).exists());
    for (const filename of [busy, retained]) assert.ok(await media(filename).exists());
    const rss = await media("podrush-feed.xml").text();
    for (const filename of selected) assert.ok(!rss.includes(filename));
    for (const filename of [busy, retained]) assert.ok(rss.includes(filename));
  `;

  try {
    const proc = Bun.spawn([process.execPath, "--eval", script], {
      cwd,
      env: { ...process.env, PODRUSH_DB_PATH: ":memory:", PODRUSH_FEED_FILENAME: "podrush-feed.xml" },
      stderr: "pipe",
      stdout: "ignore",
    });
    const [exitCode, stderr] = await Promise.all([proc.exited, new Response(proc.stderr).text()]);
    expect(exitCode, stderr).toBe(0);
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});
