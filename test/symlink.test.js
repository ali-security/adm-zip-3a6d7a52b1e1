"use strict";

// CVE-2026-76845 (GHSA-vwc7-r8mq-g2x9): extraction followed a symlink that
// already existed inside the destination folder. sanitize() only proves that
// the textual path of an entry stays under the target folder; it cannot see
// that a path component on disk is a symlink pointing somewhere else, so
// open()/mkdir() followed it and an archive could create or overwrite files
// outside the target folder. Extraction now refuses to write through such a
// symlink.

const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");

const IN_THE_WAY = /There is a file in the way/;

// Creates a symlink, or returns false when the platform/user is not allowed to
// (e.g. file symlinks on Windows without the SeCreateSymbolicLink privilege).
// Directory links use a junction on Windows, which needs no privilege; the
// type argument is ignored everywhere else.
function link(target, linkPath, type) {
    try {
        fs.symlinkSync(target, linkPath, type);
        return true;
    } catch (e) {
        if (["EPERM", "EACCES", "ENOSYS", "EOPNOTSUPP", "ENOTSUP"].indexOf(e.code) !== -1) return false;
        throw e;
    }
}

function archive(entries) {
    const zip = new Zip();
    for (const name of Object.keys(entries)) {
        zip.addFile(name, Buffer.from(entries[name]));
    }
    return new Zip(zip.toBuffer());
}

describe("ADM-ZIP - extraction through a symlink inside the target (CVE-2026-76845)", () => {
    let base;
    let destination;
    let outside;

    beforeEach(() => {
        base = fs.mkdtempSync(path.join(os.tmpdir(), "adm-zip-symlink-"));
        destination = path.join(base, "destination");
        outside = path.join(base, "outside");
        fs.mkdirSync(destination);
        fs.mkdirSync(outside);
    });

    afterEach(() => {
        rimraf.sync(base);
    });

    // destination/link -> outside
    function linkDirectory(ctx) {
        if (!link(outside, path.join(destination, "link"), "junction")) ctx.skip();
    }

    describe("extractAllTo", () => {
        it("does not write a file through a symlinked directory", function () {
            linkDirectory(this);
            const zip = archive({ "link/evil.txt": "pwned" });

            assert.throws(() => zip.extractAllTo(destination, true), IN_THE_WAY);
            assert.strictEqual(fs.existsSync(path.join(outside, "evil.txt")), false);
        });

        it("does not create a directory through a symlinked directory", function () {
            linkDirectory(this);
            const zip = archive({ "link/sub/": "" });

            assert.throws(() => zip.extractAllTo(destination, true), IN_THE_WAY);
            assert.strictEqual(fs.existsSync(path.join(outside, "sub")), false);
        });

        it("does not overwrite a file outside the target through a symlinked file", function () {
            const secret = path.join(outside, "secret.txt");
            fs.writeFileSync(secret, "original");
            if (!link(secret, path.join(destination, "secret.txt"), "file")) this.skip();
            const zip = archive({ "secret.txt": "pwned" });

            assert.throws(() => zip.extractAllTo(destination, true), IN_THE_WAY);
            assert.strictEqual(fs.readFileSync(secret, "utf8"), "original");
        });

        it("does not create a file outside the target through a dangling symlink", function () {
            const created = path.join(outside, "created.txt");
            if (!link(created, path.join(destination, "created.txt"), "file")) this.skip();
            const zip = archive({ "created.txt": "pwned" });

            assert.throws(() => zip.extractAllTo(destination, false), IN_THE_WAY);
            assert.strictEqual(fs.existsSync(created), false);
        });

        it("still extracts when the target folder itself is reached through a symlink", function () {
            const linkedRoot = path.join(base, "linked-root");
            if (!link(destination, linkedRoot, "junction")) this.skip();
            fs.mkdirSync(path.join(destination, "existing"));
            fs.writeFileSync(path.join(destination, "existing", "file.txt"), "old");
            const zip = archive({ "existing/file.txt": "new", "a/b/c.txt": "abc" });

            zip.extractAllTo(linkedRoot, true);
            assert.strictEqual(fs.readFileSync(path.join(destination, "existing", "file.txt"), "utf8"), "new");
            assert.strictEqual(fs.readFileSync(path.join(destination, "a", "b", "c.txt"), "utf8"), "abc");
        });
    });

    describe("extractEntryTo", () => {
        it("does not write a file entry through a symlinked directory", function () {
            linkDirectory(this);
            const zip = archive({ "link/evil.txt": "pwned" });

            assert.throws(() => zip.extractEntryTo("link/evil.txt", destination, true, true), IN_THE_WAY);
            assert.strictEqual(fs.existsSync(path.join(outside, "evil.txt")), false);
        });

        it("does not write a file entry through a symlinked directory given as outFileName", function () {
            linkDirectory(this);
            const zip = archive({ "a.txt": "pwned" });

            assert.throws(() => zip.extractEntryTo("a.txt", destination, false, true, false, path.join("link", "evil.txt")), IN_THE_WAY);
            assert.strictEqual(fs.existsSync(path.join(outside, "evil.txt")), false);
        });

        it("does not write the children of a directory entry through a symlinked directory", function () {
            linkDirectory(this);
            const zip = archive({ "link/": "", "link/evil.txt": "pwned" });

            assert.throws(() => zip.extractEntryTo("link/", destination, true, true), IN_THE_WAY);
            assert.strictEqual(fs.existsSync(path.join(outside, "evil.txt")), false);
        });

        it("still extracts a regular entry", () => {
            const zip = archive({ "a/b.txt": "ab" });

            assert.strictEqual(zip.extractEntryTo("a/b.txt", destination, true, true), true);
            assert.strictEqual(fs.readFileSync(path.join(destination, "a", "b.txt"), "utf8"), "ab");
        });
    });

    describe("extractAllToAsync", () => {
        it("does not write a file through a symlinked directory", function () {
            linkDirectory(this);
            const zip = archive({ "link/evil.txt": "pwned" });

            return zip.extractAllToAsync(destination, true).then(
                () => assert.fail("extraction through a symlink should have been rejected"),
                (err) => {
                    assert.ok(IN_THE_WAY.test(err.message), err.message);
                    assert.strictEqual(fs.existsSync(path.join(outside, "evil.txt")), false);
                }
            );
        });

        it("does not create a directory through a symlinked directory", function () {
            linkDirectory(this);
            const zip = archive({ "link/sub/": "" });

            return zip.extractAllToAsync(destination, true).then(
                () => assert.fail("extraction through a symlink should have been rejected"),
                (err) => {
                    assert.ok(/Unable to create folder/.test(err.message), err.message);
                    assert.strictEqual(fs.existsSync(path.join(outside, "sub")), false);
                }
            );
        });

        it("does not overwrite a file outside the target through a symlinked file", function () {
            const secret = path.join(outside, "secret.txt");
            fs.writeFileSync(secret, "original");
            if (!link(secret, path.join(destination, "secret.txt"), "file")) this.skip();
            const zip = archive({ "secret.txt": "pwned" });

            return zip.extractAllToAsync(destination, true).then(
                () => assert.fail("extraction through a symlink should have been rejected"),
                (err) => {
                    assert.ok(IN_THE_WAY.test(err.message), err.message);
                    assert.strictEqual(fs.readFileSync(secret, "utf8"), "original");
                }
            );
        });

        it("still extracts a regular archive", () => {
            const zip = archive({ "a/b.txt": "ab", "c.txt": "c" });

            return zip.extractAllToAsync(destination, true).then(() => {
                assert.strictEqual(fs.readFileSync(path.join(destination, "a", "b.txt"), "utf8"), "ab");
                assert.strictEqual(fs.readFileSync(path.join(destination, "c.txt"), "utf8"), "c");
            });
        });
    });
});
