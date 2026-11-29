"use strict";

// GHSA-p634-w6r4-rjp2: a crafted archive can declare the same entry name twice.
// adm-zip kept every entry in its entry list but only the last one in its
// name->entry table, so getEntry() (table) and extractAllTo() (list) resolved one
// name to different content: an application validating an entry through
// getEntry() before extracting could approve one file while another one landed
// on disk. Archives with duplicate entry names are now rejected when read.

const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const rimraf = require("rimraf");
const Zip = require("../../adm-zip");

const DUPLICATE = /Duplicate entry name/;

// Builds an archive holding two entries that are both named "b.txt": the first
// one contains "FIRST", the second one "SECOND" (same layout as the advisory PoC).
function duplicateNameArchive() {
    const zip = new Zip();
    zip.addFile("a.txt", Buffer.from("FIRST"));
    zip.addFile("b.txt", Buffer.from("SECOND"));
    const buf = zip.toBuffer();

    // rename "a.txt" to "b.txt" in both its local and its central header
    const from = Buffer.from("a.txt");
    const to = Buffer.from("b.txt");
    let renamed = 0;
    for (let i = buf.indexOf(from); i !== -1; i = buf.indexOf(from, i + from.length)) {
        to.copy(buf, i);
        renamed++;
    }
    assert.strictEqual(renamed, 2, "fixture: expected the name in one local and one central header");
    return buf;
}

describe("ADM-ZIP - duplicate entry names (GHSA-p634-w6r4-rjp2)", () => {
    let destination;

    beforeEach(() => {
        destination = fs.mkdtempSync(path.join(os.tmpdir(), "adm-zip-duplicate-"));
    });

    afterEach(() => {
        rimraf.sync(destination);
    });

    it("rejects the archive as soon as its entries are read", () => {
        const buf = duplicateNameArchive();
        assert.throws(() => new Zip(buf).getEntries(), DUPLICATE);
        assert.throws(() => new Zip(buf, { noSort: true }).getEntries(), DUPLICATE);
        assert.throws(() => new Zip(buf).getEntry("b.txt"), DUPLICATE);
        assert.throws(() => new Zip(buf).readFile("b.txt"), DUPLICATE);
        assert.throws(() => new Zip(buf, { readEntries: true }), DUPLICATE);
    });

    it("does not let getEntry() approve one entry while extractAllTo() writes another", () => {
        const zip = new Zip(duplicateNameArchive(), { noSort: true });

        // check-then-use: validate the entry by name, then extract the whole archive
        assert.throws(() => {
            const approved = zip.getEntry("b.txt");
            if (!approved || approved.getData().toString() !== "SECOND") {
                throw new Error("validation rejected the archive");
            }
            zip.extractAllTo(destination);
        }, DUPLICATE);

        assert.strictEqual(fs.existsSync(path.join(destination, "b.txt")), false);
    });

    it("rejects the archive in extractAllTo()", () => {
        assert.throws(() => new Zip(duplicateNameArchive()).extractAllTo(destination), DUPLICATE);
        assert.strictEqual(fs.existsSync(path.join(destination, "b.txt")), false);
    });

    it("rejects the archive in extractAllToAsync()", () => {
        return assert.rejects(new Zip(duplicateNameArchive()).extractAllToAsync(destination), DUPLICATE).then(() => {
            assert.strictEqual(fs.existsSync(path.join(destination, "b.txt")), false);
        });
    });

    it("still reads archives whose distinct names match Object.prototype keys", () => {
        const names = ["toString", "hasOwnProperty", "valueOf", "a.txt"];
        const zip = new Zip();
        names.forEach((name) => zip.addFile(name, Buffer.from(name)));

        const reopened = new Zip(zip.toBuffer());
        assert.deepStrictEqual(
            reopened
                .getEntries()
                .map((e) => e.entryName)
                .sort(),
            names.slice().sort()
        );
        names.forEach((name) => assert.strictEqual(reopened.readFile(name).toString(), name));
    });
});
