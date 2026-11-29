"use strict";

const { expect } = require("chai");
const zlib = require("zlib");
const Zip = require("../adm-zip");
const Utils = require("../util");

// Regression test for CVE-2026-39244:
// adm-zip allocated the entry output buffer from the attacker-declared
// uncompressed size (central-directory / local-header size field) before any
// validation. A tiny crafted archive could declare a ~4 GB size and force a
// matching Buffer.alloc, OOM-killing the process. The allocation must be bound
// by the data actually present in the archive, not by the declared size.

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single-entry zip that declares `declaredSize` uncompressed bytes while
// only carrying `content` bytes of (crc-invalid) payload.
// crc defaults to 0, deliberately wrong: alloc used to happen before the crc check
function craftBomb(declaredSize, method, content, crc = 0) {
    const name = Buffer.from("a");
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        content
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

describe("decompression bomb (declared size) - CVE-2026-39244", () => {
    const DECLARED = 3 * 1024 * 1024 * 1024; // ~3 GB, far above any plausible RSS budget

    it("does not allocate the declared size for a STORED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 0 /* STORED */, Buffer.from("A")));
        const before = process.memoryUsage().rss;
        // invalid crc -> must throw, but crucially without committing gigabytes
        expect(() => zip.getEntries()[0].getData()).to.throw(/CRC32/);
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("does not allocate the declared size for a DEFLATED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 8 /* DEFLATED */, Buffer.from([0x00])));
        const before = process.memoryUsage().rss;
        // bogus deflate stream / crc -> must throw without a huge eager allocation
        expect(() => zip.getEntries()[0].getData()).to.throw();
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("still reads a legitimate STORED entry", () => {
        const zip = new Zip();
        zip.addFile("s.bin", Buffer.from([1, 2, 3, 4, 5]));
        const round = new Zip(zip.toBuffer());
        expect([...round.readFile("s.bin")]).to.eql([1, 2, 3, 4, 5]);
    });

    it("still reads a legitimate DEFLATED entry", () => {
        const zip = new Zip();
        const payload = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", payload);
        const round = new Zip(zip.toBuffer());
        expect(round.readFile("d.txt").equals(payload)).to.equal(true);
    });

    // RSS alone misses the eager allocation where the OS backs a zero-filled
    // buffer lazily, so these also fail any Buffer allocation sized from the
    // declared header value while the entry is being read.
    const ALLOC_LIMIT = 64 * 1024 * 1024;

    function withAllocationLimit(fn) {
        const alloc = Buffer.alloc;
        const allocUnsafe = Buffer.allocUnsafe;
        const guard = (real) =>
            function (size) {
                if (size > ALLOC_LIMIT) throw new Error(`unbounded allocation of ${size} bytes`);
                return real.apply(Buffer, arguments);
            };
        Buffer.alloc = guard(alloc);
        Buffer.allocUnsafe = guard(allocUnsafe);
        try {
            return fn();
        } finally {
            Buffer.alloc = alloc;
            Buffer.allocUnsafe = allocUnsafe;
        }
    }

    it("does not size the STORED output buffer from the declared size (readFile)", () => {
        const zip = new Zip(craftBomb(DECLARED, 0 /* STORED */, Buffer.from("A")));
        expect(() => withAllocationLimit(() => zip.readFile("a"))).to.throw(/CRC32/);
    });

    it("does not size the DEFLATED output buffer from the declared size (getData)", () => {
        // a valid deflate stream, so the read gets past inflating to the crc check
        const zip = new Zip(craftBomb(DECLARED, 8 /* DEFLATED */, zlib.deflateRawSync(Buffer.from("A"))));
        expect(() => withAllocationLimit(() => zip.getEntries()[0].getData())).to.throw(/CRC32/);
    });

    it("does not size the DEFLATED output buffer from the declared size (getDataAsync)", (done) => {
        const zip = new Zip(craftBomb(DECLARED, 8 /* DEFLATED */, zlib.deflateRawSync(Buffer.from("A"))));
        withAllocationLimit(() =>
            zip.getEntries()[0].getDataAsync((data, err) => {
                try {
                    expect(err).to.be.an("error");
                    expect(err.message).to.match(/CRC32/);
                    expect(data.length).to.equal(1);
                    done();
                } catch (e) {
                    done(e);
                }
            })
        );
    });
});

// Regression test for GHSA-c6fg-446q-cg94:
// getDataAsync() inflates through zlib.createInflateRaw(), and the streaming API
// ignores maxOutputLength. An entry whose deflate stream expands far past its
// declared uncompressed size was therefore decompressed without limit on the
// async path, while the synchronous getData() path is capped at the declared size.
describe("getDataAsync output cap (declared size) - GHSA-c6fg-446q-cg94", () => {
    const DECLARED = 1024;
    // 32 MB of zeros deflate to ~32 KB; the crc matches the real payload, so only
    // the declared-size cap can reject the entry
    const payload = Buffer.alloc(32 * 1024 * 1024);
    const bomb = craftBomb(DECLARED, 8 /* DEFLATED */, zlib.deflateRawSync(payload), Utils.crc32(payload));

    function expectCapped(done) {
        return (data, err) => {
            try {
                expect(err, "an entry inflating past its declared size must fail").to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(data.length, "the oversized output must not be returned").to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        };
    }

    it("getDataAsync stops inflating once the declared size is exceeded", (done) => {
        const zip = new Zip(bomb);
        zip.getEntries()[0].getDataAsync(expectCapped(done));
    });

    it("readFileAsync stops inflating once the declared size is exceeded", (done) => {
        const zip = new Zip(bomb);
        zip.readFileAsync("a", expectCapped(done));
    });

    it("getDataAsync still reads a legitimate multi-chunk DEFLATED entry", (done) => {
        const zip = new Zip();
        // larger than zlib's 16 KB chunk, so the output arrives in several parts
        // and the total lands exactly on the declared size
        const data = Buffer.from("hello world ".repeat(20000));
        zip.addFile("d.txt", data);
        const round = new Zip(zip.toBuffer());
        round.getEntry("d.txt").getDataAsync((result, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(result.equals(data)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});
