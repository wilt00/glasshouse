/**
 * test/test-airplaypatch.js - AirPlay and HomeKit kept working with LG's
 * general-terms agreement withdrawn, by a byte patch of /usr/sbin/airplay
 * bind-mounted over LG's (lib/airplaypatch.js)
 *
 * A listed build is the SHA-256 of LG's binary with every changed place put
 * back. The real binary is LG's and 2 MB, so these build on a small fixture
 * injected through init: its own bytes, its own one-byte edit, its own hash.
 * The bind mount is simulated by an injected exec that copies the written copy
 * over the fixture on `mount` and restores LG's bytes on `umount`, so a read
 * after a change sees what the hub would serve.
 *
 * Strict ES5: runs on node 0.12.
 */
var assert = require('assert');
var fs = require('fs');
var os = require('os');
var path = require('path');
var crypto = require('crypto');
var ap = require('../server/lib/airplaypatch');

console.log('Running test-airplaypatch.js ...');

var AT = 0x10;
var WAS = '2846';
var NOW = '0120';

var dir = path.join(os.tmpdir(), 'airplaypatch-' + process.pid);
var procDir = path.join(dir, 'proc');
fs.mkdirSync(dir);
fs.mkdirSync(procDir);

var lg = crypto.randomBytes(64);
require('../server/lib/util').toBuffer(WAS, 'hex').copy(lg, AT);
var KEY = crypto.createHash('sha256').update(lg).digest('hex');
var patched = Buffer.concat([lg]);
require('../server/lib/util').toBuffer(NOW, 'hex').copy(patched, AT);

var binary = path.join(dir, 'airplay');
var calls, mountCount;

function writeBinary(buf) { fs.writeFileSync(binary, buf); }

function exec(cmd, args, opts, cb) {
  calls.push(cmd + ' ' + args.join(' '));
  if (cmd === 'mount') { fs.writeFileSync(binary, fs.readFileSync(args[1])); mountCount = 1; }
  else if (cmd === 'umount') { fs.writeFileSync(binary, lg); mountCount = 0; }
  cb(null);
}

function builds(tv) {
  var b = {};
  b[KEY] = { tv: tv || 'TEST build', sets: { eula: [{ at: AT, was: WAS, now: NOW }] } };
  return b;
}

function boot(opts) {
  opts = opts || {};
  calls = [];
  if (mountCount === undefined) mountCount = 0;
  ap.init({
    binary: binary,
    builds: opts.builds || builds(),
    stateDir: dir,
    exec: exec,
    mounts: function () { return mountCount; },
    procDir: procDir
  });
}

function setEnabled(on) { var out; ap.setEnabled(on, function (r) { out = r; }); return out; }
function apply(on) { var out; ap.apply({ eula: on }, function (r) { out = r; }); return out; }
function start() { var out; ap.start(function (ok) { out = ok; }); return out; }
function bytesAt() { return fs.readFileSync(binary).slice(AT, AT + 2).toString('hex'); }

// 1. A listed build is recognised, off until switched on, and the owner's
// choice starts unset.
writeBinary(lg);
mountCount = 0;
boot();
assert.strictEqual(ap.status().supported, true, 'LG\u2019s binary is the listed build');
assert.strictEqual(ap.status().applied, false, 'the change is off to begin with');
assert.strictEqual(ap.enabled(), false, 'no choice kept yet');
assert.strictEqual(bytesAt(), WAS, 'LG\u2019s bytes are in place');
console.log('  \u2713 the binary is recognised and starts unchanged');

// 2. Switched on: the copy is mounted and the service stopped once, the choice
// is kept, and the change reads back on.
var on = setEnabled(true);
assert.ok(on.ok, 'switched on');
assert.deepEqual(calls, ['mount --bind ' + path.join(dir, fs.readdirSync(dir).filter(function (f) { return f.indexOf('airplaypatch-') === 0; })[0]) + ' ' + binary], 'one mount, nothing unmounted when none was up');
assert.strictEqual(ap.status().applied, true, 'the change reads back on');
assert.strictEqual(ap.enabled(), true, 'the choice is kept');
assert.strictEqual(bytesAt(), NOW, 'getEulaStatus is forced to return 1');
console.log('  \u2713 switched on: mounted, kept, and reading back on');

// 3. Already on, a server-only restart (the mount still up) changes nothing.
boot();
assert.strictEqual(ap.needsApply({ eula: true }), false, 'nothing to do when already on');
assert.ok(start(), 'start reports ok');
assert.deepEqual(calls, [], 'no mount or unmount while the change is already up');
console.log('  \u2713 already on: a server restart leaves the mount alone');

// 4. A TV restart drops the mount; start() puts the kept change back.
writeBinary(lg);
mountCount = 0;
boot();
assert.strictEqual(ap.status().applied, false, 'as after a reboot: LG\u2019s binary, no mount');
assert.ok(start(), 'start reapplies the kept choice');
assert.strictEqual(ap.status().applied, true, 'the change is back');
assert.strictEqual(bytesAt(), NOW);
console.log('  \u2713 after a reboot start() reapplies the kept change');

// 5. Switched off: the copy is unmounted, the service stopped, LG's binary
// back, and the choice kept off.
calls = [];
var off = setEnabled(false);
assert.ok(off.ok, 'switched off');
assert.strictEqual(calls[0], 'umount -l ' + fs.realpathSync(binary), 'the copy is unmounted');
assert.strictEqual(ap.status().applied, false, 'LG\u2019s binary is back');
assert.strictEqual(ap.enabled(), false, 'the choice is kept off');
assert.strictEqual(bytesAt(), WAS);
console.log('  \u2713 switched off: unmounted and back to LG\u2019s binary');

// 6. A binary that is not a listed build is reported, not written for; the
// choice is still kept so a later start on a build this comes to know puts it
// on.
writeBinary(crypto.randomBytes(64));
mountCount = 0;
boot();
assert.strictEqual(ap.status().supported, false, 'an unknown binary is not supported');
assert.strictEqual(ap.needsApply({ eula: true }), false);
var un = apply(true);
assert.strictEqual(un.ok, false);
assert.strictEqual(un.error, 'unsupported', 'reported, not written for');
assert.deepEqual(calls, [], 'an unknown binary is left alone');
var keptOn = setEnabled(true);
assert.strictEqual(keptOn.ok, false);
assert.strictEqual(ap.enabled(), true, 'the choice is kept even where it cannot be applied');
console.log('  \u2713 an unknown build is reported and left alone, the choice still kept');

// 7. A build changed somewhere else is not the listed build: its SHA with the
// known place put back no longer matches.
var tampered = Buffer.concat([lg]);
tampered[0] = tampered[0] ^ 0xff;
writeBinary(tampered);
mountCount = 0;
boot();
assert.strictEqual(ap.status().supported, false, 'a change outside the known place refuses the build');
console.log('  \u2713 a binary changed elsewhere is refused');

try { fs.readdirSync(dir).forEach(function (f) { fs.unlinkSync(path.join(dir, f)); }); } catch (e) {}
try { fs.rmdirSync(procDir); fs.rmdirSync(dir); } catch (e) {}
console.log('test-airplaypatch.js: all passed');
