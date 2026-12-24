/*
 * lib/airplaypatch.js - AirPlay and HomeKit with LG's general-terms agreement
 * left withdrawn
 *
 * The AirPlay service (/usr/sbin/airplay) refuses to show its AirPlay or
 * HomeKit page, to accept an incoming connection (receiveConnectionRequest),
 * or to run its MFi key check until webos_luna_info_getEulaStatus returns
 * true, which it does only while eulaStatus.generalTermsAllowed is set.
 * Glasshouse holds that flag off (lib/privacy.js) and the firmware rebuilds it
 * from LG's agreement documents at boot (docs/IMPLEMENTATION.md), so on a TV
 * with the general terms withdrawn AirPlay never connects: a phone sees the TV
 * and then shows "unable to connect".
 *
 * getEulaStatus reads one cached byte and returns it. Its four callers all
 * gate AirPlay or HomeKit working, none of LG's telemetry. The byte it returns
 * is forced to 1, so the service runs as if the general terms were accepted
 * without any eulaStatus flag being set: the agreement stays withdrawn and no
 * data-collection consent (ACR, ads, voice, log upload) is touched, each of
 * those being another service reading its own flag from the settings database,
 * which this does not write.
 *
 * Nothing of LG's is shipped: the binary on the TV is read, found to be a
 * build listed here by its SHA-256 with the change put back, changed in memory
 * and written beside Glasshouse's own files. The copy is bind mounted over
 * LG's, which stays as it is on the read-only rootfs, and the service is
 * stopped so the hub starts it again on the copy at the next request. Taking
 * the change off unmounts the copy and stops the service for LG's own binary
 * again. A restart of the TV puts LG's binary back until the next start of
 * Glasshouse. A build not listed here, or one changed anywhere else, is left
 * alone.
 *
 * Strict ES5: runs on node 0.12.
 */
var fs = require('fs');
var path = require('path');
var crypto = require('crypto');
var execFile = require('./children').execFile;
var util = require('./util');

var COPY_PREFIX = 'airplaypatch-';
var STATE_FILE = 'airplay-patch.json';
var EXEC_MS = 30000;
// The binary serves luna requests on demand: stopped, the hub starts it again,
// so this is how long each stopped process is given to go before giving up.
var STOP_WAIT_MS = 4000;
var STOP_POLL_MS = 200;

/*
 * The builds known to take the change, by the SHA-256 of LG's binary. An edit
 * is the bytes at a file offset as LG has them (was) and as they become (now),
 * both in hex. A binary is a build when it hashes to the key with every place
 * changed put back, so a change anywhere else refuses it.
 */
var BINARY = {
  file: '/usr/sbin/airplay',
  builds: {
    'acd8b7876e9201a5629a8b51a81f1cbae405372744aba54de57569397ad25b0e': {
      tv: 'OLED48A2PUA, webOS 7.2.0, airplay 377.30.02 (firmware 03.21.20) (#2719)',
      sets: {
        // webos_luna_info_getEulaStatus returns the cached eulaStatus byte in
        // r5: its last instruction, "mov r0,r5", becomes "movs r0,#1", so it
        // returns 1 with the mutex it took still released.
        eula: [
          { at: 0xf998a, was: '2846', now: '0120' }
        ]
      }
    }
  }
};

var file = BINARY.file;
var builds = BINARY.builds;
var stateDir = '/var/lib/tvweb';
var execFn = execFile;
var mountInfoFile = '/proc/self/mountinfo';
var mountsFn = null;
var procDir = '/proc';
var killFn = null;
var cached = null;
var copyNumber = 0;

function init(opts) {
  opts = opts || {};
  file = opts.binary || BINARY.file;
  builds = opts.builds || BINARY.builds;
  if (opts.stateDir) stateDir = opts.stateDir;
  execFn = opts.exec || execFile;
  mountInfoFile = opts.mountInfo || '/proc/self/mountinfo';
  mountsFn = opts.mounts || null;
  procDir = opts.procDir || '/proc';
  killFn = opts.kill || null;
  cached = null;
}
init();

function sha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }

function hex(buf, at, length) { return buf.slice(at, at + length).toString('hex'); }

function copyOf(buf) {
  var copy = util.allocBuffer(buf.length);
  buf.copy(copy);
  return copy;
}

function put(buf, at, hexText) { util.toBuffer(hexText, 'hex').copy(buf, at); }

// Whether a binary has all of a set's changes (true), none (false), or some or other bytes (null).
function setState(buf, edits) {
  var on = 0, off = 0;
  edits.forEach(function (e) {
    var current = hex(buf, e.at, e.was.length / 2);
    if (current === e.now) on++;
    else if (current === e.was) off++;
  });
  if (on === edits.length) return true;
  if (off === edits.length) return false;
  return null;
}

// Whether every place a build changes is inside the binary: a shorter one is another build, and node 0.10 refuses a copy past its end.
function reaches(buf, build) {
  var ends = [];
  Object.keys(build.sets).forEach(function (name) {
    build.sets[name].forEach(function (e) { ends.push(e.at + e.was.length / 2); });
  });
  return Math.max.apply(null, ends) <= buf.length;
}

/*
 * The build a binary is, with what it has changed, or null: its changed places
 * put back must hash to a listed build.
 */
function buildOf(buf) {
  for (var id in builds) {
    if (!builds.hasOwnProperty(id)) continue;
    var build = builds[id];
    if (!reaches(buf, build)) continue;
    var plain = copyOf(buf);
    Object.keys(build.sets).forEach(function (set) {
      build.sets[set].forEach(function (e) { put(plain, e.at, e.was); });
    });
    if (sha256(plain) !== id) continue;
    var on = {}, bad = false;
    Object.keys(build.sets).forEach(function (set) {
      on[set] = setState(buf, build.sets[set]);
      if (on[set] === null) bad = true;
    });
    return bad ? null : { id: id, build: build, on: on };
  }
  return null;
}

// The binary as it is on the TV, with its build, or null.
function read() {
  var buf;
  try { buf = fs.readFileSync(file); } catch (e) { return null; }
  var found = buildOf(buf);
  return found ? { buf: buf, found: found } : null;
}

/*
 * What this TV's AirPlay binary is: { supported, applied, tv }. supported says
 * the binary is a listed build, applied that the change is on. Read once, then
 * again after a change.
 */
function status() {
  if (cached) return cached;
  var r = read();
  cached = { supported: !!r, applied: !!(r && r.found.on.eula), tv: r ? r.found.build.tv : '' };
  return cached;
}

function run(fileToRun, args, cb) {
  execFn(fileToRun, args, { timeout: EXEC_MS }, function (err) { cb(err || null); });
}

// The binary is a link to the file /proc names.
function realPath(aFile) { try { return fs.realpathSync(aFile); } catch (e) { return aFile; } }

/*
 * The mounts made from copies of ours, { name, target }, a copy removed from
 * the disk still counting (mountinfo's root then ends in "//deleted"). A mount
 * over a mount whose file is gone fails with ENOENT, and a copy still mounted
 * is never removed.
 */
function mountedCopies() {
  var text = '';
  try { text = fs.readFileSync(mountInfoFile, 'utf8'); } catch (e) { return []; }
  var out = [];
  text.split('\n').forEach(function (line) {
    var f = line.split(' ');
    if (f.length < 5) return;
    var name = path.basename(f[3].replace(/\/\/deleted$/, ''));
    if (name.indexOf(COPY_PREFIX) === 0) out.push({ name: name, target: f[4] });
  });
  return out;
}

// How many of our mounts sit on the binary (a test passes its own count).
function mountsOn(aFile) {
  if (mountsFn) return mountsFn(aFile);
  var target = realPath(aFile);
  return mountedCopies().filter(function (m) { return m.target === target; }).length;
}

/*
 * Every copy mounted over the binary taken off, so they do not pile up one on
 * another and a dead one does not block the next. Lazily: a process started
 * before still has the copy open until it is stopped. cb(err).
 */
function unmountAll(cb) {
  (function next(left) {
    if (left <= 0) { cached = null; return cb(null); }
    run('umount', ['-l', realPath(file)], function (err) {
      if (err) { cached = null; return cb(err); }
      next(left - 1);
    });
  })(mountsOn(file));
}

// The pids running the binary, by the link /proc/<pid>/exe, which the hub's on-demand copy and nothing else is.
function servicePids() {
  var target = realPath(file);
  var pids = [];
  var names;
  try { names = fs.readdirSync(procDir); } catch (e) { return pids; }
  names.forEach(function (name) {
    if (!/^[0-9]+$/.test(name)) return;
    var exe;
    try { exe = fs.readlinkSync(path.join(procDir, name, 'exe')); } catch (e) { return; }
    if (exe === target || exe.replace(/ \(deleted\)$/, '') === target) pids.push(parseInt(name, 10));
  });
  return pids;
}

function killPid(pid) {
  if (killFn) return killFn(pid);
  try { process.kill(pid, 'SIGTERM'); } catch (e) {}
}

/*
 * The running binary stopped, so the hub starts it again on the mounted copy
 * at the next request. Each pid is signalled and waited for; one that outlives
 * the wait is reported. cb(err).
 */
function stopService(cb) {
  var pids = servicePids();
  pids.forEach(killPid);
  var until = Date.now() + STOP_WAIT_MS;
  (function wait() {
    if (servicePids().length === 0) return cb(null);
    if (Date.now() >= until) return cb(new Error('the AirPlay service did not stop'));
    setTimeout(wait, STOP_POLL_MS);
  })();
}

// The copies of an earlier change, which nothing needs once another is mounted over them, or the change is off. A copy still mounted stays, as its mount would go dead.
function dropOldCopies(keep) {
  var mounted = mountedCopies().map(function (m) { return m.name; });
  try {
    fs.readdirSync(stateDir).forEach(function (f) {
      if (f.indexOf(COPY_PREFIX) === 0 && keep.indexOf(f) === -1 && mounted.indexOf(f) === -1) util.unlinkQuiet(path.join(stateDir, f));
    });
  } catch (e) {}
}

// The binary with the change on or off, written under a name of its own, or null. A name of its own each time: a copy mounted earlier cannot be written over.
function writeCopy(found, buf, on) {
  var copy = copyOf(buf), build = found.build;
  Object.keys(build.sets).forEach(function (set) {
    build.sets[set].forEach(function (e) { put(copy, e.at, on ? e.now : e.was); });
  });
  var name = COPY_PREFIX + Date.now().toString(36) + (++copyNumber).toString(36);
  var full = path.join(stateDir, name), tmp = full + '.tmp';
  try {
    util.mkdirp(stateDir);
    fs.writeFileSync(tmp, copy, { mode: parseInt('755', 8) });
    fs.renameSync(tmp, full);
  } catch (e) {
    return null;
  }
  return { name: name, full: full };
}

function plan(want) {
  var st = status();
  var on = !!want.eula;
  if ((on || st.applied) && !st.supported) return { error: 'unsupported' };
  return { st: st, on: on, needed: st.supported && st.applied !== on };
}

// Whether applying want would change the mounted binary.
function needsApply(want) {
  var p = plan(want);
  return !p.error && p.needed;
}

/*
 * Mounts the binary with the change wanted ({ eula: whether }) over LG's, or
 * takes it off for none, and stops the running service once so the hub starts
 * it again on what is now in place. Where it is as wanted already nothing is
 * done. cb({ ok, restarted, error }).
 */
function apply(want, cb) {
  var p = plan(want);
  if (p.error) return cb({ ok: false, error: p.error });
  if (!p.needed) return cb({ ok: true, restarted: false });
  var current = read();
  if (!current) return cb({ ok: false, error: 'mismatch' });
  if (!p.on) {
    return unmountAll(function (offErr) {
      if (offErr) return cb({ ok: false, error: 'mount' });
      finish([]);
    });
  }
  var copy = writeCopy(current.found, current.buf, true);
  if (!copy) return cb({ ok: false, error: 'write' });
  // The copies before taken off first: mounts would otherwise pile up one on another.
  unmountAll(function (offErr) {
    if (offErr) return cb({ ok: false, error: 'mount' });
    run('mount', ['--bind', copy.full, file], function (mountErr) {
      if (mountErr) return cb({ ok: false, error: 'mount' });
      finish([copy.name]);
    });
  });
  function finish(kept) {
    cached = null;
    var after = status();
    if (after.applied !== p.on) return cb({ ok: false, error: 'mount' });
    dropOldCopies(kept);
    console.log('airplaypatch: AirPlay is ' + (p.on ? 'changed' : "LG's again") + ' (matching ' + (after.tv || p.st.tv) + ' build), stopping the service');
    stopService(function (stopErr) {
      if (stopErr) return cb({ ok: false, restarted: false, error: 'restart' });
      cb({ ok: true, restarted: true });
    });
  }
}

// Whether the owner has turned the change on, kept so the server puts it back
// after a TV restart, which drops the mount with everything else in memory.
function enabled() {
  try { return JSON.parse(fs.readFileSync(path.join(stateDir, STATE_FILE), 'utf8')).enabled === true; } catch (e) { return false; }
}

/*
 * The change turned on or off and the choice kept. cb({ ok, restarted,
 * error }) from apply; a binary that is not a listed build is reported rather
 * than written for. The choice is kept even where the change cannot be made,
 * so a later start on a build this comes to know puts it on.
 */
function setEnabled(on, cb) {
  try {
    util.mkdirp(stateDir);
    fs.writeFileSync(path.join(stateDir, STATE_FILE), JSON.stringify({ enabled: !!on }) + '\n');
  } catch (e) {
    return cb({ ok: false, error: e.message });
  }
  apply({ eula: !!on }, cb);
}

/*
 * The binary brought to the kept choice at the server's start, so the change
 * is back after a TV restart. Where it is already as kept (the usual case
 * after a server-only restart, the mount still in place) nothing is done.
 * cb(ok).
 */
function start(cb) {
  apply({ eula: enabled() }, function (r) { if (cb) cb(!!(r && r.ok)); });
}

module.exports = {
  init: init,
  status: status,
  needsApply: needsApply,
  apply: apply,
  enabled: enabled,
  setEnabled: setEnabled,
  start: start,
  BINARY: BINARY
};
