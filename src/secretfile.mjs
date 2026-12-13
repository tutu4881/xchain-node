// Files with keys: readable by their owner only, and written whole. The text goes to a new file next to the old
// one, reaches the disk, then takes its place: a power cut leaves the old file or the new one, never half a key.
import { openSync, writeSync, fsyncSync, closeSync, renameSync, rmSync } from 'node:fs';

export function writeSecret(path, text) {
  const tmp = `${path}.${process.pid}.new`;
  rmSync(tmp, { force: true });
  const fd = openSync(tmp, 'wx', 0o600);
  try { writeSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); }
  try { renameSync(tmp, path); } catch (e) { rmSync(tmp, { force: true }); throw e; }
}
