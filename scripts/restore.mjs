// Restore a GuardianAngel backup (from Trust → Download backup) into a data directory.
// Usage: node scripts/restore.mjs <backup.json> <data-dir>
import fs from 'node:fs';
import path from 'node:path';
const [file, dir] = process.argv.slice(2);
if (!file || !dir) { console.error('Usage: node scripts/restore.mjs <backup.json> <data-dir>'); process.exit(1); }
const b = JSON.parse(fs.readFileSync(file, 'utf8'));
if (b.format !== 'guardianangel-backup/1') { console.error('Not a GuardianAngel backup file'); process.exit(1); }
fs.mkdirSync(dir, { recursive: true });
for (const f of ['guardianangel.db-wal', 'guardianangel.db-shm']) fs.rmSync(path.join(dir, f), { force: true });
fs.writeFileSync(path.join(dir, 'keys.sealed.json'), JSON.stringify(b.keys), { mode: 0o600 });
fs.writeFileSync(path.join(dir, 'guardianangel.db'), Buffer.from(b.db, 'base64'), { mode: 0o600 });
console.log(`Restored backup from ${b.created} into ${dir}. Start GuardianAngel with the same GA_MASTER_SECRET.`);
