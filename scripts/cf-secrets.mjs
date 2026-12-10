// Generates the two required secrets, stores them in Cloudflare, and prints them ONCE for your password manager.
import { execSync } from 'node:child_process';
import crypto from 'node:crypto';
const put = (name, value) => execSync(`npx wrangler@4 secret put ${name}`, { input: value, stdio: ['pipe', 'inherit', 'inherit'] });
const master = crypto.randomBytes(48).toString('base64url');
const boot = crypto.randomBytes(24).toString('base64url');
put('GA_MASTER_SECRET', master);
put('GA_BOOTSTRAP_TOKEN', boot);
console.log(`\nSave these in your password manager now — they are not shown again.\n\n  GA_MASTER_SECRET   ${master}\n  (unlocks every sealed secret and backup; losing it means losing access to stored keys)\n\n  GA_BOOTSTRAP_TOKEN ${boot}\n  (one-time: paste it on first visit to /app to create the admin)\n`);
