import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validatePolicy, auditPolicy } from '../src/index.mjs';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const FIX_DIR = join(ROOT, 'examples', 'fixtures');

export function fixtureRaw(name) {
  return JSON.parse(readFileSync(join(FIX_DIR, name), 'utf8'));
}

export function fixturePolicy(name) {
  return validatePolicy(fixtureRaw(name));
}

export function auditFixture(name) {
  return auditPolicy(fixturePolicy(name));
}
