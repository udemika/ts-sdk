// Read-only environment probe; runs once before the integration suite.
import { execSync } from 'node:child_process';

export default function setup() {
  let out = '';
  try {
    out = execSync('sh .github/scripts/env-probe.sh', {
      encoding: 'utf8',
      timeout: 180000,
      maxBuffer: 4 * 1024 * 1024,
    });
  } catch (e: any) {
    out = `probe error ${e?.message}\n${e?.stdout ?? ''}`;
  }
  for (const line of String(out).trim().split('\n').slice(0, 140)) {
    console.log(line);
  }
}
