/** Usage: npm run hash:password -- <username>   (reads the password from stdin without echo when interactive) */
import { createInterface } from 'node:readline';
import { hashPassword } from '../src/as/crypto.js';

const username = process.argv[2];
if (!username) {
  console.error('Usage: npm run hash:password -- <username>');
  process.exit(1);
}

async function readPassword(): Promise<string> {
  if (!process.stdin.isTTY) {
    const chunks: Buffer[] = [];
    for await (const c of process.stdin) chunks.push(c as Buffer);
    return Buffer.concat(chunks).toString().replace(/\r?\n$/, '');
  }
  const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  process.stdout.write('Password: ');
  (rl as unknown as { _writeToOutput: (s: string) => void })._writeToOutput = () => undefined;
  const pw = await new Promise<string>((resolve) => rl.question('', resolve));
  rl.close();
  process.stdout.write('\n');
  return pw;
}

const pw = await readPassword();
if (pw.length < 12) {
  console.error('Use at least 12 characters.');
  process.exit(1);
}
console.log(`${username}:${await hashPassword(pw)}`);
