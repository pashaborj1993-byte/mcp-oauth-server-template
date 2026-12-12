/** Prints a new private signing JWK for AS_SIGNING_KEY. Usage: npm run gen:key [-- ES256|RS256|EdDSA] */
import { generateSigningJwk } from '../src/as/keys.js';

const alg = process.argv[2] ?? 'ES256';
const jwk = await generateSigningJwk(alg);
const { d, p, q, dp, dq, qi, ...pub } = jwk;
void d; void p; void q; void dp; void dq; void qi;
console.log('AS_SIGNING_KEY (keep secret):');
console.log(JSON.stringify(jwk));
console.log('\nPublic key (add to AS_PREVIOUS_PUBLIC_KEYS when you rotate this key out):');
console.log(JSON.stringify(pub));
