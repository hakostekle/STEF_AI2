// netlify/functions/imagekit-auth.mjs
// Gives a signed-in user a short-lived ImageKit upload signature.
// The private key is read from IMAGEKIT_PRIVATE_KEY. Never write it in this file.
import crypto from 'node:crypto';

// Public web key of the Firebase project (the same one that is in index.html).
const FIREBASE_API_KEY = 'AIzaSyBFbhJ4znvAv-Lg0VL5l_JrVmVNQZJbgik';

const json = (data, status = 200) =>
  Response.json(data, { status, headers: { 'Cache-Control': 'no-store' } });

export default async (req) => {
  if (req.method !== 'GET') return json({ error: 'Use GET.' }, 405);

  const privateKey = process.env.IMAGEKIT_PRIVATE_KEY;
  if (!privateKey) return json({ error: 'IMAGEKIT_PRIVATE_KEY is not set in Netlify.' }, 500);

  const idToken = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
  if (!idToken) return json({ error: 'Please sign in first.' }, 401);

  // Ask Firebase whether this sign-in token is real.
  try {
    const check = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${FIREBASE_API_KEY}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken }),
    });
    const data = await check.json().catch(() => ({}));
    if (!check.ok || !data.users?.length) return json({ error: 'Sign-in could not be verified. Sign in again.' }, 401);
  } catch {
    return json({ error: 'Could not reach Firebase.' }, 502);
  }

  const token = crypto.randomUUID();
  const expire = Math.floor(Date.now() / 1000) + 600;
  const signature = crypto.createHmac('sha1', privateKey).update(token + expire).digest('hex');
  return json({ token, expire, signature });
};
