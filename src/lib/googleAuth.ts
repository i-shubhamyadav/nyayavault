/**
 * Client-side Sign in with Google helper using Firebase Auth.
 * Strictly in-memory persistence: zero localStorage, sessionStorage, or IndexedDB storage.
 * Requests only minimized identity scopes (userinfo.email & userinfo.profile).
 */
import { getApp, getApps, initializeApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  inMemoryPersistence,
  onAuthStateChanged,
  setPersistence,
  signInWithPopup,
  type User,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';

export const SCOPES = [
  'https://www.googleapis.com/auth/userinfo.email',
  'https://www.googleapis.com/auth/userinfo.profile',
];

const app = getApps().length > 0 ? getApp() : initializeApp(firebaseConfig);
const auth = getAuth(app);

// Keep Firebase Auth strictly in memory (never persist tokens in localStorage/IndexedDB)
void setPersistence(auth, inMemoryPersistence).catch(() => undefined);

const provider = new GoogleAuthProvider();
for (const scope of SCOPES) {
  provider.addScope(scope);
}
provider.setCustomParameters({ prompt: 'select_account' });

let cachedAccessToken: string | null = null;

onAuthStateChanged(auth, (user: User | null) => {
  if (!user) {
    cachedAccessToken = null;
  }
});

export interface GoogleSignInResult {
  user: User;
  accessToken: string;
  idToken: string;
}

export async function googleSignIn(): Promise<GoogleSignInResult> {
  await setPersistence(auth, inMemoryPersistence);
  const result = await signInWithPopup(auth, provider);
  const credential = GoogleAuthProvider.credentialFromResult(result);
  if (!credential?.accessToken) {
    throw new Error('Google sign-in succeeded but no access token was returned.');
  }
  const idToken = await result.user.getIdToken(true);
  cachedAccessToken = credential.accessToken;
  return {
    user: result.user,
    accessToken: cachedAccessToken,
    idToken,
  };
}

export function getGoogleAccessToken(): string | null {
  return cachedAccessToken;
}

export async function googleSignOut(): Promise<void> {
  cachedAccessToken = null;
  try {
    await auth.signOut();
  } catch {
    // Ignore errors when user signed in via email/password OTP rather than Google
  }
}
