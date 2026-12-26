// Supply these adapters on the server. No caller-supplied subject, email or key.
export function clerkSession(getAuth) {
  return req => {
    const auth = getAuth(req, { acceptsToken: 'session_token' });
    if (!auth?.isAuthenticated || !auth.userId || !auth.sessionId) return null;
    return { provider: 'clerk', subject: auth.userId, session: auth.sessionId };
  };
}

// Call only inside the existing sign-in callback, after the app's CSRF and
// login-state checks. Save the returned subject in a newly rotated server session.
export async function googleSubject(client, clientId, credential) {
  if (!clientId || !credential) throw Error('Missing Google sign-in data');
  const ticket = await client.verifyIdToken({ idToken: credential, audience: clientId });
  const claims = ticket.getPayload();
  if (!claims || !['accounts.google.com', 'https://accounts.google.com'].includes(claims.iss)
      || claims.aud !== clientId || typeof claims.sub !== 'string' || !claims.sub) {
    throw Error('Google identity unavailable');
  }
  return claims.sub;
}

export function googleSession(req) {
  return { provider: 'google', subject: req.session?.googleSub, session: req.sessionID };
}

export function existingSession(req) {
  return { provider: 'local', subject: req.session?.userId, session: req.sessionID };
}
