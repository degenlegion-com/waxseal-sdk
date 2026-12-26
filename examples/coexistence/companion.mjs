import { createHmac, randomUUID } from 'node:crypto';
import express from 'express';
import { computeFingerprint, hashDocument, verifySignatureLocal } from '@waxseal/verify';

const text = value => typeof value === 'string' && value.length > 0 && value.length <= 512;

// Use one router per trusted host configuration. None of these settings come
// from request headers, query strings or client-side profile information.
export function companion({ origin, session, resolveAction, db, bindingKey, now = Date.now }) {
  if (new URL(origin).origin !== origin || !origin.startsWith('https://') ||
      !Buffer.isBuffer(bindingKey) || bindingKey.length < 32) throw Error('Configure HTTPS origin and binding key');
  const bind = (...values) => createHmac('sha256', bindingKey).update(JSON.stringify([origin, ...values])).digest('hex');
  db.exec(`
    CREATE TABLE IF NOT EXISTS waxseal_instructions (
      id TEXT PRIMARY KEY, owner TEXT NOT NULL, sid TEXT NOT NULL, action TEXT NOT NULL,
      revision TEXT NOT NULL, document TEXT NOT NULL, expires INTEGER NOT NULL,
      signature TEXT, accepted INTEGER, UNIQUE(owner, action, revision)
    );
    CREATE INDEX IF NOT EXISTS pending_by_expiry ON waxseal_instructions(expires) WHERE accepted IS NULL;
  `);
  const router = express.Router();
  router.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    if (req.get('origin') !== origin) return res.sendStatus(403);
    if (!req.is('application/json')) return res.sendStatus(415);
    next();
  }, express.json({ limit:'4kb' }));

  // The app looks up current permission, canonical action terms and the
  // independently enrolled public key on BOTH requests.
  router.post('/:action/challenge', load, issue);
  router.post('/:action/confirm', load, confirm);
  return router;

  async function load(req, res, next) {
    const user = await session(req);
    if (!user || ![user.provider, user.subject, user.session].every(text)) return res.sendStatus(401);
    const action = req.params.action;
    if (!/^[a-zA-Z0-9_-]{1,96}$/.test(action)) return res.sendStatus(400);
    const state = await resolveAction({ provider:user.provider, subject:user.subject, action });
    if (!state || !text(state.revision) || !text(state.terms) || !text(state.fingerprint) ||
        typeof state.publicKeyPem !== 'string' ||
        await computeFingerprint(state.publicKeyPem) !== state.fingerprint) return res.sendStatus(403);
    const owner = bind(user.provider, user.subject);
    res.locals.wax = { state, owner, sid:bind(owner, user.session), action };
    next();
  }

  function content({ owner, action, state }, id, expires) {
    return JSON.stringify({
      purpose:'waxseal-action-v1', origin, account:owner, action,
      revision:state.revision, terms:state.terms, signer:state.fingerprint, id, expires
    });
  }

  function issue(req, res) {
    const ctx = res.locals.wax;
    const { owner, sid, action, state } = ctx;
    const at = now();
    const id = randomUUID();
    const expires = at + 120_000;
    const document = content(ctx, id, expires);
    db.prepare('DELETE FROM waxseal_instructions WHERE accepted IS NULL AND expires<=?').run(at);
    db.prepare(`INSERT INTO waxseal_instructions(id,owner,sid,action,revision,document,expires)
        VALUES (?,?,?,?,?,?,?) ON CONFLICT(owner,action,revision) DO NOTHING`)
      .run(id,owner,sid,action,state.revision,document,expires);
    const row = db.prepare('SELECT * FROM waxseal_instructions WHERE owner=? AND action=? AND revision=?')
      .get(owner,action,state.revision);
    if (!row || row.sid !== sid || row.accepted !== null ||
        row.document !== content(ctx,row.id,row.expires)) return res.sendStatus(409);
    res.json({ id:row.id, document:row.document, expires:row.expires });
  }

  async function confirm(req, res) {
    const { id, signature } = req.body ?? {};
    if (!text(id) || typeof signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(signature))
      return res.sendStatus(400);
    const ctx = res.locals.wax;
    const row = db.prepare('SELECT * FROM waxseal_instructions WHERE id=? AND owner=? AND sid=?')
      .get(id,ctx.owner,ctx.sid);
    if (!row || row.accepted !== null || row.expires <= now() ||
        row.document !== content(ctx,id,row.expires)) return res.sendStatus(409);
    const digest = await hashDocument(row.document);
    if (!await verifySignatureLocal(ctx.state.publicKeyPem, Buffer.from(digest,'hex'),signature))
      return res.sendStatus(403);
    const at = now();
    const recorded = db.prepare(`UPDATE waxseal_instructions SET signature=?, accepted=?
      WHERE id=? AND accepted IS NULL AND expires>?`).run(signature,at,id,at);
    if (recorded.changes !== 1) return res.sendStatus(409);
    // Evidence only. Apply commercial effects separately, with current
    // authorization, version checks and an idempotent transaction.
    res.json({ decision:'recorded', id, digest, accepted:at });
  }
}
