// Mount before express.json(). Install Express separately. One trusted subscription per inbox.
// enqueueOnce must atomically reserve both identifiers and durably store the event.
// Resolve true on commit, false for a known duplicate, throw on any storage failure.
import express from 'express';
import { fetchWebhookKeys, verifyWebhookSignature } from '@waxseal/verify/webhooks';

export function mountWebhook(app, enqueueOnce) {
  app.post('/webhooks/waxseal', express.raw({type:'application/json',limit:'1mb',inflate:false}), async (req,res)=>{
    if (!Buffer.isBuffer(req.body)) return res.sendStatus(415);
    try {
      const keys = await fetchWebhookKeys();
      const attempt = verifyWebhookSignature({body:req.body,headers:req.headers,keys});
      if (!attempt) return res.sendStatus(401);
      let event;
      try { event = JSON.parse(req.body.toString('utf8')); }
      catch { return res.sendStatus(400); }
      if (!event || typeof event.event !== 'string' || !Number.isSafeInteger(event.timestamp) ||
          !event.data || typeof event.data !== 'object' || Array.isArray(event.data)) return res.sendStatus(400);
      const inserted = await enqueueOnce(attempt,event);
      if (typeof inserted !== 'boolean') return res.sendStatus(503);
      return res.sendStatus(inserted ? 202 : 204);
    } catch {
      return res.sendStatus(503);
    }
  });
}
