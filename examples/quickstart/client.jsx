import React, { useState, useEffect } from 'react';
import { createRoot } from 'react-dom/client';

async function json(path, init) {
  const res = await fetch(path, init);
  if (!res.ok) throw Error('Request failed');
  return res.json();
}

function Trial() {
  const [sample, setSample] = useState(null);
  const [text, setText] = useState('');
  const [state, setState] = useState('Loading the signed instruction…');

  useEffect(() => {
    json('/sample').then(value => {
      setSample(value);
      setText(value.text);
    }).catch(() => setState('Could not load the sample. Refresh to retry.'));
  }, []);

  useEffect(() => {
    if (!sample) return;
    const abort = new AbortController();
    setState('Checking…');
    const timer = setTimeout(async () => {
      try {
        const reply = await json('/verify', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text }), signal: abort.signal,
        });
        if (!abort.signal.aborted) {
          setState(reply.fingerprint !== sample.fingerprint ? 'Server restarted. Reload this page.'
            : reply.match ? 'Signature matches' : 'Signature mismatch');
        }
      } catch {
        if (!abort.signal.aborted) setState('Could not verify. Check the server and retry.');
      }
    }, 120);
    return () => { clearTimeout(timer); abort.abort(); };
  }, [sample, text]);

  function edit(value) {
    if (value !== text) {
      setState('Checking…');
      setText(value);
    }
  }
  return <>
    <header><b>W</b> WaxSeal <small>LOCAL DEMO</small></header>
    <h1>Change one digit.</h1>
    <p>The signature stays fixed. Edit the sample to see what it covers.</p>
    {sample && <section>
      <label htmlFor="draft">Dispatch instruction</label>
      <textarea id="draft" value={text} maxLength={500} rows={3}
        onChange={event => edit(event.target.value)} />
      <div>
        <button onClick={() => edit(sample.text.replace('50', '51'))}>Try 51 units</button>
        <button onClick={() => edit(sample.text)}>Restore original</button>
      </div>
    </section>}
    <output aria-live="polite" data-state={state}>{state}</output>
    {sample && <footer>
      Ed25519 · Temporary signer
      <code>{sample.fingerprint}</code>
      The sample goes to your local Express server. Use test text only.
    </footer>}
  </>;
}

createRoot(document.getElementById('root')).render(<Trial />);
