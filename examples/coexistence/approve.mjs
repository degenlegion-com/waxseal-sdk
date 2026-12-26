// Browser module. The app supplies a trusted local signer or a connected
// approval device. No private key is passed to this module or the server.
export async function approve(action, reviewAndSign) {
  if (!/^[a-zA-Z0-9_-]{1,96}$/.test(action)) throw Error('Invalid action');
  const post = async (route,body) => {
    const response = await fetch('/actions/' + action + '/' + route,{
      method:'POST', mode:'same-origin', credentials:'same-origin', redirect:'error',
      headers:{'Content-Type':'application/json'}, body:JSON.stringify(body),
    });
    if (!response.ok) throw Error('Approval unavailable (' + response.status + ')');
    return response.json();
  };
  const {id,document} = await post('challenge',{});
  const pending = JSON.parse(document);
  if (pending.purpose !== 'waxseal-action-v1' || pending.action !== action || pending.id !== id ||
      pending.origin !== location.origin || !(pending.expires > Date.now())) throw Error('Invalid approval');
  // Show the complete document in the trusted UI. Cancel returns null.
  const signature = await reviewAndSign(document);
  if (!signature) return {decision:'cancelled'};
  return post('confirm',{id,signature});
}
