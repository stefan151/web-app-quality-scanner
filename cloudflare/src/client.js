// The progress bar is indeterminate because browser/remote website timing is
// unpredictable. The elapsed counter reflects actual elapsed time only.
export const clientScript=`
document.addEventListener('submit', async function(event) {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || !form.matches('form[data-audit-form]')) return;
  event.preventDefault();
  if (form.dataset.busy === 'yes') return;
  form.dataset.busy = 'yes';
  form.querySelector('[data-audit-error]')?.remove();
  const button = form.querySelector('button[type="submit"], button');
  const scanning = form.getAttribute('action') !== '/forget';
  const body = new URLSearchParams(new FormData(form));
  const progress = form.querySelector('[data-audit-progress]');
  const start = Date.now();
  let timer;
  if (button) { button.disabled = true; button.textContent = scanning ? 'Auditing website…' : 'Removing report…'; }
  form.setAttribute('aria-busy', 'true');
  if (progress) { progress.hidden = false; const elapsed = progress.querySelector('[data-elapsed]'); timer = setInterval(() => { if (elapsed) elapsed.textContent = Math.floor((Date.now()-start)/1000) + 's elapsed'; }, 1000); }
  try {
    const response = await fetch(form.action, {method:'POST', body, credentials:'same-origin', headers:{'Accept':'text/html'}});
    const html = await response.text();
    const doc = new DOMParser().parseFromString(html, 'text/html');
    const output = doc.querySelector('main');
    const current = document.querySelector('main');
    if (!output || !current) throw Error('Invalid response');
    current.replaceChildren(...Array.from(output.childNodes));
    document.title = doc.title || document.title;
    const heading = current.querySelector('h1');
    if (heading) { heading.tabIndex = -1; heading.focus({preventScroll:true}); }
    current.scrollIntoView({block:'start', behavior:'auto'});
  } catch (_) {
    if (progress) { progress.hidden = true; let message=form.querySelector('[data-audit-error]'); if(!message){message=document.createElement('p');message.dataset.auditError='yes';message.className='notice error';message.setAttribute('role','alert');form.append(message);}message.textContent='CLIENT_CONNECTION: Connection interrupted. Refresh the page to check whether your audit finished.'; }
    else { const message=document.createElement('p');message.className='notice error';message.setAttribute('role','alert');message.textContent='CLIENT_CONNECTION: Connection interrupted. Refresh to check the result.';form.append(message); }
    if (button) { button.disabled = false; button.textContent = scanning ? 'Try again' : 'Try again'; }
    form.setAttribute('aria-busy', 'false'); form.dataset.busy = 'no';
  } finally { if (timer) clearInterval(timer); }
});
`;
