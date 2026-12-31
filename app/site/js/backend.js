// Put your backend address between the quotes, for example "https://your-app.onrender.com" (no slash at the end).
const API_URL = location.origin;
if (API_URL) {
  const form = document.getElementById('adm');
  if (form) {
    document.querySelector('main p.warn').textContent = 'Your details are sent to the institute when you press Submit. Photo and Aadhaar files are not uploaded; bring them to the institute.';
    form.onsubmit = async e => {
      e.preventDefault();
      const button = e.submitter; button.disabled = true;
      try {
        const res = await fetch(API_URL + '/api/admissions', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(Object.fromEntries([...new FormData(form)])) });
        if (!res.ok) throw new Error();
        const { applicationNo } = await res.json();
        form.reset(); alert('Application submitted. Your application number is ' + applicationNo);
      } catch { alert('Not submitted. Please try again or call the institute.'); }
      button.disabled = false;
    };
  }
  fetch(API_URL + '/api/notices').then(r => r.ok ? r.json() : Promise.reject()).then(list => {
    if (!list.length) return;
    NOTICES.splice(0, NOTICES.length, ...list);
    const home = document.getElementById('notices');
    if (home) { home.textContent = ''; list.slice(0, 3).forEach(n => { const d = home.appendChild(document.createElement('div')); d.className = 'notice'; d.appendChild(document.createElement('h3')).textContent = n.title; d.appendChild(document.createElement('p')).textContent = n.text; }); }
    if (typeof ITEMS !== 'undefined') { ITEMS.splice(0, ITEMS.length, ...list.map(n => ({ ...n, id: n.date + '|' + n.title }))); draw(); }
    document.getElementById('nsearch')?.dispatchEvent(new Event('input'));
  }).catch(() => {});
}
