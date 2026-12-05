import{S as e,l as t,m as n}from"./api-fleet.D1ilrTnu.js";var r=document.getElementById(`faq-list`);function i(e){if(!r)return;let n=e.reduce((e,t)=>((e[t.category||`General`]??=[]).push(t),e),{});r.innerHTML=Object.keys(n).map(e=>`
      <div>
        <h2 class="text-[0.78rem] font-semibold uppercase tracking-wider text-2 mb-4">${t(e)}</h2>
        <div class="grid gap-3">
          ${n[e].map(e=>`
            <details class="card p-0 group">
              <summary class="flex items-center justify-between gap-4 cursor-pointer list-none px-5 py-4 font-semibold text-[0.92rem]">
                ${t(e.question)}
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="shrink-0 text-2 transition-transform group-open:rotate-180" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>
              </summary>
              <p class="px-5 pb-5 text-sm text-2 leading-relaxed">${t(e.answer)}</p>
            </details>`).join(``)}
        </div>
      </div>`).join(``)}async function a(){if(!r)return;let t=await e(`/api/cms/faqs`);if(Array.isArray(t)&&t.length)i(t);else try{let e=await n(`/cms/faqs`);i(Array.isArray(e)?e:[])}catch{r.innerHTML=`<div class="card p-8 text-center" role="alert"><p style="color:#b91c1c;font-weight:600">Could not load the FAQ right now — please refresh in a moment.</p></div>`}}a();