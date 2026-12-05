import{S as e,l as t,m as n}from"./api-fleet.D1ilrTnu.js";var r=document.getElementById(`docs-sections`);function i(e){if(!r)return;if(!e.length){r.innerHTML=`<p class="text-2">Documentation is being published. Check back shortly.</p>`;return}let n=e.reduce((e,t)=>((e[t.section||`General`]??=[]).push(t),e),{});r.innerHTML=Object.keys(n).sort().map(e=>`
      <div>
        <h2 class="text-[0.78rem] font-semibold uppercase tracking-wider text-2 mb-4">${t(e)}</h2>
        <div class="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
          ${n[e].map(e=>`
            <a href="/docs/${t(e.slug)}" class="card card-lift p-5 group">
              <div class="flex items-center justify-between">
                <h3 class="display font-semibold group-hover:text-[#049a42] dark:group-hover:text-[#05B34D]">${t(e.title)}</h3>
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="text-2 group-hover:text-[#05B34D]" aria-hidden="true"><path d="M7 7h10v10"/><path d="M7 17 17 7"/></svg>
              </div>
              <p class="text-xs text-2 mt-1.5">/docs/${t(e.slug)}</p>
            </a>`).join(``)}
        </div>
      </div>`).join(``)}async function a(){if(!r)return;let t=await e(`/api/cms/docs`);if(Array.isArray(t)&&t.length)i(t);else try{let e=await n(`/cms/docs.json`);i((Array.isArray(e)?e:[]).filter(e=>e.status!==`draft`))}catch{r.innerHTML=`<div class="card p-8 text-center" role="alert"><p style="color:#b91c1c;font-weight:600">Could not load the documentation right now — please refresh in a moment.</p></div>`}}a();