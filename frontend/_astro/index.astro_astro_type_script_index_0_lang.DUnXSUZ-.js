import{S as e,f as t,l as n,m as r}from"./api-fleet.D1ilrTnu.js";var i=document.getElementById(`blog-grid`);function a(e){i&&(i.innerHTML=e.length?e.map(e=>`
      <a href="/blog/${n(e.slug)}" class="card card-lift p-6 flex flex-col group">
        <div class="flex items-center gap-2 text-xs text-2">
          <span>${n(t(e.published_at))}</span>
          ${(e.tags??[]).map(e=>`<span class="badge badge-neutral">${n(e)}</span>`).join(``)}
        </div>
        <h2 class="display font-bold text-lg mt-3 group-hover:text-[#049a42] dark:group-hover:text-[#05B34D]">${n(e.title)}</h2>
        <p class="text-2 text-sm mt-2 leading-relaxed flex-1">${n(e.excerpt??``)}</p>
        <span class="inline-flex items-center gap-1 text-sm font-semibold text-[#049a42] dark:text-[#05B34D] mt-4">Read
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>
        </span>
      </a>`).join(``):`<div class="sm:col-span-2 lg:col-span-3 card p-12 text-center text-sm" style="color: var(--color-muted);">No posts published yet. Bismillah, coming soon.</div>`)}async function o(){if(!i)return;let t=await e(`/api/cms/posts`);if(Array.isArray(t)&&t.length)a(t);else try{let e=await r(`/cms/posts.json`);a((Array.isArray(e)?e:[]).filter(e=>e.status!==`draft`))}catch{i.innerHTML=`<div class="sm:col-span-2 lg:col-span-3 card p-8 text-center" role="alert"><p style="color:#b91c1c;font-weight:600">Could not load the blog right now — please refresh in a moment.</p></div>`}}o();