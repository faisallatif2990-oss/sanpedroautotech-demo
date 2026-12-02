(function(){
  "use strict";

  /* ---------- SHA-256 (compact implementation) ---------- */
  function sha256(ascii){
    function rr(v,a){return (v>>>a)|(v<<(32-a));}
    var maxWord=Math.pow(2,32), result="";
    var words=[], asciiBitLength=ascii.length*8;
    var hash=sha256.h=sha256.h||[], k=sha256.k=sha256.k||[];
    var primeCounter=k.length, isComposite={};
    for(var candidate=2; primeCounter<64; candidate++){
      if(!isComposite[candidate]){
        for(var i=0;i<313;i+=candidate){ isComposite[i]=candidate; }
        hash[primeCounter]=(Math.pow(candidate,.5)*maxWord)|0;
        k[primeCounter++]=(Math.pow(candidate,1/3)*maxWord)|0;
      }
    }
    ascii+="\x80";
    while(ascii.length%64-56) ascii+="\x00";
    for(var j=0;j<ascii.length;j++){
      var c=ascii.charCodeAt(j); if(c>>8) return sha256(unescape(encodeURIComponent(ascii)));
      words[j>>2]|=c<<((3-j)%4)*8;
    }
    words[words.length]=(asciiBitLength/maxWord)|0;
    words[words.length]=(asciiBitLength);
    for(var block=0; block<words.length;){
      var w=words.slice(block,block+=16), oldHash=hash;
      hash=hash.slice(0,8);
      for(var t=0;t<64;t++){
        var w15=w[t-15], w2=w[t-2];
        var a=hash[0], e=hash[4];
        var temp1=hash[7]
          + (rr(e,6)^rr(e,11)^rr(e,25))
          + ((e&hash[5])^((~e)&hash[6]))
          + k[t]
          + (w[t]=(t<16)?w[t]:(w[t-16]+(rr(w15,7)^rr(w15,18)^(w15>>>3))+w[t-7]+(rr(w2,17)^rr(w2,19)^(w2>>>10)))|0);
        var temp2=(rr(a,2)^rr(a,13)^rr(a,22))+((a&hash[1])^(a&hash[2])^(hash[1]&hash[2]));
        hash=[(temp1+temp2)|0].concat(hash);
        hash[4]=(hash[4]+temp1)|0;
      }
      for(var u=0;u<8;u++){ hash[u]=(hash[u]+oldHash[u])|0; }
    }
    for(var v=0;v<8;v++){
      var hex="";
      for(var s=28;s>=0;s-=4){ hex+=((hash[v]>>>s)&15).toString(16); }
      result+=hex;
    }
    return result;
  }

  /* Owner access code is kept only as its SHA-256 fingerprint. */
  var ownerCodeHash = "03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4";
  var ownerSignedIn = false;

  /* ---------- Stores, persisted in this browser ----------
     Two separate lists: jobs (booking requests, which carry the
     Received → Inspection → … → Completed status flow) and messages
     (Assistant pop-up messages, which never carry a job status —
     they are simply new or replied). Both lists, the id counter and
     the owner-code fingerprint are saved to this device's local
     storage on every change and restored on load, so a full page
     reload no longer wipes a visitor's message or a booking before
     the owner can see it. */
  var requests = [];
  var messages = [];
  var seq = 0;

  /* Dashboard request statuses. */
  var STATUS = {
    received:   { label: "Received",         cls: "" },
    inspection: { label: "Inspection",       cls: "working" },
    inprogress: { label: "In progress",      cls: "working" },
    quality:    { label: "Quality check",    cls: "working" },
    ready:      { label: "Ready for pickup", cls: "working" },
    completed:  { label: "Completed",        cls: "completed" }
  };

  /* ---------- Persistence (this browser, this device only) ---------- */
  var STORE_KEY = "spa-demo-v1";
  function saveStore(){
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify({
        requests: requests,
        messages: messages,
        seq: seq,
        ownerCodeHash: ownerCodeHash
      }));
    } catch(e){ /* Storage unavailable (e.g. blocked): the demo keeps working in memory for this session. */ }
  }
  function loadStore(){
    try {
      var raw = localStorage.getItem(STORE_KEY);
      if(!raw) return;
      var data = JSON.parse(raw);
      if(!data || typeof data !== "object") return;
      if(Array.isArray(data.requests)) requests = data.requests;
      if(Array.isArray(data.messages)) messages = data.messages;
      if(typeof data.seq === "number" && isFinite(data.seq)) seq = data.seq;
      if(typeof data.ownerCodeHash === "string" && data.ownerCodeHash) ownerCodeHash = data.ownerCodeHash;
      /* Normalise anything half-formed so rendering never trips over it. */
      for(var i=0;i<requests.length;i++){
        if(!STATUS[requests[i].status]) requests[i].status = "received";
        /* Older saves carried a completedAt stamp from a former timed
           grace period. Live tracking now ends the moment a job is
           marked Completed, so the stamp means nothing — drop it
           wherever it lingers. */
        if(requests[i].completedAt) delete requests[i].completedAt;
      }
      for(var j=0;j<messages.length;j++){
        if(!Array.isArray(messages[j].replies)) messages[j].replies = [];
      }
    } catch(e){ /* Corrupt or unreadable store: start fresh rather than break the page. */ }
  }
  loadStore();

  function $(id){ return document.getElementById(id); }
  function esc(s){
    return String(s==null?"":s).replace(/[&<>"']/g, function(ch){
      return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch];
    });
  }
  function fmtDate(iso){
    if(!iso) return "";
    var parts = iso.split("-");
    if(parts.length!==3) return iso;
    var d = new Date(Number(parts[0]), Number(parts[1])-1, Number(parts[2]));
    return d.toLocaleDateString("en-US",{weekday:"short", month:"short", day:"numeric", year:"numeric"});
  }
  function isoOf(d){
    return d.getFullYear() + "-" + String(d.getMonth()+1).padStart(2,"0") + "-" + String(d.getDate()).padStart(2,"0");
  }

  /* ---------- Dashboard jobs date picker ----------
     Jobs are grouped by their booked (preferred) date — r.date — and
     the Jobs list shows ONE day at a time. The main view is always
     TODAY: dashFollowToday stays true until the owner deliberately
     picks another date in the Month/Day/Year picker beside the Jobs
     heading, and while it is true the selected day is re-read from
     the clock on every render and on a half-minute tick, so when a
     new day begins the view rolls over on its own — yesterday's jobs
     leave the main view and stay filed under yesterday's date, one
     pick away in the date picker. Nothing is ever deleted or
     cleared by hand. */
  var dashTodayIso = isoOf(new Date());
  var dashSelectedDate = dashTodayIso;
  var dashFollowToday = true;
  var DASH_MONTHS = ["January","February","March","April","May","June","July","August","September","October","November","December"];
  function dashParseIso(iso){
    var p = String(iso || "").split("-");
    if(p.length !== 3) return null;
    return new Date(Number(p[0]), Number(p[1]) - 1, Number(p[2]));
  }
  /* Keep the three selects showing exactly dashSelectedDate. Month
     and Year options are built once; the Day options are rebuilt
     whenever the shown month/year changes, so the 29th–31st only
     appear in months that have them. */
  function renderDashCalendar(){
    var mSel = $("dash-date-month"), dSel = $("dash-date-day"), ySel = $("dash-date-year");
    if(!mSel || !dSel || !ySel) return;
    var sel = dashParseIso(dashSelectedDate) || new Date();
    var sYear = sel.getFullYear(), sMonth = sel.getMonth(), sDay = sel.getDate();
    if(!mSel.options.length){
      var mOpts = "";
      for(var m = 0; m < 12; m++) mOpts += '<option value="' + (m + 1) + '">' + DASH_MONTHS[m] + '</option>';
      mSel.innerHTML = mOpts;
    }
    var thisYear = new Date().getFullYear();
    var yLo = Math.min(thisYear - 4, sYear), yHi = Math.max(thisYear + 2, sYear);
    var yOpts = "";
    for(var y = yLo; y <= yHi; y++) yOpts += '<option value="' + y + '">' + y + '</option>';
    if(ySel.innerHTML !== yOpts) ySel.innerHTML = yOpts;
    mSel.value = String(sMonth + 1);
    ySel.value = String(sYear);
    var daysInMonth = new Date(sYear, sMonth + 1, 0).getDate();
    if(dSel.options.length !== daysInMonth){
      var dOpts = "";
      for(var d = 1; d <= daysInMonth; d++) dOpts += '<option value="' + d + '">' + d + '</option>';
      dSel.innerHTML = dOpts;
    }
    dSel.value = String(Math.min(sDay, daysInMonth));
  }
  /* Any change in the three selects picks that date: the list below
     shows only that date's jobs, and picking today's date returns to
     the live today view (with its automatic daily rollover). */
  function dashPickerChanged(){
    var mSel = $("dash-date-month"), dSel = $("dash-date-day"), ySel = $("dash-date-year");
    if(!mSel || !dSel || !ySel) return;
    var y = Number(ySel.value), m = Number(mSel.value), d = Number(dSel.value);
    if(!y || !m || !d) return;
    var dim = new Date(y, m, 0).getDate();
    if(d > dim) d = dim;
    dashSelectedDate = y + "-" + String(m).padStart(2,"0") + "-" + String(d).padStart(2,"0");
    dashFollowToday = dashSelectedDate === isoOf(new Date());
    renderDashboard();
  }

  /* ---------- Dashboard ---------- */
  function renderDashboard(){
    /* Automatic day rollover: while the owner is on the main (today)
       view, a new day means a fresh list — re-read today from the
       clock and move the date picker to the new day with it. */
    if(dashFollowToday){
      var nowIso = isoOf(new Date());
      if(nowIso !== dashSelectedDate){
        dashSelectedDate = nowIso;
      }
      dashTodayIso = nowIso;
    }
    var total = requests.length;
    var nNew = requests.filter(function(r){return r.status==="received";}).length;
    var nActive = requests.filter(function(r){return r.status!=="completed"&&r.status!=="received";}).length;
    var nDone = requests.filter(function(r){return r.status==="completed";}).length;
    $("stat-total").textContent = total;
    $("stat-new").textContent = nNew;
    $("stat-active").textContent = nActive;
    $("stat-done").textContent = nDone;
    renderDashCalendar();
    /* The list below the picker: only the selected day's jobs. */
    var dayJobs = requests.filter(function(r){ return r.date === dashSelectedDate; });
    var isToday = dashSelectedDate === isoOf(new Date());
    $("job-count").textContent = dayJobs.length;
    var dayLabel = $("dash-day-label");
    if(dayLabel){
      dayLabel.innerHTML = "<strong>" + (isToday ? "Today" : esc(fmtDate(dashSelectedDate))) + "</strong>"
        + (isToday ? ' <span class="ddl-count">· ' + esc(fmtDate(dashSelectedDate)) + "</span>" : "")
        + ' <span class="ddl-count">— ' + dayJobs.length + (dayJobs.length === 1 ? " job" : " jobs") + "</span>";
    }
    var emptyEl = $("dash-empty");
    emptyEl.hidden = dayJobs.length > 0;
    if(dayJobs.length === 0){
      emptyEl.textContent = total === 0
        ? "No service requests yet. New requests from the booking form appear here straight away."
        : (isToday
          ? "No jobs booked for today. Pick another date beside the Jobs heading to see its jobs."
          : "No jobs booked for " + fmtDate(dashSelectedDate) + ". Pick today's date beside the Jobs heading to jump back to today.");
    }
    $("dash-list").innerHTML = dayJobs.slice().reverse().map(function(r){
      var opts = Object.keys(STATUS).map(function(key){
        return '<option value="' + key + '"' + (r.status===key?" selected":"") + '>' + STATUS[key].label + '</option>';
      }).join("");
      return '<article class="dash-req">'
        + '<div class="req-top"><h3>' + esc(r.service) + (r.vehicle && r.vehicle !== "—" ? ' — ' + esc(r.vehicle) : '') + '</h3>'
        + '<span class="status ' + STATUS[r.status].cls + '">' + STATUS[r.status].label + '</span></div>'
        + '<p class="meta">' + esc(r.id) + ' · ' + esc(r.name) + ' · ' + esc(r.phone) + ' · ' + esc(fmtDate(r.date)) + ' · ' + esc(r.time)
        + (r.contact ? ' · Prefers ' + esc(r.contact.toLowerCase()) : '')
        + (r.pickup ? ' · Pick-up &amp; drop requested' : '') + '</p>'
        + (r.note ? '<p class="note">Note: ' + esc(r.note) + '</p>' : '')
        + '<div class="dash-controls"><label for="st-' + r.id + '" style="font-weight:600;font-size:15.5px">Status</label>'
        + '<select id="st-' + r.id + '" data-status-for="' + r.id + '">' + opts + '</select></div>'
        + '</article>';
    }).join("");
    var selects = document.querySelectorAll("[data-status-for]");
    for(var i=0;i<selects.length;i++){
      selects[i].addEventListener("change", function(){
        var id = this.getAttribute("data-status-for");
        for(var j=0;j<requests.length;j++){
          if(requests[j].id===id){
            requests[j].status = this.value;
            /* Marking a job Completed ends its live tracking at once:
               renderViewResults() below re-renders the customer's view
               from this same store, so the live bar and the booking
               view disappear the moment Completed is set — after Ready
               for pickup, once the customer has picked up the car.
               The confirmation panel the booking left under the
               booking form goes at the same moment (see
               clearCompletedConfirmation). There is no timed grace
               period. */
            break;
          }
        }
        saveStore();
        renderDashboard();
        /* The customer's "View your booking" reads the same store, so a
           stage change here is the stage the customer sees. */
        renderViewResults();
      });
    }
    renderMessages();
  }

  /* Date picker selects, wired once — renderDashCalendar() only
     keeps their values in step with the selected date. */
  ["dash-date-month","dash-date-day","dash-date-year"].forEach(function(id){
    var el = $(id);
    if(el) el.addEventListener("change", dashPickerChanged);
  });
  /* Day rollover while the dashboard sits open: check the clock every
     half minute, and when the date has changed under a today view,
     re-render so the new day starts fresh on its own — the previous
     day's jobs stay stored under their own date in the picker. */
  setInterval(function(){
    var t = isoOf(new Date());
    if(t !== dashTodayIso){
      dashTodayIso = t;
      if(dashFollowToday && ownerSignedIn) renderDashboard();
      else if(ownerSignedIn) renderDashCalendar();
    }
  }, 30000);

  /* Assistant messages box — no job statuses here. Each message shows
     who sent it and what they wrote, plus a reply box. Sending a reply
     saves it on the message, marks the message "Replied", and drops the
     reply into the visitor's chat pop-up thread. */
  function renderMessages(){
    $("msg-count").textContent = messages.length;
    $("msg-empty").hidden = messages.length>0;
    $("msg-list").innerHTML = messages.slice().reverse().map(function(m){
      var first = esc(m.name.split(" ")[0]);
      var replies = m.replies.map(function(rp){
        return '<p><span class="r-lab">Your reply</span>' + esc(rp) + '</p>';
      }).join("");
      return '<article class="dash-msg">'
        + '<div class="req-top"><h3>' + esc(m.name) + '</h3>'
        + '<span class="status ' + (m.replies.length ? 'completed' : '') + '">' + (m.replies.length ? 'Replied' : 'New message') + '</span></div>'
        + '<p class="meta">' + esc(m.id) + ' · ' + esc(m.phone) + ' · ' + esc(fmtDate(m.date)) + '</p>'
        + '<p class="note">' + esc(m.text) + '</p>'
        + (replies ? '<div class="reply-log">' + replies + '</div>' : '')
        + '<form class="reply-form" data-reply-for="' + m.id + '">'
        + '<label for="rp-' + m.id + '">Reply to ' + first + '</label>'
        + '<textarea id="rp-' + m.id + '" placeholder="Type your reply — it appears in ' + first + '&rsquo;s chat pop-up on this site."></textarea>'
        + '<button class="btn small" type="submit">Send reply</button>'
        + '</form>'
        + '</article>';
    }).join("");
    var forms = document.querySelectorAll("[data-reply-for]");
    for(var i=0;i<forms.length;i++){
      forms[i].addEventListener("submit", function(ev){
        ev.preventDefault();
        var id = this.getAttribute("data-reply-for");
        var text = this.querySelector("textarea").value.trim();
        if(!text) return;
        for(var j=0;j<messages.length;j++){
          if(messages[j].id===id){
            messages[j].replies.push(text);
            saveStore();
            addBubble("bot", "<strong>Reply from the shop:</strong> " + esc(text));
            break;
          }
        }
        renderDashboard();
      });
    }
  }

  /* ---------- Estimator ----------
     Nothing is pre-selected: no car type and no service starts ticked,
     so the resting total is $0. The total is recomputed from the live
     checkbox + vehicle state in the same interaction — on every service
     toggle and on every vehicle change. The itemised summary lines are
     rebuilt in the same pass, so the lines always add up to the total. */
  var EST = [
    { name: "Diagnostics",            sedan: 95,  suv: 110, truck: 110 },
    { name: "Brake service",          sedan: 180, suv: 210, truck: 230 },
    { name: "Oil change",             sedan: 65,  suv: 75,  truck: 85  },
    { name: "Scheduled maintenance",  sedan: 150, suv: 175, truck: 195 },
    { name: "Suspension & steering",  sedan: 320, suv: 360, truck: 390 },
    { name: "General repair",         sedan: 240, suv: 260, truck: 280 }
  ];
  var TYPE_LABEL = { sedan: "Sedan", hatchback: "Hatchback", coupe: "Coupe", convertible: "Convertible", wagon: "Wagon", suv: "SUV", minivan: "Minivan", truck: "Truck", van: "Van", electric: "Electric" };
  var TYPE_PHRASE = { sedan: "a Sedan", hatchback: "a Hatchback", coupe: "a Coupe", convertible: "a Convertible", wagon: "a Wagon", suv: "an SUV", minivan: "a Minivan", truck: "a Truck", van: "a Van", electric: "an Electric car" };
  /* Example-price bands: car body types price on the Sedan band,
     SUV / Minivan / Van on the SUV band, Truck on its own band. */
  var TYPE_BAND = { sedan: "sedan", hatchback: "sedan", coupe: "sedan", convertible: "sedan", wagon: "sedan", electric: "sedan", suv: "suv", minivan: "suv", van: "suv", truck: "truck" };
  function estPrice(s){ return s[TYPE_BAND[estType]]; }
  var estType = null;
  var estBox = $("est-services");
  estBox.innerHTML = EST.map(function(s, i){
    return '<label class="est-svc"><input type="checkbox" data-est="' + i + '" />'
      + '<span>' + esc(s.name) + '</span>'
      + '<span class="price" data-est-price="' + i + '"></span></label>';
  }).join("");

  function estChecked(){
    var out = [];
    var boxes = estBox.querySelectorAll("input[data-est]");
    for(var i=0;i<boxes.length;i++){ if(boxes[i].checked) out.push(EST[Number(boxes[i].getAttribute("data-est"))]); }
    return out;
  }
  function estTotal(){
    if(!estType) return 0;
    return estChecked().reduce(function(sum, s){ return sum + estPrice(s); }, 0);
  }
  function updateEst(){
    for(var i=0;i<EST.length;i++){
      var p = estBox.querySelector('[data-est-price="' + i + '"]');
      if(p) p.textContent = estType ? "+$" + estPrice(EST[i]) : "";
    }
    var picked = estChecked();
    var lines = $("est-lines");
    if(lines){
      if(!estType && picked.length===0){
        lines.innerHTML = '<div class="est-line none"><span>Nothing selected yet — pick your car above, then tick a service.</span></div>';
      } else if(!estType){
        lines.innerHTML = '<div class="est-line none"><span>Pick your car above to see prices for the services you ticked.</span></div>';
      } else if(picked.length===0){
        lines.innerHTML = '<div class="est-line none"><span>Nothing ticked yet — tick a service above.</span></div>';
      } else {
        lines.innerHTML = picked.map(function(s){
          return '<div class="est-line"><span>' + esc(s.name) + ' · ' + TYPE_LABEL[estType] + '</span>'
            + '<span class="p">$' + estPrice(s) + '</span></div>';
        }).join("");
      }
    }
    var totalEl = $("est-total");
    var totalText = "$" + estTotal().toLocaleString("en-US");
    if(totalEl.textContent !== totalText){
      totalEl.textContent = totalText;
      totalEl.classList.remove("tick");
      void totalEl.offsetWidth;
      totalEl.classList.add("tick");
    }
  }
  /* Recompute in the same interaction on both the click and the change of
     any service checkbox — the displayed total never lags a step behind. */
  estBox.addEventListener("click", function(){ updateEst(); });
  estBox.addEventListener("change", function(){ $("est-msg").hidden = true; updateEst(); });

  var tiles = document.querySelectorAll("#est-tiles .tile");
  for(var t=0;t<tiles.length;t++){
    tiles[t].addEventListener("click", function(){
      for(var u=0;u<tiles.length;u++) tiles[u].setAttribute("aria-checked","false");
      this.setAttribute("aria-checked","true");
      estType = this.getAttribute("data-cartype");
      $("est-msg").hidden = true;
      updateEst();
    });
  }
  updateEst();

  /* Vehicle slider: no arrows. The row drifts slowly by itself — about
     one car width every thirteen seconds, easing back and forth — until
     the visitor touches it. A tap stops the drift right on that car and
     selects it (the tile handler above); a finger swipe slides the row
     natively, and a mouse drag slides it too. Once touched, the drift
     never restarts. Reduced-motion visitors get a still row. While
     drifting, scroll-snap is suspended (the .drifting class) — with
     proximity snap left on, Chromium snaps each tiny drift step back
     to the current snap point and the row never moves; snap returns
     as soon as the visitor interacts (see haltDrift). */
  var segRow = $("est-tiles");
  var driftHalted = false;
  var driftDir = 1;
  var driftVisible = false;
  var driftReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function haltDrift(){ driftHalted = true; segRow.classList.remove("drifting"); }
  segRow.addEventListener("wheel", haltDrift, {passive: true});
  segRow.addEventListener("touchstart", haltDrift, {passive: true});
  if("IntersectionObserver" in window){
    new IntersectionObserver(function(entries){ driftVisible = entries[0].isIntersecting; }, {threshold: .05}).observe(segRow);
  } else {
    driftVisible = true;
  }
  var driftLast = null;
  /* The drift position is kept in a variable, not read back from
     scrollLeft each frame: some browsers quantise scrollLeft to whole
     pixels on read, so adding this frame's sub-pixel step to the read
     value throws the step away and the row never moves. The speed is
     unchanged — about one car width every thirteen seconds. */
  var driftX = null;
  function driftFrame(ts){
    if(driftHalted) return;
    if(driftLast !== null && driftVisible && !document.hidden){
      var dt = Math.min(ts - driftLast, 64) / 1000;
      var max = segRow.scrollWidth - segRow.clientWidth;
      if(max > 0){
        if(driftX === null) driftX = segRow.scrollLeft;
        driftX += driftDir * 14 * dt;
        if(driftX >= max){ driftX = max; driftDir = -1; }
        else if(driftX <= 0){ driftX = 0; driftDir = 1; }
        segRow.scrollLeft = driftX;
      }
    }
    driftLast = ts;
    requestAnimationFrame(driftFrame);
  }
  if(!driftReduced){ segRow.classList.add("drifting"); requestAnimationFrame(driftFrame); }

  /* Mouse drag-to-scroll (touch swipe is native to the row). Pointer
     capture is taken only once a real drag is under way: capturing on
     pointerdown retargets the click to the row, so a plain mouse click
     would never reach the tile and the car would never be selected.
     A real drag must not end as a tap, so the click that follows a drag
     is swallowed once, in the capture phase, before it reaches a tile. */
  var dragX = null, dragStart = 0, dragged = false;
  segRow.addEventListener("dragstart", function(ev){ ev.preventDefault(); });
  segRow.addEventListener("pointerdown", function(ev){
    haltDrift();
    if(ev.pointerType !== "mouse") return;
    dragX = ev.clientX; dragStart = segRow.scrollLeft; dragged = false;
  });
  segRow.addEventListener("pointermove", function(ev){
    if(dragX === null) return;
    var dx = ev.clientX - dragX;
    if(Math.abs(dx) > 6 && !dragged){
      dragged = true;
      if(segRow.setPointerCapture){ try{ segRow.setPointerCapture(ev.pointerId); }catch(e){} }
    }
    if(dragged) segRow.scrollLeft = dragStart - dx;
  });
  function endDrag(){
    dragX = null;
    /* If a drag somehow produced no click to consume the flag, clear it
       shortly after release so the next genuine click is not swallowed. */
    if(dragged) setTimeout(function(){ dragged = false; }, 50);
  }
  segRow.addEventListener("pointerup", endDrag);
  segRow.addEventListener("pointercancel", endDrag);
  segRow.addEventListener("click", function(ev){
    if(dragged){ ev.stopPropagation(); ev.preventDefault(); dragged = false; }
  }, true);

  $("est-book").addEventListener("click", function(){
    var picked = estChecked();
    if(!estType){
      $("est-msg").textContent = "Pick your car type above first, then tick what it needs.";
      $("est-msg").hidden = false;
      $("est-msg").scrollIntoView({behavior:"smooth", block:"center"});
      return;
    }
    if(picked.length===0){
      $("est-msg").textContent = "Tick at least one service above and we'll carry it into the booking form.";
      $("est-msg").hidden = false;
      $("est-msg").scrollIntoView({behavior:"smooth", block:"center"});
      return;
    }
    $("est-msg").hidden = true;
    var sel = $("f-service");
    for(var o=0;o<sel.options.length;o++){
      if(sel.options[o].text===picked[0].name || sel.options[o].value===picked[0].name){ sel.selectedIndex=o; break; }
    }
    var note = $("f-note");
    var extra = $("est-note-text").value.trim();
    if(!note.value.trim()){
      note.value = "From the estimator: " + picked.map(function(s){ return s.name; }).join(", ")
        + " for " + TYPE_PHRASE[estType] + " — example estimate $" + estTotal() + "."
        + (extra ? " In the customer's words: " + extra : "");
    } else if(extra && note.value.indexOf(extra)===-1){
      note.value += " " + extra;
    }
    document.getElementById("book").scrollIntoView({behavior:"smooth"});
  });

  /* ---------- Booking: day chips (next five open days) + time chips ---------- */
  var selectedDay = null, selectedTime = null;
  var dayBox = $("day-chips");
  (function buildDays(){
    var days = [];
    var d = new Date(); d.setDate(d.getDate()+1);
    while(days.length<5){
      var wd = d.getDay();
      if(wd>=1 && wd<=5) days.push(new Date(d));
      d.setDate(d.getDate()+1);
    }
    dayBox.innerHTML = days.map(function(day){
      var dow = day.toLocaleDateString("en-US",{weekday:"short"});
      var full = day.toLocaleDateString("en-US",{weekday:"long", month:"long", day:"numeric"});
      return '<button class="chip" type="button" aria-pressed="false" data-date="' + isoOf(day) + '" aria-label="' + full + '">'
        + '<span class="dow">' + dow + '</span><span class="dnum">' + day.getDate() + '</span></button>';
    }).join("");
  })();
  function wireChips(box, attr, set){
    var chips = box.querySelectorAll(".chip");
    for(var i=0;i<chips.length;i++){
      chips[i].addEventListener("click", function(){
        var all = box.querySelectorAll(".chip");
        for(var j=0;j<all.length;j++) all[j].setAttribute("aria-pressed","false");
        this.setAttribute("aria-pressed","true");
        box.classList.remove("missing");
        set(this.getAttribute(attr));
      });
    }
  }
  wireChips(dayBox, "data-date", function(v){ selectedDay = v; });
  wireChips($("time-chips"), "data-time", function(v){ selectedTime = v; });
  function clearChips(box){
    var chips = box.querySelectorAll(".chip");
    for(var i=0;i<chips.length;i++) chips[i].setAttribute("aria-pressed","false");
  }

  /* ---------- Service shortcuts: ledger row button → booking form, service preselected ---------- */
  var svcButtons = document.querySelectorAll("[data-book-service]");
  for(var b=0;b<svcButtons.length;b++){
    svcButtons[b].addEventListener("click", function(){
      var svc = this.getAttribute("data-book-service");
      var sel = $("f-service");
      for(var o=0;o<sel.options.length;o++){
        if(sel.options[o].text===svc || sel.options[o].value===svc){ sel.selectedIndex=o; break; }
      }
      document.getElementById("book").scrollIntoView({behavior:"smooth"});
      sel.focus({preventScroll:true});
    });
  }

  /* ---------- Booking: Make → Model (U.S. models only) ----------
     Pick a make and the Model dropdown fills itself with only the
     models that make sells in the United States — not its worldwide
     line-up (e.g. Toyota shows Camry, Corolla, RAV4, Tacoma… and
     never Hilux, Yaris Cross or other non-U.S. models). The Model
     field is a real dropdown with a small arrow on the right: tap
     it and scroll up / down through the list to select one. */
  var US_MODELS = {
    "Acura": ["Integra", "TLX", "MDX", "RDX", "ZDX"],
    "Alfa Romeo": ["Giulia", "Stelvio", "Tonale"],
    "Audi": ["A3", "A4", "A5", "A6", "A7", "A8", "e-tron GT", "Q3", "Q4 e-tron", "Q5", "Q7", "Q8", "Q8 e-tron", "RS 3", "RS 5", "RS 6 Avant", "RS 7", "RS Q8", "S3", "S4", "S5", "SQ5"],
    "BMW": ["2 Series", "3 Series", "4 Series", "5 Series", "7 Series", "8 Series", "i4", "i5", "i7", "iX", "M2", "M3", "M4", "X1", "X2", "X3", "X5", "X6", "X7", "XM", "Z4"],
    "Buick": ["Enclave", "Encore GX", "Envision", "Envista"],
    "Cadillac": ["CT4", "CT5", "Escalade", "Lyriq", "Optiq", "XT4", "XT5", "XT6"],
    "Chevrolet": ["Blazer", "Blazer EV", "Colorado", "Corvette", "Equinox", "Equinox EV", "Malibu", "Silverado 1500", "Silverado EV", "Suburban", "Tahoe", "Trailblazer", "Traverse", "Trax"],
    "Chrysler": ["300", "Pacifica", "Voyager"],
    "Dodge": ["Challenger", "Charger", "Durango", "Hornet"],
    "Fiat": ["500e"],
    "Ford": ["Bronco", "Bronco Sport", "Edge", "Escape", "Expedition", "Explorer", "F-150", "F-250 Super Duty", "F-350 Super Duty", "Maverick", "Mustang", "Mustang Mach-E", "Ranger", "Transit"],
    "Genesis": ["G70", "G80", "G90", "GV60", "GV70", "GV80"],
    "GMC": ["Acadia", "Canyon", "Hummer EV Pickup", "Hummer EV SUV", "Sierra 1500", "Sierra EV", "Terrain", "Yukon", "Yukon XL"],
    "Honda": ["Accord", "Civic", "Civic Hatchback", "Civic Type R", "CR-V", "HR-V", "Odyssey", "Passport", "Pilot", "Prologue", "Ridgeline"],
    "Hyundai": ["Elantra", "Ioniq 5", "Ioniq 6", "Kona", "Palisade", "Santa Cruz", "Santa Fe", "Sonata", "Tucson", "Venue"],
    "Infiniti": ["Q50", "QX50", "QX55", "QX60", "QX80"],
    "Jeep": ["Compass", "Gladiator", "Grand Cherokee", "Grand Cherokee 4xe", "Grand Wagoneer", "Wagoneer", "Wagoneer S", "Wrangler", "Wrangler 4xe"],
    "Kia": ["Carnival", "EV6", "EV9", "Forte", "K4", "K5", "Niro", "Seltos", "Sorento", "Soul", "Sportage", "Telluride"],
    "Land Rover": ["Defender", "Discovery", "Discovery Sport", "Range Rover", "Range Rover Evoque", "Range Rover Sport", "Range Rover Velar"],
    "Lexus": ["ES", "GX", "IS", "LC", "LS", "LX", "NX", "RC", "RX", "RZ", "TX", "UX"],
    "Lincoln": ["Aviator", "Corsair", "Nautilus", "Navigator"],
    "Lucid": ["Air"],
    "Maserati": ["Ghibli", "GranTurismo", "Grecale", "Levante", "Quattroporte"],
    "Mazda": ["CX-30", "CX-5", "CX-50", "CX-70", "CX-90", "Mazda3 Hatchback", "Mazda3 Sedan", "MX-5 Miata"],
    "Mercedes-Benz": ["AMG GT", "C-Class", "CLA", "CLE", "E-Class", "EQE Sedan", "EQE SUV", "EQS Sedan", "EQS SUV", "G-Class", "GLA", "GLB", "GLC", "GLE", "GLS", "Maybach S-Class", "S-Class", "SL-Class"],
    "Mini": ["Convertible", "Cooper", "Cooper Hardtop", "Countryman"],
    "Mitsubishi": ["Eclipse Cross", "Mirage", "Outlander", "Outlander PHEV", "Outlander Sport"],
    "Nissan": ["Altima", "Ariya", "Armada", "Frontier", "GT-R", "Kicks", "Leaf", "Maxima", "Murano", "Pathfinder", "Rogue", "Sentra", "Titan", "Versa", "Z"],
    "Porsche": ["718 Boxster", "718 Cayman", "911", "Cayenne", "Macan", "Panamera", "Taycan"],
    "Ram": ["1500", "2500", "3500", "ProMaster"],
    "Rivian": ["R1S", "R1T"],
    "Subaru": ["Ascent", "BRZ", "Crosstrek", "Forester", "Impreza", "Legacy", "Outback", "Solterra", "WRX"],
    "Tesla": ["Cybertruck", "Model 3", "Model S", "Model X", "Model Y"],
    "Toyota": ["4Runner", "bZ4X", "Camry", "Corolla", "Corolla Cross", "Corolla Hatchback", "Crown", "Crown Signia", "GR Corolla", "GR Supra", "GR86", "Grand Highlander", "Highlander", "Land Cruiser", "Mirai", "Prius", "Prius Plug-in Hybrid", "RAV4", "RAV4 Hybrid", "RAV4 Plug-in Hybrid", "Sequoia", "Sienna", "Tacoma", "Tundra"],
    "Volkswagen": ["Atlas", "Atlas Cross Sport", "Golf GTI", "Golf R", "ID. Buzz", "ID.4", "Jetta", "Taos", "Tiguan"],
    "Volvo": ["C40 Recharge", "EX30", "EX90", "S60", "S90", "V60 Cross Country", "V90 Cross Country", "XC40", "XC60", "XC90"]
  };
  var makeSel = $("f-make");
  var modelSel = $("f-model");
  Object.keys(US_MODELS).sort(function(a, b){ return a.localeCompare(b); }).forEach(function(make){
    var opt = document.createElement("option");
    opt.value = make; opt.textContent = make;
    makeSel.appendChild(opt);
  });
  var otherMakeOpt = document.createElement("option");
  otherMakeOpt.value = "Other"; otherMakeOpt.textContent = "Other make";
  makeSel.appendChild(otherMakeOpt);
  function resetModelSelect(){
    modelSel.innerHTML = '<option value="">Pick make first ↑</option>';
    modelSel.disabled = true;
    modelSel.value = "";
  }
  function populateModels(){
    var make = makeSel.value;
    if(!make){ resetModelSelect(); return; }
    var models = US_MODELS[make] || [];
    modelSel.innerHTML = '<option value="">Choose a model…</option>'
      + models.map(function(m){ return '<option value="' + esc(m) + '">' + esc(m) + '</option>'; }).join("")
      + '<option value="Other / not listed">Other / not listed</option>';
    modelSel.disabled = false;
    modelSel.value = "";
  }
  makeSel.addEventListener("change", populateModels);

  /* ---------- Booking submit ---------- */
  var form = $("book-form");
  /* The request the confirmation panel under this form is showing.
     When the owner marks that job Completed, the panel is a leftover
     of a finished booking and is cleared at once — see
     clearCompletedConfirmation() in the view-your-booking section. */
  var confirmedId = null;
  /* A "still needed" mark clears itself the moment the customer
     fixes that field — no need to submit again to see it clear. */
  [["f-service","change"],["f-name","input"],["f-phone","input"],["f-year","input"],["f-make","change"],["f-model","change"]].forEach(function(pair){
    $(pair[0]).addEventListener(pair[1], function(){
      var f = this.closest ? this.closest(".field") : null;
      if(f) f.classList.remove("invalid");
    });
  });
  form.addEventListener("submit", function(ev){
    ev.preventDefault();
    var service = $("f-service").value;
    var name = $("f-name").value.trim();
    var phone = $("f-phone").value.trim();
    var vehYear = $("f-year").value.trim();
    var vehMake = $("f-make").value.trim();
    var vehModel = $("f-model").value.trim();
    var vehicle = [vehYear, vehMake, vehModel].filter(Boolean).join(" ");
    var contact = $("f-contact").value;
    var pickup = $("f-pickup").checked;
    var note = $("f-note").value.trim();
    var err = $("form-error");
    /* Every submit starts from a clean slate: stale "still needed"
       marks from an earlier attempt are cleared before re-checking. */
    var stale = form.querySelectorAll(".field.invalid");
    for(var si=0; si<stale.length; si++) stale[si].classList.remove("invalid");
    dayBox.classList.remove("missing");
    $("time-chips").classList.remove("missing");
    /* A missed item must never read as "nothing happened": each entry
       names what is missing AND points at the exact control, which is
       then outlined in the error colour while the page scrolls to the
       first one. (Preferred contact and pick-up & drop are the only
       optional extras — contact always has a value, pick-up is a
       yes/no extra — so they are never blockers.) */
    function flagControl(el){
      if(el.classList.contains("chips")){ el.classList.add("missing"); return; }
      var f = el.closest ? el.closest(".field") : null;
      if(f) f.classList.add("invalid");
    }
    function goToControl(el){
      el.scrollIntoView({behavior:"smooth", block:"center"});
      var target = el.classList.contains("chips") ? el.querySelector(".chip") : el;
      if(target && target.focus) setTimeout(function(){ target.focus({preventScroll:true}); }, 450);
    }
    function failWith(msg, el){
      err.textContent = msg;
      err.hidden = false;
      if(el){ flagControl(el); goToControl(el); }
      else err.scrollIntoView({behavior:"smooth", block:"center"});
    }
    var missing = [];
    if(!service) missing.push({ text: "a service", el: $("f-service") });
    if(!name) missing.push({ text: "your name", el: $("f-name") });
    if(!phone) missing.push({ text: "your phone number", el: $("f-phone") });
    if(!vehYear || !vehMake || !vehModel) missing.push({
      text: "your vehicle's year, make and model",
      el: !vehYear ? $("f-year") : (!vehMake ? $("f-make") : $("f-model"))
    });
    if(!selectedDay) missing.push({ text: "a preferred day (tap one of the day buttons)", el: dayBox });
    if(!selectedTime) missing.push({ text: "a preferred time (tap one of the time buttons)", el: $("time-chips") });
    if(missing.length){
      for(var mi=0; mi<missing.length; mi++) flagControl(missing[mi].el);
      failWith("Almost there — still needed: "
        + missing.map(function(m){ return m.text; }).join(", ")
        + ". They are marked in red in the form — add them and tap Book appointment again.",
        missing[0].el);
      return;
    }
    var yearNum = Number(vehYear);
    if(!/^\d{4}$/.test(vehYear) || yearNum < 1950 || yearNum > new Date().getFullYear() + 1){
      failWith("Please check the vehicle year — it should be a 4-digit year, like 2019.", $("f-year"));
      return;
    }
    if(phone.replace(/\D/g, "").length < 7){
      failWith("Please check the phone number — that one looks too short for the shop to call you back.", $("f-phone"));
      return;
    }
    err.hidden = true;
    seq += 1;
    var req = {
      id: "SP-" + String(1000 + seq),
      service: service, name: name, phone: phone, vehicle: vehicle, contact: contact,
      date: selectedDay, time: selectedTime, pickup: pickup,
      note: note, status: "received"
    };
    requests.push(req);
    saveStore();
    confirmedId = req.id;
    /* Pre-fill "View your booking" with this number, so the customer can
       open it straight from the confirmation and see this booking. */
    viewDigits = phone;
    $("t-phone").value = phone;
    renderViewResults();

    form.hidden = true;
    var panel = $("confirm-panel");
    panel.hidden = false;
    panel.focus();
    panel.scrollIntoView({behavior:"smooth", block:"center"});
    if(ownerSignedIn) renderDashboard();
  });

  /* ---------- View your booking — the customer's status view ----------
     A separate option from booking a service: the customer enters the
     phone number they booked with and sees their booking with the full
     stage line (Received → Inspection → In progress → Quality check →
     Ready for pickup → Completed), the current stage highlighted. The
     stages are the very ones the owner sets in the dashboard, read from
     the same requests store — when the owner moves a job to Quality
     check, this view shows Quality check for that customer. */
  var STAGE_ORDER = ["received", "inspection", "inprogress", "quality", "ready", "completed"];
  var viewDigits = "";
  function digitsOf(s){ return String(s == null ? "" : s).replace(/\D/g, ""); }
  function samePhone(a, b){
    var x = digitsOf(a), y = digitsOf(b);
    if(!x || !y) return false;
    if(x === y) return true;
    var shorter = x.length < y.length ? x : y;
    var longer = x.length < y.length ? y : x;
    return shorter.length >= 7 && longer.slice(-shorter.length) === shorter;
  }
  function stageLineHTML(status){
    var idx = STAGE_ORDER.indexOf(status);
    if(idx < 0) idx = 0;
    var items = STAGE_ORDER.map(function(key, i){
      var cls = i < idx ? "done" : (i === idx ? "current" : "");
      return '<li class="' + cls + '"><span class="dot" aria-hidden="true"></span><span class="t-lab">' + STATUS[key].label + '</span></li>';
    }).join("");
    return '<ol class="tracker" aria-label="Booking progress — current stage: ' + STATUS[status].label + '">' + items + '</ol>';
  }
  /* The "View your booking · Live status" option follows the "My
     Orders" pattern: it is not on the page for a visitor who has not
     booked — no booking, nothing shows. Once this customer has a
     booking, it appears at the top (the amber bar in the sticky
     header) and the View your booking section opens up. Live
     tracking runs through every stage up to Ready for pickup, while
     the car is still with the shop. It ends the moment the owner
     marks the job Completed — after the customer has picked up the
     car: the bar and the booking view disappear completely, and the
     confirmation panel the booking left under the booking form is
     cleared at the same moment, the fresh booking form back in its
     place — exactly as if there were no booking, so the next booking
     starts fresh. There is no timed grace period. If another booking
     is still active, that one is what shows. */
  function isLiveForCustomer(r){
    return r.status !== "completed";
  }
  /* The booking the top bar names: the latest still-active booking,
     or nothing once every booking has been marked Completed. */
  function barBooking(){
    var active = null;
    for(var i=0;i<requests.length;i++){
      if(requests[i].status !== "completed") active = requests[i];
    }
    return active;
  }
  function updateCustomerChrome(){
    var shown = barBooking();
    var has = !!shown;
    var bar = $("live-bar");
    if(bar) bar.hidden = !has;
    var sec = $("view-booking");
    if(sec) sec.hidden = !has;
    if(has){
      var st = $("live-bar-stage");
      if(st) st.textContent = shown.id + " · " + shown.service + " — now at: " + STATUS[shown.status].label;
    }
  }
  /* The confirmation panel is the other thing a booking leaves
     behind: after booking, the form is replaced under the booking
     section by the panel — just "Thank you for your booking", the
     View-your-booking live-status link and the review box. It belongs
     there while the job is live — but the moment the owner marks that
     job Completed, it is a leftover of a finished booking, so it is
     removed at once too: the panel hides and the booking form comes
     back fresh and empty, exactly as the page was before the booking. */
  function clearCompletedConfirmation(){
    if(!confirmedId) return;
    var mine = null;
    for(var i=0;i<requests.length;i++){ if(requests[i].id===confirmedId) mine = requests[i]; }
    if(mine && mine.status!=="completed") return;
    confirmedId = null;
    var panel = $("confirm-panel");
    if(panel) panel.hidden = true;
    var f = $("book-form");
    if(f && f.hidden){
      f.reset();
      resetModelSelect();
      selectedDay = null; selectedTime = null;
      clearChips(dayBox); clearChips($("time-chips"));
      dayBox.classList.remove("missing");
      $("time-chips").classList.remove("missing");
      var marked = f.querySelectorAll(".field.invalid");
      for(var fi=0; fi<marked.length; fi++) marked[fi].classList.remove("invalid");
      $("form-error").hidden = true;
      f.hidden = false;
    }
  }
  function renderViewResults(){
    clearCompletedConfirmation();
    updateCustomerChrome();
    var box = $("track-results");
    if(!box) return;
    if(!viewDigits){ box.innerHTML = ""; return; }
    var mine = requests.filter(function(r){ return samePhone(r.phone, viewDigits) && isLiveForCustomer(r); });
    var empty = $("track-empty");
    if(empty) empty.hidden = mine.length > 0;
    box.innerHTML = mine.slice().reverse().map(function(r){
      return '<article class="job-card">'
        + stageLineHTML(r.status)
        + '</article>';
    }).join("");
  }
  $("track-form").addEventListener("submit", function(ev){
    ev.preventDefault();
    var phone = $("t-phone").value.trim();
    var err = $("track-error");
    if(digitsOf(phone).length < 7){
      err.textContent = "Please enter the phone number you booked with — that number is how we find your booking.";
      err.hidden = false;
      err.scrollIntoView({behavior: "smooth", block: "center"});
      return;
    }
    err.hidden = true;
    viewDigits = phone;
    renderViewResults();
    var box = $("track-results");
    if(box && box.innerHTML) box.scrollIntoView({behavior: "smooth", block: "nearest"});
  });
  /* On load: if this customer has a booking still in progress on
     this device, the live-status option is already waiting at the
     top and their booking is ready to open — no need to type the
     number again. A booking the shop has marked Completed no
     longer counts: its live tracking has ended. */
  for(var pi=requests.length-1; pi>=0; pi--){
    if(isLiveForCustomer(requests[pi])){
      viewDigits = requests[pi].phone;
      $("t-phone").value = requests[pi].phone;
      break;
    }
  }
  renderViewResults();

  /* ---------- Message box: San Pedro Assistant ----------
     Scripted answers use only the shop's real facts. Anything else a
     visitor writes is passed to the shop as a message in its own
     store, shown in the dashboard's Assistant Messages box — never
     mixed into the booking jobs list. */
  var DIR_URL = "https://www.google.com/maps/dir/?api=1&destination=San+Pedro+Automotive%2C+1208+N+Gaffey+St+%23C%2C+San+Pedro%2C+CA+90731";
  var ANSWERS = {
    hours: "We're open <strong>Monday to Friday, 7:00 AM – 4:30 PM</strong>. The shop is at 1208 N Gaffey St, Suite C, San Pedro, CA 90731 — <a href=\"" + DIR_URL + "\" target=\"_blank\" rel=\"noopener\">get directions</a>.",
    location: "You'll find us at <strong>1208 N Gaffey St, Suite C, San Pedro, CA 90731</strong>. <a href=\"" + DIR_URL + "\" target=\"_blank\" rel=\"noopener\">Get directions</a> — or call <a href=\"tel:+13108313700\">(310) 831-3700</a> and we'll talk you in.",
    price: "Use the <a href=\"#estimate\">estimator on this page</a>: pick your car type, tick what it needs, and the example total builds as you go. The shop inspects first and confirms the exact price before any work begins — nothing starts until you say yes.",
    services: "We cover <strong>diagnostics, brake service, oil &amp; fluids, scheduled maintenance, suspension &amp; steering, and general repair</strong> — for foreign and domestic vehicles, all done in this shop. The <a href=\"#services\">services list</a> is just below.",
    pickup: "Yes — when you <a href=\"#book\">book</a>, turn on <strong>pick-up &amp; drop</strong> in the form, and the shop will arrange collecting your car and bringing it back when they call to confirm.",
    book: "Booking takes about a minute on the <a href=\"#book\">booking form</a>: pick the service, a day and a time, and tell us what the car is doing. The shop then calls you to confirm — no account, no email needed."
  };
  var thread = $("chat-thread");
  function addBubble(who, html){
    var d = document.createElement("div");
    d.className = "bubble " + who;
    if(who === "bot"){
      d.innerHTML = '<span class="b-name">San Pedro Assistant</span>' + html;
    } else {
      d.textContent = html;
    }
    thread.appendChild(d);
    thread.scrollTop = thread.scrollHeight;
  }
  /* Restore this visitor's earlier conversation on this device: their
     stored messages and the shop's replies, oldest first, so a reload
     doesn't blank the thread. */
  for(var ci=0; ci<messages.length; ci++){
    addBubble("user", messages[ci].text);
    for(var cj=0; cj<messages[ci].replies.length; cj++){
      addBubble("bot", "<strong>Reply from the shop:</strong> " + esc(messages[ci].replies[cj]));
    }
  }
  function keywordAnswer(text){
    var t = text.toLowerCase();
    if(/hour|open|close|when/.test(t)) return ANSWERS.hours;
    if(/where|address|direction|located|find you/.test(t)) return ANSWERS.location;
    if(/price|cost|estimate|quote|how much|charge/.test(t)) return ANSWERS.price;
    if(/pick.?up|drop.?off|collect/.test(t)) return ANSWERS.pickup;
    if(/book|appointment|schedule/.test(t)) return ANSWERS.book;
    if(/brake|oil|diagnos|suspension|steering|repair|service/.test(t)) return ANSWERS.services;
    return null;
  }
  var msgForm = $("msg-form");
  msgForm.addEventListener("submit", function(ev){
    ev.preventDefault();
    var name = $("m-name").value.trim();
    var phone = $("m-phone").value.trim();
    var text = $("m-text").value.trim();
    var err = $("msg-error");
    if(!name || !text){
      err.textContent = "Please add your name and a message so the shop can help.";
      err.hidden = false;
      err.scrollIntoView({behavior:"smooth", block:"nearest"});
      return;
    }
    err.hidden = true;
    addBubble("user", text);
    var auto = keywordAnswer(text);
    if(auto) addBubble("bot", auto);
    seq += 1;
    messages.push({
      id: "SP-" + String(1000 + seq),
      name: name, phone: phone || "—",
      date: isoOf(new Date()), text: text, replies: []
    });
    saveStore();
    addBubble("bot", "Thanks, " + esc(name.split(" ")[0]) + " — your message is in the shop's Assistant Messages box now. Their reply will appear right here in this chat, and they may call you too. Shop hours: Mon–Fri, 7:00 AM–4:30 PM — anything urgent, call <a href=\"tel:+13108313700\">(310) 831-3700</a>.");
    $("msg-sent").hidden = false;
    $("m-text").value = "";
    if(ownerSignedIn) renderDashboard();
  });

  /* ---------- Floating chat button → side pop-up panel ---------- */
  var fab = $("chat-fab");
  var panel = $("message");
  function openChat(){
    panel.hidden = false;
    fab.setAttribute("aria-expanded", "true");
    setTimeout(function(){ $("m-text").focus({preventScroll:true}); }, 60);
  }
  function closeChat(){
    panel.hidden = true;
    fab.setAttribute("aria-expanded", "false");
  }
  fab.addEventListener("click", function(){
    if(panel.hidden) openChat(); else closeChat();
  });
  $("chat-close").addEventListener("click", function(){ closeChat(); fab.focus(); });
  document.addEventListener("keydown", function(ev){
    if(ev.key === "Escape" && !panel.hidden){ closeChat(); fab.focus(); }
  });
  /* Nav and footer "Message" links open this pop-up. The panel itself
     carries id="message", so the links' anchor target really exists in
     the page; the click handler opens the panel in place instead of
     jumping. Arriving at #message any other way — a refresh or a
     bookmark on that hash — opens the panel too, so the link can
     never land on nothing. */
  var msgLinks = document.querySelectorAll('a[href="#message"]');
  for(var ml=0; ml<msgLinks.length; ml++){
    msgLinks[ml].addEventListener("click", function(ev){ ev.preventDefault(); openChat(); });
  }
  if(window.location.hash === "#message") openChat();
  window.addEventListener("hashchange", function(){
    if(window.location.hash === "#message") openChat();
  });
  /* Section links inside the panel (support options, chat answers) close
     the panel first, then the browser's anchor jump takes over. */
  panel.addEventListener("click", function(ev){
    var t = ev.target;
    var a = (t && t.closest) ? t.closest('a[href^="#"]') : null;
    if(a) closeChat();
  });

  /* ---------- Owner sign-in ---------- */
  var modal = $("signin-modal");
  function openModal(){
    $("signin-err").hidden = true;
    $("signin-code").value = "";
    modal.hidden = false;
    $("signin-code").focus();
  }
  function closeModal(){ modal.hidden = true; $("owner-open").focus(); }
  $("owner-open").addEventListener("click", openModal);
  $("signin-cancel").addEventListener("click", closeModal);
  modal.addEventListener("click", function(ev){ if(ev.target===modal) closeModal(); });
  document.addEventListener("keydown", function(ev){
    if(ev.key==="Escape" && !modal.hidden) closeModal();
  });

  $("signin-form").addEventListener("submit", function(ev){
    ev.preventDefault();
    var code = $("signin-code").value;
    if(sha256(code) === ownerCodeHash){
      ownerSignedIn = true;
      modal.hidden = true;
      var dash = $("dashboard");
      dash.hidden = false;
      dash.scrollTop = 0;
      document.body.style.overflow = "hidden";
      renderDashboard();
      $("dash-signout").focus();
    } else {
      $("signin-err").hidden = false;
      $("signin-code").select();
    }
  });

  $("dash-signout").addEventListener("click", function(){
    ownerSignedIn = false;
    $("dashboard").hidden = true;
    document.body.style.overflow = "";
    window.scrollTo({top:0, behavior:"smooth"});
    renderViewResults();
    $("owner-open").focus();
  });

  /* ---------- Change owner code ---------- */
  $("code-form").addEventListener("submit", function(ev){
    ev.preventDefault();
    var cur = $("code-current").value;
    var nw = $("code-new").value;
    var cf = $("code-confirm").value;
    var okMsg = $("code-ok"), errMsg = $("code-err");
    okMsg.hidden = true; errMsg.hidden = true;
    function fail(msg){ errMsg.textContent = msg; errMsg.hidden = false; }
    if(sha256(cur) !== ownerCodeHash){ fail("The current code doesn't match. Nothing was changed."); return; }
    if(nw.length < 4){ fail("The new code needs at least 4 characters."); return; }
    if(nw !== cf){ fail("The new code was typed two different ways. Try again."); return; }
    if(sha256(nw) === ownerCodeHash){ fail("That is already the current code. Choose a different one."); return; }
    ownerCodeHash = sha256(nw);
    saveStore();
    this.reset();
    okMsg.hidden = false;
    okMsg.scrollIntoView({behavior:"smooth", block:"center"});
  });

  /* ---------- Nav pill highlight on the section in view ---------- */
  var spyLinks = {};
  document.querySelectorAll("nav.main a[href^='#']").forEach(function(a){
    if(!a.classList.contains("btn")) spyLinks[a.getAttribute("href").slice(1)] = a;
  });
  if("IntersectionObserver" in window){
    var spy = new IntersectionObserver(function(entries){
      entries.forEach(function(en){
        if(en.isIntersecting){
          Object.keys(spyLinks).forEach(function(k){ spyLinks[k].classList.remove("active"); });
          var link = spyLinks[en.target.id];
          if(link) link.classList.add("active");
        }
      });
    }, {rootMargin:"-35% 0px -55% 0px"});
    Object.keys(spyLinks).forEach(function(id){
      var sec = document.getElementById(id);
      if(sec) spy.observe(sec);
    });
  }

  /* ---------- Gentle scroll reveals, once each ---------- */
  var rvEls = document.querySelectorAll(".rv");
  var reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if(reduceMotion || !("IntersectionObserver" in window)){
    for(var r=0;r<rvEls.length;r++) rvEls[r].classList.add("in");
  } else {
    var rvObs = new IntersectionObserver(function(entries){
      entries.forEach(function(en){
        if(en.isIntersecting){ en.target.classList.add("in"); rvObs.unobserve(en.target); }
      });
    }, {threshold:.1, rootMargin:"0px 0px -6% 0px"});
    for(var q=0;q<rvEls.length;q++) rvObs.observe(rvEls[q]);
    /* Safety: never leave a block faded if the observer is starved */
    setTimeout(function(){
      for(var s=0;s<rvEls.length;s++) rvEls[s].classList.add("in");
    }, 4000);
  }
})();
