  (function(){
    var v = document.querySelector(".hero-video");
    if(!v) return;
    /* Reduced motion: keep the still shop photo, never load the film */
    if(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches){
      v.remove();
      return;
    }
    /* If the film cannot load, the poster photo underneath stays */
    v.addEventListener("error", function(){ v.remove(); }, true);
    /* The dusk photo paints first; the film fades in only once it is playing */
    v.addEventListener("playing", function(){ v.classList.add("ready"); });
    if(v.readyState >= 2) v.classList.add("ready");
    v.muted = true;
    var p = v.play && v.play();
    if(p && p.catch) p.catch(function(){});
  })();
  