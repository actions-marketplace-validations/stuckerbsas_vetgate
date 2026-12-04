function showBanner() {
  const msg = decodeURIComponent(location.hash.slice(1));
  document.write('<div class="banner">' + msg + '</div>');
}

window.addEventListener('load', showBanner);
