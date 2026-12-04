const box = document.getElementById('results-title');
const q = new URLSearchParams(window.location.search).get('q');

function renderTitle() {
  box.innerHTML = 'Results for ' + q;
}

renderTitle();
