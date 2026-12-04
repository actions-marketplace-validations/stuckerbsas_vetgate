// FIXTURE-RULES: OPEN_REDIRECT
function fromHash() {
  const [, target] = /#(.*)/.exec(window.location.href);
  window.location.href = target; // EXPECT: OPEN_REDIRECT
}

function fromQuery() {
  const next = new URLSearchParams(location.search).get("next");
  location.assign(next); // EXPECT: OPEN_REDIRECT
  const link = document.createElement("a");
  link.href = next; // EXPECT: OPEN_REDIRECT
  const frame = document.createElement("iframe");
  frame.src = next; // EXPECT: OPEN_REDIRECT
  link.href = "/home"; // SAFE: constant
  link.href = "/search?q=" + next; // SAFE: fixed path prefix
  location.replace("/login?next=" + encodeURIComponent(next)); // SAFE: fixed path prefix
}
