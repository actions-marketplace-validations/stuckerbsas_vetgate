// FIXTURE-RULES: OPEN_REDIRECT
function wire(el) {
  const target = document.location.search.substr(1);
  el.setAttribute("href", target); // EXPECT: OPEN_REDIRECT
  el.setAttribute("width", target); // SAFE: not a URL attribute
  el.setAttribute("href", "/home"); // SAFE: constant
  $("#link").attr("href", target); // EXPECT: OPEN_REDIRECT
  $("#link").attr({ src: target }); // EXPECT: OPEN_REDIRECT
  $("<a>", { href: target }).appendTo("body"); // EXPECT: OPEN_REDIRECT
  $("<a>", { href: "/static/" + target }).appendTo("body"); // SAFE: fixed prefix
  new Worker(target); // EXPECT: OPEN_REDIRECT
  new Worker("worker.js"); // SAFE: constant
  history.push(target); // EXPECT: OPEN_REDIRECT
  history.push("/home"); // SAFE: constant
}
self.onmessage = function (e) {
  importScripts("lib.js"); // SAFE: constant
};
importScripts(document.location.hash.substr(1)); // EXPECT: OPEN_REDIRECT
