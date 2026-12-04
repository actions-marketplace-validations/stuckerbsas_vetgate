// FIXTURE-RULES: XSS_RAW_HTML, PROTOTYPE_POLLUTION
function sinks() {
  const target = document.location.search;
  new DOMParser().parseFromString(target, "text/html"); // EXPECT: XSS_RAW_HTML
  new DOMParser().parseFromString("<p>fixed</p>", "text/html"); // SAFE
  $.jGrowl(target); // EXPECT: XSS_RAW_HTML
  WinJS.Utilities.setInnerHTMLUnsafe(el, target); // EXPECT: XSS_RAW_HTML
  return new Handlebars.SafeString(target); // EXPECT: XSS_RAW_HTML
}

function wrappers() {
  try {
    unknown(location);
  } catch (e) {
  }
}

const express = require("express");
const app = express();
const store = {};
app.post("/node", (req, res) => {
  store[req.query.id].label = req.body.label; // EXPECT: PROTOTYPE_POLLUTION
  if (Object.prototype.hasOwnProperty.call(store, req.query.id)) {
    store[req.query.id].seen = true; // SAFE: own-property check on the key
  }
  store["fixed"].label = req.body.label; // SAFE: constant key
  res.end();
});
