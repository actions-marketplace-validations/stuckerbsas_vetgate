// FIXTURE-RULES: XSS_RAW_HTML
function render() {
  $("#out").html($("#comment").val()); // EXPECT: XSS_RAW_HTML
  $("#out").html($(".title").text()); // EXPECT: XSS_RAW_HTML
  $("#out").html(document.getElementById("note").innerText); // EXPECT: XSS_RAW_HTML
  $("#out").html(document.querySelector("#box").getAttribute("data-label")); // EXPECT: XSS_RAW_HTML
  $("#out").text($("#comment").val()); // SAFE: text(), not markup
  $("#out").html("<b>fixed</b>"); // SAFE
  $("#out").html($(this).text()); // SAFE: the element's own text
  $("#out").html($(".x").attr("foo", "bar")); // SAFE: setter, not a read
}
document.querySelector("input").addEventListener("change", function (ev) {
  $("#out").html(ev.target.value); // EXPECT: XSS_RAW_HTML
});
