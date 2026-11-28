// FIXTURE-RULES: XSS_RAW_HTML
import DOMPurify from "dompurify";

export function Comment({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />; // EXPECT: XSS_RAW_HTML
}

export function SafeComment({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}

export function Static() {
  return <div dangerouslySetInnerHTML={{ __html: "<b>hi</b>" }} />;
}

export function SearchEcho() {
  const q = new URLSearchParams(window.location.search).get("q");
  document.getElementById("out")!.innerHTML = `Results for ${q}`; // EXPECT: XSS_RAW_HTML
  return null;
}
