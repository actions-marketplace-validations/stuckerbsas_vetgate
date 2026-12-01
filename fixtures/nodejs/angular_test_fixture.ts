// FIXTURE-RULES: XSS_RAW_HTML
import { Component } from "@angular/core";
import { ActivatedRoute } from "@angular/router";
import { DomSanitizer } from "@angular/platform-browser";

const BANNER = "<b>welcome</b>";

@Component({ selector: "app-note", template: "<div [innerHTML]=\"html\"></div>" })
export class NoteComponent {
  html: unknown;
  constructor(private route: ActivatedRoute, private sanitizer: DomSanitizer) {}

  vulnQuery() {
    this.html = this.sanitizer.bypassSecurityTrustHtml(this.route.snapshot.queryParams["q"]); // EXPECT: XSS_RAW_HTML
  }

  vulnSubscribe() {
    this.route.queryParams.subscribe((p) => {
      this.html = this.sanitizer.bypassSecurityTrustUrl(p["next"]); // EXPECT: XSS_RAW_HTML
    });
  }

  safeLiteral() {
    this.html = this.sanitizer.bypassSecurityTrustHtml("<b>static</b>");
    this.html = this.sanitizer.bypassSecurityTrustHtml(BANNER);
    this.html = this.sanitizer.bypassSecurityTrustStyle("color: " + "red");
  }
}
