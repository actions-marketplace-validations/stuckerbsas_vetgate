<%-- FIXTURE-RULES: XSS_RAW_HTML --%>
<%@ Page Language="C#" Inherits="Demo.Page" %>
<h1><%= Request.QueryString["name"] %></h1> <%-- EXPECT: XSS_RAW_HTML --%>
<p><%= Request.Form["note"].Trim() %></p> <%-- EXPECT: XSS_RAW_HTML --%>
<p><%= Request %></p> <%-- EXPECT: XSS_RAW_HTML --%>
<p><%= Server.HtmlEncode(Request.QueryString["name"]) %></p>
<p><%: Request.QueryString["name"] %></p>
<p><%= Request.ApplicationPath %></p>
<p><%= someJavascript() %></p>
<p><%= int.Parse(Request.QueryString["id"]) %></p>
