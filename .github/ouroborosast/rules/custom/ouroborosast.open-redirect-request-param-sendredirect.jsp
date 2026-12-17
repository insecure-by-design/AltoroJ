<%@ page language="java" %>
<%
// ruleid: ouroborosast.open-redirect-request-param-sendredirect
String content = request.getParameter("content");
if (content != null && content.startsWith("http://")) {
    response.sendRedirect(content);
}
%>
<%
// ruleid: ouroborosast.open-redirect-request-param-sendredirect
response.sendRedirect(request.getParameter("next"));
%>
<%
// ok: ouroborosast.open-redirect-request-param-sendredirect
response.sendRedirect("/bank/main.jsp");
%>
<%
// ok: ouroborosast.open-redirect-request-param-sendredirect
String lang = request.getParameter("lang");
out.println(lang == null ? "" : "ok");
%>
<%
String dest = "/bank/login.jsp";
response.sendRedirect(dest);
%>
