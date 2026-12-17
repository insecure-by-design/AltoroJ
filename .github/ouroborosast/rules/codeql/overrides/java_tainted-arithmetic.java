import javax.servlet.http.HttpServletRequest;

public class Test {
  void intCase(HttpServletRequest request) {
    int x = Integer.parseInt(request.getParameter("a"));
    // ruleid: java/tainted-arithmetic
    int y = x * 1000;
  }

  void doubleCase(HttpServletRequest request) {
    double d = Double.parseDouble(request.getParameter("a"));
    double balance = 10.5;
    // ok: java/tainted-arithmetic
    double r = balance + d;
  }
}
