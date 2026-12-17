/**
 * @name Hard-coded credential compared with user-supplied password
 * @description Comparing a password or secret against a string literal embeds the credential in source code and compiled classes. It cannot be rotated without redeploying, and anyone with the code can recover it. Store credentials as salted hashes in a database or secret store, and verify them with a constant-time comparison.
 * @kind problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision medium
 * @id ouroborosast/hardcoded-credential-comparison
 * @tags security
 *       external/cwe/cwe-798
 *       external/cwe/cwe-259
 */

import java

bindingset[s]
predicate passwordLikeName(string s) {
  s.regexpMatch("(?i).*(passw(or)?d|pwd|passphrase|secret).*")
}

predicate passwordLikeExpr(Expr e) {
  passwordLikeName(e.(VarAccess).getVariable().getName())
  or
  exists(MethodCall call |
    call = e and
    (
      call.getMethod().getName() in ["getParameter", "getHeader", "getAttribute"] and
      passwordLikeName(call.getArgument(0).(StringLiteral).getValue())
      or
      passwordLikeName(call.getMethod().getName()) and
      call.getMethod().getName().regexpMatch("(?i)get.*")
    )
  )
}

from MethodCall ma, Expr secretExpr, StringLiteral lit
where
  ma.getMethod().getDeclaringType() instanceof TypeString and
  ma.getMethod().getName() in ["equals", "equalsIgnoreCase", "contentEquals"] and
  (
    lit = ma.getArgument(0) and secretExpr = ma.getQualifier()
    or
    lit = ma.getQualifier() and secretExpr = ma.getArgument(0)
  ) and
  passwordLikeExpr(secretExpr) and
  lit.getValue().length() > 0
select ma, "A password or secret is compared with a hard-coded string literal."
