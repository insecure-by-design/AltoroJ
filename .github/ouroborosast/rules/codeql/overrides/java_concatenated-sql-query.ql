/**
 * @name Query built by concatenation with a possibly-untrusted string
 * @description Building a SQL or Java Persistence query by concatenating a possibly-untrusted string
 *              is vulnerable to insertion of malicious code.
 * @kind problem
 * @problem.severity error
 * @security-severity 8.8
 * @precision medium
 * @id java/concatenated-sql-query
 * @tags security
 *       external/cwe/cwe-089
 *       external/cwe/cwe-564
 */

import java
import semmle.code.java.security.SqlConcatenatedLib
import semmle.code.java.security.SqlInjectionQuery
import semmle.code.java.security.SqlConcatenatedQuery

/** Holds if values of type `t` have a string form that cannot contain SQL metacharacters. */
private predicate safeToConcatenateType(Type t) {
  t instanceof NumericType
  or
  t instanceof BooleanType
  or
  t.(BoxedType).getPrimitiveType() instanceof NumericType
  or
  t.(BoxedType).getPrimitiveType() instanceof BooleanType
  or
  t.(RefType).getASourceSupertype*().hasQualifiedName("java.util", "Date")
  or
  t.(RefType).getASourceSupertype*().hasQualifiedName("java.time.temporal", "TemporalAccessor")
}

from QueryInjectionSink query, Expr uncontrolled
where
  (
    builtFromUncontrolledConcat(query.asExpr(), uncontrolled)
    or
    exists(StringBuilderVar sbv |
      uncontrolledStringBuilderQuery(sbv, uncontrolled) and
      UncontrolledStringBuilderSourceFlow::flow(DataFlow::exprNode(sbv.getToStringCall()), query)
    )
  ) and
  not safeToConcatenateType(uncontrolled.getType()) and
  not queryIsTaintedBy(query, _, _)
select query, "Query built by concatenation with $@, which may be untrusted.", uncontrolled,
  "this expression"
