import java.sql.Connection;
import java.sql.Statement;
import java.sql.Timestamp;

public class Test {
  static final double FEE = 5.0;

  void safe(Statement statement, long accountId, double amount, Timestamp date) throws Exception {
    // ok: java/concatenated-sql-query
    statement.execute("INSERT INTO T (A, D, M) VALUES (" + accountId + ",'" + date + "'," + amount + ")");
    // ok: java/concatenated-sql-query
    statement.execute("INSERT INTO T (A, D, F) VALUES (" + accountId + ",'" + date + "'," + FEE + ")");
  }

  void unsafe(Statement statement, String username, String acctType) throws Exception {
    // ruleid: java/concatenated-sql-query
    statement.execute("INSERT INTO ACCOUNTS (USERID,ACCOUNT_NAME,BALANCE) VALUES ('" + username + "','" + acctType + "', 0)");
  }
}
