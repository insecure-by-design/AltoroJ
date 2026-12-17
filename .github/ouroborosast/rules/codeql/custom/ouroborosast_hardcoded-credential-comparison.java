public class CredTest {
    static String lookupStored(String user) { return System.getenv("ADMIN_HASH"); }
    static String hash(String s) { return Integer.toString(s.hashCode()); }

    boolean adminLogin(String password) {
        // ruleid: ouroborosast/hardcoded-credential-comparison
        if (password.equals("Altoro1234")) { return true; }
        return false;
    }

    boolean validUser(String user, String password) {
        // ruleid: ouroborosast/hardcoded-credential-comparison
        if (user.equalsIgnoreCase("jsmith") && password.equalsIgnoreCase("demo1234")) { return true; }
        return false;
    }

    boolean reversed(String userPwd) {
        // ruleid: ouroborosast/hardcoded-credential-comparison
        return "s3cret!".equals(userPwd);
    }

    boolean safeStored(String user, String password) {
        String stored = lookupStored(user);
        // ok: ouroborosast/hardcoded-credential-comparison
        return hash(password).equals(stored);
    }

    boolean safeUserName(String username) {
        // ok: ouroborosast/hardcoded-credential-comparison
        return username.equals("admin");
    }

    boolean safeEmpty(String password) {
        // ok: ouroborosast/hardcoded-credential-comparison
        return "".equals(password);
    }
}
