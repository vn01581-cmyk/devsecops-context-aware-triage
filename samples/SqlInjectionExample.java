
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

public class SqlInjectionExample {

    // TEST-ONLY CODE: intentionally vulnerable.
    // Never connect this example to a real database.

    public ResultSet findUser(
            Connection connection,
            String userInput) throws Exception {

        Statement statement = connection.createStatement();

        // Vulnerability: untrusted input is concatenated
        // directly into a SQL query.
        String query =
            "SELECT * FROM users WHERE username = '" +
            userInput + "'";

        return statement.executeQuery(query);
    }
}
