
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

public class SafeSqlExample {

    // TEST-ONLY CODE: uses parameterized SQL.
    // No database connection is created here.

    public ResultSet findUser(
            Connection connection,
            String userInput) throws Exception {

        String query =
            "SELECT * FROM users WHERE username = ?";

        PreparedStatement statement =
            connection.prepareStatement(query);

        statement.setString(1, userInput);

        return statement.executeQuery();
    }
}
