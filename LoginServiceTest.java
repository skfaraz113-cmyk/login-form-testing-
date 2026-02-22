package com.example.login;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Functional and boundary-value tests for {@link LoginService}.
 *
 * This suite applies black-box testing: we only care about inputs and
 * observable outputs (messages / flags), not internal implementation.
 */
class LoginServiceTest {

    private final LoginService service = new LoginService();

    @Test
    @DisplayName("Valid credentials should succeed")
    void validCredentials() {
        LoginResult result = service.login(LoginService.VALID_USERNAME, LoginService.VALID_PASSWORD);
        assertTrue(result.isSuccess());
        assertNull(result.getUsernameError());
        assertNull(result.getPasswordError());
        assertEquals("Login successful.", result.getMessage());
    }

    @Test
    @DisplayName("Incorrect password should fail authentication")
    void incorrectPassword() {
        LoginResult result = service.login(LoginService.VALID_USERNAME, "WrongP@ss1");
        assertFalse(result.isSuccess());
        assertNull(result.getUsernameError());
        assertNull(result.getPasswordError());
        assertEquals("Invalid username or password.", result.getMessage());
    }

    @Test
    @DisplayName("Incorrect username should fail authentication")
    void incorrectUsername() {
        LoginResult result = service.login("otherUser", LoginService.VALID_PASSWORD);
        assertFalse(result.isSuccess());
        assertNull(result.getUsernameError());
        assertNull(result.getPasswordError());
        assertEquals("Invalid username or password.", result.getMessage());
    }

    @Nested
    @DisplayName("Username field validation")
    class UsernameValidation {

        @Test
        @DisplayName("Empty username is rejected")
        void emptyUsername() {
            LoginResult result = service.login("", LoginService.VALID_PASSWORD);
            assertFalse(result.isSuccess());
            assertEquals("Username is required.", result.getUsernameError());
            assertEquals("Please fix the errors above.", result.getMessage());
        }

        @Test
        @DisplayName("Null username is treated as empty")
        void nullUsername() {
            LoginResult result = service.login(null, LoginService.VALID_PASSWORD);
            assertFalse(result.isSuccess());
            assertEquals("Username is required.", result.getUsernameError());
        }

        @Test
        @DisplayName("Boundary: minimum length 3 (too short)")
        void usernameTooShort() {
            LoginResult result = service.login("ab", LoginService.VALID_PASSWORD);
            assertFalse(result.isSuccess());
            assertEquals("Username must be at least 3 characters.", result.getUsernameError());
        }

        @Test
        @DisplayName("Boundary: minimum length 3 (valid)")
        void usernameAtMinLength() {
            LoginResult result = service.login("abc", LoginService.VALID_PASSWORD);
            assertNull(result.getUsernameError());
        }

        @Test
        @DisplayName("Boundary: over maximum length 50 (invalid)")
        void usernameTooLong() {
            String longUsername = "a".repeat(51);
            LoginResult result = service.login(longUsername, LoginService.VALID_PASSWORD);
            assertFalse(result.isSuccess());
            assertEquals("Username must be at most 50 characters.", result.getUsernameError());
        }

        @Test
        @DisplayName("Boundary: exactly maximum length 50 (valid)")
        void usernameAtMaxLength() {
            String maxUsername = "a".repeat(50);
            LoginResult result = service.login(maxUsername, LoginService.VALID_PASSWORD);
            assertNull(result.getUsernameError());
        }
    }

    @Nested
    @DisplayName("Password field validation & strength")
    class PasswordValidation {

        @Test
        @DisplayName("Empty password is rejected")
        void emptyPassword() {
            LoginResult result = service.login(LoginService.VALID_USERNAME, "");
            assertFalse(result.isSuccess());
            assertEquals("Password is required.", result.getPasswordError());
            assertEquals("Please fix the errors above.", result.getMessage());
        }

        @Test
        @DisplayName("Null password is treated as empty")
        void nullPassword() {
            LoginResult result = service.login(LoginService.VALID_USERNAME, null);
            assertFalse(result.isSuccess());
            assertEquals("Password is required.", result.getPasswordError());
        }

        @ParameterizedTest(name = "Weak password ''{0}'' should be rejected")
        @ValueSource(strings = {
                "short1!",      // too short
                "alllowercase1!", // no upper
                "ALLUPPER1!",   // no lower
                "NoDigits!!",   // no digit
                "NoSpecials1"   // no special
        })
        void weakPasswords(String pwd) {
            LoginResult result = service.login(LoginService.VALID_USERNAME, pwd);
            assertFalse(result.isSuccess());
            assertEquals("Password must be strong (8+ chars, upper, lower, digit, special).",
                    result.getPasswordError());
        }

        @Test
        @DisplayName("Strong password passes field-level validation")
        void strongPasswordValid() {
            LoginResult result = service.login(LoginService.VALID_USERNAME, "Abcd1234!");
            assertNull(result.getPasswordError());
        }
    }

    @Nested
    @DisplayName("Special characters and SQL injection attempts")
    class SecurityChecks {

        @Test
        @DisplayName("Username with typical SQL injection pattern is rejected")
        void sqlInjectionInUsername() {
            LoginResult result = service.login("admin' OR 1=1 --", "Abcd1234!");
            assertFalse(result.isSuccess());
            assertEquals("Suspicious input detected.", result.getUsernameError());
            assertEquals("Please fix the errors above.", result.getMessage());
        }

        @Test
        @DisplayName("Password with typical SQL injection pattern is rejected")
        void sqlInjectionInPassword() {
            LoginResult result = service.login("normalUser", "pass' OR '1'='1");
            assertFalse(result.isSuccess());
            assertEquals("Suspicious input detected.", result.getPasswordError());
            assertEquals("Please fix the errors above.", result.getMessage());
        }

        @Test
        @DisplayName("Special characters in username are allowed when not suspicious")
        void specialCharactersInUsername() {
            LoginResult result = service.login("user.name+123@example", "Abcd1234!");
            assertNull(result.getUsernameError());
        }
    }

    @Nested
    @DisplayName("Combined scenarios and edge cases")
    class CombinedCases {

        @Test
        @DisplayName("Both fields empty")
        void bothEmpty() {
            LoginResult result = service.login("", "");
            assertFalse(result.isSuccess());
            assertEquals("Username is required.", result.getUsernameError());
            assertEquals("Password is required.", result.getPasswordError());
            assertEquals("Please fix the errors above.", result.getMessage());
        }

        @Test
        @DisplayName("Username with leading/trailing spaces is trimmed during authentication")
        void usernameTrimmed() {
            LoginResult result = service.login("  " + LoginService.VALID_USERNAME + "  ", LoginService.VALID_PASSWORD);
            assertTrue(result.isSuccess());
        }
    }
}

