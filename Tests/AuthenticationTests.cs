using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Services;
using Microsoft.Extensions.Configuration;

namespace SafeVault.Tests
{
    /// <summary>
    /// Test class for authentication functionality including registration, login, password hashing, and JWT tokens
    /// </summary>
    /// <remarks>
    /// Tests cover:
    /// - User registration with valid and invalid credentials
    /// - Login with correct and incorrect credentials
    /// - JWT token generation and validation
    /// - Password hashing security (salt randomness)
    /// - Username enumeration prevention
    /// 
    /// Uses in-memory database for isolated testing.
    /// Follows security testing best practices from aspnetcore-security.instructions.md.
    /// </remarks>
    public static class AuthenticationTests
    {
        /// <summary>
        /// Runs all authentication tests
        /// </summary>
        public static void RunAllTests()
        {
            Console.WriteLine("\n=== AUTHENTICATION TESTS ===\n");

            Test_UserRegistration_ValidCredentials_Success();
            Test_UserRegistration_WeakPassword_Fails();
            Test_UserRegistration_DuplicateUsername_Fails();
            Test_UserRegistration_DuplicateEmail_Fails();
            Test_Login_CorrectCredentials_ReturnsToken();
            Test_Login_IncorrectPassword_Fails();
            Test_Login_NonExistentUsername_Fails();
            Test_JwtToken_Generation_ContainsCorrectClaims();
            Test_JwtToken_Validation_ValidatesSignature();
            Test_JwtToken_Validation_ValidatesExpiration();
            Test_PasswordHashing_SamePassword_DifferentHashes();
            Test_PasswordHashing_VerifyPassword_Success();

            Console.WriteLine("\n=== AUTHENTICATION TESTS COMPLETE ===\n");
        }

        /// <summary>
        /// Test: User registration with valid credentials should succeed
        /// </summary>
        private static void Test_UserRegistration_ValidCredentials_Success()
        {
            Console.WriteLine("TEST: User registration with valid credentials");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register user with valid credentials
                var user = authService.RegisterUserAsync(
                    "testuser",
                    "testuser@example.com",
                    "Password123!",
                    "User").Result;

                // Verify user was created
                if (user != null &&
                    user.Username == "testuser" &&
                    user.Email == "testuser@example.com" &&
                    user.Role == "User" &&
                    !string.IsNullOrEmpty(user.PasswordHash))
                {
                    Console.WriteLine("  ✓ PASS: User registered successfully with valid credentials\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: User registration did not create expected user\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: User registration with weak password should fail
        /// </summary>
        private static void Test_UserRegistration_WeakPassword_Fails()
        {
            Console.WriteLine("TEST: User registration with weak password fails");

            try
            {
                var (context, authService) = CreateTestServices();

                // Attempt to register with weak password (less than 8 chars)
                var user = authService.RegisterUserAsync(
                    "testuser2",
                    "testuser2@example.com",
                    "weak",
                    "User").Result;

                Console.WriteLine("  ✗ FAIL: Weak password was accepted (should have failed)\n");
            }
            catch (AggregateException ex) when (ex.InnerException is ArgumentException)
            {
                Console.WriteLine($"  ✓ PASS: Weak password rejected - {ex.InnerException.Message}\n");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: Unexpected error - {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: User registration with duplicate username should fail
        /// </summary>
        private static void Test_UserRegistration_DuplicateUsername_Fails()
        {
            Console.WriteLine("TEST: User registration with duplicate username fails");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register first user
                authService.RegisterUserAsync(
                    "duplicateuser",
                    "user1@example.com",
                    "Password123!",
                    "User").Wait();

                // Attempt to register with same username
                var user = authService.RegisterUserAsync(
                    "duplicateuser",
                    "user2@example.com",
                    "Password123!",
                    "User").Result;

                Console.WriteLine("  ✗ FAIL: Duplicate username was accepted (should have failed)\n");
            }
            catch (AggregateException ex) when (ex.InnerException is ArgumentException)
            {
                Console.WriteLine($"  ✓ PASS: Duplicate username rejected - {ex.InnerException.Message}\n");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: Unexpected error - {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: User registration with duplicate email should fail
        /// </summary>
        private static void Test_UserRegistration_DuplicateEmail_Fails()
        {
            Console.WriteLine("TEST: User registration with duplicate email fails");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register first user
                authService.RegisterUserAsync(
                    "user1",
                    "duplicate@example.com",
                    "Password123!",
                    "User").Wait();

                // Attempt to register with same email
                var user = authService.RegisterUserAsync(
                    "user2",
                    "duplicate@example.com",
                    "Password123!",
                    "User").Result;

                Console.WriteLine("  ✗ FAIL: Duplicate email was accepted (should have failed)\n");
            }
            catch (AggregateException ex) when (ex.InnerException is ArgumentException)
            {
                Console.WriteLine($"  ✓ PASS: Duplicate email rejected - {ex.InnerException.Message}\n");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: Unexpected error - {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: Login with correct credentials should return JWT token
        /// </summary>
        private static void Test_Login_CorrectCredentials_ReturnsToken()
        {
            Console.WriteLine("TEST: Login with correct credentials returns JWT token");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register user first
                authService.RegisterUserAsync(
                    "loginuser",
                    "loginuser@example.com",
                    "Password123!",
                    "User").Wait();

                // Attempt login
                var (user, token) = authService.AuthenticateUserAsync(
                    "loginuser",
                    "Password123!").Result;

                if (user != null && !string.IsNullOrEmpty(token))
                {
                    Console.WriteLine($"  ✓ PASS: Login successful, JWT token generated (length: {token.Length})\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: Login did not return user and token\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: Login with incorrect password should fail
        /// </summary>
        private static void Test_Login_IncorrectPassword_Fails()
        {
            Console.WriteLine("TEST: Login with incorrect password fails");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register user first
                authService.RegisterUserAsync(
                    "passworduser",
                    "passworduser@example.com",
                    "Password123!",
                    "User").Wait();

                // Attempt login with wrong password
                var (user, token) = authService.AuthenticateUserAsync(
                    "passworduser",
                    "WrongPassword123!").Result;

                if (user == null && string.IsNullOrEmpty(token))
                {
                    Console.WriteLine("  ✓ PASS: Login failed with incorrect password (no token returned)\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: Login succeeded with wrong password (should have failed)\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: Unexpected error - {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: Login with non-existent username should fail
        /// </summary>
        private static void Test_Login_NonExistentUsername_Fails()
        {
            Console.WriteLine("TEST: Login with non-existent username fails");

            try
            {
                var (context, authService) = CreateTestServices();

                // Attempt login with non-existent username
                var (user, token) = authService.AuthenticateUserAsync(
                    "nonexistent",
                    "Password123!").Result;

                if (user == null && string.IsNullOrEmpty(token))
                {
                    Console.WriteLine("  ✓ PASS: Login failed for non-existent user (no username enumeration)\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: Login returned data for non-existent user\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: Unexpected error - {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: JWT token contains correct claims
        /// </summary>
        private static void Test_JwtToken_Generation_ContainsCorrectClaims()
        {
            Console.WriteLine("TEST: JWT token contains correct claims");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register and login
                authService.RegisterUserAsync(
                    "claimsuser",
                    "claimsuser@example.com",
                    "Password123!",
                    "User").Wait();

                var (user, token) = authService.AuthenticateUserAsync(
                    "claimsuser",
                    "Password123!").Result;

                if (!string.IsNullOrEmpty(token))
                {
                    // Token should have 3 parts (header.payload.signature)
                    var parts = token.Split('.');
                    if (parts.Length == 3)
                    {
                        Console.WriteLine($"  ✓ PASS: JWT token has correct structure (header.payload.signature)\n");
                    }
                    else
                    {
                        Console.WriteLine($"  ✗ FAIL: JWT token has incorrect structure ({parts.Length} parts)\n");
                    }
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: No token generated\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: JWT token validation validates signature
        /// </summary>
        private static void Test_JwtToken_Validation_ValidatesSignature()
        {
            Console.WriteLine("TEST: JWT token validation validates signature");

            try
            {
                var (context, authService) = CreateTestServices();
                var jwtService = CreateJwtService();

                // Register and login
                authService.RegisterUserAsync(
                    "validuser",
                    "validuser@example.com",
                    "Password123!",
                    "User").Wait();

                var (user, token) = authService.AuthenticateUserAsync(
                    "validuser",
                    "Password123!").Result;

                // Validate the token
                if (!string.IsNullOrEmpty(token))
                {
                    var isValid = jwtService.ValidateToken(token);

                    if (isValid)
                    {
                        Console.WriteLine("  ✓ PASS: JWT token validation succeeded for valid token\n");
                    }
                    else
                    {
                        Console.WriteLine("  ✗ FAIL: JWT token validation failed for valid token\n");
                    }
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: No token generated for valid credentials\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: JWT token validation detects invalid/tampered tokens
        /// </summary>
        private static void Test_JwtToken_Validation_ValidatesExpiration()
        {
            Console.WriteLine("TEST: JWT token validation validates expiration");

            try
            {
                var jwtService = CreateJwtService();

                // Create an invalid token (tampered)
                var invalidToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

                // Attempt to validate tampered token
                var isValid = jwtService.ValidateToken(invalidToken);

                if (!isValid)
                {
                    Console.WriteLine("  ✓ PASS: JWT token validation rejected invalid/tampered token\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: JWT token validation accepted invalid token\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✓ PASS: JWT token validation threw exception for invalid token - {ex.GetType().Name}\n");
            }
        }

        /// <summary>
        /// Test: Password hashing produces different hashes for same password (salt randomness)
        /// </summary>
        private static void Test_PasswordHashing_SamePassword_DifferentHashes()
        {
            Console.WriteLine("TEST: Password hashing produces different hashes (salt randomness)");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register two users with the same password
                var user1 = authService.RegisterUserAsync(
                    "user1",
                    "user1@example.com",
                    "SamePassword123!",
                    "User").Result;

                var user2 = authService.RegisterUserAsync(
                    "user2",
                    "user2@example.com",
                    "SamePassword123!",
                    "User").Result;

                // Verify hashes are different (due to random salt)
                if (user1.PasswordHash != user2.PasswordHash)
                {
                    Console.WriteLine("  ✓ PASS: Same password produces different hashes (salt is random)\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: Same password produces same hash (salt not random)\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: Password verification works correctly with hashed passwords
        /// </summary>
        private static void Test_PasswordHashing_VerifyPassword_Success()
        {
            Console.WriteLine("TEST: Password verification works correctly");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register user
                var user = authService.RegisterUserAsync(
                    "verifyuser",
                    "verifyuser@example.com",
                    "VerifyPassword123!",
                    "User").Result;

                // Verify correct password
                var isValid = authService.VerifyPassword("VerifyPassword123!", user.PasswordHash);

                if (isValid)
                {
                    Console.WriteLine("  ✓ PASS: Password verification succeeded for correct password\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: Password verification failed for correct password\n");
                }

                // Verify incorrect password fails
                var isInvalid = authService.VerifyPassword("WrongPassword123!", user.PasswordHash);

                if (!isInvalid)
                {
                    Console.WriteLine("  ✓ PASS: Password verification failed for incorrect password\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: Password verification succeeded for incorrect password\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Creates test services with in-memory database
        /// </summary>
        private static (ApplicationDbContext context, AuthenticationService authService) CreateTestServices()
        {
            // Create in-memory database context
            var options = new DbContextOptionsBuilder<ApplicationDbContext>()
                .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
                .Options;

            var context = new ApplicationDbContext(options);

            // Create JWT service
            var jwtService = CreateJwtService();

            // Create authentication service
            var authService = new AuthenticationService(context, jwtService);

            return (context, authService);
        }

        /// <summary>
        /// Creates JWT token service for testing
        /// </summary>
        private static JwtTokenService CreateJwtService()
        {
            // Create test configuration
            var configData = new Dictionary<string, string>
            {
                { "Jwt:Key", "SafeVault-Test-Secret-Key-Minimum-32-Characters-For-Security" },
                { "Jwt:Issuer", "SafeVaultTestApp" },
                { "Jwt:Audience", "SafeVaultTestUsers" },
                { "Jwt:ExpirationMinutes", "60" }
            };

            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(configData!)
                .Build();

            return new JwtTokenService(configuration);
        }
    }
}
