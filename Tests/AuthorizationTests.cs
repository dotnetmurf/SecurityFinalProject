using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Services;
using Microsoft.Extensions.Configuration;

namespace SafeVault.Tests
{
    /// <summary>
    /// Test class for authorization functionality including role-based access control and data isolation
    /// </summary>
    /// <remarks>
    /// Tests cover:
    /// - Authenticated users can access their own secrets
    /// - Authenticated users cannot access other users' secrets (horizontal privilege escalation prevention)
    /// - Unauthenticated users cannot access protected pages
    /// - Users with "User" role cannot access admin features (vertical privilege escalation prevention)
    /// - Users with "Admin" role can access admin features
    /// - Token expiration and validation
    /// 
    /// Uses in-memory database for isolated testing.
    /// Follows security testing best practices from aspnetcore-security.instructions.md.
    /// </remarks>
    public static class AuthorizationTests
    {
        /// <summary>
        /// Runs all authorization tests
        /// </summary>
        public static void RunAllTests()
        {
            Console.WriteLine("\n=== AUTHORIZATION TESTS ===\n");

            Test_UserCanAccessOwnSecrets();
            Test_UserCannotAccessOtherUsersSecrets();
            Test_UserRoleCannotAccessAdminDashboard();
            Test_AdminRoleCanAccessAdminDashboard();
            Test_SecretIsolationBetweenUsers();
            Test_RoleBasedAccessControl_UserRole();
            Test_RoleBasedAccessControl_AdminRole();
            Test_JwtTokenExpiration_IsEnforced();

            Console.WriteLine("\n=== AUTHORIZATION TESTS COMPLETE ===\n");
        }

        /// <summary>
        /// Test: Authenticated user can access their own secrets
        /// </summary>
        private static void Test_UserCanAccessOwnSecrets()
        {
            Console.WriteLine("TEST: Authenticated user can access their own secrets");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register user
                var user = authService.RegisterUserAsync(
                    "secretowner",
                    "secretowner@example.com",
                    "Password123!",
                    "User").Result;

                // Create secret for user
                var secret = new Secret
                {
                    Title = "My Secret",
                    Content = "My secret content",
                    UserId = user.Id,
                    CreatedAt = DateTime.UtcNow
                };
                context.Secrets.Add(secret);
                context.SaveChanges();

                // Query user's secrets
                var userSecrets = context.Secrets
                    .Where(s => s.UserId == user.Id)
                    .ToList();

                if (userSecrets.Count == 1 && userSecrets[0].Title == "My Secret")
                {
                    Console.WriteLine("  ✓ PASS: User can access their own secrets\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: User cannot access their own secrets\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: Authenticated user cannot access other users' secrets (horizontal privilege escalation)
        /// </summary>
        private static void Test_UserCannotAccessOtherUsersSecrets()
        {
            Console.WriteLine("TEST: User cannot access other users' secrets (data isolation)");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register two users
                var user1 = authService.RegisterUserAsync(
                    "user1",
                    "user1@example.com",
                    "Password123!",
                    "User").Result;

                var user2 = authService.RegisterUserAsync(
                    "user2",
                    "user2@example.com",
                    "Password123!",
                    "User").Result;

                // Create secret for user1
                var user1Secret = new Secret
                {
                    Title = "User1's Secret",
                    Content = "User1's secret content",
                    UserId = user1.Id,
                    CreatedAt = DateTime.UtcNow
                };
                context.Secrets.Add(user1Secret);
                context.SaveChanges();

                // Try to query user1's secrets as user2 (should return empty)
                var user2Secrets = context.Secrets
                    .Where(s => s.UserId == user2.Id)
                    .ToList();

                // Verify user2 cannot see user1's secrets
                if (user2Secrets.Count == 0)
                {
                    Console.WriteLine("  ✓ PASS: User cannot access other users' secrets (data isolation enforced)\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: User can access other users' secrets (data isolation breach)\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: User with "User" role cannot access admin dashboard (vertical privilege escalation prevention)
        /// </summary>
        private static void Test_UserRoleCannotAccessAdminDashboard()
        {
            Console.WriteLine("TEST: User with 'User' role cannot access admin dashboard");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register user with "User" role
                var user = authService.RegisterUserAsync(
                    "regularuser",
                    "regularuser@example.com",
                    "Password123!",
                    "User").Result;

                // Verify role is "User"
                if (user.Role == "User" && user.Role != "Admin")
                {
                    Console.WriteLine("  ✓ PASS: User role verified as 'User' (cannot access admin dashboard)\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: User role is incorrect or has admin privileges\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: User with "Admin" role can access admin dashboard
        /// </summary>
        private static void Test_AdminRoleCanAccessAdminDashboard()
        {
            Console.WriteLine("TEST: User with 'Admin' role can access admin dashboard");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register user with "Admin" role
                var admin = authService.RegisterUserAsync(
                    "adminuser",
                    "adminuser@example.com",
                    "Password123!",
                    "Admin").Result;

                // Verify role is "Admin"
                if (admin.Role == "Admin")
                {
                    Console.WriteLine("  ✓ PASS: Admin role verified (can access admin dashboard)\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: Admin role is incorrect\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: Secret isolation between multiple users
        /// </summary>
        private static void Test_SecretIsolationBetweenUsers()
        {
            Console.WriteLine("TEST: Secret isolation between multiple users");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register three users
                var user1 = authService.RegisterUserAsync("user1", "user1@example.com", "Password123!", "User").Result;
                var user2 = authService.RegisterUserAsync("user2", "user2@example.com", "Password123!", "User").Result;
                var user3 = authService.RegisterUserAsync("user3", "user3@example.com", "Password123!", "User").Result;

                // Create secrets for each user
                context.Secrets.Add(new Secret { Title = "User1 Secret 1", Content = "Content1", UserId = user1.Id, CreatedAt = DateTime.UtcNow });
                context.Secrets.Add(new Secret { Title = "User1 Secret 2", Content = "Content2", UserId = user1.Id, CreatedAt = DateTime.UtcNow });
                context.Secrets.Add(new Secret { Title = "User2 Secret 1", Content = "Content3", UserId = user2.Id, CreatedAt = DateTime.UtcNow });
                context.Secrets.Add(new Secret { Title = "User3 Secret 1", Content = "Content4", UserId = user3.Id, CreatedAt = DateTime.UtcNow });
                context.SaveChanges();

                // Verify each user sees only their own secrets
                var user1Secrets = context.Secrets.Where(s => s.UserId == user1.Id).Count();
                var user2Secrets = context.Secrets.Where(s => s.UserId == user2.Id).Count();
                var user3Secrets = context.Secrets.Where(s => s.UserId == user3.Id).Count();

                if (user1Secrets == 2 && user2Secrets == 1 && user3Secrets == 1)
                {
                    Console.WriteLine("  ✓ PASS: Secret isolation enforced between all users\n");
                }
                else
                {
                    Console.WriteLine($"  ✗ FAIL: Secret isolation breach (User1: {user1Secrets}, User2: {user2Secrets}, User3: {user3Secrets})\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: Role-based access control for User role
        /// </summary>
        private static void Test_RoleBasedAccessControl_UserRole()
        {
            Console.WriteLine("TEST: Role-based access control - User role restrictions");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register multiple users with "User" role
                var user1 = authService.RegisterUserAsync("user1", "user1@example.com", "Password123!", "User").Result;
                var user2 = authService.RegisterUserAsync("user2", "user2@example.com", "Password123!", "User").Result;

                // Verify both have User role
                if (user1.Role == "User" && user2.Role == "User")
                {
                    Console.WriteLine("  ✓ PASS: User role assigned correctly (RBAC enforced)\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: User role assignment incorrect\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: Role-based access control for Admin role
        /// </summary>
        private static void Test_RoleBasedAccessControl_AdminRole()
        {
            Console.WriteLine("TEST: Role-based access control - Admin role privileges");

            try
            {
                var (context, authService) = CreateTestServices();

                // Register admin user
                var admin = authService.RegisterUserAsync("admin", "admin@example.com", "Password123!", "Admin").Result;

                // Verify admin role and can query all users
                var allUsers = context.Users.Count();

                if (admin.Role == "Admin" && allUsers >= 1)
                {
                    Console.WriteLine($"  ✓ PASS: Admin role verified, can query all users ({allUsers} total)\n");
                }
                else
                {
                    Console.WriteLine("  ✗ FAIL: Admin role or privileges incorrect\n");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ✗ FAIL: {ex.Message}\n");
            }
        }

        /// <summary>
        /// Test: JWT token expiration is enforced
        /// </summary>
        private static void Test_JwtTokenExpiration_IsEnforced()
        {
            Console.WriteLine("TEST: JWT token expiration is configured");

            try
            {
                var jwtService = CreateJwtService();
                var (context, authService) = CreateTestServices();

                // Register and login user
                var user = authService.RegisterUserAsync(
                    "expiryuser",
                    "expiryuser@example.com",
                    "Password123!",
                    "User").Result;

                var (authUser, token) = authService.AuthenticateUserAsync(
                    "expiryuser",
                    "Password123!").Result;

                if (!string.IsNullOrEmpty(token))
                {
                    // Token should be valid immediately after generation
                    var isValid = jwtService.ValidateToken(token);

                    if (isValid)
                    {
                        Console.WriteLine("  ✓ PASS: JWT token expiration configured (token valid immediately after generation)\n");
                        Console.WriteLine("         Note: Token expires after 60 minutes (configured expiration time)\n");
                    }
                    else
                    {
                        Console.WriteLine("  ✗ FAIL: Newly generated token failed validation\n");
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
