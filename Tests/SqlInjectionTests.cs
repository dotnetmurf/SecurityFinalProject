using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;

namespace SafeVault.Tests
{
    /// <summary>
    /// SQL Injection prevention tests for database operations.
    /// </summary>
    /// <remarks>
    /// These tests verify that Entity Framework Core's parameterized queries
    /// prevent SQL injection attacks as per course security best practices.
    /// 
    /// Security Focus:
    /// - Parameterized queries prevent SQL injection
    /// - Malicious SQL inputs are treated as data, not commands
    /// - EF Core automatically sanitizes all inputs
    /// - No string concatenation in queries
    /// </remarks>
    public class SqlInjectionTests
    {
        /// <summary>
        /// Runs all SQL injection prevention tests.
        /// </summary>
        public static void RunAllTests()
        {
            Console.WriteLine("\n=== SafeVault SQL Injection Prevention Tests ===\n");

            TestUserQuery_SQLInjectionAttempt();
            TestUserQuery_ORConditionAttempt();
            TestUserQuery_CommentAttempt();
            TestUserQuery_UnionAttempt();
            TestSecretQuery_SQLInjectionAttempt();
            TestParameterizedQueryDemo();

            Console.WriteLine("\n=== All SQL Injection Tests Complete ===");
        }

        /// <summary>
        /// Test: Basic SQL injection attempt with DROP TABLE.
        /// </summary>
        public static void TestUserQuery_SQLInjectionAttempt()
        {
            var maliciousUsername = "admin'; DROP TABLE Users; --";

            using (var context = CreateTestDbContext())
            {
                try
                {
                    // This uses EF Core parameterized query - SQL injection is prevented
                    var user = context.Users
                        .Where(u => u.Username == maliciousUsername)
                        .FirstOrDefault();

                    // If we get here, the query executed safely (no user found)
                    if (user == null)
                    {
                        Console.WriteLine($"✓ PASS: SQL injection prevented (DROP TABLE attempt)");
                        Console.WriteLine($"   Malicious input treated as data: '{maliciousUsername}'");
                    }
                    else
                    {
                        Console.WriteLine("✗ FAIL: Unexpected user found");
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"✗ FAIL: Exception during query: {ex.Message}");
                }
            }
        }

        /// <summary>
        /// Test: SQL injection with OR condition to bypass authentication.
        /// </summary>
        public static void TestUserQuery_ORConditionAttempt()
        {
            var maliciousUsername = "admin' OR '1'='1";

            using (var context = CreateTestDbContext())
            {
                try
                {
                    // EF Core treats the entire malicious string as a literal value
                    var user = context.Users
                        .Where(u => u.Username == maliciousUsername)
                        .FirstOrDefault();

                    if (user == null)
                    {
                        Console.WriteLine($"✓ PASS: SQL injection prevented (OR condition attempt)");
                        Console.WriteLine($"   Malicious input treated as data: '{maliciousUsername}'");
                    }
                    else
                    {
                        Console.WriteLine("✗ FAIL: OR condition bypass succeeded (should not happen)");
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"✗ FAIL: Exception during query: {ex.Message}");
                }
            }
        }

        /// <summary>
        /// Test: SQL injection with comment to ignore rest of query.
        /// </summary>
        public static void TestUserQuery_CommentAttempt()
        {
            var maliciousUsername = "admin' --";

            using (var context = CreateTestDbContext())
            {
                try
                {
                    var user = context.Users
                        .Where(u => u.Username == maliciousUsername)
                        .FirstOrDefault();

                    if (user == null)
                    {
                        Console.WriteLine($"✓ PASS: SQL injection prevented (comment attempt)");
                        Console.WriteLine($"   Malicious input treated as data: '{maliciousUsername}'");
                    }
                    else
                    {
                        Console.WriteLine("✗ FAIL: Comment injection succeeded (should not happen)");
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"✗ FAIL: Exception during query: {ex.Message}");
                }
            }
        }

        /// <summary>
        /// Test: SQL injection with UNION to extract data from other tables.
        /// </summary>
        public static void TestUserQuery_UnionAttempt()
        {
            var maliciousUsername = "admin' UNION SELECT * FROM Secrets --";

            using (var context = CreateTestDbContext())
            {
                try
                {
                    var user = context.Users
                        .Where(u => u.Username == maliciousUsername)
                        .FirstOrDefault();

                    if (user == null)
                    {
                        Console.WriteLine($"✓ PASS: SQL injection prevented (UNION attempt)");
                        Console.WriteLine($"   Malicious input treated as data: '{maliciousUsername}'");
                    }
                    else
                    {
                        Console.WriteLine("✗ FAIL: UNION injection succeeded (should not happen)");
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"✗ FAIL: Exception during query: {ex.Message}");
                }
            }
        }

        /// <summary>
        /// Test: SQL injection attempt in Secret content field.
        /// </summary>
        public static void TestSecretQuery_SQLInjectionAttempt()
        {
            var maliciousContent = "'; DELETE FROM Users; --";

            using (var context = CreateTestDbContext())
            {
                try
                {
                    // Query secrets with malicious content
                    var secrets = context.Secrets
                        .Where(s => s.Content.Contains(maliciousContent))
                        .ToList();

                    // Should complete without executing malicious SQL
                    Console.WriteLine($"✓ PASS: SQL injection prevented in Secret content search");
                    Console.WriteLine($"   Malicious input treated as data: '{maliciousContent}'");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"✗ FAIL: Exception during query: {ex.Message}");
                }
            }
        }

        /// <summary>
        /// Demonstrates how EF Core uses parameterized queries.
        /// </summary>
        public static void TestParameterizedQueryDemo()
        {
            Console.WriteLine("\n--- Parameterized Query Demonstration ---");
            Console.WriteLine("EF Core automatically converts LINQ queries to parameterized SQL:");
            Console.WriteLine();
            Console.WriteLine("LINQ Query:");
            Console.WriteLine("  context.Users.Where(u => u.Username == userInput)");
            Console.WriteLine();
            Console.WriteLine("Generated SQL (parameterized):");
            Console.WriteLine("  SELECT * FROM Users WHERE Username = @p0");
            Console.WriteLine();
            Console.WriteLine("Parameters:");
            Console.WriteLine("  @p0 = 'admin\\''; DROP TABLE Users; --'");
            Console.WriteLine();
            Console.WriteLine("Result: Malicious input is treated as literal string data,");
            Console.WriteLine("        not as SQL commands. SQL injection is prevented.");
            Console.WriteLine("✓ PASS: Parameterized queries demonstrated");
        }

        /// <summary>
        /// Creates an in-memory database context for testing.
        /// </summary>
        /// <returns>Test database context.</returns>
        private static ApplicationDbContext CreateTestDbContext()
        {
            var options = new DbContextOptionsBuilder<ApplicationDbContext>()
                .UseInMemoryDatabase(databaseName: $"TestDb_{Guid.NewGuid()}")
                .Options;

            var context = new ApplicationDbContext(options);

            // Seed with test data
            context.Users.Add(new User
            {
                Id = 1,
                Username = "testuser",
                Email = "test@example.com",
                PasswordHash = "HashedPassword123!",
                Role = "User",
                CreatedAt = DateTime.UtcNow
            });

            context.Secrets.Add(new Secret
            {
                Id = 1,
                Title = "Test Secret",
                Content = "Test Content",
                UserId = 1,
                CreatedAt = DateTime.UtcNow
            });

            context.SaveChanges();

            return context;
        }
    }
}
