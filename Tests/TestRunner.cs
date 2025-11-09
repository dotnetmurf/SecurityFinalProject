using System;

namespace SafeVault.Tests
{
    /// <summary>
    /// Test runner for executing all SafeVault security tests.
    /// </summary>
    /// <remarks>
    /// This class provides a simple way to run all validation and security tests
    /// following the course reading style (Console.WriteLine based).
    /// 
    /// Usage:
    /// - Call TestRunner.RunAllTests() from Program.cs or any other entry point
    /// - Tests output results to console with ✓ PASS or ✗ FAIL indicators
    /// - No external test framework required (NUnit/xUnit)
    /// 
    /// Future Conversion:
    /// These test methods can be easily converted to xUnit/NUnit format:
    /// 1. Add [Fact] or [Test] attributes
    /// 2. Replace Console.WriteLine with Assert statements
    /// 3. Remove the TestRunner wrapper
    /// </remarks>
    public static class TestRunner
    {
        /// <summary>
        /// Runs all SafeVault security tests.
        /// </summary>
        /// <remarks>
        /// Executes validation tests and SQL injection prevention tests.
        /// Outputs results to console with pass/fail indicators.
        /// </remarks>
        public static void RunAllTests()
        {
            Console.WriteLine("\n╔════════════════════════════════════════════════════════════════╗");
            Console.WriteLine("║         SafeVault Security Test Suite                         ║");
            Console.WriteLine("║         Phases 1 & 2: Secure Code & Authentication            ║");
            Console.WriteLine("╚════════════════════════════════════════════════════════════════╝\n");

            Console.WriteLine("Testing Security Features:");
            Console.WriteLine("  • Input Validation (DataAnnotations)");
            Console.WriteLine("  • SQL Injection Prevention (EF Core Parameterized Queries)");
            Console.WriteLine("  • XSS Attack Detection");
            Console.WriteLine("  • Required Field Validation");
            Console.WriteLine("  • User Authentication (Registration & Login)");
            Console.WriteLine("  • JWT Token Generation & Validation");
            Console.WriteLine("  • Password Hashing (PBKDF2 with salt)");
            Console.WriteLine("  • Role-Based Access Control (RBAC)");
            Console.WriteLine("  • Data Isolation (User secrets)\n");

            try
            {
                // Run Phase 1 tests
                ValidationTests.RunAllTests();
                SqlInjectionTests.RunAllTests();

                // Run Phase 2 tests
                AuthenticationTests.RunAllTests();
                AuthorizationTests.RunAllTests();
                
                // Run Phase 3 tests (Step 3.6 - Advanced Security Tests)
                Console.WriteLine("\n" + new string('=', 80));
                Console.WriteLine("Phase 3: Advanced Security Vulnerability Tests");
                Console.WriteLine(new string('=', 80) + "\n");
                SecurityVulnerabilityTests.RunAllTests();

                Console.WriteLine("\n╔════════════════════════════════════════════════════════════════╗");
                Console.WriteLine("║         Test Suite Execution Complete                          ║");
                Console.WriteLine("╚════════════════════════════════════════════════════════════════╝\n");

                Console.WriteLine("Note: These tests demonstrate security validation logic.");
                Console.WriteLine("      They can be converted to xUnit/NUnit format when");
                Console.WriteLine("      .NET 9.0 test framework compatibility is improved.\n");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"\n✗ CRITICAL ERROR: Test suite failed with exception");
                Console.WriteLine($"  Exception: {ex.GetType().Name}");
                Console.WriteLine($"  Message: {ex.Message}");
                Console.WriteLine($"  Stack Trace: {ex.StackTrace}");
            }
        }

        /// <summary>
        /// Runs validation tests only.
        /// </summary>
        public static void RunValidationTests()
        {
            Console.WriteLine("\n╔════════════════════════════════════════════════════════════════╗");
            Console.WriteLine("║         Running Validation Tests Only                          ║");
            Console.WriteLine("╚════════════════════════════════════════════════════════════════╝\n");

            ValidationTests.RunAllTests();
        }

        /// <summary>
        /// Runs SQL injection prevention tests only.
        /// </summary>
        public static void RunSqlInjectionTests()
        {
            Console.WriteLine("\n╔════════════════════════════════════════════════════════════════╗");
            Console.WriteLine("║         Running SQL Injection Prevention Tests                 ║");
            Console.WriteLine("╚════════════════════════════════════════════════════════════════╝\n");

            SqlInjectionTests.RunAllTests();
        }
    }
}
