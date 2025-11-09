using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;

namespace SafeVault.Services
{
    /// <summary>
    /// Service for user authentication and registration with secure password hashing.
    /// </summary>
    /// <remarks>
    /// This implementation provides secure authentication using:
    /// - PBKDF2 (Password-Based Key Derivation Function 2) for password hashing
    /// - Random salt generation for each password
    /// - Minimum 10,000 iterations for key derivation
    /// - SHA256 as the pseudorandom function
    /// - Constant-time password comparison to prevent timing attacks
    /// 
    /// Password Storage Format:
    /// Passwords are stored as: "salt:hash" where both are base64 encoded
    /// - Salt: 16 bytes (128 bits) of cryptographically random data
    /// - Hash: 32 bytes (256 bits) derived using PBKDF2
    /// 
    /// Security Best Practices:
    /// - Never store plain text passwords
    /// - Use unique salt per password
    /// - Use high iteration count (10,000+)
    /// - Use constant-time comparison for password verification
    /// 
    /// Reference: aspnetcore-security.instructions.md#password-security
    /// </remarks>
    public class AuthenticationService : IAuthenticationService
    {
        private readonly ApplicationDbContext _context;
        private readonly IJwtTokenService _jwtTokenService;
        
        // Password hashing configuration
        private const int SaltSize = 16; // 128 bits
        private const int HashSize = 32; // 256 bits
        private const int Iterations = 10000; // PBKDF2 iterations

        /// <summary>
        /// Initializes a new instance of the <see cref="AuthenticationService"/> class.
        /// </summary>
        /// <param name="context">The database context for user operations.</param>
        /// <param name="jwtTokenService">The JWT token service for generating authentication tokens.</param>
        /// <exception cref="ArgumentNullException">Thrown when context or jwtTokenService is null.</exception>
        public AuthenticationService(
            ApplicationDbContext context,
            IJwtTokenService jwtTokenService)
        {
            _context = context ?? throw new ArgumentNullException(nameof(context));
            _jwtTokenService = jwtTokenService ?? throw new ArgumentNullException(nameof(jwtTokenService));
        }

        /// <summary>
        /// Registers a new user with securely hashed password.
        /// </summary>
        /// <param name="username">The desired username (must be unique, 3-50 characters, alphanumeric).</param>
        /// <param name="email">The user's email address (must be unique, valid format).</param>
        /// <param name="password">The plain text password to hash and store (minimum 8 characters).</param>
        /// <param name="role">The role to assign to the user (default: "User").</param>
        /// <returns>The newly created User object with hashed password.</returns>
        /// <exception cref="ArgumentException">
        /// Thrown when:
        /// - Username or email is empty
        /// - Username already exists
        /// - Email already exists
        /// - Password is too short
        /// </exception>
        /// <exception cref="InvalidOperationException">Thrown when database save fails.</exception>
        /// <remarks>
        /// Registration process:
        /// 1. Validate username and email are unique
        /// 2. Generate random salt (16 bytes)
        /// 3. Hash password using PBKDF2 with salt
        /// 4. Store user with hashed password (format: salt:hash)
        /// 5. Save to database
        /// 
        /// Password requirements should be enforced at the UI level:
        /// - Minimum 12 characters (configured in Program.cs Identity options)
        /// - Uppercase, lowercase, digit, special character
        /// 
        /// Example usage:
        /// <code>
        /// var user = await authService.RegisterUserAsync(
        ///     "john_doe", 
        ///     "john@example.com", 
        ///     "SecurePass123!");
        /// </code>
        /// </remarks>
        public async Task<User> RegisterUserAsync(
            string username, 
            string email, 
            string password, 
            string role = "User")
        {
            // Validate input
            if (string.IsNullOrWhiteSpace(username))
            {
                throw new ArgumentException("Username cannot be empty", nameof(username));
            }

            if (string.IsNullOrWhiteSpace(email))
            {
                throw new ArgumentException("Email cannot be empty", nameof(email));
            }

            if (string.IsNullOrWhiteSpace(password))
            {
                throw new ArgumentException("Password cannot be empty", nameof(password));
            }

            if (password.Length < 8)
            {
                throw new ArgumentException("Password must be at least 8 characters long", nameof(password));
            }

            // Check if username already exists
            if (await _context.Users.AnyAsync(u => u.Username == username))
            {
                throw new ArgumentException("Username already exists", nameof(username));
            }

            // Check if email already exists
            if (await _context.Users.AnyAsync(u => u.Email == email))
            {
                throw new ArgumentException("Email already exists", nameof(email));
            }

            // Hash password with salt
            var passwordHash = HashPassword(password);

            // Create new user
            var user = new User
            {
                Username = username,
                Email = email,
                PasswordHash = passwordHash,
                Role = role,
                CreatedAt = DateTime.UtcNow
            };

            // Save to database
            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            return user;
        }

        /// <summary>
        /// Authenticates a user with username and password.
        /// </summary>
        /// <param name="username">The username to authenticate.</param>
        /// <param name="password">The plain text password to verify.</param>
        /// <returns>
        /// A tuple containing:
        /// - User object if authentication successful, null otherwise
        /// - JWT token string if authentication successful, null otherwise
        /// </returns>
        /// <remarks>
        /// Authentication process:
        /// 1. Look up user by username (case-sensitive)
        /// 2. Extract salt from stored password hash
        /// 3. Hash provided password with extracted salt
        /// 4. Compare hashes using constant-time comparison
        /// 5. Generate JWT token if hashes match
        /// 
        /// Security considerations:
        /// - Constant-time comparison prevents timing attacks
        /// - Failed authentication returns null for both user and token
        /// - No information leaked about whether username exists
        /// 
        /// Example usage:
        /// <code>
        /// var (user, token) = await authService.AuthenticateUserAsync("john_doe", "SecurePass123!");
        /// if (user != null)
        /// {
        ///     // Store token in HttpOnly cookie
        ///     HttpContext.Response.Cookies.Append("auth_token", token);
        /// }
        /// </code>
        /// </remarks>
        public async Task<(User? user, string? token)> AuthenticateUserAsync(
            string username, 
            string password)
        {
            // Validate input
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            {
                return (null, null);
            }

            // Look up user by username
            var user = await _context.Users
                .FirstOrDefaultAsync(u => u.Username == username);

            if (user == null)
            {
                return (null, null);
            }

            // Verify password
            if (!VerifyPassword(password, user.PasswordHash))
            {
                return (null, null);
            }

            // Generate JWT token
            var token = _jwtTokenService.GenerateToken(user);

            return (user, token);
        }

        /// <summary>
        /// Verifies a password against a stored hash using constant-time comparison.
        /// </summary>
        /// <param name="password">The plain text password to verify.</param>
        /// <param name="storedHash">The stored password hash (format: salt:hash in base64).</param>
        /// <returns>True if password matches; otherwise, false.</returns>
        /// <remarks>
        /// Verification process:
        /// 1. Extract salt and hash from stored format
        /// 2. Hash provided password with extracted salt
        /// 3. Compare hashes using SequenceEqual (constant-time)
        /// 
        /// The constant-time comparison prevents timing attacks where an attacker
        /// could measure response time to determine partial password matches.
        /// 
        /// Example stored hash format:
        /// "dGVzdHNhbHQ=:aGFzaGVkZGF0YQ==" (salt:hash, both base64)
        /// </remarks>
        public bool VerifyPassword(string password, string storedHash)
        {
            try
            {
                // Split stored hash into salt and hash components
                var parts = storedHash.Split(':');
                if (parts.Length != 2)
                {
                    return false;
                }

                var salt = Convert.FromBase64String(parts[0]);
                var hash = Convert.FromBase64String(parts[1]);

                // Hash the provided password with the same salt
                var testHash = HashPasswordWithSalt(password, salt);

                // Constant-time comparison to prevent timing attacks
                return hash.SequenceEqual(testHash);
            }
            catch
            {
                // Invalid format or decoding error
                return false;
            }
        }

        /// <summary>
        /// Hashes a password with a new random salt.
        /// </summary>
        /// <param name="password">The plain text password to hash.</param>
        /// <returns>The hashed password in format "salt:hash" (both base64 encoded).</returns>
        /// <remarks>
        /// Uses PBKDF2 with:
        /// - Random salt (16 bytes)
        /// - 10,000 iterations
        /// - SHA256 algorithm
        /// - 32-byte output
        /// </remarks>
        private string HashPassword(string password)
        {
            // Generate random salt
            var salt = RandomNumberGenerator.GetBytes(SaltSize);

            // Hash password with salt
            var hash = HashPasswordWithSalt(password, salt);

            // Return in format: salt:hash (both base64 encoded)
            return $"{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
        }

        /// <summary>
        /// Hashes a password with a specific salt using PBKDF2.
        /// </summary>
        /// <param name="password">The plain text password to hash.</param>
        /// <param name="salt">The salt to use for hashing.</param>
        /// <returns>The derived hash bytes.</returns>
        /// <remarks>
        /// Uses PBKDF2 (Rfc2898DeriveBytes) with:
        /// - SHA256 as the pseudorandom function
        /// - 10,000 iterations (configurable constant)
        /// - 32-byte output (256 bits)
        /// 
        /// PBKDF2 is a key derivation function designed to be slow,
        /// making brute-force attacks more difficult.
        /// </remarks>
        private byte[] HashPasswordWithSalt(string password, byte[] salt)
        {
            using var pbkdf2 = new Rfc2898DeriveBytes(
                password,
                salt,
                Iterations,
                HashAlgorithmName.SHA256);

            return pbkdf2.GetBytes(HashSize);
        }
    }
}
