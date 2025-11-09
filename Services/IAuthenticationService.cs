using SafeVault.Models;

namespace SafeVault.Services
{
    /// <summary>
    /// Interface for authentication service handling user registration and login.
    /// </summary>
    /// <remarks>
    /// This service provides secure user authentication functionality including:
    /// - User registration with password hashing
    /// - User authentication with credential validation
    /// - Password verification against stored hashes
    /// 
    /// Security features:
    /// - PBKDF2 password hashing with salt
    /// - Minimum 10,000 iterations for key derivation
    /// - Unique salt per password
    /// - Secure password comparison
    /// 
    /// Reference: aspnetcore-security.instructions.md#password-security
    /// </remarks>
    public interface IAuthenticationService
    {
        /// <summary>
        /// Registers a new user with hashed password.
        /// </summary>
        /// <param name="username">The desired username (must be unique).</param>
        /// <param name="email">The user's email address (must be unique).</param>
        /// <param name="password">The plain text password to hash and store.</param>
        /// <param name="role">The role to assign (default: "User").</param>
        /// <returns>The newly created User object with hashed password.</returns>
        /// <exception cref="ArgumentException">Thrown when username or email already exists.</exception>
        /// <exception cref="InvalidOperationException">Thrown when registration fails.</exception>
        /// <remarks>
        /// Password is hashed using PBKDF2 with:
        /// - Random salt (16 bytes)
        /// - 10,000 iterations
        /// - SHA256 algorithm
        /// - 32-byte hash output
        /// 
        /// Stored format: salt:hash (both base64 encoded)
        /// </remarks>
        Task<User> RegisterUserAsync(string username, string email, string password, string role = "User");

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
        /// 1. Look up user by username
        /// 2. Extract salt from stored password hash
        /// 3. Hash provided password with same salt
        /// 4. Compare hashes using constant-time comparison
        /// 5. Generate JWT token if authentication successful
        /// 
        /// Returns null for both user and token if authentication fails.
        /// </remarks>
        Task<(User? user, string? token)> AuthenticateUserAsync(string username, string password);

        /// <summary>
        /// Verifies a password against a stored hash.
        /// </summary>
        /// <param name="password">The plain text password to verify.</param>
        /// <param name="storedHash">The stored password hash (format: salt:hash).</param>
        /// <returns>True if password matches; otherwise, false.</returns>
        /// <remarks>
        /// Uses constant-time comparison to prevent timing attacks.
        /// </remarks>
        bool VerifyPassword(string password, string storedHash);
    }
}
