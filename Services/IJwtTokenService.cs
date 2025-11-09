using SafeVault.Models;

namespace SafeVault.Services
{
    /// <summary>
    /// Interface for JWT token generation and validation service.
    /// </summary>
    /// <remarks>
    /// This service is responsible for creating secure JWT tokens for authenticated users
    /// and validating tokens for authorization purposes.
    /// 
    /// Security considerations:
    /// - Tokens are signed with HS256 algorithm
    /// - Token expiration is configurable (default 60 minutes)
    /// - Claims include UserId, Username, Email, and Role for authorization
    /// - Secret key must be at least 32 characters for HS256
    /// 
    /// Reference: aspnetcore-security.instructions.md#jwt-authentication-for-apis
    /// </remarks>
    public interface IJwtTokenService
    {
        /// <summary>
        /// Generates a JWT token for an authenticated user.
        /// </summary>
        /// <param name="user">The user for whom to generate the token.</param>
        /// <returns>A JWT token string that can be used for authentication.</returns>
        /// <remarks>
        /// The generated token includes the following claims:
        /// - NameIdentifier: User ID
        /// - Name: Username
        /// - Email: User email address
        /// - Role: User role (Admin, User, etc.)
        /// - Jti: Unique token identifier
        /// 
        /// Token is valid for the configured expiration time (default 60 minutes).
        /// </remarks>
        /// <exception cref="ArgumentNullException">Thrown when user is null.</exception>
        string GenerateToken(User user);

        /// <summary>
        /// Validates a JWT token and extracts user claims.
        /// </summary>
        /// <param name="token">The JWT token to validate.</param>
        /// <returns>True if the token is valid; otherwise, false.</returns>
        /// <remarks>
        /// Validation includes:
        /// - Signature verification
        /// - Expiration check
        /// - Issuer validation
        /// - Audience validation
        /// </remarks>
        bool ValidateToken(string token);
    }
}
