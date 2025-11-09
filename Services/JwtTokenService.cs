using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using SafeVault.Models;

namespace SafeVault.Services
{
    /// <summary>
    /// Service for generating and validating JWT tokens.
    /// </summary>
    /// <remarks>
    /// This implementation uses HS256 (HMAC-SHA256) signing algorithm for token security.
    /// The secret key is stored in configuration (appsettings.json) or user secrets.
    /// 
    /// Security features:
    /// - Token signing with secret key (minimum 32 characters)
    /// - Configurable expiration time (default 60 minutes)
    /// - Claims-based identity with user information
    /// - Validation of issuer, audience, and signature
    /// 
    /// Configuration requirements in appsettings.json:
    /// {
    ///   "Jwt": {
    ///     "Key": "your-secret-key-minimum-32-characters",
    ///     "Issuer": "SafeVaultApp",
    ///     "Audience": "SafeVaultUsers",
    ///     "ExpirationMinutes": 60
    ///   }
    /// }
    /// 
    /// Reference: aspnetcore-security.instructions.md#jwt-authentication-for-apis
    /// </remarks>
    public class JwtTokenService : IJwtTokenService
    {
        private readonly IConfiguration _configuration;
        private readonly string _secretKey;
        private readonly string _issuer;
        private readonly string _audience;
        private readonly int _expirationMinutes;

        /// <summary>
        /// Initializes a new instance of the <see cref="JwtTokenService"/> class.
        /// </summary>
        /// <param name="configuration">Application configuration containing JWT settings.</param>
        /// <exception cref="ArgumentNullException">Thrown when configuration is null.</exception>
        /// <exception cref="InvalidOperationException">Thrown when JWT configuration is missing or invalid.</exception>
        public JwtTokenService(IConfiguration configuration)
        {
            _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));

            // Load JWT configuration
            _secretKey = _configuration["Jwt:Key"] 
                ?? throw new InvalidOperationException("JWT Key is not configured");
            _issuer = _configuration["Jwt:Issuer"] 
                ?? throw new InvalidOperationException("JWT Issuer is not configured");
            _audience = _configuration["Jwt:Audience"] 
                ?? throw new InvalidOperationException("JWT Audience is not configured");
            
            // Parse expiration minutes (default to 60 if not specified)
            if (!int.TryParse(_configuration["Jwt:ExpirationMinutes"], out _expirationMinutes))
            {
                _expirationMinutes = 60;
            }

            // Validate secret key length (minimum 32 characters for HS256)
            if (_secretKey.Length < 32)
            {
                throw new InvalidOperationException(
                    "JWT Key must be at least 32 characters long for HS256 algorithm");
            }
        }

        /// <summary>
        /// Generates a JWT token for an authenticated user.
        /// </summary>
        /// <param name="user">The user for whom to generate the token.</param>
        /// <returns>A JWT token string that can be used for authentication.</returns>
        /// <exception cref="ArgumentNullException">Thrown when user is null.</exception>
        /// <remarks>
        /// Token includes the following claims:
        /// - NameIdentifier (sub): User ID
        /// - Name: Username
        /// - Email: User email address
        /// - Role: User role for authorization
        /// - Jti: Unique token identifier (GUID)
        /// 
        /// Token expiration is set based on configuration (default 60 minutes).
        /// 
        /// Example usage:
        /// <code>
        /// var token = jwtTokenService.GenerateToken(user);
        /// // Store token in HttpOnly cookie or return in response
        /// </code>
        /// </remarks>
        public string GenerateToken(User user)
        {
            if (user == null)
            {
                throw new ArgumentNullException(nameof(user));
            }

            // Create claims for the token
            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new Claim(ClaimTypes.Name, user.Username),
                new Claim(ClaimTypes.Email, user.Email),
                new Claim(ClaimTypes.Role, user.Role),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
            };

            // Create signing credentials using secret key
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_secretKey));
            var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            // Create the JWT token
            var token = new JwtSecurityToken(
                issuer: _issuer,
                audience: _audience,
                claims: claims,
                expires: DateTime.UtcNow.AddMinutes(_expirationMinutes),
                signingCredentials: credentials
            );

            // Serialize token to string
            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        /// <summary>
        /// Validates a JWT token and extracts user claims.
        /// </summary>
        /// <param name="token">The JWT token to validate.</param>
        /// <returns>True if the token is valid; otherwise, false.</returns>
        /// <remarks>
        /// Validation performs the following checks:
        /// - Signature verification using secret key
        /// - Token expiration (lifetime validation)
        /// - Issuer validation (matches configured issuer)
        /// - Audience validation (matches configured audience)
        /// 
        /// If any validation fails, returns false.
        /// 
        /// Example usage:
        /// <code>
        /// if (jwtTokenService.ValidateToken(tokenString))
        /// {
        ///     // Token is valid, proceed with authorization
        /// }
        /// </code>
        /// </remarks>
        public bool ValidateToken(string token)
        {
            if (string.IsNullOrEmpty(token))
            {
                return false;
            }

            var tokenHandler = new JwtSecurityTokenHandler();
            var key = Encoding.UTF8.GetBytes(_secretKey);

            try
            {
                // Define validation parameters
                var validationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidateAudience = true,
                    ValidateLifetime = true,
                    ValidateIssuerSigningKey = true,
                    ValidIssuer = _issuer,
                    ValidAudience = _audience,
                    IssuerSigningKey = new SymmetricSecurityKey(key),
                    ClockSkew = TimeSpan.Zero // Remove default 5-minute tolerance
                };

                // Validate token
                tokenHandler.ValidateToken(token, validationParameters, out SecurityToken validatedToken);

                return true;
            }
            catch (SecurityTokenException)
            {
                // Token validation failed (expired, invalid signature, etc.)
                return false;
            }
            catch (Exception)
            {
                // Other validation errors
                return false;
            }
        }
    }
}
