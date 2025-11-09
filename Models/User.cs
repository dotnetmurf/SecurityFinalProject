using System.ComponentModel.DataAnnotations;

namespace SafeVault.Models;

/// <summary>
/// Represents a user in the SafeVault application with secure credential management.
/// </summary>
/// <remarks>
/// This model implements comprehensive input validation to prevent SQL injection,
/// XSS attacks, and other security vulnerabilities through data annotations.
/// 
/// Security Measures:
/// - Username validated for alphanumeric characters only
/// - Email validated with proper format checking
/// - Password stored as hash (never plain text)
/// - String lengths enforced to prevent buffer overflow attacks
/// </remarks>
public class User
{
    /// <summary>
    /// Gets or sets the unique identifier for the user.
    /// </summary>
    /// <remarks>
    /// Primary key for database operations.
    /// </remarks>
    [Key]
    public int Id { get; set; }

    /// <summary>
    /// Gets or sets the username for the user account.
    /// </summary>
    /// <remarks>
    /// Security Constraints:
    /// - Required field (cannot be null or empty)
    /// - Length: 3-50 characters
    /// - Pattern: Alphanumeric characters only (a-z, A-Z, 0-9)
    /// - Prevents: SQL injection, XSS, command injection
    /// </remarks>
    [Required(ErrorMessage = "Username is required")]
    [StringLength(50, MinimumLength = 3, ErrorMessage = "Username must be between 3 and 50 characters")]
    [RegularExpression(@"^[a-zA-Z0-9]+$", ErrorMessage = "Username can only contain letters and numbers")]
    [Display(Name = "Username")]
    public string Username { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the email address for the user account.
    /// </summary>
    /// <remarks>
    /// Security Constraints:
    /// - Required field (cannot be null or empty)
    /// - Maximum length: 100 characters
    /// - Format: Valid email address format
    /// - Prevents: Email injection, format string attacks
    /// </remarks>
    [Required(ErrorMessage = "Email is required")]
    [EmailAddress(ErrorMessage = "Invalid email address format")]
    [StringLength(100, ErrorMessage = "Email cannot exceed 100 characters")]
    [Display(Name = "Email Address")]
    public string Email { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the password hash for the user account.
    /// </summary>
    /// <remarks>
    /// CRITICAL SECURITY NOTE:
    /// - This field stores the HASHED password, never plain text
    /// - Hashing algorithm: PBKDF2 with salt (minimum 10,000 iterations)
    /// - Should be set through authentication service only
    /// - Never log or display this value
    /// - Required field to ensure password is always set
    /// </remarks>
    [Required(ErrorMessage = "Password hash is required")]
    public string PasswordHash { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the role assigned to the user.
    /// </summary>
    /// <remarks>
    /// Valid Roles:
    /// - "User" (default): Standard user access
    /// - "Admin": Administrative privileges
    /// 
    /// Security Note:
    /// - Default value ensures principle of least privilege
    /// - Role changes should be audited
    /// - Used for authorization checks throughout application
    /// </remarks>
    [Required(ErrorMessage = "Role is required")]
    [StringLength(20, ErrorMessage = "Role cannot exceed 20 characters")]
    [Display(Name = "User Role")]
    public string Role { get; set; } = "User";

    /// <summary>
    /// Gets or sets the date and time when the user account was created.
    /// </summary>
    /// <remarks>
    /// Automatically set during user registration.
    /// Used for audit trails and account age verification.
    /// Stored in UTC to avoid timezone issues.
    /// </remarks>
    [Display(Name = "Created At")]
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Gets or sets the collection of secrets associated with this user.
    /// </summary>
    /// <remarks>
    /// Navigation property for Entity Framework Core relationship.
    /// Represents one-to-many relationship: One user can have many secrets.
    /// Configured with cascade delete to remove secrets when user is deleted.
    /// </remarks>
    public virtual ICollection<Secret> Secrets { get; set; } = new List<Secret>();
}
