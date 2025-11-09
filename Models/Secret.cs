using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace SafeVault.Models;

/// <summary>
/// Represents a secret (sensitive data) stored in the SafeVault application.
/// </summary>
/// <remarks>
/// This model stores encrypted sensitive information such as passwords, API keys,
/// financial records, and other confidential data with comprehensive validation.
/// 
/// Security Measures:
/// - Input validation on all user-provided fields
/// - Content will be encrypted at application layer
/// - Foreign key relationship ensures data isolation per user
/// - Audit fields track creation and modification
/// </remarks>
public class Secret
{
    /// <summary>
    /// Gets or sets the unique identifier for the secret.
    /// </summary>
    /// <remarks>
    /// Primary key for database operations.
    /// </remarks>
    [Key]
    public int Id { get; set; }

    /// <summary>
    /// Gets or sets the title or name of the secret.
    /// </summary>
    /// <remarks>
    /// Security Constraints:
    /// - Required field (cannot be null or empty)
    /// - Maximum length: 200 characters to prevent buffer overflow
    /// - Should be descriptive but not reveal sensitive content
    /// 
    /// Examples:
    /// - "Gmail Password"
    /// - "AWS API Key"
    /// - "Bank Account Details"
    /// </remarks>
    [Required(ErrorMessage = "Title is required")]
    [StringLength(200, ErrorMessage = "Title cannot exceed 200 characters")]
    [Display(Name = "Secret Title")]
    public string Title { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the encrypted content of the secret.
    /// </summary>
    /// <remarks>
    /// CRITICAL SECURITY NOTE:
    /// - This field contains the actual sensitive data
    /// - Should be encrypted before storing in database
    /// - Should be decrypted only when explicitly requested by authorized user
    /// - Never log or display in plain text
    /// - Required field ensures no empty secrets are stored
    /// 
    /// Encryption Details:
    /// - Algorithm: AES-256 (to be implemented in service layer)
    /// - Key Management: User-specific or application-level keys
    /// - Always validate and sanitize before encryption
    /// </remarks>
    [Required(ErrorMessage = "Content is required")]
    [DataType(DataType.MultilineText)]
    [Display(Name = "Secret Content")]
    public string Content { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the user ID that owns this secret.
    /// </summary>
    /// <remarks>
    /// Foreign Key Relationship:
    /// - Links this secret to a specific user
    /// - Enforces data isolation (users can only access their own secrets)
    /// - Required to ensure every secret has an owner
    /// - Used in authorization checks
    /// 
    /// Security Impact:
    /// - Prevents horizontal privilege escalation
    /// - Enables cascade delete when user is removed
    /// - Critical for multi-tenant data security
    /// </remarks>
    [Required(ErrorMessage = "User ID is required")]
    [Display(Name = "Owner User ID")]
    public int UserId { get; set; }

    /// <summary>
    /// Gets or sets the date and time when the secret was created.
    /// </summary>
    /// <remarks>
    /// Audit Information:
    /// - Automatically set when secret is first saved
    /// - Stored in UTC to avoid timezone issues
    /// - Used for audit trails and compliance
    /// - Immutable after creation
    /// </remarks>
    [Display(Name = "Created At")]
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Gets or sets the date and time when the secret was last updated.
    /// </summary>
    /// <remarks>
    /// Audit Information:
    /// - Nullable to distinguish between created and never-updated secrets
    /// - Updated automatically when secret content changes
    /// - Stored in UTC to avoid timezone issues
    /// - Used for tracking modifications and compliance
    /// </remarks>
    [Display(Name = "Last Updated")]
    public DateTime? UpdatedAt { get; set; }

    /// <summary>
    /// Gets or sets the user who owns this secret.
    /// </summary>
    /// <remarks>
    /// Navigation Property:
    /// - Entity Framework Core relationship mapping
    /// - Represents many-to-one relationship: Many secrets belong to one user
    /// - Enables lazy loading of user information when needed
    /// - ForeignKey attribute links to UserId property
    /// 
    /// Usage:
    /// - Access user details: secret.User.Username
    /// - Query secrets with user: context.Secrets.Include(s => s.User)
    /// </remarks>
    [ForeignKey(nameof(UserId))]
    public virtual User? User { get; set; }
}
