using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using SafeVault.Models;

namespace SafeVault.Data;

/// <summary>
/// Database context for the SafeVault application.
/// </summary>
/// <remarks>
/// This context manages database operations for:
/// - ASP.NET Core Identity (users, roles, claims)
/// - Custom User entities with secure credentials
/// - Secret entities with encrypted sensitive data
/// 
/// Security Features:
/// - Parameterized queries (automatic with EF Core)
/// - SQL injection prevention through LINQ
/// - Relationship constraints for data isolation
/// - Cascade delete for orphaned secrets
/// </remarks>
public class ApplicationDbContext : IdentityDbContext
{
    /// <summary>
    /// Initializes a new instance of the <see cref="ApplicationDbContext"/> class.
    /// </summary>
    /// <param name="options">The database context options.</param>
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
        : base(options)
    {
    }

    /// <summary>
    /// Gets or sets the Users table.
    /// </summary>
    /// <remarks>
    /// Contains user account information including:
    /// - Username (validated, alphanumeric only)
    /// - Email (validated format)
    /// - Password hash (PBKDF2 with salt)
    /// - Role (User or Admin)
    /// 
    /// Security Note:
    /// - All queries are parameterized automatically by EF Core
    /// - Never store plain text passwords
    /// - Access should be restricted to authentication services
    /// </remarks>
    public new DbSet<User> Users { get; set; }

    /// <summary>
    /// Gets or sets the Secrets table.
    /// </summary>
    /// <remarks>
    /// Contains encrypted sensitive data:
    /// - Title (descriptive, not sensitive)
    /// - Content (encrypted sensitive information)
    /// - Foreign key to User (data isolation)
    /// - Audit timestamps
    /// 
    /// Security Note:
    /// - Content should be encrypted before storage
    /// - Access filtered by UserId to prevent data leakage
    /// - All queries must include user authorization checks
    /// </remarks>
    public DbSet<Secret> Secrets { get; set; }

    /// <summary>
    /// Configures the entity relationships and database constraints.
    /// </summary>
    /// <param name="modelBuilder">The model builder used to configure entities.</param>
    /// <remarks>
    /// Configuration includes:
    /// - User-Secret one-to-many relationship
    /// - Cascade delete for orphaned secrets
    /// - Index on Username for performance
    /// - Index on Email for performance
    /// - Unique constraint on Username
    /// - Unique constraint on Email
    /// 
    /// Security Impact:
    /// - Indexes improve query performance (reduces DoS risk)
    /// - Cascade delete ensures no orphaned sensitive data
    /// - Unique constraints prevent duplicate accounts
    /// </remarks>
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // Configure User entity
        modelBuilder.Entity<User>(entity =>
        {
            // Create index on Username for faster lookups
            entity.HasIndex(u => u.Username)
                .IsUnique()
                .HasDatabaseName("IX_Users_Username");

            // Create index on Email for faster lookups
            entity.HasIndex(u => u.Email)
                .IsUnique()
                .HasDatabaseName("IX_Users_Email");

            // Configure Username as required with max length
            entity.Property(u => u.Username)
                .IsRequired()
                .HasMaxLength(50);

            // Configure Email as required with max length
            entity.Property(u => u.Email)
                .IsRequired()
                .HasMaxLength(100);

            // Configure PasswordHash as required
            entity.Property(u => u.PasswordHash)
                .IsRequired();

            // Configure Role with default value
            entity.Property(u => u.Role)
                .IsRequired()
                .HasMaxLength(20)
                .HasDefaultValue("User");

            // Configure relationship: User has many Secrets
            entity.HasMany(u => u.Secrets)
                .WithOne(s => s.User)
                .HasForeignKey(s => s.UserId)
                .OnDelete(DeleteBehavior.Cascade); // Delete secrets when user is deleted
        });

        // Configure Secret entity
        modelBuilder.Entity<Secret>(entity =>
        {
            // Create index on UserId for faster filtered queries
            entity.HasIndex(s => s.UserId)
                .HasDatabaseName("IX_Secrets_UserId");

            // Create composite index on UserId and CreatedAt for efficient sorting
            entity.HasIndex(s => new { s.UserId, s.CreatedAt })
                .HasDatabaseName("IX_Secrets_UserId_CreatedAt");

            // Configure Title as required with max length
            entity.Property(s => s.Title)
                .IsRequired()
                .HasMaxLength(200);

            // Configure Content as required (encrypted data)
            entity.Property(s => s.Content)
                .IsRequired();

            // Configure CreatedAt with default value
            entity.Property(s => s.CreatedAt)
                .IsRequired()
                .HasDefaultValueSql("CURRENT_TIMESTAMP");

            // Configure UpdatedAt as nullable
            entity.Property(s => s.UpdatedAt)
                .IsRequired(false);
        });
    }
}
