using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;
using System.ComponentModel.DataAnnotations;

namespace SafeVault.Pages.Secrets
{
    /// <summary>
    /// Page model for managing user secrets.
    /// </summary>
    /// <remarks>
    /// Security features:
    /// - Requires authentication to access
    /// - Users can only view and manage their own secrets
    /// - All input is validated server-side
    /// - Uses parameterized queries via EF Core (SQL injection prevention)
    /// - CSRF protection via anti-forgery token
    /// - Output encoding handled automatically by Razor
    /// </remarks>
    [Authorize]
    public class IndexModel : PageModel
    {
        private readonly ApplicationDbContext _context;
        private readonly ILogger<IndexModel> _logger;

        /// <summary>
        /// Initializes a new instance of the IndexModel class.
        /// </summary>
        /// <param name="context">Database context for accessing secrets.</param>
        /// <param name="logger">Logger for security and operational events.</param>
        public IndexModel(ApplicationDbContext context, ILogger<IndexModel> logger)
        {
            _context = context;
            _logger = logger;
        }

        /// <summary>
        /// Gets or sets the list of secrets belonging to the current user.
        /// </summary>
        public IList<Secret> Secrets { get; set; } = new List<Secret>();

        /// <summary>
        /// Gets or sets the input model for creating a new secret.
        /// </summary>
        [BindProperty]
        public SecretInputModel Input { get; set; } = new SecretInputModel();

        /// <summary>
        /// Gets or sets the status message to display to the user.
        /// </summary>
        [TempData]
        public string? StatusMessage { get; set; }

        /// <summary>
        /// Input model for creating a new secret with validation.
        /// </summary>
        public class SecretInputModel
        {
            /// <summary>
            /// Gets or sets the title of the secret.
            /// </summary>
            [Required(ErrorMessage = "Title is required")]
            [StringLength(200, MinimumLength = 1, ErrorMessage = "Title must be between 1 and 200 characters")]
            [Display(Name = "Title")]
            public string Title { get; set; } = string.Empty;

            /// <summary>
            /// Gets or sets the content of the secret (sensitive data).
            /// </summary>
            [Required(ErrorMessage = "Content is required")]
            [StringLength(5000, MinimumLength = 1, ErrorMessage = "Content must be between 1 and 5000 characters")]
            [DataType(DataType.MultilineText)]
            [Display(Name = "Secret Content")]
            public string Content { get; set; } = string.Empty;
        }

        /// <summary>
        /// Handles GET requests to display the user's secrets.
        /// </summary>
        /// <returns>The page result.</returns>
        /// <remarks>
        /// Security: Only displays secrets for the authenticated user (horizontal access control).
        /// Uses parameterized query via EF Core to prevent SQL injection.
        /// </remarks>
        public async Task<IActionResult> OnGetAsync()
        {
            try
            {
                // Get the current user's ID from JWT claims
                var userIdClaim = User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier);
                
                if (userIdClaim == null || !int.TryParse(userIdClaim.Value, out int userId))
                {
                    _logger.LogWarning("User ID claim not found or invalid for authenticated user {UserName}", User.Identity?.Name);
                    return RedirectToPage("/Account/Login");
                }

                // Load only the current user's secrets (data isolation)
                // Uses parameterized query via EF Core - SQL injection safe
                Secrets = await _context.Secrets
                    .Where(s => s.UserId == userId)
                    .OrderByDescending(s => s.CreatedAt)
                    .ToListAsync();
                
                // Get client IP address for security logging
                var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
                
                _logger.LogInformation(
                    "User {UserName} (ID: {UserId}) accessed secrets page with {Count} secrets from IP: {IpAddress}", 
                    User.Identity?.Name, userId, Secrets.Count, ipAddress);
                
                return Page();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error loading secrets for user {UserName}", User.Identity?.Name);
                StatusMessage = "Error loading secrets. Please try again.";
                Secrets = new List<Secret>();
                return Page();
            }
        }

        /// <summary>
        /// Handles POST requests to create a new secret.
        /// </summary>
        /// <returns>Redirect to the same page on success, or page with validation errors.</returns>
        /// <remarks>
        /// Security: Validates all inputs, uses parameterized query, ensures user can only create their own secrets.
        /// </remarks>
        public async Task<IActionResult> OnPostAsync()
        {
            // Reload secrets list in case of validation failure
            await LoadSecretsAsync();

            if (!ModelState.IsValid)
            {
                _logger.LogWarning("Invalid model state for secret creation by user {UserName}", User.Identity?.Name);
                return Page();
            }

            try
            {
                // Get client IP address for security logging
                var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

                // Get the current user's ID from JWT claims
                var userIdClaim = User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier);
                
                if (userIdClaim == null || !int.TryParse(userIdClaim.Value, out int userId))
                {
                    _logger.LogWarning("User ID claim not found during secret creation for {UserName}", User.Identity?.Name);
                    ModelState.AddModelError(string.Empty, "Unable to identify user. Please log in again.");
                    return Page();
                }

                // Create new secret with validated input
                var secret = new Secret
                {
                    Title = Input.Title,
                    Content = Input.Content,
                    UserId = userId, // Associate with current user
                    CreatedAt = DateTime.UtcNow
                };

                // Save to database using parameterized query (SQL injection safe)
                _context.Secrets.Add(secret);
                await _context.SaveChangesAsync();

                // Log secret creation (NEVER log Title or Content - sensitive data)
                _logger.LogInformation(
                    "Secret created: SecretId={SecretId} by User {UserName} (ID: {UserId}) from IP: {IpAddress}", 
                    secret.Id, User.Identity?.Name, userId, ipAddress);

                // Clear the form
                Input = new SecretInputModel();
                StatusMessage = "Secret created successfully!";
                
                return RedirectToPage();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error creating secret for user {UserName}", User.Identity?.Name);
                ModelState.AddModelError(string.Empty, "An error occurred while saving the secret. Please try again.");
                return Page();
            }
        }

        /// <summary>
        /// Loads the current user's secrets from the database.
        /// </summary>
        /// <remarks>
        /// Security: Uses parameterized query via EF Core to prevent SQL injection.
        /// Only loads secrets for the authenticated user (data isolation).
        /// </remarks>
        private async Task LoadSecretsAsync()
        {
            try
            {
                var userIdClaim = User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier);
                
                if (userIdClaim != null && int.TryParse(userIdClaim.Value, out int userId))
                {
                    // Load user's secrets using parameterized query (SQL injection safe)
                    Secrets = await _context.Secrets
                        .Where(s => s.UserId == userId)
                        .OrderByDescending(s => s.CreatedAt)
                        .ToListAsync();
                }
                else
                {
                    Secrets = new List<Secret>();
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error loading secrets for user {UserName}", User.Identity?.Name);
                Secrets = new List<Secret>();
            }
        }
    }
}
