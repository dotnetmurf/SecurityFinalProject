using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using SafeVault.Services;
using System.ComponentModel.DataAnnotations;

namespace SafeVault.Pages.Account
{
    /// <summary>
    /// Page model for user registration functionality
    /// </summary>
    /// <remarks>
    /// Handles new user account creation with secure password hashing and validation.
    /// Implements server-side validation with data annotations.
    /// Rate limited to 3 attempts per hour to prevent abuse (H-01 fix).
    /// Follows security best practices from aspnetcore-security.instructions.md.
    /// </remarks>
    [EnableRateLimiting("register")]
    public class RegisterModel : PageModel
    {
        private readonly IAuthenticationService _authService;
        private readonly ILogger<RegisterModel> _logger;

        /// <summary>
        /// Initializes a new instance of the RegisterModel
        /// </summary>
        /// <param name="authService">Authentication service for user registration</param>
        /// <param name="logger">Logger for security event tracking</param>
        public RegisterModel(IAuthenticationService authService, ILogger<RegisterModel> logger)
        {
            _authService = authService;
            _logger = logger;
        }

        /// <summary>
        /// Input model for registration form data
        /// </summary>
        [BindProperty]
        public InputModel Input { get; set; } = new InputModel();

        /// <summary>
        /// Return URL after successful registration
        /// </summary>
        public string? ReturnUrl { get; set; }

        /// <summary>
        /// Error message to display to user
        /// </summary>
        [TempData]
        public string? ErrorMessage { get; set; }

        /// <summary>
        /// Input model with validation rules for registration form
        /// </summary>
        public class InputModel
        {
            /// <summary>
            /// Username for the new account (3-50 characters, alphanumeric and underscore only)
            /// </summary>
            [Required(ErrorMessage = "Username is required")]
            [StringLength(50, MinimumLength = 3, ErrorMessage = "Username must be between 3 and 50 characters")]
            [RegularExpression(@"^[a-zA-Z0-9_]+$", ErrorMessage = "Username can only contain letters, numbers, and underscores")]
            [Display(Name = "Username")]
            public string Username { get; set; } = string.Empty;

            /// <summary>
            /// Email address for the new account (valid email format, max 100 characters)
            /// </summary>
            [Required(ErrorMessage = "Email is required")]
            [EmailAddress(ErrorMessage = "Invalid email address format")]
            [StringLength(100, ErrorMessage = "Email cannot exceed 100 characters")]
            [Display(Name = "Email")]
            public string Email { get; set; } = string.Empty;

            /// <summary>
            /// Password for the new account (minimum 8 characters with complexity requirements)
            /// </summary>
            [Required(ErrorMessage = "Password is required")]
            [StringLength(100, MinimumLength = 8, ErrorMessage = "Password must be at least 8 characters long")]
            [DataType(DataType.Password)]
            [Display(Name = "Password")]
            [RegularExpression(@"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$",
                ErrorMessage = "Password must contain at least one uppercase letter, one lowercase letter, one digit, and one special character")]
            public string Password { get; set; } = string.Empty;

            /// <summary>
            /// Confirmation password (must match Password field)
            /// </summary>
            [Required(ErrorMessage = "Please confirm your password")]
            [DataType(DataType.Password)]
            [Display(Name = "Confirm Password")]
            [Compare("Password", ErrorMessage = "Passwords do not match")]
            public string ConfirmPassword { get; set; } = string.Empty;
        }

        /// <summary>
        /// Handles GET requests to display the registration form
        /// </summary>
        /// <param name="returnUrl">Optional return URL after successful registration</param>
        public void OnGet(string? returnUrl = null)
        {
            ReturnUrl = returnUrl;
        }

        /// <summary>
        /// Handles POST requests to process registration form submission
        /// </summary>
        /// <param name="returnUrl">Optional return URL after successful registration</param>
        /// <returns>Redirects to login page on success, or returns to registration page with errors</returns>
        /// <remarks>
        /// Security features:
        /// - Server-side validation of all inputs
        /// - Password complexity enforcement
        /// - PBKDF2 password hashing via AuthenticationService
        /// - Unique username and email validation
        /// - Default "User" role assignment
        /// - Security event logging
        /// </remarks>
        public async Task<IActionResult> OnPostAsync(string? returnUrl = null)
        {
            ReturnUrl = returnUrl;

            // Validate model state
            if (!ModelState.IsValid)
            {
                return Page();
            }

            try
            {
                // Get client IP address for logging
                var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

                // Register new user with default "User" role
                var user = await _authService.RegisterUserAsync(
                    Input.Username,
                    Input.Email,
                    Input.Password,
                    "User"); // Default role

                // Log successful registration (don't log password)
                _logger.LogInformation(
                    "New user registered successfully: {Username} ({Email}) from IP: {IpAddress}",
                    Input.Username,
                    Input.Email,
                    ipAddress);

                // Set success message
                TempData["SuccessMessage"] = "Registration successful! Please log in.";

                // Redirect to login page
                return RedirectToPage("./Login", new { returnUrl = ReturnUrl });
            }
            catch (ArgumentException ex)
            {
                // Handle validation errors (duplicate username/email, invalid input)
                _logger.LogWarning(
                    "Registration failed for {Username}: {Message}",
                    Input.Username,
                    ex.Message);

                ModelState.AddModelError(string.Empty, ex.Message);
                return Page();
            }
            catch (Exception ex)
            {
                // Handle unexpected errors
                _logger.LogError(
                    ex,
                    "Unexpected error during registration for {Username}",
                    Input.Username);

                ModelState.AddModelError(string.Empty, "An unexpected error occurred. Please try again.");
                return Page();
            }
        }
    }
}
