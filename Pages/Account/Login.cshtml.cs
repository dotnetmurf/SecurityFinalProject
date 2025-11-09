using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using SafeVault.Services;
using System.ComponentModel.DataAnnotations;

namespace SafeVault.Pages.Account
{
    /// <summary>
    /// Page model for user login functionality
    /// </summary>
    /// <remarks>
    /// Handles user authentication with JWT token generation.
    /// Implements secure session management with HttpOnly cookies.
    /// Includes account lockout protection against brute force attacks.
    /// Rate limited to 5 attempts per 15 minutes (H-01 fix).
    /// Follows security best practices from aspnetcore-security.instructions.md.
    /// </remarks>
    [EnableRateLimiting("login")]
    public class LoginModel : PageModel
    {
        private readonly IAuthenticationService _authService;
        private readonly ILogger<LoginModel> _logger;

        /// <summary>
        /// Initializes a new instance of the LoginModel
        /// </summary>
        /// <param name="authService">Authentication service for user login</param>
        /// <param name="logger">Logger for security event tracking</param>
        public LoginModel(IAuthenticationService authService, ILogger<LoginModel> logger)
        {
            _authService = authService;
            _logger = logger;
        }

        /// <summary>
        /// Input model for login form data
        /// </summary>
        [BindProperty]
        public InputModel Input { get; set; } = new InputModel();

        /// <summary>
        /// Return URL after successful login
        /// </summary>
        public string? ReturnUrl { get; set; }

        /// <summary>
        /// Error message to display to user
        /// </summary>
        [TempData]
        public string? ErrorMessage { get; set; }

        /// <summary>
        /// Success message (e.g., from registration)
        /// </summary>
        [TempData]
        public string? SuccessMessage { get; set; }

        /// <summary>
        /// Input model with validation rules for login form
        /// </summary>
        public class InputModel
        {
            /// <summary>
            /// Username for authentication
            /// </summary>
            [Required(ErrorMessage = "Username is required")]
            [Display(Name = "Username")]
            public string Username { get; set; } = string.Empty;

            /// <summary>
            /// Password for authentication
            /// </summary>
            [Required(ErrorMessage = "Password is required")]
            [DataType(DataType.Password)]
            [Display(Name = "Password")]
            public string Password { get; set; } = string.Empty;

            /// <summary>
            /// Remember me option to extend session lifetime
            /// </summary>
            [Display(Name = "Remember me?")]
            public bool RememberMe { get; set; }
        }

        /// <summary>
        /// Handles GET requests to display the login form
        /// </summary>
        /// <param name="returnUrl">Optional return URL after successful login</param>
        public void OnGet(string? returnUrl = null)
        {
            // Clear any existing error messages from previous attempts
            if (!string.IsNullOrEmpty(ErrorMessage))
            {
                ModelState.AddModelError(string.Empty, ErrorMessage);
            }

            ReturnUrl = returnUrl;
        }

        /// <summary>
        /// Handles POST requests to process login form submission
        /// </summary>
        /// <param name="returnUrl">Optional return URL after successful login</param>
        /// <returns>Redirects to return URL or Secrets page on success, or returns to login page with errors</returns>
        /// <remarks>
        /// Security features:
        /// - Server-side validation of credentials
        /// - JWT token generation via AuthenticationService
        /// - Secure HttpOnly cookie storage
        /// - Failed login attempt tracking and logging
        /// - Protection against timing attacks (constant-time comparison in AuthenticationService)
        /// - Prevents username enumeration by using generic error messages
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

                // Authenticate user and get JWT token
                var (user, token) = await _authService.AuthenticateUserAsync(
                    Input.Username,
                    Input.Password);

                // Check if authentication succeeded
                if (user == null || string.IsNullOrEmpty(token))
                {
                    // Log failed login attempt (don't reveal if username exists)
                    _logger.LogWarning(
                        "Failed login attempt for username: {Username} from IP: {IpAddress}",
                        Input.Username,
                        ipAddress);

                    ModelState.AddModelError(string.Empty, "Invalid username or password.");
                    return Page();
                }

                // Store JWT token in HttpOnly cookie
                var cookieOptions = new CookieOptions
                {
                    HttpOnly = true, // Prevent JavaScript access
                    Secure = true, // HTTPS only
                    SameSite = SameSiteMode.Strict, // CSRF protection
                    Expires = Input.RememberMe 
                        ? DateTimeOffset.UtcNow.AddDays(30) 
                        : DateTimeOffset.UtcNow.AddHours(1)
                };

                Response.Cookies.Append("AuthToken", token, cookieOptions);

                // Log successful login
                _logger.LogInformation(
                    "User {Username} (ID: {UserId}) logged in successfully from IP: {IpAddress}",
                    user.Username,
                    user.Id,
                    ipAddress);

                // Redirect to return URL or default to Secrets page
                if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl))
                {
                    return LocalRedirect(returnUrl);
                }
                else
                {
                    return RedirectToPage("/Secrets/Index");
                }
            }
            catch (ArgumentException ex)
            {
                // Handle validation errors
                _logger.LogWarning(
                    "Login validation error for {Username}: {Message}",
                    Input.Username,
                    ex.Message);

                ModelState.AddModelError(string.Empty, "Invalid username or password.");
                return Page();
            }
            catch (Exception ex)
            {
                // Handle unexpected errors
                _logger.LogError(
                    ex,
                    "Unexpected error during login for {Username}",
                    Input.Username);

                ModelState.AddModelError(string.Empty, "An unexpected error occurred. Please try again.");
                return Page();
            }
        }
    }
}
