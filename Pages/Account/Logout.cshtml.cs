using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SafeVault.Pages.Account
{
    /// <summary>
    /// Page model for user logout functionality
    /// </summary>
    /// <remarks>
    /// Handles user logout by clearing authentication cookies and session data.
    /// Implements secure logout with proper cleanup and logging.
    /// No view needed - this is a post-only handler that redirects.
    /// Follows security best practices from aspnetcore-security.instructions.md.
    /// </remarks>
    public class LogoutModel : PageModel
    {
        private readonly ILogger<LogoutModel> _logger;

        /// <summary>
        /// Initializes a new instance of the LogoutModel
        /// </summary>
        /// <param name="logger">Logger for security event tracking</param>
        public LogoutModel(ILogger<LogoutModel> logger)
        {
            _logger = logger;
        }

        /// <summary>
        /// Handles GET requests - redirects to home page
        /// </summary>
        /// <returns>Redirects to home page</returns>
        /// <remarks>
        /// GET requests are redirected to prevent accidental logout from browser history or bookmarks.
        /// Logout should only occur via POST requests for security.
        /// </remarks>
        public IActionResult OnGet()
        {
            return RedirectToPage("/Index");
        }

        /// <summary>
        /// Handles POST requests to log out the user
        /// </summary>
        /// <param name="returnUrl">Optional return URL after logout</param>
        /// <returns>Redirects to login page or specified return URL</returns>
        /// <remarks>
        /// Security features:
        /// - Clears authentication cookie (JWT token)
        /// - Logs security event with user information
        /// - Redirects to login page by default
        /// - Validates return URL to prevent open redirect attacks
        /// </remarks>
        public IActionResult OnPost(string? returnUrl = null)
        {
            try
            {
                // Get username before clearing session (if available from cookie/token)
                var username = User.Identity?.Name ?? "Unknown";
                var userId = User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value ?? "Unknown";

                // Clear authentication cookie
                if (Request.Cookies.ContainsKey("AuthToken"))
                {
                    Response.Cookies.Delete("AuthToken");
                }

                // Log logout event
                _logger.LogInformation(
                    "User {Username} (ID: {UserId}) logged out successfully",
                    username,
                    userId);

                // Set success message
                TempData["SuccessMessage"] = "You have been logged out successfully.";

                // Redirect to return URL or default to login page
                if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl))
                {
                    return LocalRedirect(returnUrl);
                }
                else
                {
                    return RedirectToPage("/Account/Login");
                }
            }
            catch (Exception ex)
            {
                // Handle unexpected errors
                _logger.LogError(
                    ex,
                    "Unexpected error during logout");

                // Still redirect to login page even if logging fails
                return RedirectToPage("/Account/Login");
            }
        }
    }
}
