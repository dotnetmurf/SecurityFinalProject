using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;

namespace SafeVault.Pages.Admin
{
    /// <summary>
    /// Page model for the admin dashboard
    /// </summary>
    /// <remarks>
    /// Restricted to users with "Admin" role only.
    /// Displays system-wide statistics and management functionality.
    /// Implements role-based access control (RBAC) following aspnetcore-security.instructions.md.
    /// </remarks>
    [Authorize(Roles = "Admin")]
    public class DashboardModel : PageModel
    {
        private readonly ApplicationDbContext _context;
        private readonly ILogger<DashboardModel> _logger;

        /// <summary>
        /// Initializes a new instance of the DashboardModel
        /// </summary>
        /// <param name="context">Database context for accessing application data</param>
        /// <param name="logger">Logger for admin activity tracking</param>
        public DashboardModel(ApplicationDbContext context, ILogger<DashboardModel> logger)
        {
            _context = context;
            _logger = logger;
        }

        /// <summary>
        /// Total number of registered users in the system
        /// </summary>
        public int TotalUsers { get; set; }

        /// <summary>
        /// Total number of secrets stored in the system
        /// </summary>
        public int TotalSecrets { get; set; }

        /// <summary>
        /// List of all users in the system (for admin management)
        /// </summary>
        public IList<User> Users { get; set; } = new List<User>();

        /// <summary>
        /// List of all secrets in the system (for admin oversight)
        /// </summary>
        public IList<Secret> Secrets { get; set; } = new List<Secret>();

        /// <summary>
        /// Statistics about secrets per user
        /// </summary>
        public Dictionary<string, int> SecretsPerUser { get; set; } = new Dictionary<string, int>();

        /// <summary>
        /// Handles GET requests to display the admin dashboard
        /// </summary>
        /// <returns>The page result with admin statistics</returns>
        /// <remarks>
        /// Security: Only accessible to users with "Admin" role.
        /// Logs all admin dashboard access for audit trail.
        /// </remarks>
        public async Task OnGetAsync()
        {
            try
            {
                // Get admin user information
                var adminUsername = User.Identity?.Name ?? "Unknown";
                var adminId = User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value ?? "Unknown";

                // Log admin dashboard access
                _logger.LogInformation(
                    "Admin {AdminUsername} (ID: {AdminId}) accessed dashboard",
                    adminUsername,
                    adminId);

                // Load statistics
                TotalUsers = await _context.Users.CountAsync();
                TotalSecrets = await _context.Secrets.CountAsync();

                // Load all users (with their secrets count)
                Users = await _context.Users
                    .Include(u => u.Secrets)
                    .OrderBy(u => u.Username)
                    .ToListAsync();

                // Load all secrets (with user information)
                Secrets = await _context.Secrets
                    .Include(s => s.User)
                    .OrderByDescending(s => s.CreatedAt)
                    .Take(50) // Limit to latest 50 for performance
                    .ToListAsync();

                // Calculate secrets per user
                SecretsPerUser = Users
                    .ToDictionary(
                        u => u.Username,
                        u => u.Secrets?.Count ?? 0);

                _logger.LogInformation(
                    "Admin dashboard loaded: {TotalUsers} users, {TotalSecrets} secrets",
                    TotalUsers,
                    TotalSecrets);
            }
            catch (Exception ex)
            {
                _logger.LogError(
                    ex,
                    "Error loading admin dashboard for {AdminUsername}",
                    User.Identity?.Name);

                // Set default values on error
                TotalUsers = 0;
                TotalSecrets = 0;
                Users = new List<User>();
                Secrets = new List<Secret>();
            }
        }
    }
}
