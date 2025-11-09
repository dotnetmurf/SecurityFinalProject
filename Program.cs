using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using SafeVault.Data;
using SafeVault.Services;
using System.Text;
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
var connectionString = builder.Configuration.GetConnectionString("DefaultConnection") ?? throw new InvalidOperationException("Connection string 'DefaultConnection' not found.");
builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlite(connectionString));
builder.Services.AddDatabaseDeveloperPageExceptionFilter();

// Configure HSTS (HTTP Strict Transport Security)
builder.Services.AddHsts(options =>
{
    options.MaxAge = TimeSpan.FromDays(365);
    options.IncludeSubDomains = true;
    options.Preload = true;
});

// Configure Identity with strong password policies
builder.Services.AddDefaultIdentity<IdentityUser>(options =>
{
    // Sign-in settings
    options.SignIn.RequireConfirmedAccount = true;
    
    // Password settings - enforce strong passwords
    options.Password.RequireDigit = true;
    options.Password.RequireLowercase = true;
    options.Password.RequireNonAlphanumeric = true;
    options.Password.RequireUppercase = true;
    options.Password.RequiredLength = 12; // Minimum 12 characters
    options.Password.RequiredUniqueChars = 4;
    
    // Lockout settings - prevent brute force attacks
    options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
    options.Lockout.MaxFailedAccessAttempts = 5;
    options.Lockout.AllowedForNewUsers = true;
    
    // User settings
    options.User.RequireUniqueEmail = true;
})
.AddRoles<IdentityRole>()
.AddEntityFrameworkStores<ApplicationDbContext>();

// Configure cookie settings for security
builder.Services.ConfigureApplicationCookie(options =>
{
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.ExpireTimeSpan = TimeSpan.FromMinutes(60);
    options.SlidingExpiration = true;
    options.LoginPath = "/Identity/Account/Login";
    options.AccessDeniedPath = "/Identity/Account/AccessDenied";
});

// Register JWT Token Service and Authentication Service
builder.Services.AddScoped<IJwtTokenService, JwtTokenService>();
builder.Services.AddScoped<IAuthenticationService, AuthenticationService>();

// Configure JWT Bearer Authentication
builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
})
.AddJwtBearer(options =>
{
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateLifetime = true,
        ValidateIssuerSigningKey = true,
        ValidIssuer = builder.Configuration["Jwt:Issuer"],
        ValidAudience = builder.Configuration["Jwt:Audience"],
        IssuerSigningKey = new SymmetricSecurityKey(
            Encoding.UTF8.GetBytes(builder.Configuration["Jwt:Key"] ?? 
                throw new InvalidOperationException("JWT Key not configured"))),
        ClockSkew = TimeSpan.Zero // Remove default 5 minute tolerance
    };
});

// Add authorization services
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("RequireAdminRole", policy => policy.RequireRole("Admin"));
    options.AddPolicy("RequireUserRole", policy => policy.RequireRole("User"));
});

// Configure CORS policy (explicit restrictive policy)
// Addresses M-02: No Explicit CORS Configuration
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        // Only allow same-origin requests by default
        // In production, specify exact allowed origins if cross-origin access needed
        policy.WithOrigins("https://localhost:5001", "https://localhost:7295")
              .AllowAnyMethod()
              .AllowAnyHeader()
              .AllowCredentials();
    });
    
    // Restrictive policy for production (same-origin only)
    options.AddPolicy("ProductionPolicy", policy =>
    {
        policy.WithOrigins() // No origins allowed (same-origin only)
              .AllowAnyMethod()
              .AllowAnyHeader()
              .AllowCredentials();
    });
});

// Configure Rate Limiting (Addresses H-01: Brute Force Attack Prevention)
builder.Services.AddRateLimiter(rateLimiterOptions =>
{
    // Login endpoint rate limiting: 5 attempts per 15 minutes
    rateLimiterOptions.AddFixedWindowLimiter("login", options =>
    {
        options.PermitLimit = 5;
        options.Window = TimeSpan.FromMinutes(15);
        options.QueueProcessingOrder = System.Threading.RateLimiting.QueueProcessingOrder.OldestFirst;
        options.QueueLimit = 0; // No queueing, reject immediately when limit reached
    });
    
    // Registration endpoint rate limiting: 3 attempts per 1 hour
    rateLimiterOptions.AddFixedWindowLimiter("register", options =>
    {
        options.PermitLimit = 3;
        options.Window = TimeSpan.FromHours(1);
        options.QueueProcessingOrder = System.Threading.RateLimiting.QueueProcessingOrder.OldestFirst;
        options.QueueLimit = 0; // No queueing, reject immediately when limit reached
    });
    
    // General API rate limiting: 100 requests per minute
    rateLimiterOptions.AddFixedWindowLimiter("api", options =>
    {
        options.PermitLimit = 100;
        options.Window = TimeSpan.FromMinutes(1);
        options.QueueProcessingOrder = System.Threading.RateLimiting.QueueProcessingOrder.OldestFirst;
        options.QueueLimit = 5;
    });
    
    // Rejection status code
    rateLimiterOptions.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
});

builder.Services.AddRazorPages();

var app = builder.Build();

#if DEBUG
// Run security tests in DEBUG mode only
// This demonstrates validation and SQL injection prevention
Console.WriteLine("\n" + new string('=', 80));
Console.WriteLine("DEBUG MODE: Running SafeVault Security Tests");
Console.WriteLine(new string('=', 80));

try
{
    SafeVault.Tests.TestRunner.RunAllTests();
}
catch (Exception ex)
{
    Console.WriteLine($"\n✗ ERROR: Test execution failed - {ex.Message}");
}

Console.WriteLine(new string('=', 80));
Console.WriteLine("Press any key to continue application startup...");
Console.ReadKey();
Console.WriteLine("\n");
#endif

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.UseMigrationsEndPoint();
}
else
{
    app.UseExceptionHandler("/Error");
    // HSTS configuration for production
    app.UseHsts();
}

// Security Headers Middleware
app.Use(async (context, next) =>
{
    // Prevent clickjacking
    context.Response.Headers.Append("X-Frame-Options", "DENY");
    
    // Prevent MIME sniffing
    context.Response.Headers.Append("X-Content-Type-Options", "nosniff");
    
    // XSS protection for older browsers
    context.Response.Headers.Append("X-XSS-Protection", "1; mode=block");
    
    // Referrer policy
    context.Response.Headers.Append("Referrer-Policy", "strict-origin-when-cross-origin");
    
    // Permissions policy
    context.Response.Headers.Append("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    
    // Content Security Policy (Hardened - M-01 Fix)
    // Removed 'unsafe-inline' and 'unsafe-eval' to strengthen XSS protection
    context.Response.Headers.Append("Content-Security-Policy", 
        "default-src 'self'; " +
        "script-src 'self'; " +  // No unsafe-inline or unsafe-eval (more secure)
        "style-src 'self'; " +   // No unsafe-inline (external stylesheets only)
        "img-src 'self' data: https:; " +
        "font-src 'self'; " +
        "connect-src 'self'; " +
        "frame-ancestors 'none';");
    
    // Remove server header
    context.Response.Headers.Remove("Server");
    context.Response.Headers.Remove("X-Powered-By");
    
    await next();
});

app.UseHttpsRedirection();

// Apply CORS policy (explicit configuration - M-02 Fix)
app.UseCors();

// Apply Rate Limiting (H-01 Fix - Brute Force Prevention)
app.UseRateLimiter();

// Log rate limit violations for security monitoring
app.Use(async (context, next) =>
{
    await next();
    
    // Log rate limit exceeded (HTTP 429 responses)
    if (context.Response.StatusCode == StatusCodes.Status429TooManyRequests)
    {
        var logger = context.RequestServices.GetRequiredService<ILogger<Program>>();
        var ipAddress = context.Connection.RemoteIpAddress?.ToString() ?? "Unknown";
        var path = context.Request.Path;
        var method = context.Request.Method;
        
        logger.LogWarning(
            "Rate limit exceeded: IP={IpAddress}, Path={Path}, Method={Method}",
            ipAddress, path, method);
    }
});

app.UseRouting();

// Authentication must come before Authorization
app.UseAuthentication();
app.UseAuthorization();

app.MapStaticAssets();
app.MapRazorPages()
   .WithStaticAssets();

app.Run();
