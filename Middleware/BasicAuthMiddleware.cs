using Auth_Level2_Cookie.Data;
using Microsoft.EntityFrameworkCore;
using System.Text;
using Auth_Level2_Cookie.Models;

namespace Auth_Level2_Cookie.Middleware;

public class BasicAuthMiddleware
{
    private readonly RequestDelegate _next;

    public BasicAuthMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task Invoke(HttpContext context, AppDbContext db)
    {
        var path = context.Request.Path.Value?.ToLower();

        // Skip middleware for login and logout endpoints
        if (path!.Contains("/login") || path.Contains("/logout"))
        {
            await _next(context);
            return;
        }

        // 1. Check if Authorization header exists
        if (!context.Request.Headers.ContainsKey("Authorization"))
        {
            context.Response.StatusCode = 401;
            await context.Response.WriteAsync("Authorization header missing");
            return;
        }

        var authHeader = context.Request.Headers["Authorization"].ToString();

        if (string.IsNullOrWhiteSpace(authHeader))
        {
            context.Response.StatusCode = 401;
            await context.Response.WriteAsync("Authorization header is empty");
            return;
        }

        try
        {
            // 2. Decode Base64 credentials
            var encodedCredentials = authHeader.Replace("Basic ", "");
            var decodedBytes = Convert.FromBase64String(encodedCredentials);
            var decodedString = Encoding.UTF8.GetString(decodedBytes);

            // Expected format: username:password
            var parts = decodedString.Split(':');
            if (parts.Length != 2)
            {
                context.Response.StatusCode = 401;
                await context.Response.WriteAsync("Invalid credentials format");
                return;
            }

            var username = parts[0];
            var password = parts[1];

            // 3. Validate against database
            var user = await db.Users.FirstOrDefaultAsync(u => u.Username == username && u.Password == password);
            if (user == null)
            {
                context.Response.StatusCode = 401;
                await context.Response.WriteAsync("Invalid username or password");
                return;
            }

            // Attach the user to HttpContext.Items in case controllers need it
            context.Items["User"] = user;

            // 4. Call next middleware
            await _next(context);
        }
        catch
        {
            context.Response.StatusCode = 401;
            await context.Response.WriteAsync("Invalid Authorization header");
        }
    }
}

// Extension method
public static class BasicAuthMiddlewareExtensions
{
    public static IApplicationBuilder UseBasicAuth(this IApplicationBuilder builder)
    {
        return builder.UseMiddleware<BasicAuthMiddleware>();
    }
}
