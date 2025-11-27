using Microsoft.EntityFrameworkCore;
using VulnerableApp.Data;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddControllersWithViews();

// Use InMemory database for demonstration
builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseInMemoryDatabase("VulnerableDb"));

var app = builder.Build();

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
}

app.UseStaticFiles();

app.UseRouting();

app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

// Seed database
using (var scope = app.Services.CreateScope())
{
    var services = scope.ServiceProvider;
    var context = services.GetRequiredService<ApplicationDbContext>();
    context.Database.EnsureCreated();
    
    // Seed initial data
    if (!context.Users.Any())
    {
        context.Users.AddRange(
            new VulnerableApp.Models.User { Username = "admin", Password = "admin_password_123", IsAdmin = true },
            new VulnerableApp.Models.User { Username = "user", Password = "user_password_123", IsAdmin = false }
        );
        context.SaveChanges();
    }
}

app.Run();
