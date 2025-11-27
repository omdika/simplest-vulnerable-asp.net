using System;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using VulnerableApp.Data;
using VulnerableApp.Models;

namespace VulnerableApp.Controllers
{
    public class SqlInjectionController : Controller
    {
        private readonly ApplicationDbContext _context;
        private readonly ILogger<SqlInjectionController> _logger;

        public SqlInjectionController(ApplicationDbContext context, ILogger<SqlInjectionController> logger)
        {
            _context = context;
            _logger = logger;
        }

        public IActionResult Index()
        {
            return View();
        }

        [HttpPost]
        public IActionResult Login(string username, string password)
        {
            // Secure handling: normalize inputs and enforce reasonable length limits
            username = username?.Trim();
            password = password?.Trim();

            if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password) || username.Length > 128 || password.Length > 128)
            {
                ViewBag.Message = "Invalid username or password.";
                ViewBag.IsSuccess = false;
                return View("Index");
            }

            try
            {
                // Use parameterized LINQ query (EF Core will parameterize values) and project only necessary columns
                var user = _context.Users
                    .Where(u => u.Username == username && u.Password == password)
                    .Select(u => new User { Id = u.Id, Username = u.Username, IsAdmin = u.IsAdmin })
                    .FirstOrDefault();

                if (user != null)
                {
                    ViewBag.Message = $"Login successful! Welcome, {user.Username}. (Admin: {user.IsAdmin})";
                    ViewBag.IsSuccess = true;
                }
                else
                {
                    ViewBag.Message = "Invalid username or password.";
                    ViewBag.IsSuccess = false;
                }
            }
            catch (Exception ex)
            {
                // Log full details server-side, do not leak exception details to users
                _logger?.LogError(ex, "Login failed for user {Username}", username);
                ViewBag.Message = "An error occurred while processing your request.";
                ViewBag.IsSuccess = false;
            }

            return View("Index");
        }

        [HttpGet]
        public IActionResult Search(string term)
        {
            term = term?.Trim();

            if (string.IsNullOrEmpty(term))
            {
                return View("Index");
            }

            // Enforce a maximum length for the search term to reduce abuse
            const int MaxSearchTermLength = 100;
            if (term.Length > MaxSearchTermLength)
            {
                ViewBag.SearchError = "Search term is too long.";
                return View("Index");
            }

            try
            {
                // Construct the search pattern on the server and pass it as a single parameter
                var pattern = $"%{term}%";

                // Use EF.Functions.Like which results in a parameterized query.
                // Project only necessary columns so we don't expose sensitive fields like Password.
                var users = _context.Users
                    .Where(u => EF.Functions.Like(u.Username, pattern))
                    .Select(u => new User { Id = u.Id, Username = u.Username, IsAdmin = u.IsAdmin })
                    .ToList();

                ViewBag.SearchResults = users;
                ViewBag.SearchTerm = term;
            }
            catch (Exception ex)
            {
                // Log the exception and return a generic error message to the user
                _logger?.LogError(ex, "Search failed for term {Term}", term);
                ViewBag.SearchError = "An error occurred while processing your request.";
            }

            return View("Index");
        }
    }
}
