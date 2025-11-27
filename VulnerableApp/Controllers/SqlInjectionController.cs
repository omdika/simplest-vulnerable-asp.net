using System;
using System.Linq;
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
        [ValidateAntiForgeryToken]
        public IActionResult Login(string username, string password)
        {
            // Secure implementation: use parameterized queries via LINQ and validate content type / anti-forgery.
            if (!Request.HasFormContentType && !(Request.ContentType?.Contains("application/json") ?? false))
            {
                // Reject unexpected content types
                ModelState.AddModelError(string.Empty, "Unsupported content type.");
                ViewBag.IsSuccess = false;
                return View("Index");
            }

            try
            {
                // Use LINQ to avoid raw SQL and SQL injection
                var user = _context.Users.SingleOrDefault(u => u.Username == username && u.Password == password);

                if (user != null)
                {
                    ViewBag.Message = "Login successful.";
                    ViewBag.IsSuccess = true;
                    ViewBag.IsAdmin = user.IsAdmin;
                }
                else
                {
                    // Generic message to avoid username enumeration
                    ViewBag.Message = "Invalid username or password.";
                    ViewBag.IsSuccess = false;
                }
            }
            catch (Exception ex)
            {
                // Log the exception, but do not reveal details to the user
                _logger.LogError(ex, "Error during login attempt for user {Username}", username);
                ViewBag.Message = "An error occurred while processing your request.";
                ViewBag.IsSuccess = false;
            }

            return View("Index");
        }

        [HttpGet]
        public IActionResult Search(string term)
        {
            if (string.IsNullOrEmpty(term))
            {
                return View("Index");
            }

            try
            {
                // Use EF functions to safely perform LIKE queries without string concatenation
                var users = _context.Users
                    .Where(u => EF.Functions.Like(u.Username, "%" + term + "%"))
                    .ToList();

                ViewBag.SearchResults = users;
                ViewBag.SearchTerm = term;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during search for term {Term}", term);
                ViewBag.SearchError = "Search failed.";
            }

            return View("Index");
        }
    }
}
