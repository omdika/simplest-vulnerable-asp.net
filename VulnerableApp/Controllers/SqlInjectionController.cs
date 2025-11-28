using System;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using VulnerableApp.Data;
using VulnerableApp.Models;

namespace VulnerableApp.Controllers
{
    public class SqlInjectionController : Controller
    {
        private readonly ApplicationDbContext _context;
        private readonly IPasswordHasher<User> _passwordHasher;

        public SqlInjectionController(ApplicationDbContext context, IPasswordHasher<User> passwordHasher)
        {
            _context = context;
            _passwordHasher = passwordHasher;
        }

        public IActionResult Index()
        {
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Login(string username, string password)
        {
            // Enforce form content-type for state-changing requests to reduce CSRF vectors for non-browser clients
            if (!Request.HasFormContentType)
            {
                ViewBag.Message = "Invalid content type.";
                ViewBag.IsSuccess = false;
                return View("Index");
            }

            // Basic input validation and allowlist for username
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            {
                ViewBag.Message = "Invalid username or password.";
                ViewBag.IsSuccess = false;
                return View("Index");
            }

            if (username.Length > 100 || password.Length < 8 || password.Length > 128)
            {
                ViewBag.Message = "Invalid username or password.";
                ViewBag.IsSuccess = false;
                return View("Index");
            }

            var usernameRegex = new Regex(@"^[a-zA-Z0-9_\-\.@]+$");
            if (!usernameRegex.IsMatch(username))
            {
                ViewBag.Message = "Invalid username format.";
                ViewBag.IsSuccess = false;
                return View("Index");
            }

            try
            {
                // Use parameterized LINQ query to prevent SQL Injection
                var user = _context.Users.SingleOrDefault(u => u.Username == username);

                if (user != null)
                {
                    // Prefer verifying against a stored salted hash using IPasswordHasher
                    var verification = PasswordVerificationResult.Failed;
                    try
                    {
                        verification = _passwordHasher.VerifyHashedPassword(user, user.Password ?? string.Empty, password);
                    }
                    catch
                    {
                        // If verification throws, treat as failed and continue to optional plaintext fallback
                        verification = PasswordVerificationResult.Failed;
                    }

                    if (verification == PasswordVerificationResult.Success || verification == PasswordVerificationResult.SuccessRehashNeeded)
                    {
                        if (verification == PasswordVerificationResult.SuccessRehashNeeded)
                        {
                            // Re-hash using current configuration
                            user.Password = _passwordHasher.HashPassword(user, password);
                            _context.Update(user);
                            _context.SaveChanges();
                        }

                        ViewBag.Message = $"Login successful! Welcome, {user.Username}. (Admin: {user.IsAdmin})";
                        ViewBag.IsSuccess = true;
                    }
                    else
                    {
                        // Optional fallback for legacy plaintext passwords: migrate on successful login
                        if (user.Password == password)
                        {
                            // Migrate to hashed password
                            user.Password = _passwordHasher.HashPassword(user, password);
                            _context.Update(user);
                            _context.SaveChanges();

                            ViewBag.Message = $"Login successful! Welcome, {user.Username}. (Admin: {user.IsAdmin})";
                            ViewBag.IsSuccess = true;
                        }
                        else
                        {
                            ViewBag.Message = "Invalid username or password.";
                            ViewBag.IsSuccess = false;
                        }
                    }
                }
                else
                {
                    ViewBag.Message = "Invalid username or password.";
                    ViewBag.IsSuccess = false;
                }
            }
            catch (Exception ex)
            {
                ViewBag.Message = $"Database Error: {ex.Message}";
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

            // Input validation for search term
            if (term.Length > 100)
            {
                ViewBag.SearchError = "Search term too long.";
                return View("Index");
            }

            var searchRegex = new Regex(@"^[a-zA-Z0-9_\-\.@ ]+$");
            if (!searchRegex.IsMatch(term))
            {
                ViewBag.SearchError = "Invalid search term.";
                return View("Index");
            }

            try
            {
                // Use EF Core parameterized query and functions to avoid raw SQL
                var users = _context.Users
                    .Where(u => EF.Functions.Like(u.Username, "%" + term + "%"))
                    .ToList();

                ViewBag.SearchResults = users;
                ViewBag.SearchTerm = term;
            }
            catch (Exception ex)
            {
                ViewBag.SearchError = $"Search Error: {ex.Message}";
            }

            return View("Index");
        }
    }
}
