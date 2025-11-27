using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using VulnerableApp.Data;
using VulnerableApp.Models;

namespace VulnerableApp.Controllers
{
    public class SqlInjectionController : Controller
    {
        private readonly ApplicationDbContext _context;

        public SqlInjectionController(ApplicationDbContext context)
        {
            _context = context;
        }

        public IActionResult Index()
        {
            return View();
        }

        [HttpPost]
        public IActionResult Login(string username, string password)
        {
            // VULNERABILITY: SQL Injection
            // The query is constructed using string concatenation, allowing attackers to manipulate the SQL statement.
            // Example payload: ' OR '1'='1
            
            string query = $"SELECT * FROM Users WHERE Username = '{username}' AND Password = '{password}'";
            
            // Note: In a real EF Core app, FromSqlRaw is used for raw queries. 
            // Even with FromSqlRaw, using string interpolation like this is dangerous.
            try 
            {
                var user = _context.Users.FromSqlRaw(query).FirstOrDefault();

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

            // VULNERABILITY: SQL Injection in Search
            // Allows extracting data using UNION attacks
            string query = $"SELECT * FROM Users WHERE Username LIKE '%{term}%'";
            
            try
            {
                var users = _context.Users.FromSqlRaw(query).ToList();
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
