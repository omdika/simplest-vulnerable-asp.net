using Microsoft.AspNetCore.Mvc;
using VulnerableApp.Data;
using VulnerableApp.Models;

namespace VulnerableApp.Controllers
{
    public class XssController : Controller
    {
        private readonly ApplicationDbContext _context;

        public XssController(ApplicationDbContext context)
        {
            _context = context;
        }

        public IActionResult Index()
        {
            var comments = _context.Comments.OrderByDescending(c => c.CreatedAt).ToList();
            return View(comments);
        }

        [HttpGet]
        public IActionResult Reflected(string query)
        {
            // VULNERABILITY: Reflected XSS
            // The input 'query' is passed directly to the view and rendered without encoding.
            ViewBag.Query = query;
            return View("Index", _context.Comments.OrderByDescending(c => c.CreatedAt).ToList());
        }

        [HttpPost]
        public IActionResult PostComment(string author, string content)
        {
            // VULNERABILITY: Stored XSS
            // The input is saved to the database without sanitization.
            // When displayed later, it will be rendered as raw HTML.
            
            var comment = new Comment
            {
                Author = author,
                Content = content
            };

            _context.Comments.Add(comment);
            _context.SaveChanges();

            return RedirectToAction("Index");
        }
        // PLEXICUS COVULOR: disable opengrep=gitlab.security_code_scan.SCS0016-1
        [HttpPost]
        public IActionResult ClearComments()
        {
            _context.Comments.RemoveRange(_context.Comments);
            _context.SaveChanges();
            return RedirectToAction("Index");
        }
    }
}
