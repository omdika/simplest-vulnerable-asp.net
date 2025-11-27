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
        [ValidateAntiForgeryToken]
        public IActionResult PostComment(string author, string content)
        {
            // VULNERABILITY: Stored XSS
            // The input is saved to the database without sanitization.
            // When displayed later, it will be rendered as raw HTML.
            // CSRF mitigation: require a valid antiforgery token for state-changing requests.
            
            var comment = new Comment
            {
                Author = author,
                Content = content
            };

            _context.Comments.Add(comment);
            _context.SaveChanges();

            return RedirectToAction("Index");
        }
        
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult ClearComments()
        {
            // Content-Type enforcement: only accept form posts or JSON for state-changing endpoint.
            var contentType = Request.ContentType ?? string.Empty;
            if (!(contentType.StartsWith("application/json") || contentType.StartsWith("application/x-www-form-urlencoded")))
            {
                return BadRequest("Invalid content type.");
            }

            _context.Comments.RemoveRange(_context.Comments);
            _context.SaveChanges();
            return RedirectToAction("Index");
        }
    }
}
