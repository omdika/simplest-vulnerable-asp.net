using Microsoft.AspNetCore.Mvc;
using System.Text.RegularExpressions;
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
            // NOTE: Reflected input is assigned to ViewBag.Query but the view now HTML-encodes output.
            ViewBag.Query = query;
            return View("Index", _context.Comments.OrderByDescending(c => c.CreatedAt).ToList());
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult PostComment(string author, string content)
        {
            // Mitigations:
            // - Require anti-forgery token to protect against CSRF
            // - Enforce that the request is a form submission
            // - Perform basic validation and trimming of inputs
            // - Remove obvious script tags from the content

            if (!Request.HasFormContentType)
            {
                return BadRequest("Invalid content type");
            }

            author = (author ?? string.Empty).Trim();
            content = (content ?? string.Empty).Trim();

            // Basic length limits to reduce risk
            if (author.Length > 100) author = author.Substring(0, 100);
            if (content.Length > 4000) content = content.Substring(0, 4000);

            // Strip out <script>...</script> blocks (simple heuristic)
            content = Regex.Replace(content, "(?i)<script.*?>.*?</script>", string.Empty, RegexOptions.Singleline);

            var comment = new Comment
            {
                // Store raw-ish content but rely on HTML-encoding in views when rendering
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
            _context.Comments.RemoveRange(_context.Comments);
            _context.SaveChanges();
            return RedirectToAction("Index");
        }
    }
}
