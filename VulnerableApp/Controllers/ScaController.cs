using Microsoft.AspNetCore.Mvc;
using System.Reflection;

namespace VulnerableApp.Controllers
{
    public class ScaController : Controller
    {
        public IActionResult Index()
        {
            // VULNERABILITY: Using components with known vulnerabilities
            // This controller demonstrates checking for vulnerable packages.
            // The project file explicitly includes:
            // - Newtonsoft.Json 12.0.1 (Vulnerable to DoS)
            // - System.Text.RegularExpressions 4.3.0 (Vulnerable to ReDoS)

            var vulnerablePackages = new List<VulnerablePackageInfo>
            {
                new VulnerablePackageInfo
                {
                    Name = "Newtonsoft.Json",
                    Version = "12.0.1",
                    CveId = "CVE-2024-21907", // Example CVE (Note: specific CVEs vary by version)
                    Description = "Improper Handling of Exceptional Conditions leading to Denial of Service.",
                    Severity = "High"
                },
                new VulnerablePackageInfo
                {
                    Name = "System.Text.RegularExpressions",
                    Version = "4.3.0",
                    CveId = "CVE-2019-0820",
                    Description = "Regular Expression Denial of Service (ReDoS) vulnerability.",
                    Severity = "Medium"
                }
            };

            return View(vulnerablePackages);
        }
    }

    public class VulnerablePackageInfo
    {
        public string Name { get; set; }
        public string Version { get; set; }
        public string CveId { get; set; }
        public string Description { get; set; }
        public string Severity { get; set; }
    }
}
