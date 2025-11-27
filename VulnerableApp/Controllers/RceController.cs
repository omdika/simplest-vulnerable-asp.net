using Microsoft.AspNetCore.Mvc;
using System.Diagnostics;
using System.Linq;

namespace VulnerableApp.Controllers
{
    public class RceController : Controller
    {
        public IActionResult Index()
        {
            return View();
        }

        [HttpPost]
        public IActionResult RunCommand(string ipAddress)
        {
            if (string.IsNullOrEmpty(ipAddress))
            {
                ViewBag.CommandOutput = "Please enter an IP address.";
                return View("Index");
            }

            // VULNERABILITY: Command Injection
            // The input is directly concatenated into a shell command.
            // Attackers can append commands using separators like ; or &&
            // Example payload: 127.0.0.1; ls -la
            
            string output = "";
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = "/bin/bash";
                psi.Arguments = $"-c \"ping -c 1 {ipAddress}\"";
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;

                using (Process process = Process.Start(psi))
                {
                    process.WaitForExit(5000); // Wait max 5 seconds
                    output = process.StandardOutput.ReadToEnd();
                    string error = process.StandardError.ReadToEnd();
                    
                    if (!string.IsNullOrEmpty(error))
                    {
                        output += $"\nError: {error}";
                    }
                }
            }
            catch (Exception ex)
            {
                output = $"Execution Error: {ex.Message}";
            }

            ViewBag.CommandOutput = output;
            ViewBag.LastIp = ipAddress;
            return View("Index");
        }

        [HttpPost]
        public IActionResult Deserialize(IFormFile file)
        {
            // FIX: Secure Deserialization
            // Accept only JSON uploads and deserialize into a known, safe DTO (Models.User).
            if (file == null || file.Length == 0)
            {
                ViewBag.DeserializationMessage = "Please upload a file.";
                return View("Index");
            }

            // Only allow JSON content types or files with .json extension
            var allowedContentTypes = new[] { "application/json", "text/json", "text/plain" };
            var fileName = file.FileName ?? string.Empty;
            if (!allowedContentTypes.Contains(file.ContentType) && !fileName.EndsWith(".json", System.StringComparison.OrdinalIgnoreCase))
            {
                ViewBag.DeserializationMessage = "Unsupported file type. Please upload a JSON file.";
                return View("Index");
            }

            try
            {
                using (var reader = new System.IO.StreamReader(file.OpenReadStream()))
                {
                    var json = reader.ReadToEnd();

                    var options = new System.Text.Json.JsonSerializerOptions
                    {
                        PropertyNameCaseInsensitive = true
                    };

                    var user = System.Text.Json.JsonSerializer.Deserialize<Models.User>(json, options);

                    if (user == null)
                    {
                        ViewBag.DeserializationMessage = "Deserialized object was null or invalid.";
                        return View("Index");
                    }

                    // Basic validation of required fields
                    if (string.IsNullOrEmpty(user.Username) || string.IsNullOrEmpty(user.Password))
                    {
                        ViewBag.DeserializationMessage = "User object missing required fields.";
                        return View("Index");
                    }

                    // Do NOT execute or trust any runtime behavior from the uploaded content.
                    ViewBag.DeserializationMessage = $"Successfully deserialized User with Username: {System.Net.WebUtility.HtmlEncode(user.Username)}";
                }
            }
            catch (System.Text.Json.JsonException jex)
            {
                ViewBag.DeserializationMessage = $"Invalid JSON: {jex.Message}";
            }
            catch (Exception ex)
            {
                ViewBag.DeserializationMessage = $"Deserialization Error: {ex.Message}";
            }

            return View("Index");
        }
    }
}
