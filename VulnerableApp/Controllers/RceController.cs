using Microsoft.AspNetCore.Mvc;
using System.Diagnostics;
using System.Text.Json;
using System.Text;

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
        [ValidateAntiForgeryToken]
        public IActionResult Deserialize(IFormFile file)
        {
            // FIX: Replace insecure BinaryFormatter deserialization with safe, explicitly-typed JSON deserialization
            // - Require anti-forgery token for state-changing requests from browsers
            // - Enforce strict content-type and a maximum upload size
            // - Deserialize only into a known, allow-listed DTO (SafePayload)

            const long MaxFileSize = 1 * 1024 * 1024; // 1 MB
            var allowedContentTypes = new[] { "application/json", "text/json" };

            if (file == null || file.Length == 0)
            {
                ViewBag.DeserializationMessage = "Please upload a file.";
                return View("Index");
            }

            if (file.Length > MaxFileSize)
            {
                ViewBag.DeserializationMessage = "File too large. Maximum allowed size is 1 MB.";
                return View("Index");
            }

            // Validate the reported MIME type
            if (string.IsNullOrEmpty(file.ContentType) || !allowedContentTypes.Contains(file.ContentType, StringComparer.OrdinalIgnoreCase))
            {
                ViewBag.DeserializationMessage = "Invalid file content type. Only JSON files are accepted.";
                return View("Index");
            }

            try
            {
                using (var stream = file.OpenReadStream())
                using (var reader = new System.IO.StreamReader(stream, Encoding.UTF8))
                {
                    string json = reader.ReadToEnd();

                    // Explicitly deserialize into the allow-listed DTO only
                    var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                    var payload = JsonSerializer.Deserialize<Models.SafePayload>(json, options);

                    if (payload == null)
                    {
                        ViewBag.DeserializationMessage = "Deserialization failed: payload was null or invalid.";
                        return View("Index");
                    }

                    ViewBag.DeserializationMessage = $"Successfully deserialized SafePayload. Name={payload.Name}, Count={payload.Count}";
                }
            }
            catch (JsonException jex)
            {
                ViewBag.DeserializationMessage = $"Deserialization Error: invalid JSON - {jex.Message}";
            }
            catch (Exception ex)
            {
                ViewBag.DeserializationMessage = $"Deserialization Error: {ex.Message}";
            }

            return View("Index");
        }
    }
}
