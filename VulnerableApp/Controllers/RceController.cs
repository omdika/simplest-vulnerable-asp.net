using Microsoft.AspNetCore.Mvc;
using System.Diagnostics;
using System.Text.Json;
using System.IO;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;

namespace VulnerableApp.Controllers
{
    public class RceController : Controller
    {
        public IActionResult Index()
        {
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult RunCommand(string ipAddress)
        {
            if (string.IsNullOrEmpty(ipAddress))
            {
                ViewBag.CommandOutput = "Please enter an IP address.";
                return View("Index");
            }

            // NOTE: This method historically demonstrated command injection.
            // Keeping it for educational purposes but protecting it from CSRF.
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
            catch (System.Exception ex)
            {
                output = $"Execution Error: {ex.Message}";
            }

            ViewBag.CommandOutput = output;
            ViewBag.LastIp = ipAddress;
            return View("Index");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Deserialize(IFormFile file)
        {
            // FIX: Removed BinaryFormatter usage. Accept only explicitly-typed JSON payloads
            // and deserialize into a safe DTO using System.Text.Json.

            if (file == null || file.Length == 0)
            {
                ViewBag.DeserializationMessage = "Please upload a file.";
                return View("Index");
            }

            try
            {
                using (var stream = file.OpenReadStream())
                using (var reader = new StreamReader(stream))
                {
                    var content = await reader.ReadToEndAsync();

                    try
                    {
                        // Only allow deserialization into the explicit AllowedDto type.
                        var obj = JsonSerializer.Deserialize<AllowedDto>(content, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                        if (obj == null)
                        {
                            ViewBag.DeserializationMessage = "Deserialization failed: content did not match the expected format.";
                        }
                        else
                        {
                            ViewBag.DeserializationMessage = $"Successfully deserialized AllowedDto. Name={obj.Name}, Value={obj.Value}";
                        }
                    }
                    catch (JsonException jex)
                    {
                        ViewBag.DeserializationMessage = $"Deserialization Error: invalid JSON or disallowed payload. {jex.Message}";
                    }
                }
            }
            catch (System.Exception ex)
            {
                ViewBag.DeserializationMessage = $"Deserialization Error: {ex.Message}";
            }

            return View("Index");
        }

        // Explicit DTO for safe deserialization. Expand with allowed properties only.
        private class AllowedDto
        {
            public string Name { get; set; }
            public int Value { get; set; }
        }
    }
}
