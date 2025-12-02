using Microsoft.AspNetCore.Mvc;
using System.Diagnostics;
using System.Runtime.Serialization.Formatters.Binary;

namespace VulnerableApp.Controllers
{
    public class RceController : Controller
    {
        public IActionResult Index()
        {
            return View();
        }
        // PLEXICUS COVULOR: disable opengrep=csharp.dotnet.security.mvc-missing-antiforgery.mvc-missing-antiforgery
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
            // VULNERABILITY: Insecure Deserialization
            // Using BinaryFormatter is dangerous and can lead to RCE.
            // This is just a demonstration of the vulnerable pattern.
            
            if (file == null || file.Length == 0)
            {
                ViewBag.DeserializationMessage = "Please upload a file.";
                return View("Index");
            }

            try
            {
                using (var stream = file.OpenReadStream())
                {
                    #pragma warning disable SYSLIB0011 // BinaryFormatter is obsolete
                    BinaryFormatter formatter = new BinaryFormatter();
                    object obj = formatter.Deserialize(stream);
                    #pragma warning restore SYSLIB0011
                    
                    ViewBag.DeserializationMessage = $"Successfully deserialized object of type: {obj.GetType().FullName}";
                }
            }
            catch (Exception ex)
            {
                ViewBag.DeserializationMessage = $"Deserialization Error: {ex.Message}";
            }

            return View("Index");
        }
    }
}
