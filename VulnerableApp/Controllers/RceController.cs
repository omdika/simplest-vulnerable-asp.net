using Microsoft.AspNetCore.Mvc;
using System.Diagnostics;
using System.Runtime.Serialization.Formatters.Binary;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Net;
using System.Net.NetworkInformation;

namespace VulnerableApp.Controllers
{
    public class RceController : Controller
    {
        public IActionResult Index()
        {
            return View();
        }

        [HttpPost]
        public async Task<IActionResult> RunCommand(string ipAddress)
        {
            if (string.IsNullOrEmpty(ipAddress))
            {
                ViewBag.CommandOutput = "Please enter an IP address.";
                return View("Index");
            }

            string output = "";
            try
            {
                // Validate input: allow only IP addresses or safe hostnames (letters, digits, hyphens, dots)
                if (!IsValidTarget(ipAddress))
                {
                    output = "Invalid target. Only IP addresses and hostnames with letters, digits, hyphens and dots are allowed.";
                    ViewBag.CommandOutput = output;
                    ViewBag.LastIp = ipAddress;
                    return View("Index");
                }

                // Use the managed Ping API instead of invoking an external ping binary or shell.
                using (var ping = new Ping())
                {
                    var reply = await ping.SendPingAsync(ipAddress, 5000);
                    if (reply.Status == IPStatus.Success)
                    {
                        output = $"Reply from {reply.Address}: time={reply.RoundtripTime}ms";
                    }
                    else
                    {
                        output = $"Ping failed: {reply.Status}";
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

        /// <summary>
        /// Validates that the target is either a valid IP address or a safe hostname.
        /// Hostnames are restricted to labels containing letters, digits and hyphens,
        /// separated by dots. This rejects any shell metacharacters such as ; & | ` > < $
        /// </summary>
        private bool IsValidTarget(string target)
        {
            if (string.IsNullOrEmpty(target))
                return false;

            // Accept literal IP addresses (IPv4/IPv6)
            if (IPAddress.TryParse(target, out _))
                return true;

            // Narrow hostname validation: labels with letters/digits/hyphens, separated by dots
            // Each label must start and end with alphanumeric, may contain hyphens inside.
            // Total length must not exceed 255 characters.
            if (target.Length > 255)
                return false;

            var hostnameRegex = new Regex("^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)(\\.([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?))*$", RegexOptions.Compiled);
            return hostnameRegex.IsMatch(target);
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
