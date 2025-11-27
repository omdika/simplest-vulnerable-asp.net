using Microsoft.AspNetCore.Mvc;
using System;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.Extensions.Logging;

namespace VulnerableApp.Controllers
{
    public class RceController : Controller
    {
        private readonly ILogger<RceController> _logger;

        public RceController(ILogger<RceController> logger)
        {
            _logger = logger;
        }

        public IActionResult Index()
        {
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult RunCommand(string ipAddress)
        {
            // Enforce content-type to reduce risk of unexpected bindings
            var contentType = Request.ContentType ?? string.Empty;
            if (!contentType.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase)
                && !contentType.StartsWith("application/json", StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning("RunCommand rejected due to invalid content-type: {ContentType}", contentType);
                return StatusCode(415, "Unsupported content type.");
            }

            if (string.IsNullOrWhiteSpace(ipAddress))
            {
                ViewBag.CommandOutput = "Please enter an IP address.";
                return View("Index");
            }

            // NOTE: Removed shell invocation that concatenated user input.
            // Use a managed API (Ping) and strict IP validation instead.

            if (!IPAddress.TryParse(ipAddress, out var parsedIp))
            {
                _logger.LogWarning("RunCommand rejected invalid IP: {Input}", ipAddress);
                ViewBag.CommandOutput = "Invalid IP address format.";
                return View("Index");
            }

            string output = string.Empty;
            try
            {
                using (var ping = new Ping())
                {
                    // Send a single ping with a 5 second timeout
                    var reply = ping.Send(parsedIp, 5000);
                    if (reply == null)
                    {
                        output = "No reply received.";
                    }
                    else
                    {
                        output = $"Status: {reply.Status}";
                        if (reply.Status == IPStatus.Success)
                        {
                            output += $", Roundtrip time: {reply.RoundtripTime} ms";
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ping failed for {Ip}", ipAddress);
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
                _logger.LogError(ex, "Deserialization failed");
                ViewBag.DeserializationMessage = $"Deserialization Error: {ex.Message}";
            }

            return View("Index");
        }
    }
}
