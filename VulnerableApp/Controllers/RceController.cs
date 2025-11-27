using Microsoft.AspNetCore.Mvc;
using System.Diagnostics;
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.Extensions.Configuration;
using System.Net;
using System.Net.NetworkInformation;

namespace VulnerableApp.Controllers
{
    public class RceController : Controller
    {
        private readonly IConfiguration _config;

        public RceController(IConfiguration config)
        {
            _config = config;
        }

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

            ipAddress = ipAddress.Trim();

            // Validate IP address format (only accept canonical IPv4/IPv6 literals)
            if (!IPAddress.TryParse(ipAddress, out IPAddress parsedIp))
            {
                ViewBag.CommandOutput = "Invalid IP address format. Only numeric IPv4 or IPv6 literals are accepted.";
                ViewBag.LastIp = ipAddress;
                return View("Index");
            }

            // Read whitelist from configuration
            var whitelist = _config.GetSection("SecuritySettings:AllowedIpWhitelist").Get<string[]>();
            if (whitelist == null || whitelist.Length == 0)
            {
                // Fail closed: require administrators to configure an explicit whitelist
                ViewBag.CommandOutput = "Server misconfiguration: no allowed IP whitelist configured. Contact the administrator.";
                ViewBag.LastIp = ipAddress;
                return View("Index");
            }

            if (!IsIpAllowed(parsedIp, whitelist))
            {
                ViewBag.CommandOutput = "The specified IP address is not in the allowed whitelist.";
                ViewBag.LastIp = ipAddress;
                return View("Index");
            }

            int timeoutMs = _config.GetValue<int>("SecuritySettings:ExecutionTimeoutMs", 5000);
            string output;

            try
            {
                using (Ping ping = new Ping())
                {
                    PingReply reply = ping.Send(ipAddress, timeoutMs);
                    if (reply == null)
                    {
                        output = "No response (null reply).";
                    }
                    else if (reply.Status == IPStatus.Success)
                    {
                        output = $"Reply from {reply.Address}: bytes={reply.Buffer?.Length ?? 0} time={reply.RoundtripTime}ms TTL={reply.Options?.Ttl ?? 0}";
                    }
                    else
                    {
                        output = $"Ping failed. Status: {reply.Status}";
                    }
                }
            }
            catch (PingException pex)
            {
                output = $"Ping error: {pex.Message}";
            }
            catch (Exception ex)
            {
                output = $"Execution Error: {ex.Message}";
            }

            ViewBag.CommandOutput = output;
            ViewBag.LastIp = ipAddress;
            return View("Index");
        }

        private bool IsIpAllowed(IPAddress ip, string[] whitelist)
        {
            foreach (var entry in whitelist)
            {
                if (string.IsNullOrWhiteSpace(entry))
                    continue;

                var trimmed = entry.Trim();

                // CIDR notation
                if (trimmed.Contains('/'))
                {
                    try
                    {
                        if (IpInCidr(ip, trimmed))
                            return true;
                    }
                    catch
                    {
                        // Ignore malformed whitelist entries
                        continue;
                    }
                }
                else
                {
                    // Exact IP match
                    if (IPAddress.TryParse(trimmed, out IPAddress allowedIp))
                    {
                        if (ip.Equals(allowedIp))
                            return true;
                    }
                }
            }

            return false;
        }

        private bool IpInCidr(IPAddress ip, string cidr)
        {
            // cidr expected like "192.0.2.0/24" or "2001:db8::/32"
            var parts = cidr.Split('/');
            if (parts.Length != 2)
                throw new FormatException("Invalid CIDR format");

            if (!IPAddress.TryParse(parts[0], out IPAddress network))
                throw new FormatException("Invalid network address in CIDR");

            if (!int.TryParse(parts[1], out int prefix))
                throw new FormatException("Invalid prefix in CIDR");

            var ipBytes = ip.GetAddressBytes();
            var netBytes = network.GetAddressBytes();

            if (ipBytes.Length != netBytes.Length)
                return false; // different address families

            if (prefix == 0)
                return true; // matches any address of that family

            int fullBytes = prefix / 8;
            int remainingBits = prefix % 8;

            for (int i = 0; i < fullBytes; i++)
            {
                if (ipBytes[i] != netBytes[i])
                    return false;
            }

            if (remainingBits > 0)
            {
                int mask = (byte)~(0xFF >> remainingBits);
                if ((ipBytes[fullBytes] & mask) != (netBytes[fullBytes] & mask))
                    return false;
            }

            return true;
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
