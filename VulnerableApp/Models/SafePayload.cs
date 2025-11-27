using System.ComponentModel.DataAnnotations;

namespace VulnerableApp.Models
{
    public class SafePayload
    {
        [Required]
        public string Name { get; set; }

        [Range(0, int.MaxValue)]
        public int Count { get; set; }
    }
}
