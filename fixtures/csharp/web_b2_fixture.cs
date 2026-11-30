// FIXTURE-RULES: MASS_ASSIGNMENT_ROLE, UNSAFE_FILE_UPLOAD, WEBSHELL_PATTERN
using System;
using System.IO;
using System.Reflection;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Fixtures.Web
{
    public class AccountController : ControllerBase
    {
        private readonly AppDb _db;

        [HttpPost("register")]
        public IActionResult Register([FromBody] RegisterDto dto)
        {
            var user = new User { Email = dto.Email, Role = dto.Role }; // EXPECT: MASS_ASSIGNMENT_ROLE
            _db.Users.Add(user);
            _db.SaveChanges();
            return Ok();
        }

        [HttpPost("signup")]
        public IActionResult SignUp([FromBody] User user)
        {
            _db.Users.Add(user); // EXPECT: MASS_ASSIGNMENT_ROLE
            _db.SaveChanges();
            return Ok();
        }

        [HttpPost("register-safe")]
        public IActionResult RegisterSafe([FromBody] RegisterDto dto)
        {
            _db.Users.Add(new User { Email = dto.Email, Role = "User" });
            return Ok();
        }

        [HttpPost("avatar")]
        public IActionResult Avatar(IFormFile file)
        {
            var name = Guid.NewGuid() + Path.GetExtension(file.FileName);
            var path = Path.Combine(_env.WebRootPath, "avatars", name);
            using var s = System.IO.File.Create(path); // EXPECT: UNSAFE_FILE_UPLOAD
            file.CopyTo(s);
            return Ok();
        }

        [HttpPost("avatar-safe")]
        public IActionResult AvatarSafe(IFormFile file)
        {
            var ext = Path.GetExtension(file.FileName).ToLowerInvariant();
            if (ext != ".png" && ext != ".jpg") return BadRequest();
            using var s = System.IO.File.Create(Path.Combine(_env.WebRootPath, "avatars", Guid.NewGuid() + ext));
            file.CopyTo(s);
            return Ok();
        }

        [HttpPost("plugin")]
        [Authorize(Roles = "Admin")]
        public IActionResult Plugin()
        {
            Assembly.Load(Convert.FromBase64String(Blob)); // EXPECT: WEBSHELL_PATTERN
            return Ok();
        }
    }

    public class FaviconService
    {
        public async Task UploadFaviconAsync(IFormFile favicon, string root)
        {
            if (!Path.GetExtension(favicon.FileName).Equals(".ico", StringComparison.OrdinalIgnoreCase))
                throw new Exception("Only icons are supported");
            var path = Path.Combine(root, "wwwroot", "icons", Path.GetFileName(favicon.FileName));
            await using var fs = new FileStream(path, FileMode.Create);
            await favicon.CopyToAsync(fs);
        }
    }
}
