// FIXTURE-RULES: IDOR_UNSCOPED_LOOKUP, AUTH_NO_RATE_LIMIT, UNBOUNDED_EXPORT
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace Fixtures.Web
{
    [Authorize]
    public class OrdersController : ControllerBase
    {
        private readonly AppDb _db;

        [HttpGet("orders/{id}")]
        public async Task<IActionResult> Get(int id)
        {
            var order = await _db.Orders.FindAsync(id); // EXPECT: IDOR_UNSCOPED_LOOKUP
            return Ok(order);
        }

        [HttpGet("orders-safe/{id}")]
        public IActionResult GetOwn(int id)
        {
            var uid = User.FindFirst("sub").Value;
            return Ok(_db.Orders.FirstOrDefault(o => o.Id == id && o.UserId == uid));
        }

        [HttpGet("export")]
        public IActionResult Export()
        {
            var all = _db.Customers.ToList(); // EXPECT: UNBOUNDED_EXPORT
            return Ok(all);
        }
    }

    public class LoginController : ControllerBase
    {
        private readonly SignInManager<AppUser> _signIn;

        [HttpPost("login")]
        public async Task<IActionResult> Login(LoginDto dto)
        {
            var r = await _signIn.PasswordSignInAsync(dto.Email, dto.Password, false, lockoutOnFailure: false); // EXPECT: AUTH_NO_RATE_LIMIT
            return r.Succeeded ? Ok() : Unauthorized();
        }
    }
}
