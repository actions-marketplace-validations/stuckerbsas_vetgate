// FIXTURE-RULES: ADMIN_ROUTE_NO_ROLE
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Fixtures.Web
{
    [Authorize]
    [Route("api/admin/users")]
    public class AdminUsersController : ControllerBase
    {
        [HttpDelete("{id}")] // EXPECT: ADMIN_ROUTE_NO_ROLE
        public IActionResult Delete(int id)
        {
            return NoContent();
        }
    }
}
