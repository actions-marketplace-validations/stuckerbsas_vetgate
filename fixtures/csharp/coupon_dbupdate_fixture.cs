// FIXTURE-RULES: COUPON_REUSE_RACE
// Catching DbUpdateException is not a race guard: with no concurrency token, unique key or lock, two requests
// both read "not used" and both save. A conditional update that checks the affected rows is a guard.
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public class CouponsController : ControllerBase
{
    private readonly ShopDbContext _db;

    // ---- bad: check then mark used, only a DbUpdateException catch
    [HttpPost("redeem")]
    public async Task<IActionResult> Redeem([FromBody] RedeemDto dto)
    {
        try
        {
            var coupon = await _db.Coupons.FirstOrDefaultAsync(c => c.Code == dto.Code);
            if (coupon is null || coupon.IsUsed)
            {
                return BadRequest();
            }

            coupon.IsUsed = true; // EXPECT: COUPON_REUSE_RACE
            await _db.SaveChangesAsync();
            return Ok(new { coupon.PercentOff });
        }
        catch (DbUpdateException)
        {
            return StatusCode(500);
        }
    }

    // ---- good: one conditional update, affected rows checked
    [HttpPost("redeem2")]
    public async Task<IActionResult> RedeemAtomic([FromBody] RedeemDto dto)
    {
        try
        {
            var rows = await _db.Coupons
                .Where(c => c.Code == dto.Code && !c.IsUsed)
                .ExecuteUpdateAsync(s => s.SetProperty(c => c.IsUsed, true));
            if (rows == 0)
            {
                return BadRequest();
            }
            return Ok();
        }
        catch (DbUpdateException)
        {
            return StatusCode(500);
        }
    }
}
