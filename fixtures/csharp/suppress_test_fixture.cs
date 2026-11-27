// FIXTURE-RULES: CMD_INJ, DEBUG_CONSOLE_OUTPUT
using System;
using System.Diagnostics;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures;

[Authorize]
public sealed class SuppressVariants : ControllerBase
{
    [HttpPost("a")]
    public void SuppressedSameLine([FromQuery] string tool)
    {
        Process.Start(tool); // vetgate-ignore: CMD_INJ -- admin-only maintenance endpoint, tool is allowlisted upstream
    }

    [HttpPost("b")]
    public void SuppressedPreviousLine([FromQuery] string tool)
    {
        // vetgate-ignore: CMD_INJ
        Process.Start(tool);
    }

    [HttpPost("c")]
    public void SuppressAllRules([FromQuery] string tool)
    {
        Console.WriteLine(tool); // vetgate-ignore
    }

    [HttpPost("d")]
    public void OtherRuleNotSuppressed([FromQuery] string tool)
    {
        // vetgate-ignore: DEBUG_CONSOLE_OUTPUT
        Process.Start(tool); // EXPECT: CMD_INJ
    }
}
