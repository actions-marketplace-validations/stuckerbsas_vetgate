// FIXTURE-RULES: MASS_ASSIGNMENT_ROLE
using System;
using System.Collections.Generic;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;

namespace VetGate.Fixtures.ReflectAssign;

public class Member
{
    public string DisplayName { get; set; } = "";
    public string Phone { get; set; } = "";
    public string Role { get; set; } = "member";
}

public static class Patcher
{
    private static readonly HashSet<string> Editable = new(StringComparer.OrdinalIgnoreCase) { "DisplayName", "Phone" };

    // The request names the property to write.
    public static void Any(Member target, Dictionary<string, JsonElement> changes)
    {
        foreach (var (name, value) in changes)
        {
            var prop = typeof(Member).GetProperty(name);
            if (prop is null) continue;
            prop.SetValue(target, value.Deserialize(prop.PropertyType)); // EXPECT: MASS_ASSIGNMENT_ROLE
        }
    }

    // A denylist of one field still lets every other property through.
    public static void Deny(Member target, Dictionary<string, JsonElement> changes)
    {
        foreach (var (name, value) in changes)
        {
            var prop = typeof(Member).GetProperty(name);
            if (prop is null || prop.Name == nameof(Member.DisplayName)) continue;
            prop.SetValue(target, value.Deserialize(prop.PropertyType)); // EXPECT: MASS_ASSIGNMENT_ROLE
        }
    }

    // Only names on the allow-list reach the reflection call.
    public static void Allowed(Member target, Dictionary<string, JsonElement> changes)
    {
        foreach (var (name, value) in changes)
        {
            if (!Editable.Contains(name)) continue;
            var prop = typeof(Member).GetProperty(name);
            prop?.SetValue(target, value.Deserialize(prop.PropertyType));
        }
    }


    // Every property is offered to the request: the dictionary decides which ones are written.
    public static void Loop(Member target, Dictionary<string, JsonElement> changes)
    {
        foreach (var prop in typeof(Member).GetProperties())
        {
            if (changes.TryGetValue(prop.Name, out var v))
                prop.SetValue(target, v.Deserialize(prop.PropertyType)); // EXPECT: MASS_ASSIGNMENT_ROLE
        }
    }

    // Allow-lists with neutral names, constant patterns and switch labels all pin the name.
    private static readonly HashSet<string> Names = new() { "DisplayName" };

    public static void Neutral(Member target, Dictionary<string, JsonElement> changes)
    {
        foreach (var (name, value) in changes)
        {
            if (!Names.Contains(name)) continue;
            typeof(Member).GetProperty(name)!.SetValue(target, value.Deserialize<string>());
        }
    }

    public static void Pattern(Member target, Dictionary<string, JsonElement> changes)
    {
        foreach (var (name, value) in changes)
        {
            if (name is not ("DisplayName" or "Phone")) continue;
            typeof(Member).GetProperty(name)!.SetValue(target, value.Deserialize<string>());
        }
    }

    public static void Switched(Member target, Dictionary<string, JsonElement> changes)
    {
        foreach (var (name, value) in changes)
        {
            switch (name)
            {
                case "Phone":
                    typeof(Member).GetProperty(name)!.SetValue(target, value.Deserialize<string>());
                    break;
            }
        }
    }

    // The property name is fixed by the code.
    public static void Fixed(Member target, string phone)
    {
        typeof(Member).GetProperty("Phone")!.SetValue(target, phone);
    }

    public static void Map(WebApplication app)
    {
        app.MapPatch("/m", (Member m, Dictionary<string, JsonElement> body) =>
        {
            Any(m, body);
            Deny(m, body);
            Allowed(m, body);
            Loop(m, body);
            Neutral(m, body);
            Pattern(m, body);
            Switched(m, body);
            return Results.Ok();
        });
    }
}
