// FIXTURE-RULES: INSECURE_DESERIALIZATION
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Runtime.Serialization.Json;
using System.Web.Script.Serialization;
using Newtonsoft.Json;

namespace VetGate.Fixtures;

public sealed class DeserVariants
{
    // 1. VULNERABLE: BinaryFormatter on any stream
    public object VulnBinary(Stream body)
    {
        var bf = new BinaryFormatter(); // EXPECT: INSECURE_DESERIALIZATION
        return bf.Deserialize(body);
    }

    // 2. VULNERABLE: Newtonsoft with TypeNameHandling.All
    public object? VulnTypeNameAll(string json)
    {
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All }; // EXPECT: INSECURE_DESERIALIZATION
        return JsonConvert.DeserializeObject(json, settings);
    }

    // 3. VULNERABLE: TypeNameHandling.Auto passed inline
    public T? VulnTypeNameAuto<T>(string json) =>
        JsonConvert.DeserializeObject<T>(json, new JsonSerializerSettings
        {
            TypeNameHandling = TypeNameHandling.Auto, // EXPECT: INSECURE_DESERIALIZATION
        });

    // 4. VULNERABLE: JavaScriptSerializer with SimpleTypeResolver
    public object VulnJss(string json)
    {
        var jss = new JavaScriptSerializer(new SimpleTypeResolver()); // EXPECT: INSECURE_DESERIALIZATION
        return jss.DeserializeObject(json);
    }

    // 5. VULNERABLE: DataContractJsonSerializer with a payload-chosen type
    public object? VulnDcjs(Stream body, string typeName)
    {
        var ser = new DataContractJsonSerializer(Type.GetType(typeName)!); // EXPECT: INSECURE_DESERIALIZATION
        return ser.ReadObject(body);
    }

    // 6. SAFE: TypeNameHandling.None
    public object? SafeTypeNameNone(string json)
    {
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
        return JsonConvert.DeserializeObject(json, settings);
    }

    // 7. SAFE: System.Text.Json into a fixed type
    public Dto? SafeStj(string json) => System.Text.Json.JsonSerializer.Deserialize<Dto>(json);

    // 8. SAFE: DataContractJsonSerializer with a compile-time type
    public object? SafeDcjs(Stream body) => new DataContractJsonSerializer(typeof(Dto)).ReadObject(body);

    // 9. SAFE: plain JavaScriptSerializer without a type resolver
    public Dto SafeJss(string json) => new JavaScriptSerializer().Deserialize<Dto>(json);

    // 10. SAFE: the type name is a literal in the code, the payload does not choose it
    public object? SafeLiteralType(Stream body) => new DataContractJsonSerializer(Type.GetType("My.App.Dto")!).ReadObject(body);

    public sealed class Dto { public string? Name { get; set; } }
}
