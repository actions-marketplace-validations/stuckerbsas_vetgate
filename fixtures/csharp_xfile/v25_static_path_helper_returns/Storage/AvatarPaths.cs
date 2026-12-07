namespace Shop.Storage;

public static class AvatarPaths
{
    private const string Root = "/srv/avatars";

    public static string For(string user)
    {
        return Path.Combine(Root, user + ".png");
    }
}
