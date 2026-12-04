// FIXTURE-RULES: PATH_TRAVERSAL
using System;
using System.IO;
using System.IO.Compression;
using ICSharpCode.SharpZipLib.Zip;

namespace VetGate.Fixtures;

public static class ZipSlipCases
{
    // VULNERABLE: the entry name is joined to the target directory and written, no containment check
    public static void BadExtract(ZipArchive archive, string dest)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            string target = Path.Combine(dest, entry.FullName); // EXPECT: PATH_TRAVERSAL
            entry.ExtractToFile(target, true);
        }
    }

    // VULNERABLE: `var` loop variable, name copied to a local first, written through a stream
    public static void BadStream(ZipArchive archive, string dest)
    {
        foreach (var entry in archive.Entries)
        {
            string name = entry.FullName; // EXPECT: PATH_TRAVERSAL
            using var output = new FileStream(Path.Combine(dest, name), FileMode.Create);
            using var input = entry.Open();
            input.CopyTo(output);
        }
    }

    // VULNERABLE: SharpZipLib entry, GetFullPath alone does not contain the path
    public static void BadSharpZipLib(ZipInputStream zip, string dest)
    {
        ZipEntry entry = zip.GetNextEntry();
        while (entry != null)
        {
            string full = Path.GetFullPath(Path.Combine(dest, entry.Name)); // EXPECT: PATH_TRAVERSAL
            File.WriteAllBytes(full, new byte[0]);
            entry = zip.GetNextEntry();
        }
    }

    // SAFE: only the last segment is used
    public static void FileNameOnly(ZipArchive archive, string dest)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            string target = Path.Combine(dest, Path.GetFileName(entry.FullName));
            entry.ExtractToFile(target, true);
        }
    }

    // SAFE: resolved path is checked against the base directory, and the method stops when it fails
    public static void CheckedThrow(ZipArchive archive, string dest)
    {
        string root = Path.GetFullPath(dest + Path.DirectorySeparatorChar);
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            string target = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!target.StartsWith(root, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Entry is outside the target directory");
            }
            entry.ExtractToFile(target, true);
        }
    }

    // SAFE: the write happens inside the check
    public static void CheckedInside(ZipArchive archive, string dest)
    {
        string root = Path.GetFullPath(dest + Path.DirectorySeparatorChar);
        foreach (var entry in archive.Entries)
        {
            string target = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (target.StartsWith(root, StringComparison.Ordinal))
            {
                entry.ExtractToFile(target, true);
            }
        }
    }

    // SAFE: ZipArchiveEntry.Name is the file name only
    public static void NameProperty(ZipArchive archive, string dest)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            entry.ExtractToFile(Path.Combine(dest, entry.Name), true);
        }
    }

    // SAFE: FullName of a type / file info is not an archive path
    public static void NotAnArchive(FileInfo info, Type type, string dest)
    {
        File.Copy(info.FullName, Path.Combine(dest, type.FullName));
    }

    // SAFE: the sink is only an existence check
    public static bool ExistsOnly(ZipArchive archive, string dest)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            if (File.Exists(Path.Combine(dest, entry.FullName)))
            {
                return true;
            }
        }
        return false;
    }
}
