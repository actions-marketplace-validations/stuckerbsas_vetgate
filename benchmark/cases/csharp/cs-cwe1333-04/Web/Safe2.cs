using System.Text.RegularExpressions;
public class Banner {
    public bool Check() {
        var s = "aaaaaaaaaaaaaaaaaaaaaaaa!";
        return Regex.IsMatch(s, "^(a+)+$");
    }
}
