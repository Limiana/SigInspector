using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace SigInspector;
public static partial class Program
{

    private static string RemoveComments(string line, ref bool inBlockComment)
    {
        var sb = new System.Text.StringBuilder();
        bool inString = false;
        char stringChar = '\0';

        for(int i = 0; i < line.Length; i++)
        {
            if(inBlockComment)
            {
                if(i + 1 < line.Length && line[i] == '*' && line[i + 1] == '/')
                {
                    inBlockComment = false;
                    i++; // skip /
                }
                continue;
            }

            if(!inString && i + 1 < line.Length)
            {
                if(line[i] == '/' && line[i + 1] == '*')
                {
                    inBlockComment = true;
                    i++; // skip *
                    continue;
                }

                if(line[i] == '/' && line[i + 1] == '/')
                {
                    break; // rest of line is comment
                }
            }

            if(!inString && (line[i] == '"' || line[i] == '\''))
            {
                inString = true;
                stringChar = line[i];
            }
            else if(inString && line[i] == stringChar)
            {
                // check if the quote is escaped
                int backslashCount = 0;
                for(int j = i - 1; j >= 0 && line[j] == '\\'; j--) { backslashCount++; }
                if(backslashCount % 2 == 0) { inString = false; }
            }

            sb.Append(line[i]);
        }

        return sb.ToString();
    }

    private static bool IsAllWildcards(string signature)
    {
        var tokens = signature.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        foreach(var token in tokens)
        {
            if(token != "??")
            {
                return false;
            }
        }
        return true;
    }

    public static void WriteWithColor(string text, ConsoleColor color)
    {
        var enabled = config.EnableColors;
        if(enabled)
        {
            var original = Console.ForegroundColor;
            Console.ForegroundColor = color;
            Console.Write(text);
            Console.ForegroundColor = original;
        }
        else
        {
            Console.Write(text);
        }
    }

    public static void WriteLineWithColor(string text, ConsoleColor color)
    {
        var enabled = config.EnableColors;
        if(enabled)
        {
            var original = Console.ForegroundColor;
            Console.ForegroundColor = color;
            Console.WriteLine(text);
            Console.ForegroundColor = original;
        }
        else
        {
            Console.WriteLine(text);
        }
    }
}