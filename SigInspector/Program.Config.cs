using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace SigInspector;
public static partial class Program
{
    const string ConfigFileName = "sigscanner_config.json";

    static Config LoadConfig()
    {
        if(File.Exists(ConfigFileName))
        {
            try
            {
                var json = File.ReadAllText(ConfigFileName);
                return JsonSerializer.Deserialize<Config>(json) ?? new Config();
            }
            catch { }
        }

        return new Config();
    }

    static void SaveConfig(Config config)
    {
        var json = JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(ConfigFileName, json);
    }
}