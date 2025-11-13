using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace SigInspector;
class Config
{
    public string ExecutablePath { get; set; } = "";
    public bool ShowValidSignatures { get; set; } = true;
    public List<BlacklistedEntry> Blacklist { get; set; } = new();
    public bool EnableColors { get; set; } = true;
}
