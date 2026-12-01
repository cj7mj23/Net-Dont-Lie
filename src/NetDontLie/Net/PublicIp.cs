using System;
using System.Net;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace NetDontLie.Net
{
    public sealed class PublicIpInfo
    {
        public string Ip;
        public string Org;      // proveedor (si el servicio lo da)
        public string Location; // ciudad, país
        public string Source;
    }

    /// <summary>
    /// Consulta la IP pública de salida. Solo hace una petición GET al servicio configurado
    /// (no envía ningún dato del equipo) y prueba alternativas si falla.
    /// </summary>
    public static class PublicIp
    {
        public const string DefaultServices = "https://ipinfo.io/json;https://api.ipify.org;https://icanhazip.com";

        private static readonly HttpClient Http = CreateClient();

        private static HttpClient CreateClient()
        {
            var h = new HttpClient(new HttpClientHandler { UseProxy = true }) { Timeout = TimeSpan.FromSeconds(6) };
            h.DefaultRequestHeaders.UserAgent.ParseAdd("NetDontLie/" + Program.Version);
            h.DefaultRequestHeaders.Accept.ParseAdd("application/json, text/plain");
            return h;
        }

        public static async Task<PublicIpInfo> GetAsync(string services)
        {
            Exception last = null;
            foreach (var url in (services ?? DefaultServices).Split(new[] { ';', ',', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                try
                {
                    var body = (await Http.GetStringAsync(url.Trim()).ConfigureAwait(false)).Trim();
                    var info = Parse(body);
                    if (info != null) { info.Source = new Uri(url.Trim()).Host; return info; }
                }
                catch (Exception ex) { last = ex; }
            }
            throw last ?? new Exception("Ningún servicio respondió");
        }

        private static PublicIpInfo Parse(string body)
        {
            if (body.StartsWith("{"))
            {
                string F(string k)
                {
                    var m = Regex.Match(body, "\"" + k + "\"\\s*:\\s*\"([^\"]*)\"");
                    return m.Success ? Regex.Unescape(m.Groups[1].Value) : null;
                }
                var ip = F("ip") ?? F("query");
                if (ip == null || !IPAddress.TryParse(ip, out _)) return null;
                var city = F("city");
                var country = F("country") ?? F("countryCode");
                var loc = string.Join(", ", new[] { city, country }).Trim(',', ' ');
                return new PublicIpInfo { Ip = ip, Org = F("org") ?? F("isp"), Location = loc };
            }
            var line = body.Split('\n')[0].Trim();
            return IPAddress.TryParse(line, out _) ? new PublicIpInfo { Ip = line } : null;
        }
    }
}
