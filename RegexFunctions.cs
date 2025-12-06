using Microsoft.SqlServer.Server;
using System;
using System.Collections;
using System.Collections.Generic;
using System.Data.SqlTypes;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace TextUtilitiesLibrary
{
    public static class RegexFunctions
    {
        // -------------------------------------------------------------
        //  Estrutura de Retorno Interna
        // -------------------------------------------------------------
        private class OperationResult
        {
            public bool Success { get; set; }
            public string Message { get; set; }
            public string Response { get; set; }
        }

        public static void FillRow(object obj, out SqlBoolean success, out SqlString message, out SqlString response)
        {
            var result = (OperationResult)obj;
            success = new SqlBoolean(result.Success);
            message = result.Message == null ? SqlString.Null : new SqlString(result.Message);
            response = result.Response == null ? SqlString.Null : new SqlString(result.Response);
        }

        // -------------------------------------------------------------
        //  Constantes e Limites
        // -------------------------------------------------------------
        private const int MaxInputLengthChars = 20_000_000;
        private const int MaxPatternLengthChars = 100_000;
        private const int MaxOutputLengthChars = 40_000_000;
        private const int DefaultTimeoutMs = 10_000;
        private const int MaxTimeoutMs = 600_000;

        // -------------------------------------------------------------
        //  1. Validação (IsMatch) - Lógica ajustada para Validação
        // -------------------------------------------------------------
        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllRegexIsMatch(SqlString input, SqlString pattern, SqlString options, SqlInt32 timeoutMs)
        {
            var result = new OperationResult();

            try
            {
                if (input.IsNull || pattern.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: INPUT_AND_PATTERN_REQUIRED";
                    result.Response = "False";
                }
                else
                {
                    EnsureInputLengthSafe(input.Value);
                    EnsurePatternLengthSafe(pattern.Value);

                    Regex regex = PrepareRegex(pattern.Value, options, timeoutMs);
                    bool isMatch = regex.IsMatch(input.Value);

                    if (isMatch)
                    {
                        result.Success = true;
                        result.Message = "Match found.";
                        result.Response = "True";
                    }
                    else
                    {
                        // Validação FALHOU (lógica de negócio), portanto Success = False
                        result.Success = false;
                        result.Message = "No match found.";
                        result.Response = "False";
                    }
                }
            }
            catch (RegexMatchTimeoutException)
            {
                result.Success = false;
                result.Message = "Error: Regex execution timed out.";
                result.Response = "False";
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = $"Error: {ex.Message}";
                result.Response = "False";
            }

            yield return result;
        }

        // -------------------------------------------------------------
        //  2. Contagem (Count)
        // -------------------------------------------------------------
        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllRegexCount(SqlString input, SqlString pattern, SqlString options, SqlInt32 timeoutMs)
        {
            var result = new OperationResult();

            try
            {
                if (input.IsNull || pattern.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: INPUT_AND_PATTERN_REQUIRED";
                }
                else
                {
                    EnsureInputLengthSafe(input.Value);
                    EnsurePatternLengthSafe(pattern.Value);

                    Regex regex = PrepareRegex(pattern.Value, options, timeoutMs);
                    int count = regex.Matches(input.Value).Count;

                    result.Response = count.ToString(CultureInfo.InvariantCulture);
                    result.Success = true; // Sucesso pois o processo de contagem ocorreu
                    result.Message = "Regex count completed successfully.";
                }
            }
            catch (RegexMatchTimeoutException)
            {
                result.Success = false;
                result.Message = "Error: Regex execution timed out.";
                result.Response = "0";
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = $"Error: {ex.Message}";
                result.Response = null;
            }

            yield return result;
        }

        // -------------------------------------------------------------
        //  3. Substituição (Replace)
        // -------------------------------------------------------------
        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllRegexReplace(SqlString input, SqlString pattern, SqlString replacement, SqlString options, SqlInt32 timeoutMs)
        {
            var result = new OperationResult();

            try
            {
                if (input.IsNull || pattern.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: INPUT_AND_PATTERN_REQUIRED";
                }
                else
                {
                    EnsureInputLengthSafe(input.Value);
                    EnsurePatternLengthSafe(pattern.Value);

                    string replacementValue = replacement.IsNull ? string.Empty : replacement.Value;
                    Regex regex = PrepareRegex(pattern.Value, options, timeoutMs);

                    string output = regex.Replace(input.Value, replacementValue);
                    EnsureOutputLengthSafe(output);

                    result.Response = output;
                    result.Success = true;
                    result.Message = "Regex replace completed successfully.";
                }
            }
            catch (RegexMatchTimeoutException)
            {
                result.Success = false;
                result.Message = "Error: Regex execution timed out.";
                result.Response = null;
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = $"Error: {ex.Message}";
                result.Response = null;
            }

            yield return result;
        }

        // -------------------------------------------------------------
        //  4. Extração (Extract)
        // -------------------------------------------------------------
        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllRegexExtract(SqlString input, SqlString pattern, SqlInt32 groupIndex, SqlString groupName, SqlString options, SqlInt32 timeoutMs)
        {
            var result = new OperationResult();

            try
            {
                if (input.IsNull || pattern.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: INPUT_AND_PATTERN_REQUIRED";
                }
                else
                {
                    EnsureInputLengthSafe(input.Value);
                    EnsurePatternLengthSafe(pattern.Value);

                    Regex regex = PrepareRegex(pattern.Value, options, timeoutMs);
                    Match match = regex.Match(input.Value);

                    if (!match.Success)
                    {
                        // Não achou, mas o processo de busca foi válido.
                        result.Success = true;
                        result.Message = "No match found.";
                        result.Response = null;
                    }
                    else
                    {
                        Group targetGroup = null;

                        // Prioridade para GroupName
                        if (!groupName.IsNull && !string.IsNullOrWhiteSpace(groupName.Value))
                        {
                            string name = groupName.Value;
                            if (regex.GroupNumberFromName(name) >= 0)
                            {
                                targetGroup = match.Groups[name];
                            }
                        }

                        // Fallback para Index se não achou pelo nome
                        if (targetGroup == null)
                        {
                            int index = groupIndex.IsNull ? 0 : groupIndex.Value;
                            if (index >= 0 && index < match.Groups.Count)
                            {
                                targetGroup = match.Groups[index];
                            }
                        }

                        if (targetGroup != null && targetGroup.Success)
                        {
                            EnsureOutputLengthSafe(targetGroup.Value);
                            result.Response = targetGroup.Value;
                            result.Success = true;
                            result.Message = "Regex extraction successful.";
                        }
                        else
                        {
                            result.Success = true;
                            result.Message = "Match found, but specified group was not successful or invalid.";
                            result.Response = null;
                        }
                    }
                }
            }
            catch (RegexMatchTimeoutException)
            {
                result.Success = false;
                result.Message = "Error: Regex execution timed out.";
                result.Response = null;
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = $"Error: {ex.Message}";
                result.Response = null;
            }

            yield return result;
        }

        // -------------------------------------------------------------
        //  5. Escape
        // -------------------------------------------------------------
        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllRegexEscape(SqlString input)
        {
            var result = new OperationResult();

            try
            {
                if (input.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: INPUT_REQUIRED";
                }
                else
                {
                    string escaped = Regex.Escape(input.Value);
                    EnsureOutputLengthSafe(escaped);

                    result.Response = escaped;
                    result.Success = true;
                    result.Message = "String escaped successfully.";
                }
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = $"Error: {ex.Message}";
                result.Response = null;
            }

            yield return result;
        }

        // -------------------------------------------------------------
        //  6. Tabela de Matches (Retorna JSON)
        // -------------------------------------------------------------
        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllRegexMatches(SqlString input, SqlString pattern, SqlString options, SqlInt32 timeoutMs)
        {
            var result = new OperationResult();

            try
            {
                if (input.IsNull || pattern.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: INPUT_AND_PATTERN_REQUIRED";
                }
                else
                {
                    EnsureInputLengthSafe(input.Value);
                    EnsurePatternLengthSafe(pattern.Value);

                    Regex regex = PrepareRegex(pattern.Value, options, timeoutMs);
                    MatchCollection matches = regex.Matches(input.Value);

                    var groupMap = CreateGroupMap(regex);
                    var sb = new StringBuilder();
                    sb.Append('['); // Inicio array JSON

                    int count = 0;
                    bool first = true;

                    foreach (Match match in matches)
                    {
                        if (!match.Success) continue;

                        if (!first) sb.Append(',');
                        first = false;

                        string matchValue = match.Value ?? string.Empty;
                        string groupsJson = BuildGroupsJson(match, groupMap);

                        sb.Append("{\"MatchIndex\":").Append(count)
                          .Append(",\"StartIndex\":").Append(match.Index)
                          .Append(",\"Length\":").Append(match.Length)
                          .Append(",\"Value\":");
                        AppendJsonString(sb, matchValue);
                        sb.Append(",\"Groups\":").Append(groupsJson)
                          .Append('}');

                        count++;

                        if (sb.Length > MaxOutputLengthChars)
                            throw new InvalidOperationException($"RegexMatches total output limit ({MaxOutputLengthChars} chars) exceeded.");
                    }

                    sb.Append(']'); // Fim array JSON

                    result.Response = sb.ToString();
                    result.Success = true; // sucesso se rodou, mesmo que vazio
                    result.Message = $"Found {count} matches.";
                }
            }
            catch (RegexMatchTimeoutException)
            {
                result.Success = false;
                result.Message = "Error: Regex execution timed out.";
                result.Response = null;
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = $"Error: {ex.Message}";
                result.Response = null;
            }

            yield return result;
        }

        // -------------------------------------------------------------
        //  7. Split (Retorna JSON)
        // -------------------------------------------------------------
        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllRegexSplit(SqlString input, SqlString pattern, SqlInt32 limit, SqlString options, SqlInt32 timeoutMs)
        {
            var result = new OperationResult();

            try
            {
                if (input.IsNull || pattern.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: INPUT_AND_PATTERN_REQUIRED";
                }
                else
                {
                    EnsureInputLengthSafe(input.Value);
                    EnsurePatternLengthSafe(pattern.Value);

                    Regex regex = PrepareRegex(pattern.Value, options, timeoutMs);
                    int maxSegments = (!limit.IsNull && limit.Value > 0) ? limit.Value : 0;

                    string[] segments = maxSegments > 0
                        ? regex.Split(input.Value, maxSegments)
                        : regex.Split(input.Value);

                    var sb = new StringBuilder();
                    sb.Append('[');

                    for (int i = 0; i < segments.Length; i++)
                    {
                        if (i > 0) sb.Append(',');
                        AppendJsonString(sb, segments[i]);

                        if (sb.Length > MaxOutputLengthChars)
                            throw new InvalidOperationException($"RegexSplit total output limit ({MaxOutputLengthChars} chars) exceeded.");
                    }
                    sb.Append(']');

                    result.Response = sb.ToString();
                    result.Success = true;
                    result.Message = $"Split into {segments.Length} segments.";
                }
            }
            catch (RegexMatchTimeoutException)
            {
                result.Success = false;
                result.Message = "Error: Regex execution timed out.";
                result.Response = null;
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = $"Error: {ex.Message}";
                result.Response = null;
            }

            yield return result;
        }

        // -------------------------------------------------------------
        //  Helpers Internos - Validações e Regex
        // -------------------------------------------------------------

        private static void EnsureInputLengthSafe(string input)
        {
            if (input == null) return;
            if (input.Length > MaxInputLengthChars)
                throw new InvalidOperationException($"Input length ({input.Length}) exceeds limit of {MaxInputLengthChars}.");
        }

        private static void EnsurePatternLengthSafe(string pattern)
        {
            if (pattern == null) return;
            if (pattern.Length > MaxPatternLengthChars)
                throw new InvalidOperationException($"Pattern length ({pattern.Length}) exceeds limit of {MaxPatternLengthChars}.");
        }

        private static void EnsureOutputLengthSafe(string output)
        {
            if (output != null && output.Length > MaxOutputLengthChars)
                throw new InvalidOperationException($"Output length ({output.Length}) exceeds limit of {MaxOutputLengthChars}.");
        }

        private static int GetEffectiveTimeoutMs(SqlInt32 timeoutSql)
        {
            int ms = (!timeoutSql.IsNull && timeoutSql.Value > 0) ? timeoutSql.Value : DefaultTimeoutMs;
            if (ms > MaxTimeoutMs) ms = MaxTimeoutMs;
            return ms;
        }

        private static Regex PrepareRegex(string pattern, SqlString optionsSql, SqlInt32 timeoutSql)
        {
            int ms = GetEffectiveTimeoutMs(timeoutSql);
            RegexOptions opts = RegexOptions.None;
            if (!optionsSql.IsNull) opts = ParseOptions(optionsSql.Value);
            else opts = RegexOptions.CultureInvariant;
            return new Regex(pattern, opts, TimeSpan.FromMilliseconds(ms));
        }

        // -------------------------------------------------------------
        //  Helpers: Parse de Options
        // -------------------------------------------------------------
        private static RegexOptions ParseOptions(string optionsText)
        {
            if (string.IsNullOrWhiteSpace(optionsText)) return RegexOptions.CultureInvariant;
            RegexOptions options = RegexOptions.None;
            bool cultureTokenSpecified = false;

            var tokens = optionsText.Split(new[] { ',', '|', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries);

            foreach (var t in tokens)
            {
                string opt = t.Trim().ToUpperInvariant();
                switch (opt)
                {
                    case "CI": case "CULTUREINVARIANT": options |= RegexOptions.CultureInvariant; cultureTokenSpecified = true; break;
                    case "CC": case "CURRENTCULTURE": cultureTokenSpecified = true; break;
                    case "I": case "IGNORECASE": options |= RegexOptions.IgnoreCase; break;
                    case "M": case "MULTILINE": options |= RegexOptions.Multiline; break;
                    case "S": case "SINGLELINE": case "DOTALL": options |= RegexOptions.Singleline; break;
                    case "N": case "EXPLICITCAPTURE": options |= RegexOptions.ExplicitCapture; break;
                    case "X": case "IGNOREPATTERNWHITESPACE": options |= RegexOptions.IgnorePatternWhitespace; break;
                    case "RIGHTTOLEFT": options |= RegexOptions.RightToLeft; break;
                    case "ECMASCRIPT": options |= RegexOptions.ECMAScript; break;
                }
            }
            if (!cultureTokenSpecified) options |= RegexOptions.CultureInvariant;
            return options;
        }

        // -------------------------------------------------------------
        //  Helpers: JSON e Grupos
        // -------------------------------------------------------------

        private static Dictionary<int, string> CreateGroupMap(Regex regex)
        {
            var map = new Dictionary<int, string>();
            string[] names = regex.GetGroupNames();
            int[] numbers = regex.GetGroupNumbers();
            for (int i = 0; i < numbers.Length; i++) map[numbers[i]] = names[i];
            return map;
        }

        private static string BuildGroupsJson(Match match, Dictionary<int, string> groupMap)
        {
            if (match.Groups.Count <= 1) return "[]";
            StringBuilder sb = new StringBuilder(256);
            sb.Append('[');
            bool first = true;

            for (int i = 1; i < match.Groups.Count; i++)
            {
                Group g = match.Groups[i];
                if (!g.Success) continue;
                if (!first) sb.Append(',');
                first = false;

                string name = null;
                if (groupMap != null && groupMap.TryGetValue(i, out string candidate))
                {
                    if (!string.Equals(candidate, i.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal))
                        name = candidate;
                }

                sb.Append("{\"Index\":").Append(i);
                if (name != null)
                {
                    sb.Append(",\"Name\":");
                    AppendJsonString(sb, name);
                }
                sb.Append(",\"Value\":");
                AppendJsonString(sb, g.Value);
                sb.Append('}');
            }
            sb.Append(']');
            return sb.ToString();
        }

        private static void AppendJsonString(StringBuilder sb, string val)
        {
            if (val == null) { sb.Append("null"); return; }
            sb.Append('"');
            foreach (char c in val)
            {
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 32) sb.AppendFormat(CultureInfo.InvariantCulture, "\\u{0:x4}", (int)c);
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }
    }
}