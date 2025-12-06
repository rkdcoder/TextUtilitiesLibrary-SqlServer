using Microsoft.SqlServer.Server;
using System;
using System.Collections;
using System.Data.SqlTypes;
using System.Globalization;
using System.Text;

namespace TextUtilitiesLibrary
{
    public static class NormalizationFunctions
    {
        // -------------------------------------------------------------
        //  Estrutura de Retorno Padronizada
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
        //  Limites de Segurança
        // -------------------------------------------------------------
        private const int MaxInputLengthChars = 20_000_000;
        private const int MaxOutputLengthChars = 40_000_000;

        /// <summary>
        /// Normaliza texto para uso em buscas/chaves.
        /// Retorna tabela (success, message, response).
        /// </summary>
        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllNormalizeText(SqlString input)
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
                    string value = input.Value;

                    // Validação de entrada
                    EnsureInputLengthSafe(value);

                    if (value.Length == 0)
                    {
                        result.Response = string.Empty;
                        result.Success = true;
                        result.Message = "Text is empty (normalized successfully).";
                    }
                    else
                    {
                        // 1. Normaliza para FormD
                        string normalized = value.Normalize(NormalizationForm.FormD);

                        var sb = new StringBuilder(normalized.Length);
                        bool lastWasSpace = false;

                        foreach (char ch in normalized)
                        {
                            // 2. Remove diacríticos
                            UnicodeCategory uc = CharUnicodeInfo.GetUnicodeCategory(ch);
                            if (uc == UnicodeCategory.NonSpacingMark ||
                                uc == UnicodeCategory.SpacingCombiningMark ||
                                uc == UnicodeCategory.EnclosingMark)
                            {
                                continue;
                            }

                            // 3. Mapeia caracteres especiais
                            char mapped = MapSpecialChar(ch);

                            // 4. Converte whitespaces e remove duplicados
                            if (char.IsWhiteSpace(mapped))
                            {
                                if (!lastWasSpace)
                                {
                                    sb.Append(' ');
                                    lastWasSpace = true;
                                }
                            }
                            else
                            {
                                sb.Append(mapped);
                                lastWasSpace = false;
                            }
                        }

                        string finalString = sb.ToString().Trim();

                        // 5. Normaliza para FormC
                        finalString = finalString.Normalize(NormalizationForm.FormC);

                        // Validação de saída
                        EnsureOutputLengthSafe(finalString);

                        result.Response = finalString;
                        result.Success = true;
                        result.Message = "Text normalized successfully.";
                    }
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
        // Helpers internos - validações
        // -------------------------------------------------------------

        private static void EnsureInputLengthSafe(string input)
        {
            if (input == null) return;

            if (input.Length > MaxInputLengthChars)
                throw new InvalidOperationException(
                    $"Input length ({input.Length}) exceeds limit of {MaxInputLengthChars}.");
        }

        private static void EnsureOutputLengthSafe(string output)
        {
            if (output != null && output.Length > MaxOutputLengthChars)
                throw new InvalidOperationException(
                    $"Output length ({output.Length}) exceeds limit of {MaxOutputLengthChars}.");
        }

        /// <summary>
        /// Mapeia alguns caracteres especiais para equivalentes ASCII "comuns"
        /// </summary>
        private static char MapSpecialChar(char c)
        {
            switch (c)
            {
                // Letras com indicadores ordinais
                case 'ª': return 'a';
                case 'º': return 'o';

                // Aspas
                case '“':
                case '”':
                case '‟':
                case '¨':
                case '´':
                case 'ʺ':
                case '˝':
                case '«':
                case '»':
                case '′':
                case '❝':
                case '❞':
                    return '"';

                // Aspas simples
                case '‘':
                case '’':
                case '‚':
                case '‛':
                case '❛':
                case '❜':
                case '̀': // grave
                case '`': // backtick
                    return '\'';

                // Hífens, traços e similares
                case '–': // en dash
                case '—': // em dash
                case '-': // non-breaking hyphen
                case '‒':
                case '−': // minus sign
                case '﹣':
                case '－':
                    return '-';

                // Espaços especiais / invisíveis
                case '\u00A0': // non-breaking space
                case '\u2000': // en quad
                case '\u2001': // em quad
                case '\u2002': // en space
                case '\u2003': // em space
                case '\u2004': // three-per-em
                case '\u2005': // four-per-em
                case '\u2006': // six-per-em
                case '\u2007': // figure space
                case '\u2008': // punctuation space
                case '\u2009': // thin space
                case '\u200A': // hair space
                case '\u202F': // narrow no-break space
                case '\u205F': // medium math space
                case '\u3000': // ideographic space
                    return ' ';

                // Pontuação
                case '•':
                case '·':
                case '∙':
                    return '.';

                case '…': // ellipsis
                    return '.';

                // Separadores
                case '¬': return '-';
                case '¦': return '|';

                case '⸺': return '-';
                case '⸻': return '-';

                // Aspas automáticas comuns
                case '❮':
                case '❯':
                    return '"';

                // Setas
                case '→': return '>';
                case '←': return '<';
                case '↑': return '^';
                case '↓': return 'v';

                default:
                    return c;
            }
        }
    }
}