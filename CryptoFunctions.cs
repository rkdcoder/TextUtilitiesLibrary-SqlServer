using System;
using System.Collections;
using System.Data.SqlTypes;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.SqlServer.Server;

namespace TextUtilitiesLibrary
{
    public static class CryptoFunctions
    {
        // Estrutura interna para padronizar o retorno
        private class OperationResult
        {
            public bool Success { get; set; }
            public string Message { get; set; }
            public string Response { get; set; }
        }

        // Método padrão do SQL CLR para preencher a linha
        public static void FillRow(object obj, out SqlBoolean success, out SqlString message, out SqlString response)
        {
            var result = (OperationResult)obj;
            success = new SqlBoolean(result.Success);
            message = result.Message == null ? SqlString.Null : new SqlString(result.Message);
            response = result.Response == null ? SqlString.Null : new SqlString(result.Response);
        }

        // -------------------------------------------------------------
        //  Configurações de Limites e Constantes
        // -------------------------------------------------------------
        private const int MaxDataLengthChars = int.MaxValue;
        private const int MaxPasswordLengthChars = 4096;
        private const int DefaultPbkdf2Iterations = 100_000;
        private const int MaxPbkdf2Iterations = 1_000_000;
        private const int AesKeySizeBits = 256;
        private const int AesKeySizeBytes = 32;
        private const int AesSaltSizeBytes = 16;
        private const int AesIvSizeBytes = 16;
        private const int AesHmacSizeBytes = 32;
        private const byte AesPackageVersion = 1;

        // -------------------------------------------------------------s
        //  Funções de HASH
        // -------------------------------------------------------------

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllHashMD5(SqlString input)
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
                    EnsureDataLengthSafe(input.Value);
                    using (var md5 = MD5.Create())
                    {
                        byte[] bytes = Encoding.UTF8.GetBytes(input.Value);
                        byte[] hash = md5.ComputeHash(bytes);

                        result.Response = BytesToHex(hash);
                        result.Success = true;
                        result.Message = "MD5 hash generated successfully.";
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

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllHashSHA1(SqlString input)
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
                    EnsureDataLengthSafe(input.Value);

                    using (var sha = SHA1.Create())
                    {
                        byte[] bytes = Encoding.UTF8.GetBytes(input.Value);
                        byte[] hash = sha.ComputeHash(bytes);

                        result.Response = BytesToHex(hash);
                        result.Success = true;
                        result.Message = "SHA1 hash generated successfully.";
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

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllHmacSHA1(SqlString data, SqlString key)
        {
            var result = new OperationResult();

            try
            {
                if (data.IsNull || key.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: INPUT_AND_KEY_REQUIRED";
                }
                else
                {
                    EnsureDataLengthSafe(data.Value);
                    EnsurePasswordLengthSafe(key.Value);

                    byte[] dataBytes = Encoding.UTF8.GetBytes(data.Value);
                    byte[] keyBytes = Encoding.UTF8.GetBytes(key.Value);

                    using (var hmac = new HMACSHA1(keyBytes))
                    {
                        byte[] mac = hmac.ComputeHash(dataBytes);

                        result.Response = BytesToHex(mac);
                        result.Success = true;
                        result.Message = "HMAC-SHA1 generated successfully.";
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

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllHashSHA256(SqlString input)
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
                    EnsureDataLengthSafe(input.Value);
                    using (var sha = SHA256.Create())
                    {
                        byte[] bytes = Encoding.UTF8.GetBytes(input.Value);
                        byte[] hash = sha.ComputeHash(bytes);

                        result.Response = BytesToHex(hash);
                        result.Success = true;
                        result.Message = "SHA256 hash generated successfully.";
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

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllHmacSHA256(SqlString data, SqlString key)
        {
            var result = new OperationResult();

            try
            {
                if (data.IsNull || key.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: INPUT_AND_KEY_REQUIRED";
                }
                else
                {
                    EnsureDataLengthSafe(data.Value);
                    EnsurePasswordLengthSafe(key.Value);

                    byte[] dataBytes = Encoding.UTF8.GetBytes(data.Value);
                    byte[] keyBytes = Encoding.UTF8.GetBytes(key.Value);

                    using (var hmac = new HMACSHA256(keyBytes))
                    {
                        byte[] mac = hmac.ComputeHash(dataBytes);

                        result.Response = BytesToHex(mac);
                        result.Success = true;
                        result.Message = "HMAC-SHA256 generated successfully.";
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

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllHashSHA384(SqlString input)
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
                    EnsureDataLengthSafe(input.Value);
                    using (var sha = SHA384.Create())
                    {
                        byte[] bytes = Encoding.UTF8.GetBytes(input.Value);
                        byte[] hash = sha.ComputeHash(bytes);

                        result.Response = BytesToHex(hash);
                        result.Success = true;
                        result.Message = "SHA384 hash generated successfully.";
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

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllHmacSHA384(SqlString data, SqlString key)
        {
            var result = new OperationResult();

            try
            {
                if (data.IsNull || key.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: INPUT_AND_KEY_REQUIRED";
                }
                else
                {
                    EnsureDataLengthSafe(data.Value);
                    EnsurePasswordLengthSafe(key.Value);

                    byte[] dataBytes = Encoding.UTF8.GetBytes(data.Value);
                    byte[] keyBytes = Encoding.UTF8.GetBytes(key.Value);

                    using (var hmac = new HMACSHA384(keyBytes))
                    {
                        byte[] mac = hmac.ComputeHash(dataBytes);

                        result.Response = BytesToHex(mac);
                        result.Success = true;
                        result.Message = "HMAC-SHA384 generated successfully.";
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

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllHashSHA512(SqlString input)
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
                    EnsureDataLengthSafe(input.Value);
                    using (var sha = SHA512.Create())
                    {
                        byte[] bytes = Encoding.UTF8.GetBytes(input.Value);
                        byte[] hash = sha.ComputeHash(bytes);

                        result.Response = BytesToHex(hash);
                        result.Success = true;
                        result.Message = "SHA512 hash generated successfully.";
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

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllHmacSHA512(SqlString data, SqlString key)
        {
            var result = new OperationResult();

            try
            {
                if (data.IsNull || key.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: INPUT_AND_KEY_REQUIRED";
                }
                else
                {
                    EnsureDataLengthSafe(data.Value);
                    EnsurePasswordLengthSafe(key.Value);

                    byte[] dataBytes = Encoding.UTF8.GetBytes(data.Value);
                    byte[] keyBytes = Encoding.UTF8.GetBytes(key.Value);

                    using (var hmac = new HMACSHA512(keyBytes))
                    {
                        byte[] mac = hmac.ComputeHash(dataBytes);

                        result.Response = BytesToHex(mac);
                        result.Success = true;
                        result.Message = "HMAC-SHA512 generated successfully.";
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
        //  Funções de CRIPTOGRAFIA (AES)
        // -------------------------------------------------------------

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllEncryptAES(SqlString plaintext, SqlString password, SqlInt32 iterations)
        {
            var result = new OperationResult();

            try
            {
                if (plaintext.IsNull || password.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: PLAINTEXT_AND_PASSWORD_REQUIRED";
                }
                else
                {
                    EnsureDataLengthSafe(plaintext.Value);
                    EnsurePasswordLengthSafe(password.Value);

                    int iters = NormalizeIterations(iterations);

                    byte[] salt = GenerateRandomBytes(AesSaltSizeBytes);
                    byte[] key = DeriveKeyFromPassword(password.Value, salt, iters);

                    byte[] iv = GenerateRandomBytes(AesIvSizeBytes);
                    byte[] plaintextBytes = Encoding.UTF8.GetBytes(plaintext.Value);
                    byte[] cipherBytes;

                    using (var aes = Aes.Create())
                    {
                        aes.KeySize = AesKeySizeBits;
                        aes.Key = key;
                        aes.IV = iv;
                        aes.Mode = CipherMode.CBC;
                        aes.Padding = PaddingMode.PKCS7;

                        using (var encryptor = aes.CreateEncryptor())
                        {
                            cipherBytes = encryptor.TransformFinalBlock(plaintextBytes, 0, plaintextBytes.Length);
                        }
                    }

                    // Build Package
                    byte[] packageWithoutHmac = BuildAesPackageWithoutHmac(salt, iv, cipherBytes);
                    byte[] hmac = ComputeHmacSha256(key, packageWithoutHmac);

                    byte[] fullPackage = new byte[packageWithoutHmac.Length + hmac.Length];
                    Buffer.BlockCopy(packageWithoutHmac, 0, fullPackage, 0, packageWithoutHmac.Length);
                    Buffer.BlockCopy(hmac, 0, fullPackage, packageWithoutHmac.Length, hmac.Length);

                    result.Response = Convert.ToBase64String(fullPackage);
                    result.Success = true;
                    result.Message = "Encryption successful.";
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

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllDecryptAES(SqlString cipherPackageBase64, SqlString password, SqlInt32 iterations)
        {
            var result = new OperationResult();

            try
            {
                if (cipherPackageBase64.IsNull || password.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: CIPHER_AND_PASSWORD_REQUIRED";
                }
                else
                {
                    EnsurePasswordLengthSafe(password.Value);
                    int iters = NormalizeIterations(iterations);

                    byte[] fullPackage;
                    try
                    {
                        fullPackage = Convert.FromBase64String(cipherPackageBase64.Value);
                    }
                    catch
                    {
                        throw new InvalidOperationException("Invalid Base64 input.");
                    }

                    if (fullPackage.Length < 1 + AesSaltSizeBytes + AesIvSizeBytes + AesHmacSizeBytes)
                        throw new InvalidOperationException("Invalid AES package (too short).");

                    int offset = 0;
                    byte version = fullPackage[offset++];
                    if (version != AesPackageVersion)
                        throw new InvalidOperationException("Unsupported AES package version.");

                    byte[] salt = new byte[AesSaltSizeBytes];
                    Buffer.BlockCopy(fullPackage, offset, salt, 0, AesSaltSizeBytes);
                    offset += AesSaltSizeBytes;

                    byte[] iv = new byte[AesIvSizeBytes];
                    Buffer.BlockCopy(fullPackage, offset, iv, 0, AesIvSizeBytes);
                    offset += AesIvSizeBytes;

                    int cipherLen = fullPackage.Length - offset - AesHmacSizeBytes;
                    if (cipherLen <= 0)
                        throw new InvalidOperationException("Invalid AES package (cipher length invalid).");

                    byte[] cipherBytes = new byte[cipherLen];
                    Buffer.BlockCopy(fullPackage, offset, cipherBytes, 0, cipherLen);
                    offset += cipherLen;

                    byte[] hmac = new byte[AesHmacSizeBytes];
                    Buffer.BlockCopy(fullPackage, offset, hmac, 0, AesHmacSizeBytes);

                    // Verifica HMAC
                    byte[] key = DeriveKeyFromPassword(password.Value, salt, iters);
                    byte[] packageWithoutHmac = BuildAesPackageWithoutHmac(salt, iv, cipherBytes);
                    byte[] expectedHmac = ComputeHmacSha256(key, packageWithoutHmac);

                    if (!ConstantTimeEquals(hmac, expectedHmac))
                    {
                        // HMAC Falhou = Senha incorreta ou dados corrompidos
                        result.Success = false;
                        result.Message = "Error: Decryption failed (Invalid Password or HMAC mismatch).";
                        result.Response = null;
                    }
                    else
                    {
                        // Decripta
                        using (var aes = Aes.Create())
                        {
                            aes.KeySize = AesKeySizeBits;
                            aes.Key = key;
                            aes.IV = iv;
                            aes.Mode = CipherMode.CBC;
                            aes.Padding = PaddingMode.PKCS7;

                            using (var decryptor = aes.CreateDecryptor())
                            {
                                byte[] plaintextBytes = decryptor.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);
                                string plaintext = Encoding.UTF8.GetString(plaintextBytes);

                                result.Response = plaintext;
                                result.Success = true;
                                result.Message = "Decryption successful.";
                            }
                        }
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


        [SqlFunction(DataAccess = DataAccessKind.None, FillRowMethodName = "FillRow", TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllHashPBKDF2(SqlString password, SqlString salt, SqlInt32 iterations, SqlInt32 outputLength)
        {
            var result = new OperationResult();

            try
            {
                if (password.IsNull || salt.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: PASSWORD_AND_SALT_REQUIRED";
                }
                else
                {
                    EnsurePasswordLengthSafe(password.Value);
                    EnsureDataLengthSafe(salt.Value);

                    int iters = NormalizeIterations(iterations);
                    int len = (outputLength.IsNull || outputLength.Value <= 0) ? 32 : outputLength.Value;

                    if (len > 512) throw new InvalidOperationException("Output length exceeds maximum limit (512 bytes).");

                    byte[] saltBytes = Encoding.UTF8.GetBytes(salt.Value);

                    using (var kdf = new Rfc2898DeriveBytes(password.Value, saltBytes, iters, HashAlgorithmName.SHA256))
                    {
                        byte[] derivedKey = kdf.GetBytes(len);
                        result.Response = BytesToHex(derivedKey);
                        result.Success = true;
                        result.Message = $"PBKDF2 generated successfully ({iters} iterations).";
                    }
                }
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = $"Error: {ex.Message}";
            }

            yield return result;
        }

        // -------------------------------------------------------------
        //  Validação de PBKDF2
        // -------------------------------------------------------------
        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllVerifyPBKDF2(SqlString password, SqlString salt, SqlInt32 iterations, SqlString storedHashHex)
        {
            var result = new OperationResult();

            try
            {
                if (password.IsNull || salt.IsNull || storedHashHex.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: PASSWORD_SALT_AND_HASH_REQUIRED";
                    result.Response = "False";
                }
                else
                {
                    EnsurePasswordLengthSafe(password.Value);
                    EnsureDataLengthSafe(salt.Value);

                    // Converte o hash armazenado (Hex) de volta para bytes para comparação
                    byte[] storedHashBytes;
                    try
                    {
                        storedHashBytes = HexToBytes(storedHashHex.Value);
                    }
                    catch
                    {
                        throw new InvalidOperationException("Stored hash is not a valid Hex string.");
                    }

                    int iters = NormalizeIterations(iterations);

                    // O tamanho da saída deve ser igual ao tamanho do hash armazenado
                    int outputLength = storedHashBytes.Length;

                    byte[] saltBytes = Encoding.UTF8.GetBytes(salt.Value);

                    // Gera o hash novamente com os dados fornecidos
                    byte[] computedHashBytes;
                    using (var kdf = new Rfc2898DeriveBytes(password.Value, saltBytes, iters, HashAlgorithmName.SHA256))
                    {
                        computedHashBytes = kdf.GetBytes(outputLength);
                    }

                    // Compara os bytes de forma segura (Constant Time)
                    if (ConstantTimeEquals(storedHashBytes, computedHashBytes))
                    {
                        result.Success = true;
                        result.Message = "Password match.";
                        result.Response = "True";
                    }
                    else
                    {
                        result.Success = true; // A operação funcionou, mas a senha não bate
                        result.Message = "Password mismatch.";
                        result.Response = "False";
                    }
                }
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
        //  Funções de JWT
        // -------------------------------------------------------------

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllJwtGenerateHS256(SqlString headerJson, SqlString payloadJson, SqlString secret)
        {
            var result = new OperationResult();

            try
            {
                if (headerJson.IsNull || payloadJson.IsNull || secret.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: HEADER_PAYLOAD_SECRET_REQUIRED";
                }
                else
                {
                    EnsureDataLengthSafe(headerJson.Value);
                    EnsureDataLengthSafe(payloadJson.Value);
                    EnsurePasswordLengthSafe(secret.Value);

                    byte[] keyBytes = Encoding.UTF8.GetBytes(secret.Value);

                    string headerB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson.Value));
                    string payloadB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson.Value));

                    string message = headerB64 + "." + payloadB64;
                    byte[] messageBytes = Encoding.ASCII.GetBytes(message);

                    byte[] signatureBytes;
                    using (var hmac = new HMACSHA256(keyBytes))
                    {
                        signatureBytes = hmac.ComputeHash(messageBytes);
                    }

                    string signatureB64 = Base64UrlEncode(signatureBytes);

                    result.Response = message + "." + signatureB64;
                    result.Success = true;
                    result.Message = "JWT generated successfully.";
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

        [SqlFunction(
            DataAccess = DataAccessKind.None,
            FillRowMethodName = "FillRow",
            TableDefinition = "success BIT, message NVARCHAR(MAX), response NVARCHAR(MAX)")]
        public static IEnumerable DllJwtValidateSignatureHS256(SqlString token, SqlString secret, SqlBoolean validateNbf)
        {
            var result = new OperationResult();

            try
            {
                if (token.IsNull || secret.IsNull)
                {
                    result.Success = false;
                    result.Message = "Error: TOKEN_AND_SECRET_REQUIRED";
                }
                else
                {
                    EnsureDataLengthSafe(token.Value);
                    EnsurePasswordLengthSafe(secret.Value);

                    string[] parts = token.Value.Split('.');
                    if (parts.Length != 3)
                    {
                        result.Success = false;
                        result.Message = "Error: Invalid JWT format (missing segments).";
                        result.Response = "False";
                    }
                    else
                    {
                        string headerB64 = parts[0];
                        string payloadB64 = parts[1];
                        string signatureB64 = parts[2];

                        string message = headerB64 + "." + payloadB64;
                        byte[] messageBytes = Encoding.ASCII.GetBytes(message);
                        byte[] keyBytes = Encoding.UTF8.GetBytes(secret.Value);

                        byte[] expectedSignature;
                        using (var hmac = new HMACSHA256(keyBytes))
                        {
                            expectedSignature = hmac.ComputeHash(messageBytes);
                        }

                        byte[] providedSignature = null;
                        try
                        {
                            providedSignature = Base64UrlDecode(signatureB64);
                        }
                        catch
                        {
                            result.Success = false;
                            result.Message = "Error: Invalid Base64 in signature.";
                            result.Response = "False";
                        }

                        if (result.Message == null) // Se não deu erro acima
                        {
                            if (!ConstantTimeEquals(expectedSignature, providedSignature))
                            {
                                result.Success = false;
                                result.Message = "Error: Invalid Signature (HMAC mismatch).";
                                result.Response = "False";
                            }
                            else
                            {
                                // Assinatura OK, validar Claims
                                byte[] payloadBytes = null;
                                try
                                {
                                    payloadBytes = Base64UrlDecode(payloadB64);
                                }
                                catch
                                {
                                    result.Success = false;
                                    result.Message = "Error: Invalid Base64 in payload.";
                                    result.Response = "False";
                                }

                                if (result.Message == null)
                                {
                                    string payloadJson = Encoding.UTF8.GetString(payloadBytes);
                                    long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                                    bool shouldValidateNbf = validateNbf.IsNull ? true : validateNbf.Value;

                                    if (shouldValidateNbf && TryGetNumericClaim(payloadJson, "nbf", out long nbf))
                                    {
                                        if (nowUnix < nbf)
                                        {
                                            result.Success = false;
                                            result.Message = $"Error: Token not yet valid (nbf: {nbf}, current: {nowUnix}).";
                                            result.Response = "False";
                                        }
                                    }

                                    if (result.Success || result.Message == null) // Ainda sem erro
                                    {
                                        if (TryGetNumericClaim(payloadJson, "exp", out long exp))
                                        {
                                            if (nowUnix >= exp)
                                            {
                                                result.Success = false;
                                                result.Message = $"Error: Token expired (exp: {exp}, current: {nowUnix}).";
                                                result.Response = "False";
                                            }
                                        }
                                    }

                                    // Se passou por tudo e não marcou erro
                                    if (result.Message == null)
                                    {
                                        result.Success = true;
                                        result.Message = "Token is Valid.";
                                        result.Response = "True";
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = $"Error: UNEXPECTED - {ex.Message}";
                result.Response = "False";
            }

            yield return result;
        }

        // -------------------------------------------------------------
        //  Helpers Privados
        // -------------------------------------------------------------

        private static byte[] HexToBytes(string hex)
        {
            if (hex.Length % 2 != 0)
                throw new ArgumentException("Hex string must have an even length.");

            byte[] bytes = new byte[hex.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
            {
                string byteValue = hex.Substring(i * 2, 2);
                bytes[i] = byte.Parse(byteValue, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            }
            return bytes;
        }

        private static void EnsureDataLengthSafe(string data)
        {
            if (data == null) return;
            if (data.Length > MaxDataLengthChars)
                throw new InvalidOperationException($"Data length ({data.Length}) exceeds limit of {MaxDataLengthChars}.");
        }

        private static void EnsurePasswordLengthSafe(string password)
        {
            if (password == null) return;
            if (password.Length > MaxPasswordLengthChars)
                throw new InvalidOperationException($"Password length ({password.Length}) exceeds limit of {MaxPasswordLengthChars}.");
        }

        private static int NormalizeIterations(SqlInt32 iterations)
        {
            int iters = iterations.IsNull || iterations.Value <= 0 ? DefaultPbkdf2Iterations : iterations.Value;
            if (iters > MaxPbkdf2Iterations) iters = MaxPbkdf2Iterations;
            return iters;
        }

        private static string BytesToHex(byte[] bytes)
        {
            var sb = new StringBuilder(bytes.Length * 2);
            foreach (byte b in bytes) sb.AppendFormat(CultureInfo.InvariantCulture, "{0:x2}", b);
            return sb.ToString();
        }

        private static byte[] GenerateRandomBytes(int length)
        {
            byte[] bytes = new byte[length];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(bytes);
            return bytes;
        }

        private static byte[] DeriveKeyFromPassword(string password, byte[] salt, int iterations)
        {
            using (var kdf = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256))
            {
                return kdf.GetBytes(AesKeySizeBytes);
            }
        }

        private static byte[] BuildAesPackageWithoutHmac(byte[] salt, byte[] iv, byte[] cipherBytes)
        {
            int len = 1 + salt.Length + iv.Length + cipherBytes.Length;
            byte[] result = new byte[len];
            int offset = 0;
            result[offset++] = AesPackageVersion;
            Buffer.BlockCopy(salt, 0, result, offset, salt.Length);
            offset += salt.Length;
            Buffer.BlockCopy(iv, 0, result, offset, iv.Length);
            offset += iv.Length;
            Buffer.BlockCopy(cipherBytes, 0, result, offset, cipherBytes.Length);
            return result;
        }

        private static byte[] ComputeHmacSha256(byte[] key, byte[] data)
        {
            using (var hmac = new HMACSHA256(key)) return hmac.ComputeHash(data);
        }

        private static bool ConstantTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        private static string Base64UrlEncode(byte[] bytes)
        {
            string base64 = Convert.ToBase64String(bytes);
            return base64.Replace('+', '-').Replace('/', '_').TrimEnd('=');
        }

        private static byte[] Base64UrlDecode(string base64Url)
        {
            string padded = base64Url.Replace('-', '+').Replace('_', '/');
            switch (padded.Length % 4)
            {
                case 2: padded += "=="; break;
                case 3: padded += "="; break;
            }
            return Convert.FromBase64String(padded);
        }

        private static bool TryGetNumericClaim(string json, string claimName, out long value)
        {
            value = 0;
            if (string.IsNullOrEmpty(json) || string.IsNullOrEmpty(claimName)) return false;
            string pattern = $"\"{Regex.Escape(claimName)}\"\\s*:\\s*(\\d+)";
            var match = Regex.Match(json, pattern, RegexOptions.CultureInvariant);
            if (!match.Success) return false;
            return long.TryParse(match.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
        }
    }
}